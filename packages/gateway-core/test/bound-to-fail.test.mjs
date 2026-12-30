// A relay that the state of the pool's vaults or of a swap's accounts makes certain to fail is refused while
// that is free: before the operator pays for the first proof chunk.
import test from "node:test";
import assert from "node:assert/strict";
import {
  ASSET_KIND, assetVaultPda, deriveAssetId, deriveNativeSolAssetId, imtShardOf, imtShardPda, nfPagePda, SUITE_1IN_UNION, vaultAtaPda, vaultAuthPda,
} from "@audren-xyz/sdk";
import { deriveAssociatedTokenAddress, GmaSyncEngine, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, WSOL_MINT } from "../dist/index.js";
import { b64, post } from "./fixtures.mjs";
import {
  atomicSwap, createdAtas, directExit, escrowOf, heavyOpen, heavySettle, liveGateway, mockChain, newKey, nf, PID, preflightError, relayVault, resumableSpend, routerAccounts,
  tokenAccountData, USDC, usdcAta, vaultAccountData,
} from "./relay-harness.mjs";
import { SimulatedLedger } from "./simulated-ledger.mjs";

const PROOF = b64(new Uint8Array(15_103).fill(7));
const [USDC_ID, WSOL_ID] = [deriveAssetId(USDC, 6), deriveAssetId(WSOL_MINT, 9)];
const [SRC_VAULT, DST_VAULT] = [assetVaultPda(PID, 0, USDC_ID).address, assetVaultPda(PID, 0, WSOL_ID).address];
const [SRC_VAULT_ATA, DST_VAULT_ATA] = [vaultAtaPda(PID, 0, USDC_ID).address, vaultAtaPda(PID, 0, WSOL_ID).address];
const escrowAt = (nfByte) => escrowOf(nf(nfByte));
const wsolAta = (owner) => deriveAssociatedTokenAddress(owner, WSOL_MINT, SPL_TOKEN_PROGRAM_ID);
const routerIxData = new Uint8Array(8).fill(3);

/** Sends one relay of `kind` for note `nfByte` over a chain that holds `accounts` and not `missing`. */
async function attempt(kind, nfByte, { accounts = [], missing = [], body = {}, gw, ...opts } = {}) {
  const chain = mockChain({ accounts: new Map(accounts), missing: new Set(missing) });
  gw ??= liveGateway({ chain, pricingMode: kind === "heavy_open" ? "cost-recovery" : "subsidized" });
  const ix =
    kind === "escrow" ? atomicSwap(gw.op, nfByte, opts)
    : kind === "heavy_open" ? heavyOpen(gw.op, nfByte, { routerAccs: routerAccounts(nf(nfByte), 8), routerIxData, relayerFee: 50_000_000n, ...opts })
    : directExit(gw.op, { nfByte, token: true, recipient: usdcAta(newKey()), ...opts });
  const res = await relayVault(gw.handler, kind, ix, { proofBase64: PROOF, ...body });
  return { gw, chain, ix, http: res.status, ...(await res.json()) };
}
const refusedFree = (out, http, error, what) => {
  assert.deepEqual([out.http, out.error], [http, error], `${what}: ${out.message}`);
  assert.equal(out.chain.sent.length, 0, `${what}: nothing was sent`);
  assert.match(out.message, /Nothing was sent/, what);
};

test("A swap whose output the pool cannot take is refused before the upload, in one step or two", async (t) => {
  const vault = (fields) => [DST_VAULT, vaultAccountData({ mint: WSOL_MINT, ...fields })];
  for (const [i, kind] of ["escrow", "heavy_open"].entries()) {
    await t.test(kind, async () => {
      const nfByte = 0xa0 + i;
      const attester = newKey();
      const gated = await attempt(kind, nfByte, { accounts: [vault({ attester })] });
      refusedFree(gated, 422, "DEPOSIT_ATTESTER_REQUIRED", "a vault whose deposits need an attester's signature");
      assert.equal(gated.details.depositAttester, attester, "so the user knows whose signature it takes");
      assert.equal(await gated.gw.policy.getDailySponsoredLamports(), 0n, "nothing stays held");

      for (const [what, extra] of [
        ["no vault for the output token", { missing: [DST_VAULT] }],
        ["an account that is not the program's", { accounts: [[DST_VAULT, { ...vaultAccountData({ mint: WSOL_MINT }), owner: newKey() }]] }],
        ["a vault of another epoch", { accounts: [vault({ epoch: 1 })] }],
        ["a vault for native SOL", { accounts: [vault({ assetKind: ASSET_KIND.NATIVE_SOL })] }],
      ]) refusedFree(await attempt(kind, nfByte, extra), 422, "VAULT_NOT_FOUND", what);

      // The note was put on no cooldown: the same one goes through once nothing is in the way.
      const fine = await attempt(kind, nfByte);
      assert.equal(fine.http, 200, JSON.stringify(fine.message));
    });
  }
  await t.test("the swap that pays out at once also needs room in the vault, which must not be frozen", async () => {
    const full = { tvlCap: 1_000n, trackedTvl: 900n };
    refusedFree(await attempt("escrow", 0xa2, { accounts: [vault(full)], minOut: 101n }), 422, "VAULT_CAP_REACHED", "no room for the least it may pay out");
    assert.equal((await attempt("escrow", 0xa2, { accounts: [vault(full)], minOut: 100n })).http, 200, "exactly enough room");
    const frozen = [DST_VAULT_ATA, tokenAccountData({ mint: WSOL_MINT, owner: newKey(), state: 2 })];
    refusedFree(await attempt("escrow", 0xa3, { accounts: [frozen] }), 422, "VAULT_FROZEN", "the vault's account is frozen");
    const other = vaultAccountData({ mint: WSOL_MINT, tokenProgram: TOKEN_2022_PROGRAM_ID, assetKind: ASSET_KIND.TOKEN_2022 });
    refusedFree(await attempt("escrow", 0xa3, { accounts: [[DST_VAULT, other]] }), 400, "INVALID_SETTLEMENT_ACCOUNTS", "the vault holds the mint under another token program");
  });
});

test("The escrow accounts of a swap must be clean accounts of its escrow authority, or ones the relay creates as such", async (t) => {
  for (const [i, kind] of ["escrow", "heavy_open"].entries()) {
    await t.test(kind, async () => {
      const nfByte = 0xb0 + i;
      const owner = escrowAt(nfByte);
      for (const [side, address, mint] of [["source", usdcAta(owner), USDC], ["destination", wsolAta(owner), WSOL_MINT]]) {
        for (const [what, account] of [
          ["frozen", tokenAccountData({ mint, owner, state: 2 })],
          ["not initialized", tokenAccountData({ mint, owner, state: 0 })],
          ["delegated", tokenAccountData({ mint, owner, delegate: true })],
          ["with a close authority", tokenAccountData({ mint, owner, closeAuthority: true })],
          ["of another owner", tokenAccountData({ mint, owner: newKey() })],
          ["of another mint", tokenAccountData({ mint: newKey(), owner })],
          ["of another program", tokenAccountData({ mint, owner, tokenProgram: newKey() })],
        ]) {
          const out = await attempt(kind, nfByte, { accounts: [[address, account]] });
          refusedFree(out, 400, "INVALID_SETTLEMENT_ACCOUNTS", `${side} account ${what}`);
          assert.match(out.message, new RegExp(`escrow ${side} token account`));
        }
      }
      // Accounts that do not exist yet are created by the relay, which the gateway knows from the request.
      const ensureAtas = [{ owner, mint: WSOL_MINT, tokenProgram: SPL_TOKEN_PROGRAM_ID }];
      const created = await attempt(kind, nfByte, { missing: [usdcAta(owner), wsolAta(owner)], body: { ensureAtas } });
      assert.equal(created.http, 200, JSON.stringify(created.message));
      assert.deepEqual(createdAtas(created.chain.sent.at(-1)).sort(), [usdcAta(owner), wsolAta(owner)].sort());
    });
  }
  await t.test("one that nobody creates is named, with what to ask for", async () => {
    const out = await attempt("heavy_open", 0xb2, { missing: [wsolAta(escrowAt(0xb2))] });
    refusedFree(out, 400, "INVALID_SETTLEMENT_ACCOUNTS", "missing");
    assert.match(out.message, new RegExp(`ensureAtas \\(owner ${escrowAt(0xb2)}, mint ${WSOL_MINT}`));
  });
});

test("A swap route that uses the pool's own accounts is refused before the upload", async () => {
  const route = (pubkey, isWritable = true) => [...routerAccounts(nf(0xb8), 8), { pubkey, isSigner: false, isWritable }];
  const gw = liveGateway();
  for (const [what, routerAccs] of [
    ["the fee payer", route(gw.op.publicKey)],
    ["the source vault's authority", route(vaultAuthPda(PID, 0, USDC_ID).address, false)],
    ["the source vault's token account", route(SRC_VAULT_ATA)],
    ["the destination vault's token account", route(DST_VAULT_ATA)],
    ["the escrow authority as writable", route(escrowAt(0xb8))],
    // Neither exists before this very settlement creates it, so nothing but its address tells what it is.
    ["the nullifier shard", route(imtShardPda(PID, 0, imtShardOf(nf(0xb8))).address)],
    ["the nullifier page", route(nfPagePda(PID, 0, 0).address)],
    ["any account of the Audren program", route(DST_VAULT, false)],
  ]) {
    const out = await attempt("escrow", 0xb8, { routerAccs });
    refusedFree(out, 400, "INVALID_SETTLEMENT_ACCOUNTS", what);
  }
  const { ix } = await attempt("escrow", 0xb8);
  refusedFree(await attempt("escrow", 0xb8, { missing: [ix.keys[16].pubkey] }), 400, "INVALID_SETTLEMENT_ACCOUNTS", "a swap program that does not exist");
});

test("Native SOL named with a token program and token accounts, which the program refuses, never gets to the upload", async (t) => {
  const sol = deriveNativeSolAssetId();
  const vaultAccounts = [assetVaultPda(PID, 0, sol).address, vaultAuthPda(PID, 0, sol).address, vaultAtaPda(PID, 0, sol).address, SYSTEM_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID];
  /** `ix`, whose source vault is account #`vault` and whose source escrow is #`escrow`, as if its mint were the System Program. */
  const asSol = (ix, nfByte, vault, escrow) => {
    [...vaultAccounts.entries()].forEach(([i, pubkey]) => { ix.keys[vault + i] = { ...ix.keys[vault + i], pubkey }; });
    if (escrow) ix.keys[escrow] = { ...ix.keys[escrow], pubkey: deriveAssociatedTokenAddress(escrowAt(nfByte), SYSTEM_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID) };
    return ix;
  };
  const cases = {
    escrow: (op) => asSol(atomicSwap(op, 0xb1), 0xb1, 6, 12),
    heavy_open: (op) => {
      const ix = asSol(heavyOpen(op, 0xb2, { routerAccs: routerAccounts(nf(0xb2), 8), routerIxData, relayerFee: 50_000_000n }), 0xb2, 7, 13);
      ix.keys[16] = { ...ix.keys[16], pubkey: op.publicKey };
      return ix;
    },
    exit: (op) => asSol(directExit(op, { nfByte: 0xb3, token: true, recipient: newKey() }), 0xb3, 6),
  };
  for (const [kind, build] of Object.entries(cases)) {
    await t.test(kind, async () => {
      const chain = mockChain();
      const gw = liveGateway({ chain, pricingMode: kind === "heavy_open" ? "cost-recovery" : "subsidized" });
      const res = await relayVault(gw.handler, kind, build(gw.op), { proofBase64: PROOF });
      refusedFree({ chain, http: res.status, ...(await res.json()) }, 400, "INVALID_SETTLEMENT_ACCOUNTS", kind);
    });
  }
  const plain = await attempt("exit", 0xb4, { token: false, recipient: newKey() });
  assert.equal(plain.http, 200, `native SOL as it is: ${plain.message}`);
});

test("What a vault does not let out is refused before the upload, for a withdrawal and for a swap", async () => {
  const guarded = (guard) => ({ accounts: [[SRC_VAULT, vaultAccountData({ mint: USDC, guard: { maxOut: 10_000n, maxSingle: 5_000n, windowSlots: 500n, ...guard } })]] });
  for (const [kind, field] of [["exit", "pubAmount"], ["escrow", "swapInAmount"]]) {
    // The chain is at slot 1,000.
    const single = await attempt(kind, 0xc0, { ...guarded({}), [field]: 5_001n });
    refusedFree(single, 422, "VAULT_OUTFLOW_LIMIT", "more than one transaction may take");
    assert.equal(single.details.maxAtomic, "5000");
    const used = guarded({ windowStart: 600n, out: 6_000n });
    refusedFree(await attempt(kind, 0xc1, { ...used, [field]: 4_001n }), 422, "VAULT_OUTFLOW_LIMIT", "more than the window has left");
    assert.equal((await attempt(kind, 0xc1, { ...used, [field]: 4_000n })).http, 200, "exactly what the window has left");
    assert.equal((await attempt(kind, 0xc2, { ...guarded({ windowStart: 500n, out: 10_000n }), [field]: 5_000n })).http, 200, "the window is over");
    assert.equal((await attempt(kind, 0xc3, { ...guarded({ windowStart: 600n, in: 9_000n }), [field]: 5_000n })).http, 200, "more came in than went out");
    const frozen = [SRC_VAULT_ATA, tokenAccountData({ mint: USDC, owner: newKey(), state: 2 })];
    refusedFree(await attempt(kind, 0xc4, { accounts: [frozen] }), 422, "VAULT_FROZEN", "the vault's account is frozen");
  }
  // The same for a withdrawal in two stages.
  const chain = mockChain({ accounts: new Map(guarded({}).accounts) });
  const gw = liveGateway({ chain });
  const twoStage = (pubAmount) => gw.handler(post("/v1/relay/vault", resumableSpend(gw.op, { token: true, pubAmount, recipient: usdcAta(newKey()) })));
  const over = await twoStage(5_001n);
  assert.deepEqual([over.status, (await over.json()).error, chain.sent.length], [422, "VAULT_OUTFLOW_LIMIT", 0]);
  assert.equal((await twoStage(5_000n)).status, 200);
});

test("A swap ticket that leaves no time to upload its proof, open it and settle the swap is not opened", async () => {
  // The chain is at slot 1,000.
  refusedFree(await attempt("heavy_open", 0xc8, { expirySlot: 1_299n }), 422, "TICKET_EXPIRES_TOO_SOON", "299 slots left");
  assert.equal((await attempt("heavy_open", 0xc8, { expirySlot: 1_300n })).http, 200);
});

test("A swap whose recovery bundle the program refuses is refused before the upload", async (t) => {
  const P = 0x7f000001; // the field's modulus
  const digest = (limb) => { const out = new Uint8Array(32).fill(1); new DataView(out.buffer).setUint32(28, limb, true); return out; };
  const bundle = (field, value) => { const out = new Uint8Array(146).fill(1); out.set(value, 32 * field); return out; };
  for (const [i, kind] of ["escrow", "heavy_open"].entries()) {
    await t.test(kind, async () => {
      const send = (recBundle) => attempt(kind, 0xd0 + i, kind === "escrow" ? { extra: { recBundle } } : { recBundle });
      for (const [field, name] of ["ephemeral key", "output note randomizer", "refund note randomizer"].entries()) {
        for (const [what, value] of [["all zero", new Uint8Array(32)], ["not canonical", digest(P)], ["not canonical", new Uint8Array(32).fill(0xff)]]) {
          const out = await send(bundle(field, value));
          refusedFree(out, 400, "INVALID_SETTLEMENT_IX", `${name} ${what}`);
          assert.match(out.message, new RegExp(name));
        }
      }
      // The largest canonical limb, and anything in the bytes the program does not check.
      const fine = bundle(2, digest(P - 1));
      fine.fill(0, 96);
      assert.equal((await send(fine)).http, 200);
    });
  }
});

test("Solana being unreachable for the check ends a relay before it costs anything", async () => {
  const chain = mockChain();
  const gw = liveGateway({ chain });
  const ix = atomicSwap(gw.op, 0xc9);
  const { rpc } = gw.executor;
  const { call } = rpc;
  rpc.call = async (method, params, opts) => {
    if (method === "getMultipleAccounts" && params[0].includes(DST_VAULT)) throw new Error("connection reset by private-rpc.example");
    return call.call(rpc, method, params, opts);
  };
  const res = await relayVault(gw.handler, "escrow", ix, { proofBase64: PROOF });
  assert.ok(res.status >= 500);
  assert.doesNotMatch(await res.text(), /private-rpc/);
  assert.equal(chain.sent.length, 0);
});

test("The settlement of a two-step swap that needs an attester says so, and what happens to the funds", async () => {
  const chain = mockChain();
  const { fetch } = chain;
  chain.fetch = async (url, init) => {
    const { id, method } = JSON.parse(String(init.body));
    if (method !== "sendTransaction") return fetch(url, init);
    return Response.json({ jsonrpc: "2.0", id, error: preflightError(7_148) });
  };
  const gw = liveGateway({ chain });
  const nfByte = 0xca;
  const settle = heavySettle(gw.op, nfByte, { routerAccs: routerAccounts(nf(nfByte), 8), routerIxData });
  const res = await relayVault(gw.handler, "heavy_settle", settle, { proofBase64: undefined, suiteId: SUITE_1IN_UNION });
  const body = await res.json();
  assert.deepEqual([res.status, body.error], [422, "DEPOSIT_ATTESTER_REQUIRED"], JSON.stringify(body));
  assert.match(body.message, /funds are safe/);
});

test("A proof that the program will not accept any more once it is uploaded is refused while that is free, and one against a checkpoint is not", async () => {
  const ledger = new SimulatedLedger().addNotes(100).pinCheckpoint().addNotes(900).addMemos(8);
  const sync = new GmaSyncEngine(ledger.provider(), ledger.addrs, { cluster: "mainnet-beta" });
  const gw = liveGateway({ sync, refreshWitness: (nullifiers) => sync.freshWitnesses(nullifiers) });
  const exit = async (nfByte, extra) => {
    const res = await relayVault(gw.handler, "exit", directExit(gw.op, { nfByte, recipient: newKey(), extra }), {});
    return res.json();
  };
  for (const [nfByte, extra] of [[0x81, { targetSeq: 1_000 }], [0x82, { targetSeq: 900 }], [0x83, { targetSeq: 100, useCheckpoint: true }]]) {
    assert.equal((await exit(nfByte, extra)).status, "confirmed", JSON.stringify(extra));
  }
  const sent = gw.chain.sent.length;
  let oldest = 1_000;
  while (sync.getForestSnapshotAt(oldest - 1, { useCheckpoint: false })) oldest -= 1;
  assert.ok(oldest <= 1_000 - 168);
  // Solana still accepts the first of these now, `undefined` stands for the live ledger, and the last is used as no checkpoint.
  for (const targetSeq of [oldest, oldest - 1, undefined, 100]) {
    const body = await exit(0x84, { targetSeq });
    assert.equal(body.error, "INVALID_PROOF", `${targetSeq}: ${JSON.stringify(body)}`);
    assert.match(body.message, /Nothing was sent and your funds are safe.*make the proof again/);
  }
  assert.equal(gw.chain.sent.length, sent);
  assert.equal((await exit(0x84, { targetSeq: 1_000 })).status, "confirmed", "the same note, at once");
});
