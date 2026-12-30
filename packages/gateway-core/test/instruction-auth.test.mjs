// Requests nobody signed, or that the program would refuse, cannot hold up or use up a Card, a swap
// ticket or a note that is someone else's.
import test from "node:test";
import assert from "node:assert/strict";
import {
  CARD_FLAGS,
  computeCardConfigHash,
  deriveAssetId,
  ixCardReclaim,
  ixCardSwap,
  vaultAtaPda,
} from "@audren-xyz/sdk";
import { base58Decode, FREE_CARD_TAPS_PER_DAY, InMemoryCounterStore, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, WSOL_MINT } from "../dist/index.js";
import { b64, CARD, CHAIN_ACCOUNTS, post, rentInspector, signCardIx, signCardReclaim, usedLedger } from "./fixtures.mjs";
import {
  audrenIx, BASE_FEE, CANCEL_KEY, directExit, heavyOpen, heavySettle, liveGateway, mockChain, newKey, nf, PID, relayCard, relayVault, remoteStore, routedGateway,
  recipientAccountData, ROUTER_PROGRAM, routerAccounts, ticketFor, USDC, usdcAta, usdcCard, vaultAccountData, vaultOf,
} from "./relay-harness.mjs";

const answer = async (res) => { const body = await res.json(); return [res.status, body.error ?? body.status]; };
/** Sends a Card instruction exactly as given. */
const sendCard = async (gw, data, accounts) => answer(await gw.handler(post("/v1/relay/card", { instructionBase64: b64(data), accounts })));
/** What the program would keep in the account of the very same Card on devnet. */
const ON_DEVNET = computeCardConfigHash({ ...CARD.terms, cluster: "devnet", cardId: CARD.cardId, wotsRoot: CARD.root, recoveryRoot: CARD.recoveryRoot, hint: CARD.hint });
const withByte = (bytes, at, value) => { const out = Uint8Array.from(bytes); out[at] = value; return out; };
const withKey = (keys, at, pubkey) => keys.map((k, i) => (i === at ? { ...k, pubkey } : k));

test("Only taps that the Card's holder signed for exactly this payment reach the Card's daily count and its lock", async () => {
  const gw = routedGateway();
  const card = usdcCard(gw.op, { nextTap: 3 });
  const tap = card.tap();
  const signed = signCardIx(tap.data, tap.keys);
  const invalid = [400, "INVALID_CARD_SIGNATURE"];

  for (let i = 0; i <= FREE_CARD_TAPS_PER_DAY; i++) assert.deepEqual(await sendCard(gw, tap.data, tap.keys), invalid);
  assert.deepEqual(await sendCard(gw, withByte(signed, 4, signed[4] ^ 1), tap.keys), invalid, "another amount");
  assert.deepEqual(await sendCard(gw, withByte(signed, 20, signed[20] ^ 1), tap.keys), invalid, "another expiry");
  assert.deepEqual(await sendCard(gw, signed, withKey(tap.keys, 5, usdcAta(newKey()))), invalid, "another recipient");
  const other = usdcCard(gw.op, { nextTap: 3, cardAta: card.cardAta, configHash: ON_DEVNET });
  assert.deepEqual(await sendCard(gw, signed, withKey(tap.keys, 1, other.cardPdaAddress)), invalid, "another Card with the same keys");
  const used = card.tap({ leafIdx: 2 });
  assert.deepEqual(await answer(await relayCard(gw.handler, used)), [409, "CARD_TAP_USED"]);
  assert.equal(gw.calls.card, 0);
  assert.equal(await gw.policy.getDailySponsoredLamports("card"), 0n);

  for (let i = 0; i < FREE_CARD_TAPS_PER_DAY; i++) assert.deepEqual(await sendCard(gw, signed, tap.keys), [200, "confirmed"]);
  assert.deepEqual(await sendCard(gw, signed, tap.keys), [429, "CARD_DAILY_LIMIT"]);
});

test("A tap bound to this gateway's wallet is refused for any other payer, and one Solana refuses before it is sent is not counted", async () => {
  let refuse = true;
  const gw = routedGateway({
    executor: {
      async relayCard() {
        if (refuse) throw new Error("refused in preflight");
        return { status: "confirmed", signatures: ["c"], finalSignature: "c", slot: 5 };
      },
    },
  });
  const card = usdcCard(gw.op);
  const tap = card.tap();
  const bound = withByte(tap.data, 1, 2);
  const elsewhere = signCardIx(bound, withKey(tap.keys, 0, newKey()));
  assert.deepEqual(await sendCard(gw, elsewhere, tap.keys), [400, "INVALID_CARD_SIGNATURE"]);
  for (let i = 0; i < FREE_CARD_TAPS_PER_DAY + 5; i++) assert.equal((await relayCard(gw.handler, tap)).status, 500);
  refuse = false;
  assert.deepEqual(await sendCard(gw, signCardIx(bound, tap.keys), tap.keys), [200, "confirmed"]);
});

test("A Card swap is checked against the route the program hashes: writable flags as the runtime sets them, the Card read-only", async () => {
  const gw = routedGateway();
  const card = usdcCard(gw.op);
  const pool = newKey();
  const meta = (pubkey, isWritable = false) => ({ pubkey, isSigner: false, isWritable });
  const swap = ixCardSwap({
    programId: PID, payer: gw.op.publicKey, cardPda: card.cardPdaAddress, cardAta: card.cardAta, dstAta: newKey(), srcMint: USDC,
    srcTokProg: SPL_TOKEN_PROGRAM_ID, dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: ROUTER_PROGRAM,
    routerAccs: [meta(card.cardPdaAddress), meta(card.cardAta), meta(pool, true), meta(pool), meta(SYSTEM_PROGRAM_ID, true), meta(newKey())],
    flags: 0, leafIdx: 1, maxIn: 5n, minOut: 1n, expirySlot: 900_000n, proof: new Uint8Array(896), routerIxData: new Uint8Array(24).fill(1),
  });
  const signed = signCardIx(swap.data, swap.keys);
  assert.deepEqual(await sendCard(gw, signed, swap.keys), [200, "confirmed"]);
  const invalid = [400, "INVALID_CARD_SIGNATURE"];
  assert.deepEqual(await sendCard(gw, signed, withKey(swap.keys, swap.keys.length - 1, newKey())), invalid, "another route account");
  assert.deepEqual(await sendCard(gw, signed, swap.keys.map((k, i) => (i === swap.keys.length - 1 ? { ...k, isWritable: true } : k))), invalid, "a flag raised");
  assert.deepEqual(await sendCard(gw, withByte(signed, signed.length - 1, 9), swap.keys), invalid, "other router data");
  assert.deepEqual(await sendCard(gw, signed, withKey(swap.keys, 3, newKey())), invalid, "another destination");
  assert.equal(gw.calls.card, 1);

  // With CARD_FLAGS.RE_SHIELD the output goes straight into the pool.
  const dstVaultAta = vaultAtaPda(PID, 0, deriveAssetId(WSOL_MINT, 9)).address;
  const reShieldSwap = ixCardSwap({
    programId: PID,
    payer: gw.op.publicKey,
    cardPda: card.cardPdaAddress,
    cardAta: card.cardAta,
    dstAta: dstVaultAta,
    srcMint: USDC,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstMint: WSOL_MINT,
    dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: ROUTER_PROGRAM,
    routerAccs: [meta(card.cardPdaAddress), meta(card.cardAta), meta(pool, true), meta(dstVaultAta, true)],
    flags: CARD_FLAGS.RE_SHIELD,
    leafIdx: 2,
    maxIn: 5n,
    minOut: 1n,
    expirySlot: 900_000n,
    proof: new Uint8Array(896),
    routerIxData: new Uint8Array(24).fill(2),
    reShield: {
      epoch: 0,
      assetId: deriveAssetId(WSOL_MINT, 9),
      ownerPk: [1, 2, 3, 4, 5, 6, 7, 8],
      rho: [9, 10, 11, 12, 13, 14, 15, 16],
      defiNonce: new Uint8Array(12).fill(0x21),
      viewTag: new Uint8Array(3).fill(0x31),
      mask16: new Uint8Array(16).fill(0x41),
      leafPageId: 0,
      memoPageId: 0,
    },
  });
  const signedReShield = signCardIx(reShieldSwap.data, reShieldSwap.keys);
  assert.deepEqual(await sendCard(gw, signedReShield, reShieldSwap.keys), [200, "confirmed"], "into the pool");
  assert.deepEqual(await sendCard(gw, withByte(signedReShield, signedReShield.length - 1, 0xff), reShieldSwap.keys), invalid, "tampered reShield mask16");
  const elsewhere = withKey(reShieldSwap.keys, 3, newKey());
  assert.deepEqual(await sendCard(gw, signedReShield, elsewhere), invalid, "another token account than the holder signed for");
  assert.deepEqual(await sendCard(gw, signCardIx(reShieldSwap.data, elsewhere), elsewhere), [400, "INVALID_CARD_ACCOUNTS"], "one that is not the vault's, though the holder signed for it");
  assert.deepEqual(await sendCard(gw, signedReShield, withKey(reShieldSwap.keys, 9 + 4, newKey())), [400, "INVALID_CARD_ACCOUNTS"], "wrong MaspPool PDA");
  assert.deepEqual(await sendCard(gw, withByte(signedReShield, signedReShield.length - 99, 1), reShieldSwap.keys), [400, "INVALID_CARD_INSTRUCTION"], "wrong epoch in reShield tail");

  // A Vault with a deposit attester takes nothing that key has not signed for, and a gateway signs with its operator's key alone.
  const attester = newKey();
  const attestedVault = vaultAccountData({ mint: WSOL_MINT });
  attestedVault.data.set(base58Decode(attester), 208);
  const vault = reShieldSwap.keys.at(-3).pubkey;
  const before = gw.calls.card;
  CHAIN_ACCOUNTS.set(vault, attestedVault);
  assert.deepEqual(await sendCard(gw, signedReShield, reShieldSwap.keys), [422, "DEPOSIT_ATTESTER_REQUIRED"]);
  CHAIN_ACCOUNTS.set(vault, vaultAccountData({ mint: WSOL_MINT }));
  for (const isSigner of [true, false]) {
    const named = [...reShieldSwap.keys, { pubkey: attester, isSigner, isWritable: false }];
    assert.deepEqual(await sendCard(gw, signCardIx(reShieldSwap.data, named), named), [422, "DEPOSIT_ATTESTER_REQUIRED"], "named as a signer or not");
  }
  assert.equal(gw.calls.card, before);
  assert.deepEqual(await sendCard(gw, signed, [...swap.keys, { ...meta(attester), isSigner: true }]), [400, "INVALID_CARD_ACCOUNTS"], "a swap into a token account has no attester");
  const badCardPayFlag = withByte(card.tap().data, 1, CARD_FLAGS.RE_SHIELD);
  assert.deepEqual(await sendCard(gw, badCardPayFlag, card.tap().keys), [400, "INVALID_CARD_INSTRUCTION"], "0x0F CardPay rejects CARD_FLAG_RE_SHIELD");
  assert.equal(gw.calls.card, 2);
});

test("A Card is reclaimed only to its own reclaim address, with its recovery signature or after its inactivity timeout", async () => {
  const gw = routedGateway(); // its RPC node is at slot 1,000
  const reclaimDest = usdcAta(newKey());
  const reclaim = (card, { dest = reclaimDest, coldSig } = {}) => {
    const ix = ixCardReclaim({
      programId: PID, payer: gw.op.publicKey, cardPda: card.cardPdaAddress, assetKind: 1, cardAta: card.cardAta, mint: USDC, tokenProg: SPL_TOKEN_PROGRAM_ID,
      reclaimDest: dest, coldSig,
    });
    return sendCard(gw, ix.data, ix.keys);
  };
  const waiting = usdcCard(gw.op, { reclaimDest, inactivitySlots: 500n, reclaimAfterSlot: 1_001n });
  assert.deepEqual(await reclaim(waiting), [409, "CARD_RECLAIM_TOO_EARLY"]);
  const never = usdcCard(gw.op, { reclaimDest, inactivitySlots: 0n });
  assert.deepEqual(await reclaim(never), [409, "CARD_RECLAIM_TOO_EARLY"]);
  const idle = usdcCard(gw.op, { reclaimDest, inactivitySlots: 500n, reclaimAfterSlot: 1_000n });
  assert.deepEqual(await reclaim(idle, { dest: usdcAta(newKey()) }), [400, "INVALID_CARD_ACCOUNTS"]);
  const coldSig = signCardReclaim(reclaimDest);
  const other = usdcCard(gw.op, { reclaimDest, inactivitySlots: 0n, configHash: ON_DEVNET });
  assert.deepEqual(await reclaim(other, { coldSig }), [400, "INVALID_CARD_SIGNATURE"], "another Card's signature");
  assert.equal(gw.calls.card, 0);
  assert.deepEqual(await reclaim(never, { coldSig }), [200, "confirmed"]);
  assert.deepEqual(await reclaim(idle), [200, "confirmed"]);
});

test("What a Card signed for one cluster is worth nothing on another: taps, swaps and the recovery signature", async () => {
  const gw = routedGateway();
  const invalid = [400, "INVALID_CARD_SIGNATURE"];
  const reclaimDest = usdcAta(newKey());
  const card = usdcCard(gw.op, { reclaimDest, inactivitySlots: 0n });
  const tap = card.tap();
  const swap = ixCardSwap({
    programId: PID, payer: gw.op.publicKey, cardPda: card.cardPdaAddress, cardAta: card.cardAta, dstAta: newKey(), srcMint: USDC,
    srcTokProg: SPL_TOKEN_PROGRAM_ID, dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: ROUTER_PROGRAM,
    routerAccs: [{ pubkey: card.cardAta, isSigner: false, isWritable: true }],
    flags: 0, leafIdx: 1, maxIn: 5n, minOut: 1n, expirySlot: 900_000n, proof: new Uint8Array(896), routerIxData: new Uint8Array(24).fill(1),
  });
  const reclaim = (coldSig) => ixCardReclaim({
    programId: PID, payer: gw.op.publicKey, cardPda: card.cardPdaAddress, assetKind: 1, cardAta: card.cardAta, mint: USDC, tokenProg: SPL_TOKEN_PROGRAM_ID,
    reclaimDest, coldSig,
  });
  for (const ix of [tap, swap]) assert.deepEqual(await sendCard(gw, signCardIx(ix.data, ix.keys, ON_DEVNET), ix.keys), invalid);
  const foreign = reclaim(signCardReclaim(reclaimDest, ON_DEVNET));
  assert.deepEqual(await sendCard(gw, foreign.data, foreign.keys), invalid);
  // Nor is a signature over the Card's address worth anything.
  assert.deepEqual(await sendCard(gw, signCardIx(tap.data, tap.keys, base58Decode(card.cardPdaAddress)), tap.keys), invalid);
  assert.equal(gw.calls.card, 0);

  for (const ix of [tap, swap]) assert.deepEqual(await sendCard(gw, signCardIx(ix.data, ix.keys), ix.keys), [200, "confirmed"]);
  const own = reclaim(signCardReclaim(reclaimDest));
  assert.deepEqual(await sendCard(gw, own.data, own.keys), [200, "confirmed"]);
});

test("The owner of a two-step swap can cancel it at any time, also while the pool is paused, and nobody else can", async () => {
  const routerIxData = new Uint8Array(24).fill(1);
  const settle = async (gw, ix) => { const res = await relayVault(gw.handler, "heavy_settle", ix, { proofBase64: undefined }); const body = await res.json(); return { got: [res.status, body.error ?? body.status], message: body.message }; };
  for (const [paused, nfByte] of [[0, 0xa8], [1, 0xa9], [2, 0xaa]]) {
    const gw = liveGateway({ sync: usedLedger({ paused }) });
    const routerAccs = routerAccounts(nf(nfByte), 8);
    const swap = heavySettle(gw.op, nfByte, { routerAccs, routerIxData });
    const cancel = heavySettle(gw.op, nfByte, { routerAccs, routerIxData, cancelKey: CANCEL_KEY });
    if (paused) {
      const held = await settle(gw, swap);
      assert.deepEqual(held.got, [503, "POOL_PAUSED"]);
      assert.match(held.message, /funds are safe.*cancel key/);
    }
    const guess = heavySettle(gw.op, nfByte, { routerAccs, routerIxData, cancelKey: new Uint8Array(32).fill(1) });
    const wrong = await settle(gw, guess);
    assert.deepEqual(wrong.got, [400, "WRONG_CANCEL_KEY"]);
    assert.match(wrong.message, /nothing was sent.*funds are safe/);
    for (const length of [2, 33, 35]) assert.deepEqual((await settle(gw, { ...cancel, data: Uint8Array.from({ length }, (_, i) => cancel.data[i] ?? 0) })).got, [400, "INVALID_SETTLEMENT_IX"], `${length} bytes`);
    assert.deepEqual((await settle(gw, { ...cancel, keys: withKey(cancel.keys, 9, newKey()) })).got, [400, "INVALID_SETTLEMENT_ACCOUNTS"], "another escrow");
    assert.equal(gw.chain.sent.length, 0);
    assert.equal(await gw.policy.getDailySponsoredLamports(), 0n, "nobody pays for a guess");

    // Long before the ticket expires, and free: the ticket's rent goes to the gateway, which pays the network fee.
    assert.deepEqual((await settle(gw, cancel)).got, [200, "confirmed"]);
    const [sent] = gw.chain.sent.map((entry) => audrenIx(entry, 0x0e));
    assert.deepEqual([[...sent.data], sent.accounts], [[0x0e, 2, ...CANCEL_KEY], cancel.keys.map((k) => k.pubkey)]);
    assert.equal(gw.chain.sent.length, 1);
    assert.equal(await gw.policy.getDailySponsoredLamports(), 0n);
  }
});

test("A settlement names the vault of its token: the one for the decimals the mint account states, and never that of a mint with the same id", async () => {
  const EIGHT = newKey();
  const USER = usdcAta(newKey());
  const CLASH = newKey();
  const falseVault = vaultAccountData({ mint: newKey(), decimals: 6 });
  falseVault.data.set(new Uint8Array(Uint32Array.from(deriveAssetId(CLASH, 6, 0)).buffer), 12);
  // `CLASH` found the id it wanted taken by another mint, so the program registered it with attempt 1. `EIGHT` has 8 decimals.
  const accounts = new Map([
    [vaultOf(EIGHT, 8), vaultAccountData({ mint: EIGHT, decimals: 8 })],
    [vaultOf(CLASH, 6, 1), vaultAccountData({ mint: CLASH, decimals: 6, attempt: 1 })],
    [vaultOf(CLASH, 6, 0), falseVault],
    [USER, recipientAccountData()],
  ]);
  const inspect = rentInspector();
  const inspector = { ...inspect, async inspectMint(mint, ...rest) { return { ...(await inspect.inspectMint(mint, ...rest)), ...(mint === EIGHT ? { decimals: 8 } : {}) }; } };
  const send = async (mint, decimals, attempt) => {
    const missing = new Set([...accounts].filter(([, data]) => data === null).map(([address]) => address));
    const chain = mockChain({ missing, accounts: new Map([...accounts, [USER, recipientAccountData({ mint })]]) });
    const gw = liveGateway({ chain, policy: { inspector } });
    const ix = directExit(gw.op, { nfByte: 0xe0, token: true, recipient: USER, extra: { mint, assetId: deriveAssetId(mint, decimals, attempt) } });
    const body = await (await relayVault(gw.handler, "exit", ix)).json();
    if (body.error) {
      assert.equal(chain.sent.length, 0);
      assert.match(body.message, /Nothing was sent.*findAsset/);
    }
    return body.error ?? body.status;
  };
  assert.equal(await send(EIGHT, 8, 0), "confirmed");
  accounts.set(vaultOf(EIGHT, 6), null);
  assert.equal(await send(EIGHT, 6, 0), "VAULT_NOT_FOUND", "a wallet that was told 6 decimals looks for a vault nobody made");
  // Even a vault account that says 6 decimals is not the one of a mint that says 8.
  accounts.set(vaultOf(EIGHT, 6), vaultAccountData({ mint: EIGHT, decimals: 6 }));
  assert.equal(await send(EIGHT, 6, 0), "INVALID_SETTLEMENT_ACCOUNTS");
  assert.equal(await send(CLASH, 6, 1), "confirmed");
  assert.equal(await send(CLASH, 6, 0), "VAULT_NOT_FOUND", "an account that cannot be what it claims: its id is not that of its mint");
  accounts.set(vaultOf(CLASH, 6, 0), vaultAccountData({ mint: EIGHT, decimals: 8 }));
  assert.equal(await send(CLASH, 6, 0), "INVALID_SETTLEMENT_ACCOUNTS", "the vault of another mint");
});

test("A swap ticket's settlement must be the one it was opened for, and its refund waits for its expiry", async () => {
  const gw = routedGateway(); // its RPC node is at slot 1,000
  const routerIxData = new Uint8Array(24).fill(1);
  const settle = async (ix) => answer(await relayVault(gw.handler, "heavy_settle", ix, { proofBase64: undefined }));
  const build = (nfByte, extra = {}) => {
    const routerAccs = routerAccounts(nf(nfByte), 8);
    const ix = heavySettle(gw.op, nfByte, { routerAccs, routerIxData, ...extra });
    return { ix, open: (expirySlot) => CHAIN_ACCOUNTS.set(ix.keys[4].pubkey, ticketFor(ix, nf(nfByte), { routerAccs, routerIxData, expirySlot })) };
  };
  const refundOf = (ix) => ({ data: new Uint8Array([0x0e, 1]), keys: ix.keys.slice(0, 18) });

  const { ix, open } = build(0xa1);
  const mismatch = [400, "INVALID_SETTLEMENT_ACCOUNTS"];
  assert.deepEqual(await settle({ data: withByte(ix.data, ix.data.length - 1, 9), keys: ix.keys }), mismatch, "other router data");
  assert.deepEqual(await settle({ data: ix.data, keys: withKey(ix.keys, ix.keys.length - 1, newKey()) }), mismatch, "another route account");
  assert.deepEqual(await settle({ data: ix.data, keys: withKey(ix.keys, 11, newKey()) }), mismatch, "another escrow account");
  assert.deepEqual(await settle(refundOf(ix)), [409, "TICKET_NOT_EXPIRED"]);
  assert.equal(gw.calls.vault, 0);
  open(1_000n);
  assert.deepEqual(await settle(ix), [200, "confirmed"], "the ticket still settles in its last slot, and nothing refused above made it wait");
  open(999n);
  assert.deepEqual(await settle(ix), [409, "TICKET_EXPIRED"]);
  assert.deepEqual(await settle(refundOf(ix)), [200, "confirmed"]);

  const paged = build(0xa2, { liveNextSeq: 255, memoPage2: 1 });
  assert.deepEqual(await settle(paged.ix), [200, "confirmed"], "the route is found behind the second pages");

  CHAIN_ACCOUNTS.delete(ix.keys[4].pubkey);
  assert.deepEqual(await settle(ix), [409, "TICKET_NOT_OPEN"]);
  let reads = 0;
  gw.executor.getAccountInfo = async (address) => ((reads += 1) < 3 ? null : CHAIN_ACCOUNTS.get(address) ?? null);
  open(900_000n);
  assert.deepEqual(await settle(ix), [200, "confirmed"], "a ticket the RPC node sees a moment late is waited for");
});

test("A lock whose answer was lost is released, and a relay that waited for a failing copy of itself waits out the cooldown", async () => {
  const store = new InMemoryCounterStore();
  let lose = null;
  const stateStore = remoteStore(store, {
    after: async (m, args) => { if (m === "apply" && args[0].some((s) => s.op === "add" && lose?.(s.key))) { lose = null; throw new Error("the answer was lost"); } },
  });
  let relays = 0;
  const gw = routedGateway({
    policy: { stateStore },
    executor: { async relayVault() { relays += 1; return { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 4 }; } },
  });
  const exit = directExit(gw.op, { nfByte: 0xb1, recipient: newKey() });
  lose = (key) => key.startsWith("lock|note|");
  assert.equal((await relayVault(gw.handler, "exit", exit)).status, 500);
  assert.equal(relays, 0);
  assert.equal((await relayVault(gw.handler, "exit", exit)).status, 200, "the note is free again");

  // A copy fails after this relay's first check and gives the lock back just before this relay takes it.
  const late = directExit(gw.op, { nfByte: 0xb2, recipient: newKey() });
  const note = `note|${"b2".repeat(32)}`;
  const { apply } = stateStore;
  stateStore.apply = async (steps) => {
    if (steps.some((s) => s.op === "add" && s.key === `lock|${note}`)) store.set(`wait|${note}`, Date.now() + 30_000, 30_000);
    return apply(steps);
  };
  assert.deepEqual(await answer(await relayVault(gw.handler, "exit", late)), [429, "NULLIFIER_COOLDOWN"]);
  assert.equal(relays, 1);
});

test("Every relay can be looked up afterwards, also one the client gave no operation id", async () => {
  const gw = liveGateway();
  const res = await relayVault(gw.handler, "exit", directExit(gw.op, { nfByte: 0xc1, recipient: newKey() }));
  const { operationId } = await res.json();
  assert.match(operationId, /^op_[0-9a-f]{32}$/);
  const status = await gw.handler(new Request(`https://gw.test/v1/operations/${operationId}`));
  assert.equal((await status.json()).status, "confirmed");
});

test("The operator's balance is claimed until a relay's rent is locked, also across the end of a counting period", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 - 1_000 });
  const chain = mockChain();
  const claimed = [];
  const gw = liveGateway({ chain });
  chain.holdBack = (tx) => { claimed.push(gw.policy.claimedBalanceLamports()); return false; };
  const proof = new Uint8Array(12_000).fill(7);
  assert.equal((await relayVault(gw.handler, "exit", directExit(gw.op, { nfByte: 0xd1, recipient: newKey() }), { proofBase64: b64(proof) })).status, 200);
  const [first, second] = await Promise.all(claimed);
  assert.equal(first - second, BigInt(48 + proof.length + 128) * 2575n, "once the proof account exists its rent has left the balance and is claimed no more");
  assert.equal(await gw.policy.claimedBalanceLamports(), 0n);

  const running = await gw.policy.claimWorkingBalance(10n * BASE_FEE, async () => undefined);
  t.mock.timers.setTime(Date.now() + 2_000);
  assert.equal(await gw.policy.claimedBalanceLamports(), 10n * BASE_FEE, "a relay that started in the last period still counts");
  await running.release();
  assert.equal(await gw.policy.claimedBalanceLamports(), 0n);
});

test("A swap into a Vault whose deposits need an attester is refused before anything is locked or sent, and its refund is not", async () => {
  const gw = routedGateway();
  const routerAccs = routerAccounts(nf(0xd7), 8);
  const routerIxData = new Uint8Array(8).fill(1);
  const settle = heavySettle(gw.op, 0xd7, { routerAccs, routerIxData });
  const vault = settle.keys[12].pubkey;
  const attester = newKey();
  const attested = vaultAccountData({ mint: WSOL_MINT });
  attested.data.set(base58Decode(attester), 208);
  const send = async (kind, ix, extra) => { const res = await relayVault(gw.handler, kind, ix, extra); const { error, status, message, details } = await res.json(); return { got: [res.status, error ?? status], message, details }; };

  CHAIN_ACCOUNTS.set(vault, attested);
  const refused = await send("heavy_settle", settle, { proofBase64: "" });
  assert.deepEqual([refused.got, refused.details], [[422, "DEPOSIT_ATTESTER_REQUIRED"], { depositAttester: attester }]);
  assert.match(refused.message, /Nothing was sent.*submit the transaction directly on Solana/);
  CHAIN_ACCOUNTS.set(vault, vaultAccountData({ mint: WSOL_MINT }));

  // Whoever adds the signer's account to the instruction hears the same, not that the accounts are wrong.
  const signer = { pubkey: attester, isSigner: true, isWritable: false };
  for (const [kind, ix, extra] of [["heavy_settle", settle, { proofBase64: "" }], ["heavy_open", heavyOpen(gw.op, 0xd8, { routerAccs, routerIxData })]]) {
    assert.deepEqual((await send(kind, { ...ix, keys: [...ix.keys, signer] }, extra)).got, [422, "DEPOSIT_ATTESTER_REQUIRED"], kind);
  }
  const exit = directExit(gw.op, { nfByte: 0xd9, recipient: newKey() });
  assert.deepEqual((await send("exit", { ...exit, keys: [...exit.keys, signer] })).got, [400, "INVALID_SETTLEMENT_ACCOUNTS"]);
  assert.equal(gw.calls.vault, 0);
  assert.deepEqual((await send("heavy_settle", settle, { proofBase64: "" })).got, [200, "confirmed"], "the ticket was never locked, and nobody has to wait");
});
