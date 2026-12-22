// The gateway returns the funds of swaps that expired before they settled, to their owners and nobody else.
import test from "node:test";
import assert from "node:assert/strict";
import {
  ASSET_VAULT_SIZE, assetVaultPda, defiTicketPda, deriveAssetId, escrowAuthPda, IX_TAG, leafPagePda, MAGIC, MASP_POOL_SIZE, maspPoolPda, memoPagePda,
  POOL_CONFIG_SIZE, poolConfigPda, vaultAtaPda,
} from "@audren-xyz/sdk";
import {
  base58Decode, base58Encode, ConfirmationTimeoutError, deriveAssociatedTokenAddress, GatewayPolicyEngine, InMemoryCounterStore, refundExpiredSwaps,
  SolanaRpcRelayExecutor, SPL_TOKEN_PROGRAM_ID, WSOL_MINT,
} from "../dist/index.js";
import { ledgerSync, rentInspector } from "./fixtures.mjs";
import { audrenIx, liveGateway, mockChain, newKey, nf, PID, remoteStore, routerAccounts, ticketFor, USDC, usdcAta } from "./relay-harness.mjs";

const SLOT = 1_000; // what the mock chain answers
const text = new TextEncoder();
const account = (size, magic, fill = () => {}) => {
  const data = new Uint8Array(size);
  data.set(text.encode(magic));
  fill(new DataView(data.buffer), data);
  return { owner: PID, lamports: 1n, data };
};
const vault = (mint) => account(ASSET_VAULT_SIZE, MAGIC.VAULT, (v, d) => {
  deriveAssetId(mint).forEach((limb, i) => v.setUint32(12 + 4 * i, limb, true));
  d[20] = 1;
  d.set(base58Decode(mint), 32);
  d.set(base58Decode(SPL_TOKEN_PROGRAM_ID), 64);
});

/** A chain that holds one swap ticket per entry of `expiries`, with the pool at note 700 and memo page 5. */
function swapChain(expiries) {
  const accounts = new Map([
    [maspPoolPda(PID, 0).address, account(MASP_POOL_SIZE, MAGIC.POOL, (v) => v.setUint32(16, 700, true))],
    [poolConfigPda(PID, 0).address, account(POOL_CONFIG_SIZE, MAGIC.CFG, (v) => v.setUint32(160, 5, true))],
    [assetVaultPda(PID, 0, deriveAssetId(USDC)).address, vault(USDC)],
    [assetVaultPda(PID, 0, deriveAssetId(WSOL_MINT)).address, vault(WSOL_MINT)],
  ]);
  const tickets = expiries.map((expirySlot, i) => {
    const nf1 = nf(i + 1);
    const escrow = escrowAuthPda(PID, 0, nf1).address;
    const [src, dst] = [usdcAta(escrow), deriveAssociatedTokenAddress(escrow, WSOL_MINT, SPL_TOKEN_PROGRAM_ID)];
    const keys = [];
    keys[5] = { pubkey: assetVaultPda(PID, 0, deriveAssetId(USDC)).address };
    keys[12] = { pubkey: assetVaultPda(PID, 0, deriveAssetId(WSOL_MINT)).address };
    keys[10] = { pubkey: src };
    keys[11] = { pubkey: dst };
    const address = defiTicketPda(PID, 0, nf1).address;
    accounts.set(address, ticketFor({ keys }, nf1, { routerAccs: routerAccounts(nf1, 8), routerIxData: new Uint8Array(4), expirySlot: BigInt(expirySlot) }));
    return { address, escrow, src, dst };
  });
  const chain = mockChain({ accounts });
  const { fetch } = chain;
  chain.listings = [];
  /** Tickets whose refund Solana refuses in preflight. */
  chain.refuse = new Set();
  chain.tried = [];
  chain.fetch = async (url, init) => {
    const { id, method, params } = JSON.parse(init.body);
    if (method === "getProgramAccounts") {
      chain.listings.push(params);
      const { offset, length } = params[1].dataSlice;
      return Response.json({
        jsonrpc: "2.0", id,
        result: tickets.filter((t) => accounts.has(t.address)).map((t) => ({
          pubkey: t.address,
          account: { data: [Buffer.from(accounts.get(t.address).data.subarray(offset, offset + length)).toString("base64"), "base64"], owner: PID, lamports: 1 },
        })),
      });
    }
    if (method === "getMultipleAccounts" && params[0].some((a) => tickets.some((t) => t.address === a) && !accounts.has(a))) {
      return Response.json({ jsonrpc: "2.0", id, result: { value: params[0].map(() => null) } });
    }
    if (method === "sendTransaction") {
      const wire = Buffer.from(params[0], "base64");
      const hit = tickets.find((t) => wire.includes(Buffer.from(base58Decode(t.address))));
      chain.tried.push(hit.address);
      if (chain.refuse.has(hit.address)) {
        return Response.json({ jsonrpc: "2.0", id, error: { code: -32_002, message: "Transaction simulation failed: Error processing Instruction 0: custom program error: 0x1bd3" } });
      }
      accounts.delete(hit.address);
    }
    return fetch(url, init);
  };
  return { chain, tickets, accounts };
}

const gatewayOn = (chain, extra = {}) => {
  const gw = liveGateway({ chain, ...extra });
  const warnings = [];
  let changed = 0;
  const sync = { ...ledgerSync({}), ledgerChanged() { changed += 1; } };
  return { ...gw, warnings, changed: () => changed, run: () => refundExpiredSwaps({ sync, policy: gw.policy, executor: gw.executor, warn: (m) => warnings.push(m) }) };
};

test("An expired swap goes back to its owner's Vault, and one that can still settle is left alone", async () => {
  // Slot 1,000: the swap that expires at it can still settle in it.
  const { chain, tickets } = swapChain([SLOT, 900, SLOT + 1, 100, SLOT - 1]);
  const gw = gatewayOn(chain);
  assert.equal((await gw.run()).length, 3);
  assert.deepEqual(chain.tried, [tickets[3], tickets[1], tickets[4]].map((t) => t.address), "longest expired first");
  assert.equal(gw.changed(), 1);
  assert.deepEqual(gw.warnings, []);

  const ix = audrenIx(chain.sent[0], IX_TAG.SettleDefiEscrow);
  assert.deepEqual([...ix.data], [IX_TAG.SettleDefiEscrow, 1], "nothing but the refund, and nothing that names a recipient");
  assert.equal(chain.sent[0].tx.instructions.filter((i) => i.programId === PID).length, 1);
  const [usdc, wsol] = [deriveAssetId(USDC), deriveAssetId(WSOL_MINT)];
  assert.deepEqual(ix.accounts, [
    gw.op.publicKey, maspPoolPda(PID, 0).address, ix.accounts[2], poolConfigPda(PID, 0).address, tickets[3].address,
    assetVaultPda(PID, 0, usdc).address, vaultAtaPda(PID, 0, usdc).address, USDC, SPL_TOKEN_PROGRAM_ID, tickets[3].escrow, tickets[3].src, tickets[3].dst,
    assetVaultPda(PID, 0, wsol).address, vaultAtaPda(PID, 0, wsol).address, WSOL_MINT, SPL_TOKEN_PROGRAM_ID,
    leafPagePda(PID, 0, 700 >>> 8).address, memoPagePda(PID, 0, 5).address,
  ], "the ticket's own accounts, the pool's vaults, and the pages the pool is on now");

  // The listing asks for this pool's tickets only, and for nothing of them but the expiry slot.
  const [program, query] = chain.listings[0];
  assert.equal(program, PID);
  assert.deepEqual(query.dataSlice, { offset: 32, length: 8 });
  assert.deepEqual(query.filters[1], { memcmp: { offset: 0, bytes: base58Encode(new Uint8Array([...text.encode("AUDRTKT1"), 0, 0, 0, 0])) } });

  assert.deepEqual(await gw.run(), [], "nothing is left to refund");
  assert.equal(chain.sent.length, 3);
});

test("A refund that cannot be sent costs nothing, waits longer each time, and holds up no other swap", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_900_000_000_000 });
  const { chain, tickets, accounts } = swapChain([...Array.from({ length: 20 }, (_, i) => 10 + i), 500, 501]);
  for (const stuck of tickets.slice(0, 20)) chain.refuse.add(stuck.address);
  const gw = gatewayOn(chain);
  assert.deepEqual(await gw.run(), []);
  assert.equal(chain.tried.length, 12, "a run tries a bounded number");
  assert.equal((await gw.run()).length, 2, "the next one gets past the ones that failed");
  assert.equal(chain.tried.length, 22);
  assert.equal(chain.sent.length, 2, "Solana refused the others before they were sent");
  assert.equal(gw.warnings.length, 20);
  assert.deepEqual(await gw.run(), []);
  assert.equal(chain.tried.length, 22, "none of them again yet");
  t.mock.timers.setTime(Date.now() + 10 * 60_000 + 1);
  await gw.run();
  await gw.run();
  assert.equal(chain.tried.length, 42, "each once more after ten minutes");
  // Its cause is gone: it is returned like any other.
  chain.refuse.clear();
  t.mock.timers.setTime(Date.now() + 10 * 60_000 + 1);
  for (let i = 0; i < 5; i++) await gw.run();
  assert.equal(tickets.filter((x) => accounts.has(x.address)).length, 0);
});

test("A swap that has been stuck for a day is tried about once a day", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_900_000_000_000 });
  const { chain, tickets } = swapChain([5]);
  chain.refuse.add(tickets[0].address);
  const { fetch } = chain;
  chain.fetch = async (url, init) => {
    const { id, method } = JSON.parse(init.body);
    return method === "getSlot" ? Response.json({ jsonrpc: "2.0", id, result: 5_000_000 }) : fetch(url, init);
  };
  const gw = gatewayOn(chain);
  await gw.run();
  t.mock.timers.setTime(Date.now() + 23 * 3_600_000);
  await gw.run();
  assert.equal(chain.tried.length, 1);
  t.mock.timers.setTime(Date.now() + 3_600_001);
  await gw.run();
  assert.equal(chain.tried.length, 2);
});

test("Instances of one gateway do not send the same refund twice, and one refunded by somebody else is not an error", async () => {
  const { chain, tickets, accounts } = swapChain([10, 20, 30, 40, 50, 60]);
  const stateStore = remoteStore(new InMemoryCounterStore());
  const [a, b] = [gatewayOn(chain, { policy: { stateStore } }), gatewayOn(chain, { policy: { stateStore } })];
  const [first, second] = await Promise.all([a.run(), b.run()]);
  assert.deepEqual([first.length, second.length].sort(), [0, 4], "one of them did the work, up to a run's limit");
  assert.equal(new Set(chain.tried).size, chain.tried.length);
  // The owner refunds one between the listing and the read.
  const real = b.executor.listExpiredSwapTickets.bind(b.executor);
  b.executor.listExpiredSwapTickets = async () => { const out = await real(); accounts.delete(tickets[4].address); return out; };
  assert.equal((await b.run()).length, 1);
  assert.deepEqual(b.warnings, []);
  assert.equal(chain.tried.at(-1), tickets[5].address);
});

/** Runs against an executor that finds `count` expired swaps and answers each refund with `refund(address)`. */
const stubbed = (count, refund, stateStore = new InMemoryCounterStore()) => {
  const tried = [];
  let changed = 0;
  const policy = new GatewayPolicyEngine({ programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector(), stateStore });
  const executor = {
    isOperatorSigned: true,
    async listExpiredSwapTickets() { return { slot: 1_000n, tickets: Array.from({ length: count }, (_, i) => ({ address: `t${i}`, expirySlot: BigInt(i) })) }; },
    async refundExpiredSwap(address) { tried.push(address); return refund(address); },
  };
  const sync = { ...ledgerSync({}), ledgerChanged() { changed += 1; } };
  return { tried, changed: () => changed, policy, run: () => refundExpiredSwaps({ sync, policy, executor, warn: () => {} }) };
};

test("A run sends four refunds at most, counting those that failed on-chain or may still land", async () => {
  const mayLand = stubbed(10, (address) => {
    if (address === "t0") throw new ConfirmationTimeoutError("sig", 1);
    if (address === "t1") throw Object.assign(new Error("reverted"), { broadcastCount: 1 });
    if (address === "t2") throw new Error("refused in preflight");
    if (address === "t3") return null;
    return `sig-${address}`;
  });
  assert.deepEqual(await mayLand.run(), ["sig-t4", "sig-t5"]);
  assert.deepEqual(mayLand.tried, ["t0", "t1", "t2", "t3", "t4", "t5"]);
  const unknown = stubbed(1, () => { throw new ConfirmationTimeoutError("sig", 1); });
  assert.deepEqual(await unknown.run(), []);
  assert.equal(unknown.changed(), 1, "the ledger is read again, since the refund may have landed");
});

test("A run is over before another instance can take its place, however slow Solana is", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_900_000_000_000 });
  const slow = stubbed(12, () => { t.mock.timers.setTime(Date.now() + 65_000); throw new Error("refused in preflight"); });
  await slow.run();
  assert.equal(slow.tried.length, 2, "nothing new is started after two minutes");
});

test("A claim whose answer got lost on the way still does its work", async () => {
  const store = new InMemoryCounterStore();
  const { apply } = store;
  let lost = 0;
  store.apply = async function (steps) {
    const ok = await apply.call(this, steps);
    if (ok && lost === 0 && steps.some((s) => s.key.includes("swap-refunds") && s.op === "add")) { lost += 1; return false; }
    return ok;
  };
  const gw = stubbed(1, () => "sig", store);
  assert.deepEqual(await gw.run(), ["sig"]);
  assert.equal(lost, 1);
  assert.equal(await gw.policy.state.get("swap-refunds"), 0, "and is released");
});

test("Looking for expired swaps never breaks the gateway, and needs an operator key", async () => {
  const { chain } = swapChain([10]);
  const { fetch } = chain;
  chain.fetch = async (url, init) => (JSON.parse(init.body).method === "getProgramAccounts" ? new Response("no", { status: 403 }) : fetch(url, init));
  const gw = gatewayOn(chain);
  assert.deepEqual(await gw.run(), []);
  assert.equal(gw.warnings.length, 1);
  assert.match(gw.warnings[0], /looking for expired swaps failed/);
  assert.equal(await gw.policy.state.get("swap-refunds"), 0, "the claim is released, so the next run looks again");

  const keyless = new SolanaRpcRelayExecutor({ rpcUrl: "https://rpc.test", programId: PID, fetch: async () => { throw new Error("no RPC call expected"); } });
  const policy = new GatewayPolicyEngine({ programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector() });
  assert.deepEqual(await refundExpiredSwaps({ sync: ledgerSync({}), policy, executor: keyless, warn: () => assert.fail("nothing to warn about") }), []);
});
