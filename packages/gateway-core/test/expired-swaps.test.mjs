// The gateway returns the funds of swaps that expired before they settled, to their owners and nobody else.
import test from "node:test";
import assert from "node:assert/strict";
import {
  ASSET_VAULT_SIZE, assetVaultPda, COMPACT_MEMO_PAGE_SIZE, defiTicketPda, deriveAssetId, escrowAuthPda, IX_TAG, LEAF_PAGE_SIZE, leafPagePda, MAGIC, MASP_POOL_SIZE, maspPoolPda, memoPagePda,
  POOL_CONFIG_SIZE, poolConfigPda, vaultAtaPda,
} from "@audren-xyz/sdk";
import {
  base58Decode, base58Encode, ConfirmationTimeoutError, deriveAssociatedTokenAddress, GatewayPolicyEngine, InMemoryCounterStore, inspectSerializedTransaction, OnChainFailureError, refundExpiredSwaps,
  SolanaRpcRelayExecutor, SPL_TOKEN_PROGRAM_ID, WSOL_MINT,
} from "../dist/index.js";
import { ledgerSync, rentInspector } from "./fixtures.mjs";
import { audrenIx, BASE_FEE, liveGateway, mockChain, newKey, nf, PID, remoteStore, routerAccounts, ticketFor, USDC, usdcAta } from "./relay-harness.mjs";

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
function swapChain(expiries, nullifierOf = (i) => nf(i + 1)) {
  const accounts = new Map([
    [maspPoolPda(PID, 0).address, account(MASP_POOL_SIZE, MAGIC.POOL, (v) => v.setUint32(16, 700, true))],
    [poolConfigPda(PID, 0).address, account(POOL_CONFIG_SIZE, MAGIC.CFG, (v) => v.setUint32(160, 5, true))],
    [memoPagePda(PID, 0, 5).address, account(COMPACT_MEMO_PAGE_SIZE, MAGIC.MEMO, (v) => v.setUint16(16, 9, true))],
    [assetVaultPda(PID, 0, deriveAssetId(USDC)).address, vault(USDC)],
    [assetVaultPda(PID, 0, deriveAssetId(WSOL_MINT)).address, vault(WSOL_MINT)],
  ]);
  const tickets = expiries.map((expirySlot, i) => {
    const nf1 = nullifierOf(i);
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
  /** Most tickets one answer of this node holds, and what it says to a request for more. */
  chain.answerHolds = Infinity;
  chain.tooMany = (id) => Response.json({ jsonrpc: "2.0", id, error: { code: -32_010, message: "too many accounts requested" } });
  chain.fetch = async (url, init) => {
    const { id, method, params } = JSON.parse(init.body);
    if (method === "getProgramAccounts") {
      chain.listings.push(params);
      const { offset, length } = params[1].dataSlice;
      const matches = ({ memcmp }, data) => {
        const bytes = base58Decode(memcmp.bytes);
        return Buffer.from(data.subarray(memcmp.offset, memcmp.offset + bytes.length)).equals(Buffer.from(bytes));
      };
      const found = tickets.filter((t) => accounts.has(t.address) && params[1].filters.slice(1).every((f) => matches(f, accounts.get(t.address).data)));
      if (found.length > chain.answerHolds) return chain.tooMany(id);
      return Response.json({
        jsonrpc: "2.0", id,
        result: found.map((t) => ({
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

/** A nullifier with these leading bytes, and the rest unlike any other's. */
const nullifier = (i, ...leading) => {
  const out = new Uint8Array(32);
  new DataView(out.buffer).setUint32(24, i, true);
  out.set(leading);
  return out;
};

test("A crowd of swaps that can never be refunded takes neither the turn nor the shared state of the others", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_900_000_000_000 });
  const SLOT_NOW = 5_000_000n;
  // Anyone can open these for the price of the rent: 3,000 that have been stuck for a week, and between them one that just expired.
  const crowd = Array.from({ length: 3_000 }, (_, i) => ({ address: `stuck${i}`, expirySlot: 1_000_000n + BigInt(i) }));
  const tickets = [...crowd, { address: "fresh", expirySlot: SLOT_NOW - 1n }];
  const store = new InMemoryCounterStore();
  const calls = { get: 0, set: 0 };
  for (const op of ["get", "set"]) {
    const real = store[op];
    store[op] = function (key, ...rest) { if (String(key).includes("swap-refund|")) calls[op] += 1; return real.call(this, key, ...rest); };
  }
  const policy = new GatewayPolicyEngine({ programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector(), stateStore: store });
  const tried = new Map();
  let refundedAt = null;
  let run = 0;
  const executor = {
    isOperatorSigned: true,
    listExpiredSwapTickets: async () => ({ slot: SLOT_NOW, tickets: tickets.filter((x) => x.address !== "fresh" || refundedAt === null) }),
    async refundExpiredSwap(address) {
      tried.set(address, (tried.get(address) ?? 0) + 1);
      if (address !== "fresh") throw new Error("refused in preflight");
      refundedAt = run;
      return "sig";
    },
  };
  for (; run < 300; run++) {
    const before = { ...calls };
    await refundExpiredSwaps({ sync: { ...ledgerSync({}), ledgerChanged() {} }, policy, executor, warn: () => {} });
    assert.ok(calls.get - before.get <= 24, `${calls.get - before.get} lookups in one run`);
    assert.ok(calls.set - before.set <= 12, `${calls.set - before.set} notes in one run`);
    t.mock.timers.setTime(Date.now() + 60_000);
  }
  // Its chance is over a half in each run. Longest expired first, it would have been the last of 3,001.
  assert.ok(refundedAt !== null && refundedAt < 60, `refunded in run ${refundedAt}`);
  assert.ok(tried.size > 1_500, `${tried.size} of the others had a turn as well: none is given up on`);
});

test("However many swaps are open, the ones that expired are found: too large a listing is read in parts", async (t) => {
  const answers = {
    "an RPC error": undefined,
    "HTTP 413": () => new Response("too large", { status: 413 }),
    "HTTP 503": () => new Response("busy", { status: 503 }),
    "an answer over the size limit": (id) => Response.json({ jsonrpc: "2.0", id, result: "x".repeat(5 * 1024 * 1024) }),
  };
  for (const [what, tooMany] of Object.entries(answers)) {
    await t.test(what, async () => {
      // Sixty swaps spread over the first byte, forty that share it, and among those thirty that share the second as well.
      const { chain, tickets } = swapChain(
        Array.from({ length: 100 }, (_, i) => (i % 2 ? 10 + i : SLOT + 1)),
        (i) => (i < 60 ? nullifier(i, i * 4) : i < 70 ? nullifier(i, 9, i) : nullifier(i, 9, 200, i)),
      );
      chain.answerHolds = 12;
      if (tooMany) chain.tooMany = tooMany;
      const { executor } = gatewayOn(chain);
      const found = [];
      let from;
      let looks = 0;
      do {
        const before = chain.listings.length;
        const out = await executor.listExpiredSwapTickets(from === undefined ? undefined : { from });
        assert.ok(chain.listings.length - before <= 64, "a bounded number of calls per look");
        found.push(...out.tickets.map((x) => x.address));
        from = out.next;
        assert.ok(from === undefined || (Number.isSafeInteger(from) && from > 0), "a place a counter store can hold");
        looks += 1;
      } while (from !== undefined && looks < 50);
      assert.ok(looks > 1 && looks < 50, `${looks} looks`);
      assert.deepEqual(found.sort(), tickets.filter((_, i) => i % 2).map((x) => x.address).sort(), "each of them once");
    });
  }
});

test("A run goes on where the last look stopped, on any instance, and starts over at the end", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_900_000_000_000 });
  const { chain, tickets, accounts } = swapChain(Array.from({ length: 40 }, () => 10), (i) => nullifier(i, 100 + 3 * i));
  chain.answerHolds = 10;
  const stateStore = remoteStore(new InMemoryCounterStore());
  const [a, b] = [gatewayOn(chain, { policy: { stateStore } }), gatewayOn(chain, { policy: { stateStore } })];
  const place = () => a.policy.state.get("swap-refunds-from");
  const places = [];
  for (let i = 0; i < 40; i++) {
    await (i % 2 ? b : a).run();
    places.push(await place());
  }
  assert.equal(tickets.filter((x) => accounts.has(x.address)).length, 0, "all of them came back to their owners");
  assert.ok(new Set(places).size > 3, "the place moved on");
  assert.equal(await place(), 0, "one answer holds them again, so nothing is kept");
  assert.deepEqual([...a.warnings, ...b.warnings], []);
});

test("The look for expired swaps gets further while Solana is too slow to list many at once, and one part it never lists holds up no other", async (t) => {
  for (const [what, stuck, back] of [
    ["every wide listing takes too long", [], [true, true, true, true]],
    ["and the narrowest one with the second swap always does", [0, 3, 7, 0, 0], [true, false, true, true]],
  ]) {
    await t.test(what, async (t2) => {
      t2.mock.timers.enable({ apis: ["Date"], now: 1_900_000_000_000 });
      // Three swaps whose nullifiers share the first byte, and one that comes after them.
      const { chain, tickets, accounts } = swapChain([10, 20, 30, 40], (i) => (i < 3 ? nullifier(i, 0, 3 * i, 7) : nullifier(i, 1)));
      const { fetch } = chain;
      chain.fetch = async (url, init) => {
        const { id, method, params } = JSON.parse(init.body);
        const filter = method === "getProgramAccounts" ? params[1].filters[2] : null;
        if (filter === null) return fetch(url, init);
        const prefix = filter ? [...base58Decode(filter.memcmp.bytes)] : [];
        if (prefix.length >= 2 && !(stuck.length > 0 && prefix.every((b, i) => b === stuck[i]))) return fetch(url, init);
        t2.mock.timers.setTime(Date.now() + 20_000);
        return chain.tooMany(id);
      };
      const gw = gatewayOn(chain);
      for (let i = 0; i < 24; i++) {
        await gw.run();
        t2.mock.timers.setTime(Date.now() + 120_000);
      }
      assert.deepEqual(tickets.map((x) => !accounts.has(x.address)), back, gw.warnings.join());
    });
  }
});

test("A node that answers no listing is asked a bounded number of times", async () => {
  const { chain } = swapChain([10]);
  chain.answerHolds = -1;
  const gw = gatewayOn(chain);
  assert.deepEqual(await gw.run(), []);
  assert.ok(chain.listings.length <= 7, `${chain.listings.length} calls`);
  assert.equal(gw.warnings.length, 1);
  assert.doesNotMatch(gw.warnings[0], /too many accounts requested/, "what the node said stays out of it");
  // It answers again: the next run finds the swap.
  chain.answerHolds = Infinity;
  assert.equal((await gw.run()).length, 1);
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

/** A pool at the start of a leaf page that is not open yet, and neither is its memo page 5. */
const atPageEnd = ({ expiries = [10], leafPage = 3 } = {}) => {
  const world = swapChain(expiries);
  world.accounts.set(maspPoolPda(PID, 0).address, account(MASP_POOL_SIZE, MAGIC.POOL, (v) => v.setUint32(16, leafPage * 256, true)));
  // The mock answers for an account it does not know with a token account, which is no page either.
  world.accounts.delete(memoPagePda(PID, 0, 5).address);
  return world;
};
const opensIn = (entry) => [IX_TAG.InitLeafPage, IX_TAG.InitCompactMemoPage].filter((tag) => audrenIx(entry, tag));
const PAGES = [IX_TAG.InitLeafPage, IX_TAG.InitCompactMemoPage];
const PAGE_RENT = BigInt(COMPACT_MEMO_PAGE_SIZE + 128) * 2575n;

test("A refund opens the ledger pages it is written to when they are missing, in its own transaction", async () => {
  const { chain, tickets, accounts } = atPageEnd();
  const gw = gatewayOn(chain, { policy: { dailyBudgets: { ledger: 500_000_000n } } });
  assert.equal((await gw.run()).length, 1, gw.warnings.join());
  assert.equal(chain.sent.length, 1);
  assert.deepEqual(opensIn(chain.sent[0]), PAGES);
  assert.equal(audrenIx(chain.sent[0], IX_TAG.InitLeafPage).accounts[1], leafPagePda(PID, 0, 3).address);
  const refund = audrenIx(chain.sent[0], IX_TAG.SettleDefiEscrow);
  assert.deepEqual(refund.accounts.slice(16), [leafPagePda(PID, 0, 3).address, memoPagePda(PID, 0, 5).address]);
  assert.equal(accounts.has(tickets[0].address), false);
  assert.equal(await gw.policy.getDailySponsoredLamports("ledger"), 2n * PAGE_RENT + BASE_FEE, "counted like any other page");
  assert.equal(await gw.policy.isOpening(leafPagePda(PID, 0, 3).address), false, "and no longer being opened");
});

test("A refund that no longer needs the page it was first built to open pays for no page", async () => {
  const { chain, accounts } = atPageEnd();
  accounts.set(maspPoolPda(PID, 0).address, account(MASP_POOL_SIZE, MAGIC.POOL, (v) => v.setUint32(16, 767, true)));
  accounts.set(leafPagePda(PID, 0, 3).address, account(LEAF_PAGE_SIZE, MAGIC.LEAF));
  const { fetch } = chain;
  const tries = [];
  chain.fetch = async (url, init) => {
    const { id, method, params } = JSON.parse(init.body);
    if (method === "sendTransaction") {
      tries.push(opensIn({ tx: inspectSerializedTransaction(Uint8Array.from(Buffer.from(params[0], "base64"))) }));
      if (tries.length === 1) {
        // Before it gets there, somebody else opens the memo page and takes the last place on the leaf page.
        accounts.set(maspPoolPda(PID, 0).address, account(MASP_POOL_SIZE, MAGIC.POOL, (v) => v.setUint32(16, 768, true)));
        accounts.set(memoPagePda(PID, 0, 5).address, account(COMPACT_MEMO_PAGE_SIZE, MAGIC.MEMO, (v) => v.setUint16(16, 1, true)));
        return Response.json({ jsonrpc: "2.0", id, error: { code: -32_002, message: "Transaction simulation failed", data: { err: { InstructionError: [1, { Custom: 7_134 }] } } } });
      }
    }
    return fetch(url, init);
  };
  const gw = gatewayOn(chain, { policy: { dailyBudgets: { ledger: 500_000_000n } } });
  assert.equal((await gw.run()).length, 1, gw.warnings.join());
  assert.deepEqual(tries, [[IX_TAG.InitCompactMemoPage], []]);
  assert.equal(await gw.policy.getDailySponsoredLamports("ledger"), 0n);
  assert.equal(await gw.policy.isOpening(memoPagePda(PID, 0, 5).address), false);
});

test("Rent for a page is spent only on a refund that succeeds", async () => {
  for (const ledger of [500_000_000n, 1n]) {
    const { chain, tickets } = atPageEnd();
    chain.refuse.add(tickets[0].address);
    const gw = gatewayOn(chain, { policy: { dailyBudgets: { ledger } } });
    assert.deepEqual(await gw.run(), []);
    assert.equal(chain.sent.length, 0);
    assert.equal(await gw.policy.getDailySponsoredLamports("ledger"), 0n);
  }
});

test("A refund that needs a page there is no allowance for waits, without being blamed for it, and goes out once there is room", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_900_000_000_000 });
  const ledger = 100_000_000n;
  const { chain, tickets, accounts } = atPageEnd({ expiries: [10, 20, 30] });
  const gw = gatewayOn(chain, { policy: { dailyBudgets: { ledger } } });
  await gw.policy.hold("used", { part: "ledger", txFee: 0n, maxTxs: 0, rent: ledger, repaid: 0n, ledgerOpens: [], ledgerCredit: 0n });
  assert.deepEqual(await gw.run(), []);
  assert.equal(chain.sent.length, 0);
  assert.equal(gw.warnings.length, 1, "one line, not one for each swap");
  assert.match(gw.warnings[0], /needs a new ledger page/);
  for (const { address } of tickets) assert.equal(await gw.policy.state.get(`swap-refund|${address}`), 0, "no swap has to wait longer for it");

  // The page is opened by somebody else, or the next day begins.
  t.mock.timers.setTime(Date.now() + 24 * 3_600_000);
  assert.equal((await gw.run()).length, 3, gw.warnings.join());
  // The node shows the new pages late: the next refunds name them again, which counts and costs nothing.
  assert.deepEqual(chain.sent.map(opensIn), [PAGES, PAGES, PAGES]);
  assert.equal(await gw.policy.getDailySponsoredLamports("ledger"), 2n * PAGE_RENT + 3n * BASE_FEE);
  assert.equal(tickets.some((x) => accounts.has(x.address)), false);
});

test("An operator who allows no ledger rent, or whose wallet is needed for relays, opens no page for a refund", async () => {
  const { chain } = atPageEnd();
  const none = gatewayOn(chain, { policy: { dailyBudgets: { ledger: 0n } } });
  assert.deepEqual(await none.run(), []);
  const poor = gatewayOn(chain);
  poor.executor.getOperatorBalanceLamports = async () => 30_000_000n;
  assert.deepEqual(await poor.run(), []);
  assert.equal(chain.sent.length, 0);
  assert.equal(poor.warnings.length, 1);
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
    if (address === "t1") throw new OnChainFailureError("s1");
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
