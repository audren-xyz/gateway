/**
 * The ledger sync against a simulated epoch: it extends what it has verified, finishes on the header it
 * read however fast the ledger grows, and never accepts state that does not match the chain.
 */
import assert from "node:assert/strict";
import test from "node:test";
import {
  AudrenLedgerState,
  bytesToHex,
  GatewayHttpError,
  GmaSyncEngine,
  ImtClient,
  RedundantForestClient,
  UpstreamError,
} from "../dist/index.js";
import { ForestPeaks, NullifierTree } from "../dist/ledger-state.js";
import { digestToBytes, LEAF_PAGE_HDR, NF_PAGE_HDR, COMPACT_MEMO_HDR, verifyImtNonMembershipBytes } from "@audren-xyz/sdk";
import { post } from "./fixtures.mjs";
import { routedGateway } from "./relay-harness.mjs";
import { commitment, hexOf, nullifier, SimulatedLedger, stateOf } from "./simulated-ledger.mjs";

/** Deterministic pseudo-random integers below `n`. */
function rng(seed) {
  let x = seed;
  return (n) => {
    x = (Math.imul(x, 1_103_515_245) + 12_345) >>> 0;
    return (x >>> 8) % n;
  };
}

const freshState = async (ledger) => {
  const engine = new GmaSyncEngine(ledger.provider(), ledger.addrs);
  await engine.sync();
  return stateOf(engine);
};

/** The forest at `seq` by appending every note from the first, as a wallet would. */
const replay = (seq) => {
  const forest = new RedundantForestClient();
  for (let i = 0; i < seq; i++) forest.append(commitment(i));
  return hexOf({ forestRoots: forest.forestRoots(), forestBasePos: forest.forestBasePos() });
};

test("Nullifier trees give the SDK's roots, witnesses and errors, however the nullifiers are batched", () => {
  const next = rng(7);
  for (let round = 0; round < 12; round++) {
    const reference = new ImtClient();
    let tree = new NullifierTree();
    let n = round * 10_000;
    for (let step = 0; step < 14; step++) {
      // Few shards, so that they grow deep and one batch lands in the same shard many times.
      const batch = Array.from({ length: next(40) }, () => nullifier(n++, next(3)));
      const byShard = new Map();
      for (const nf of batch) {
        reference.insert(nf);
        byShard.set(nf[0], [...(byShard.get(nf[0]) ?? []), nf]);
      }
      const before = tree;
      const rootsBefore = before.shards.slice(0, 3).map((s) => bytesToHex(s.root()));
      tree = tree.with(new Map([...byShard].map(([id, list]) => [id, tree.shards[id].plus(list)])));
      assert.deepEqual(before.shards.slice(0, 3).map((s) => bytesToHex(s.root())), rootsBefore, "the earlier version is untouched");
      for (let id = 0; id < 4; id++) {
        assert.equal(tree.shards[id].nextIdx(), reference.shards[id].nextIdx());
        assert.equal(bytesToHex(tree.shards[id].root()), bytesToHex(reference.shards[id].root()));
        const probe = nullifier(`probe-${n}-${id}`, id);
        const witness = tree.buildWitness(probe);
        assert.equal(bytesToHex(witness), bytesToHex(reference.buildWitness(probe)));
        assert.ok(verifyImtNonMembershipBytes(tree.shards[id].root(), tree.shards[id].nextIdx(), probe, witness));
      }
      if (batch.length > 0) {
        assert.ok(tree.contains(batch[0]));
        assert.throws(() => tree.buildWitness(batch[0]), /already present/);
        assert.throws(() => tree.shards[batch[0][0]].plus([batch[0]]), /already present/);
      }
      assert.equal(tree.contains(nullifier("never spent", 1)), false);
      assert.equal(tree.countNewShards([nullifier(1, 0), nullifier(1, 200), nullifier(2, 200)]), reference.countNewShards([nullifier(1, 0), nullifier(1, 200), nullifier(2, 200)]));
    }
  }
  const twice = nullifier("twice", 9);
  assert.throws(() => new NullifierTree().shards[9].plus([twice, twice]), /already present/);
  for (const edge of [new Uint8Array(32), new Uint8Array(32).fill(0xff)]) {
    assert.throws(() => new ImtClient().buildWitness(edge));
    assert.throws(() => new NullifierTree().buildWitness(edge));
    assert.throws(() => new NullifierTree().shards[edge[0]].plus([edge]));
  }
});

test("Forest peaks follow the SDK's forest through every append, and undo reaches as far as RootHistory does", () => {
  const reference = new RedundantForestClient();
  const peaks = new ForestPeaks();
  const at = [];
  const merges = [0];
  for (let i = 0; i < 1_400; i++) {
    at.push(hexOf({ forestRoots: reference.forestRoots(), forestBasePos: reference.forestBasePos() }));
    merges.push(merges[i] + (reference.digits.includes(4) ? 1 : 0));
    reference.append(commitment(i));
    peaks.append(commitment(i));
    assert.equal(bytesToHex(peaks.hash()), bytesToHex(reference.snapshotHash()));
  }
  const end = 1_400;
  let reached = 0;
  for (let seq = end - 300; seq < end; seq++) {
    const undone = peaks.at(seq);
    const inHistory = end - seq <= 256 && merges[end] - merges[seq] <= 64;
    assert.equal(undone !== null, inHistory, `targetSeq ${seq}`);
    if (!undone) continue;
    assert.deepEqual(hexOf(undone), at[seq], `targetSeq ${seq}`);
    reached += 1;
  }
  assert.ok(reached >= 168, `${reached} of the last notes can be reached`);
  assert.equal(bytesToHex(peaks.hash()), bytesToHex(reference.snapshotHash()), "undoing changes nothing");
});

test("F17: a ledger that grows step by step is the ledger read in one go, and what the SDK rebuilds from its pages", async () => {
  const next = rng(3);
  const ledger = new SimulatedLedger().addNotes(1);
  const provider = ledger.provider();
  const engine = new GmaSyncEngine(provider, ledger.addrs);
  for (let step = 0; step < 40; step++) {
    // Mostly a few appends; now and then more than the pages that are read together with the header.
    const size = step % 9 === 8 ? 1_300 : 60;
    ledger.addNotes(next(size)).spendMany(next(size)).addMemos(next(size)).addMails(next(step % 9 === 8 ? 90 : 12));
    if (step % 5 === 0) ledger.pinCheckpoint();
    await engine.sync();
    assert.deepEqual(stateOf(engine), await freshState(ledger), `step ${step}`);
    assert.equal(engine.snapshot().forestRootHex, bytesToHex(ledger.forest.snapshotHash()));
  }
  const rebuilt = engine.getLedger();
  assert.ok(rebuilt instanceof AudrenLedgerState);
  assert.deepEqual([rebuilt.leaves.length, rebuilt.spentNullifiers.length, rebuilt.memos.length, rebuilt.mails.length], [ledger.counts.leaf, ledger.counts.nf, ledger.counts.memo, ledger.counts.ct]);
  assert.equal(bytesToHex(rebuilt.forestSnapshotHash()), engine.snapshot().forestRootHex);
  assert.equal(engine.isNullifierSpent(nullifier(5)), true);
  assert.equal(engine.isNullifierSpent(nullifier("unspent")), false);

  // Two notes of the same shard: the second witness is for the tree with the first one in it.
  const [a, b] = [nullifier("a", 77), nullifier("b", 77)];
  const [w0, w1] = engine.prepareWitnessPair(a, b);
  assert.equal(bytesToHex(w0), bytesToHex(ledger.imt.buildWitness(a)));
  ledger.imt.insert(a);
  assert.equal(bytesToHex(w1), bytesToHex(ledger.imt.buildWitness(b)));
  assert.equal(engine.isNullifierSpent(a), false, "preparing a witness spends nothing");
});

test("F17: a refresh reads and hashes what is new, not the pool's history", async () => {
  const ledger = new SimulatedLedger().addNotes(12_000).spendMany(6_000).addMemos(2_000);
  const provider = ledger.provider();
  const engine = new GmaSyncEngine(provider, ledger.addrs);
  const time = async () => {
    const start = performance.now();
    await engine.sync();
    return performance.now() - start;
  };
  const cold = await time();
  provider.calls.length = 0;
  const idle = await time();
  assert.deepEqual(provider.calls.map((c) => c.length), [15], "with nothing new, one call");
  let refresh = Infinity;
  for (let i = 0; i < 5; i++) {
    ledger.addNotes(2).spendMany(1).addMemos(1);
    provider.calls.length = 0;
    refresh = Math.min(refresh, await time());
    assert.equal(provider.calls.length, 2);
    assert.ok(provider.calls.flat().length <= 20, `${provider.calls.flat().length} accounts read`);
  }
  assert.ok(Math.max(idle, refresh) < cold / 5, `first read ${cold.toFixed(1)} ms, idle ${idle.toFixed(1)} ms, refresh ${refresh.toFixed(1)} ms`);
});

test("F36: every targetSeq in the RootHistory window is answered without replaying the notes, and exactly", async () => {
  const ledger = new SimulatedLedger().addNotes(5_000).pinCheckpoint().addNotes(1_000);
  const engine = new GmaSyncEngine(ledger.provider(), ledger.addrs);
  const start = performance.now();
  await engine.sync();
  const cold = performance.now() - start;
  const live = ledger.counts.leaf;
  const window = Array.from({ length: 160 }, (_, i) => live - 1 - i);
  const asked = performance.now();
  const snaps = window.map((seq) => engine.getForestSnapshotAt(seq, { useCheckpoint: false }));
  const took = performance.now() - asked;
  assert.ok(snaps.every(Boolean));
  assert.ok(took < cold, `${window.length} different targets took ${took.toFixed(1)} ms, one read of the ledger ${cold.toFixed(1)} ms`);
  assert.deepEqual(hexOf(snaps[159]), replay(live - 160));
  assert.deepEqual(hexOf(engine.getForestSnapshotAt(5_000, { useCheckpoint: true })), replay(5_000), "a pinned forest comes from the CheckpointRing");
  assert.equal(engine.getForestSnapshotAt(5_000, { useCheckpoint: false }), null);
  assert.equal(engine.getForestSnapshotAt(4_999), null);
  for (const nonsense of [-1, 1.5, Number.NaN, live + 1]) assert.equal(engine.getForestSnapshotAt(nonsense), null);
});

test("F39: appends landing between any two reads neither fail a sync nor make it read the ledger again", async () => {
  const ledger = new SimulatedLedger().addNotes(2_000).spendMany(1_200).addMemos(900).addMails(60);
  let grow = true;
  const provider = ledger.provider({ onCall: () => void (grow && ledger.addNotes(3).spendMany(2).addMemos(2).addMails(1)) });
  const engine = new GmaSyncEngine(provider, ledger.addrs);
  const page0 = ledger.addrs.leafPagePda(0).address;
  await engine.sync();
  const readsOfPage0 = () => provider.calls.filter((c) => c.includes(page0)).length;
  const first = readsOfPage0();
  assert.ok(provider.calls.length <= 8, `${provider.calls.length} calls for a first read`);
  for (let i = 0; i < 10; i++) {
    provider.calls.length = 0;
    await engine.sync();
    assert.equal(provider.calls.length, 2);
    assert.equal(readsOfPage0(), 0, "a full page is not read again");
  }
  assert.ok(first >= 1);
  grow = false;
  await engine.sync();
  assert.deepEqual(stateOf(engine), await freshState(ledger));
});

test("F39: a page that has grown since the header was read is cut back to that header", async () => {
  const ledger = new SimulatedLedger().addNotes(300).spendMany(40).addMemos(20).addMails(3);
  const engine = new GmaSyncEngine(ledger.provider(), ledger.addrs);
  await engine.sync();
  const before = stateOf(engine);
  // A node that answers the header from an earlier slot than the pages of the same call.
  const header = ledger.read([ledger.addrs.maspPoolPda, ledger.addrs.poolConfigPda]);
  const expectedPages = engine.getRawPages();
  ledger.addNotes(5).spendMany(4).addMemos(3).addMails(2);
  const mixed = new GmaSyncEngine(
    ledger.provider({ onCall: (_n, keys) => ledger.read(keys).map((data, i) => (keys[i] === ledger.addrs.maspPoolPda ? header[0] : keys[i] === ledger.addrs.poolConfigPda ? header[1] : data)) }),
    ledger.addrs,
  );
  await mixed.sync();
  assert.deepEqual(stateOf(mixed), before);
  assert.deepEqual(mixed.getRawPages(), expectedPages, "clients are served pages that match the header they come with");
  assert.ok(mixed.getLedger(), "and can verify them");
});

test("F39: what a failed first read got is kept, so repeated failures still finish", async () => {
  const ledger = new SimulatedLedger().addNotes(60_000);
  let failing = true;
  const provider = ledger.provider({
    onCall: (n) => {
      if (failing && n % 3 === 0) throw new UpstreamError({ upstream: "rpc", kind: "http", httpStatus: 502 });
    },
  });
  const engine = new GmaSyncEngine(provider, ledger.addrs);
  await assert.rejects(engine.sync(), UpstreamError);
  assert.equal(engine.getLedger(), null, "nothing is served before it is verified");
  assert.equal(engine.ledgerAgeMs(), Infinity);
  await assert.rejects(engine.sync(), UpstreamError);
  failing = false;
  await engine.sync();
  const pages = provider.calls.flatMap((c, i) => (i % 3 === 2 && i < 6 ? [] : [...c])).filter((key) => key === ledger.addrs.leafPagePda(50).address);
  assert.equal(pages.length, 1, "a full page is read once over all attempts");
  assert.equal(engine.snapshot().nextSeq, 60_000);
});

test("F43: a read whose request died is replaced, and cannot change anything when it wakes up", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_800_000_000_000 });
  const settle = async () => {
    for (let i = 0; i < 50; i++) await new Promise((resolve) => setImmediate(resolve));
  };
  const ledger = new SimulatedLedger().addNotes(20).spendMany(3);
  let wake;
  const provider = ledger.provider({ onCall: (n) => (n === 1 ? new Promise((resolve) => (wake = resolve)) : undefined) });
  const engine = new GmaSyncEngine(provider, ledger.addrs);
  const died = engine.sync({ priority: "public" });
  const outcomes = [];
  died.then(() => outcomes.push("answered"), (e) => outcomes.push(e.kind));
  const waiting = [engine.sync(), engine.syncWithTtl(2_000, { priority: "public" })];
  waiting.forEach((w) => w.then((s) => outcomes.push(s.nextSeq), (e) => outcomes.push(e)));
  await settle();
  t.mock.timers.tick(15_000);
  await settle();
  assert.deepEqual(outcomes, [], "a slow answer is waited for");
  t.mock.timers.tick(6_100);
  await settle();
  assert.deepEqual(outcomes.sort(), [20, 20, "timeout"], "everybody who waited gets the ledger from the next read");
  assert.equal(provider.calls.length, 3, "one new read, shared");

  const good = stateOf(engine);
  wake(ledger.read([...provider.calls[0]]).map((data, i) => (i === 0 ? new Uint8Array(3) : data)));
  await settle();
  assert.deepEqual(stateOf(engine), good);
  ledger.addNotes(1);
  t.mock.timers.tick(5_000);
  assert.equal((await engine.sync()).nextSeq, 21);
});

test("F43: a read that keeps making progress is never replaced, however long it takes", async (t) => {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: 1_800_000_000_000 });
  const ledger = new SimulatedLedger().addNotes(300);
  const provider = ledger.provider({
    onCall: async () => {
      t.mock.timers.tick(12_000);
      await new Promise((resolve) => setImmediate(resolve));
    },
  });
  const engine = new GmaSyncEngine(provider, ledger.addrs);
  const [a, b] = await Promise.all([engine.sync(), engine.sync()]);
  assert.deepEqual([a.nextSeq, b.nextSeq], [300, 300]);
  assert.ok(provider.calls.length <= 3);
});

test("F50: a pool of more than 8,192 pages syncs, within a fixed amount of memory for raw pages", async () => {
  // A page holds 8 mails or 256 notes, so mails are the cheapest way to make a ledger large.
  const ledger = new SimulatedLedger().addNotes(600).spendMany(300).addMemos(200).addMails(66_000);
  const provider = ledger.provider();
  const engine = new GmaSyncEngine(provider, ledger.addrs, { pageBytes: 8 * 1024 * 1024 });
  const snap = await engine.sync();
  assert.equal(snap.ctPageSeq, 8_250);
  assert.ok(engine["store"].bytes <= 8 * 1024 * 1024);
  assert.equal(engine.getRawPages(), null, "not all of it is in memory");
  provider.calls.length = 0;
  ledger.addNotes(1).addMails(1);
  assert.equal((await engine.sync()).nextSeq, 601);
  assert.equal(provider.calls.length, 1);

  // Every page can still be served: the ones no longer held are read again and compared with what was verified.
  provider.calls.length = 0;
  const range = { fromLeafPage: 0, fromNfPage: 0, fromMemoPage: 0, fromCtPage: 100, limit: 20 };
  const raw = await engine.readLedgerPages(range);
  assert.deepEqual([raw.leafPages.length, raw.nfPages.length, raw.memoPages.length, raw.ctPages.length], [3, 2, 2, 8_251]);
  assert.deepEqual(raw.ctPages.slice(100, 120), ledger.pages.ct.slice(100, 120));
  assert.equal(raw.ctPages[99], undefined);
  assert.deepEqual(provider.calls.map((c) => [c.length, c.priority]), [[20, "lookup"]]);
  const newest = await engine.readLedgerPages({ ...range, fromCtPage: 8_240 });
  assert.equal(provider.calls.length, 1, "the newest pages are held");
  assert.deepEqual(newest.ctPages.slice(8_240), ledger.pages.ct.slice(8_240));

  ledger.pages.ct[105][4_000] ^= 1;
  await assert.rejects(engine.readLedgerPages(range), /not the page that was verified/);
});

test("A node that lags does not take the gateway back, and a ledger that was replaced is read from the start", async () => {
  const ledger = new SimulatedLedger().addNotes(500).spendMany(20);
  const old = new Map([...ledger.accountOf].map(([key, read]) => [key, read()]));
  ledger.addNotes(30).spendMany(5);
  let lagging = false;
  const provider = ledger.provider({ onCall: (_n, keys) => (lagging ? keys.map((key) => old.get(key) ?? null) : undefined) });
  const engine = new GmaSyncEngine(provider, ledger.addrs);
  await engine.sync();
  const newest = stateOf(engine);
  lagging = true;
  assert.equal((await engine.sync()).nextSeq, 530, "an earlier state of the same ledger changes nothing");
  assert.deepEqual(stateOf(engine), newest);

  // The pool was initialised again with other notes, as on a local cluster.
  const other = new SimulatedLedger();
  other.forest.append(commitment(999));
  other.append("leaf", digestToBytes(commitment(999)));
  const reset = new GmaSyncEngine({ getMultipleAccountsOwned: async (keys) => (reset.swapped ? other : ledger).read(keys) }, ledger.addrs);
  await reset.sync();
  reset.swapped = true;
  await assert.rejects(reset.sync(), /older than the one already read/);
  await assert.rejects(reset.sync(), /older than the one already read/);
  assert.equal((await reset.sync()).nextSeq, 1);
});

test("An answer from before the current state does not make that state any younger, and does not have the node asked again at once", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const ledger = new SimulatedLedger().addNotes(513);
  const old = new Map([...ledger.accountOf].map(([key, read]) => [key, read()]));
  ledger.addNotes(1);
  let lagging = false;
  const provider = ledger.provider({ onCall: (_n, keys) => (lagging ? keys.map((key) => old.get(key) ?? null) : undefined) });
  const engine = new GmaSyncEngine(provider, ledger.addrs);
  const { handler } = routedGateway({ sync: engine });
  await engine.sync();
  lagging = true;
  t.mock.timers.setTime(Date.now() + 60_000);
  assert.equal((await engine.syncWithTtl()).nextSeq, 514);
  assert.equal(engine.ledgerAgeMs(), 60_000);
  const health = await (await handler(new Request("https://gw.test/v1/health"))).json();
  assert.ok(health.ledgerAgeMs >= 60_000, JSON.stringify(health));
  provider.calls.length = 0;
  await engine.syncWithTtl();
  assert.equal(provider.calls.length, 0, "it was asked a moment ago");
  lagging = false;
  t.mock.timers.setTime(Date.now() + 3_000);
  await engine.syncWithTtl();
  assert.equal(engine.ledgerAgeMs(), 0);
});

test("A request for one page looks up that page, and pages of another snapshot are refused before any is", async () => {
  const ledger = new SimulatedLedger().addNotes(12_800).addMails(12_800);
  let refuse = false;
  const provider = ledger.provider({ onCall: () => { if (refuse && provider.calls.at(-1).priority === "lookup") throw new GatewayHttpError(503, "UPSTREAM_BUSY", "No lookups left."); } });
  const engine = new GmaSyncEngine(provider, ledger.addrs, { pageBytes: 0 });
  await engine.sync();
  let lookedUp = 0;
  const store = engine["store"];
  const { get } = store;
  store.get = (...args) => { lookedUp += 1; return get.apply(store, args); };
  const { handler } = routedGateway({ sync: engine });
  const ask = async (query) => { const res = await handler(new Request(`https://gw.test/v1/ledger/pages?limit=1${query}`)); return { http: res.status, ...(await res.json()) }; };
  const first = await ask("");
  assert.equal(first.http, 200);
  assert.ok(lookedUp <= 8, `${lookedUp} of ${1_600 + 50} pages`);
  ledger.addNotes(1);
  await engine.sync();
  refuse = true;
  for (const pinned of [`snapshotId=${first.snapshotId}`, `snapshotNextSeq=${first.snapshotNextSeq}`]) {
    const { http, error, details } = await ask(`&fromLeafPage=1&${pinned}`);
    assert.deepEqual([http, error, details.snapshotNextSeq, details.snapshotId], [409, "SNAPSHOT_CHANGED", 12_801, engine.snapshot().snapshotId], pinned);
  }
});

test("Whoever asks the engine for the whole ledger gets paths to every note and the shards that were read", async () => {
  const ledger = new SimulatedLedger().addNotes(16).spendMany(1);
  const engine = new GmaSyncEngine(ledger.provider(), ledger.addrs);
  await engine.sync();
  const whole = engine.getLedger();
  const none = new Uint32Array(8);
  const height = (forest) => forest.witnessFor(none, none, none, 1n, [0, 0], 0).height;
  assert.equal(height(engine.getForest()), height(whole.forest));
  assert.equal(whole.imtShards.size, whole.imt.shards.filter((shard) => shard.nextIdx() > 1).length);
  const [[id, shard]] = whole.imtShards;
  assert.deepEqual([...shard.root], [...whole.imt.shards[id].root()]);
  ledger.addNotes(1);
  await engine.sync();
  assert.equal(engine.getForest().nextSeq, 17);
  // More pages than are kept: the forest is still the current one, without paths to old notes.
  ledger.addNotes(300);
  const small = new GmaSyncEngine(ledger.provider(), ledger.addrs, { pageBytes: 0 });
  await small.sync();
  assert.deepEqual([small.getLedger() === null, hexOf({ forestRoots: small.getForest().forestRoots(), forestBasePos: small.getForest().forestBasePos() })], [true, replay(317)]);
});

test("State that does not match the chain is never served: leaves, nullifiers, shards, memos and mails", async () => {
  const build = () => new SimulatedLedger().addNotes(700).spendMany(500).addMemos(300).addMails(20);
  const flips = {
    "a leaf on a full page": (l) => l.pages.leaf[0].set([9], LEAF_PAGE_HDR + 64),
    "a leaf on the last page": (l) => l.pages.leaf[2].set([9], LEAF_PAGE_HDR + 64),
    "a nullifier": (l) => (l.pages.nf[0][NF_PAGE_HDR + 40] ^= 1),
    "a memo on a full page": (l) => (l.pages.memo[1][COMPACT_MEMO_HDR + 20] ^= 1),
    "a memo on the last page": (l) => (l.pages.memo[2][COMPACT_MEMO_HDR + 20] ^= 1),
    "a mail": (l) => (l.pages.ct[1][400] ^= 1),
  };
  for (const [what, flip] of Object.entries(flips)) {
    const ledger = build();
    const engine = new GmaSyncEngine(ledger.provider(), ledger.addrs);
    flip(ledger);
    await assert.rejects(engine.sync(), /mismatch/, what);
    assert.equal(engine.getRawPages(), null, what);
    assert.equal(engine.snapshot().nextSeq, 0, what);
  }
  // The same, once the ledger has been verified: a changed record on a page that is still open is noticed.
  const ledger = build();
  const engine = new GmaSyncEngine(ledger.provider(), ledger.addrs);
  await engine.sync();
  const verified = stateOf(engine);
  ledger.pages.nf[1][NF_PAGE_HDR + 40] ^= 1;
  await assert.rejects(engine.sync(), /mismatch/);
  assert.deepEqual(stateOf(engine), verified, "the last verified ledger stays");
  ledger.pages.nf[1][NF_PAGE_HDR + 40] ^= 1;
  await engine.sync();
  assert.deepEqual(stateOf(engine), verified);
  // A page of another kind, epoch or number is not a page of this ledger.
  const swapped = build();
  const leaf1 = swapped.addrs.leafPagePda(1).address;
  swapped.accountOf.set(leaf1, () => swapped.pages.leaf[0].slice());
  await assert.rejects(new GmaSyncEngine(swapped.provider(), swapped.addrs).sync(), /epoch\/id mismatch/);
  swapped.accountOf.set(leaf1, () => null);
  await assert.rejects(new GmaSyncEngine(swapped.provider(), swapped.addrs).sync(), /Missing LeafPage #1/);
});

test("Memos and mails that were read before PoolConfig vouched for them are checked when it does", async () => {
  const ledger = new SimulatedLedger({ authenticated: false }).addNotes(10).addMemos(400).addMails(30);
  const engine = new GmaSyncEngine(ledger.provider(), ledger.addrs);
  await engine.sync();
  const twin = new SimulatedLedger().addNotes(10).addMemos(400).addMails(30);
  ledger.authenticated = true;
  ledger.heads = twin.heads;
  await engine.sync();
  assert.deepEqual(stateOf(engine), await freshState(twin));
  ledger.addNotes(1).addMemos(3).addMails(1);
  await engine.sync();
  assert.deepEqual(stateOf(engine), await freshState(ledger));
});

test("A first read that takes too long stops with a plain message, and the next one goes on from there", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const ledger = new SimulatedLedger().addNotes(10).addMails(3_200);
  const provider = ledger.provider({ onCall: () => t.mock.timers.setTime(Date.now() + 9_000) });
  const engine = new GmaSyncEngine(provider, ledger.addrs);
  await assert.rejects(engine.sync(), (e) => e instanceof GatewayHttpError && e.status === 503 && /your funds are safe/.test(e.message));
  const soFar = provider.calls.length;
  await engine.sync();
  assert.equal(engine.snapshot().ctPageSeq, 400);
  const pages = provider.calls.flat().filter((key) => key === ledger.addrs.ctPagePda(40).address);
  assert.equal(pages.length, 1, `${soFar} calls, then ${provider.calls.length - soFar}`);
});

test("Pages come from the snapshot that was asked for, however the ledger moves on during the request", async () => {
  for (let turns = 0; turns <= 45; turns++) {
    const ledger = new SimulatedLedger().addNotes(8);
    const sync = new GmaSyncEngine(ledger.provider(), ledger.addrs);
    const pinned = await sync.sync();
    const { handler } = routedGateway({ sync });
    ledger.addNotes(1);
    const update = sync.sync();
    for (let i = 0; i < turns; i++) await Promise.resolve();
    const read = (query) => handler(new Request(`https://gw.test/v1/ledger/pages?limit=1${query}`)).then(async (res) => ({ http: res.status, ...(await res.json()) }));
    const [withPin, without] = await Promise.all([read(`&snapshotId=${pinned.snapshotId}`), read("")]);
    await update;
    assert.ok(withPin.http === 409 ? withPin.error === "SNAPSHOT_CHANGED" : withPin.snapshotId === pinned.snapshotId, `after ${turns} turns`);
    for (const pages of [withPin, without]) {
      if (pages.http === 200) assert.equal(Buffer.from(pages.poolBase64, "base64").readUInt32LE(16), pages.snapshotNextSeq, `after ${turns} turns`);
    }
  }
});

test("A witness and the roots it is returned with are of one ledger, however that moves on during the request", async () => {
  const absent = "ee".repeat(32);
  for (let turns = 0; turns <= 45; turns++) {
    const ledger = new SimulatedLedger().addNotes(8);
    const sync = new GmaSyncEngine(ledger.provider(), ledger.addrs);
    await sync.sync();
    const { handler } = routedGateway({ sync });
    const rootAt = new Map([[sync.snapshot().nfCount, bytesToHex(sync.getImt().shards[0xee].root())]]);
    ledger.spend(Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? 0xee : 1)));
    // Another request reads the ledger again just before this one asks for it.
    let update;
    const { syncWithTtl } = sync;
    sync.syncWithTtl = async (...args) => { update = sync.sync(); for (let i = 0; i < turns; i++) await Promise.resolve(); return syncWithTtl.apply(sync, args); };
    const res = await (await handler(post("/v1/witness", { nf0Hex: absent }))).json();
    assert.equal(res.error, undefined, res.message);
    await update;
    rootAt.set(sync.snapshot().nfCount, bytesToHex(sync.getImt().shards[0xee].root()));
    assert.equal(rootAt.size, 2);
    assert.equal(res.shard0RootHex, rootAt.get(res.nfCount), `after ${turns} turns`);
  }
});
