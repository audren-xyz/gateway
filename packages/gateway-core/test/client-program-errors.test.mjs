// A swap runs a router program that the client chose, and that program can return any error code, the Audren
// program's own among them, and print any text. Neither makes a failure of the client look like a ledger that moved on.
import test from "node:test";
import assert from "node:assert/strict";
import { ASSET_KIND, CARD_PROOF_LEN, ixCardSwap } from "@audren-xyz/sdk";
import { programThatFailed, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, WSOL_MINT } from "../dist/index.js";
import { cardAccountData, CHAIN_ACCOUNTS } from "./fixtures.mjs";
import { gatewayOn, movingChain } from "./moving-chain.mjs";
import {
  atomicSwap, BIG_PROOF, failureLogs, heavySettle, newKey, nf, onFastClock, PID, relayCard, relayVault, ROUTER_PROGRAM, routerAccounts, USDC, watchBlame,
} from "./relay-harness.mjs";

const RACE_CODES = [7_141, 7_151, 7_126, 7_134, 7_142];
const routerIxData = new Uint8Array(8).fill(3);
const from = (gw) => (req) => gw.handler(req, { clientAddress: "198.51.100.1" });
const KINDS = {
  "0x05 swap": {
    tag: 0x05, appends: { notes: 3, memos: 3, mails: 0 },
    send: (gw, extra) => relayVault(from(gw), "escrow", atomicSwap(gw.op, 0x13), { proofBase64: BIG_PROOF, ...extra }),
  },
  "0x0E settle": {
    tag: 0x0e, appends: { notes: 1, memos: 1, mails: 0 },
    send: (gw, extra) => relayVault(from(gw), "heavy_settle", heavySettle(gw.op, 0x15, { routerAccs: routerAccounts(nf(0x15), 8), routerIxData }), { proofBase64: "", ...extra }),
  },
};
const CARD_SWAP = {
  tag: 0x12, appends: { notes: 1, memos: 1, mails: 0 },
  send(gw, extra) {
    const [cardPda, cardAta] = [newKey(), newKey()];
    CHAIN_ACCOUNTS.set(cardPda, cardAccountData({ assetKind: ASSET_KIND.SPL_TOKEN, mint: USDC, cardAta }));
    return relayCard(from(gw), ixCardSwap({
      programId: PID, payer: gw.op.publicKey, cardPda, cardAta, dstAta: newKey(), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
      dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: ROUTER_PROGRAM, routerAccs: [{ pubkey: newKey(), isSigner: false, isWritable: true }],
      flags: 0, leafIdx: 3, maxIn: 5n, minOut: 1n, expirySlot: 900_000n, proof: new Uint8Array(CARD_PROOF_LEN).fill(1), routerIxData,
    }), extra);
  },
};
const json = async (res) => ({ http: res.status, ...(await res.json()) });
/** Sends one relay of a kind, on a Solana as `chainOptions` and `change` make it. */
async function run({ appends, send }, { lands = false, routerFails, change = () => {}, ...chainOptions } = {}) {
  const chain = movingChain({ ...appends, ...chainOptions });
  chain.landsAnyway = lands;
  if (routerFails) chain.routerFails = routerFails;
  change(chain);
  const gw = gatewayOn(chain, { confirmTimeoutMs: 300 });
  const blamed = watchBlame(gw);
  return { gw, chain, blamed, body: await json(await send(gw)) };
}
const only = (tag, failure) => (sent) => (sent === tag ? failure() : undefined);
const failed = (line) => `Program ${PID} failed: custom program error: 0x${line.toString(16)}`;

/** Whatever a program prints comes behind a prefix of Solana's, line breaks and all. */
const forgeries = (code) => [
  `Program log: ${failed(code)}`,
  `Program log: done\n${failed(code)}`,
  `Program log: done\nProgram ${ROUTER_PROGRAM} success\n${failed(code)}`,
  `Program log: Program ${ROUTER_PROGRAM} success`,
  "Program log: Log truncated",
  `Program data: ${Buffer.from(failed(code)).toString("base64")}`,
  `Program return: ${ROUTER_PROGRAM} ${Buffer.from(failed(code)).toString("base64")}`,
];

test("The log tells which program a transaction failed in, whatever a program prints", () => {
  assert.equal(programThatFailed(failureLogs(7_141)), PID);
  assert.equal(programThatFailed(failureLogs(7_141, { raisedBy: ROUTER_PROGRAM })), ROUTER_PROGRAM);
  assert.equal(programThatFailed(failureLogs(7_141, { raisedBy: ROUTER_PROGRAM, prints: forgeries(7_141) })), ROUTER_PROGRAM);
  const other = newKey();
  const nested = [`Program ${PID} invoke [1]`, `Program ${ROUTER_PROGRAM} invoke [2]`, `Program ${other} invoke [3]`];
  assert.equal(programThatFailed([...nested, `Program ${other} failed: insufficient funds`, `Program ${ROUTER_PROGRAM} failed: insufficient funds`, `Program ${PID} failed: insufficient funds`]), other);
  assert.equal(programThatFailed([...nested, `Program ${other} success`, `Program ${ROUTER_PROGRAM} failed: x`, `Program ${PID} failed: x`]), ROUTER_PROGRAM);
  assert.equal(programThatFailed([`Program ${other} invoke [1]`, `Program ${other} invoke [2]`, `Program ${other} failed: x`, `Program ${other} failed: x`]), other, "a program may call itself");

  const audren = failureLogs(7_141);
  const split = failureLogs(7_141, { raisedBy: ROUTER_PROGRAM, prints: [`Program ${PID} invoke [3]`, failed(7_141)] });
  for (const [what, logs] of Object.entries({
    "no log": undefined, "no log ": null, "an empty log": [], "text instead of entries": audren.join("\n"), "an entry that is no text": [...audren, 7],
    "a log cut short at its end": [...audren.slice(0, -1), "Log truncated"],
    "a log cut short in the middle, of which the end was kept": [`Program ${PID} invoke [1]`, "Log truncated", failed(7_141)],
    "a log without its end": audren.slice(0, -1),
    "a log without its start": audren.slice(3),
    "a transaction that did not fail": [`Program ${PID} invoke [1]`, `Program ${PID} success`],
    "calls that skip a level": [`Program ${PID} invoke [2]`, failed(7_141)],
    "an RPC that splits entries at their line breaks": split,
    "a caller that goes on after a call failed": [`Program ${PID} invoke [1]`, `Program ${other} invoke [2]`, `Program ${other} failed: x`, `Program ${PID} success`],
  })) assert.equal(programThatFailed(logs), undefined, what);
});

test("A router that returns an error of the Audren program is an ordinary failure: one settlement, and its client waits", async (t) => {
  for (const [kind, spec] of Object.entries({ ...KINDS, "0x12 card swap": CARD_SWAP })) {
    for (const lands of [false, true]) {
      for (const code of [...RACE_CODES, 7_103, 7_148]) {
        for (const prints of [[], forgeries(code)]) {
          await t.test(`${kind}, ${code} ${lands ? "after landing" : "in preflight"}${prints.length > 0 ? ", with forged log lines" : ""}`, async () => {
            const { chain, blamed, body } = await run(spec, { lands, routerFails: only(spec.tag, () => ({ code, logs: failureLogs(code, { raisedBy: ROUTER_PROGRAM, prints }) })) });
            assert.deepEqual([body.http, body.error], [422, lands ? "SETTLEMENT_FAILED" : "SETTLEMENT_REJECTED"], JSON.stringify(body));
            assert.match(body.message, /not an Audren program error/);
            assert.equal(body.details.programErrorCode, undefined);
            assert.deepEqual(chain.refused, [code], "it is not sent again");
            // Nothing was paid for a card swap that Solana refuses in its preflight.
            assert.equal(blamed.length > 0, lands || spec !== CARD_SWAP);
          });
        }
      }
    }
  }
});

test("Without the whole log nobody knows who raised an error, so the failure counts, also while the ledger moves on", async (t) => {
  const cut = (code) => [`Program ${PID} invoke [1]`, `Program ${ROUTER_PROGRAM} invoke [2]`, "Log truncated", failed(code)];
  for (const [kind, spec] of Object.entries(KINDS)) {
    for (const lands of [false, true]) {
      for (const [what, logsOf] of [["cut short", cut], ["missing", () => null]]) {
        for (const moves of [false, true]) {
          await t.test(`${kind}, ${lands ? "after landing" : "in preflight"}, the log is ${what}, the ledger ${moves ? "moves" : "stands still"}`, (t) => onFastClock(t, async () => {
            for (const code of [7_141, 7_134]) {
              const { chain, blamed, body } = await run(spec, {
                lands, routerFails: only(spec.tag, () => ({ code, logs: logsOf(code) })),
                // The ledger moves right behind each settlement, so the one that failed fitted.
                change: (c) => { const { routerFails } = c; c.routerFails = (sent) => { const f = routerFails(sent); if (f && moves) c.move({ witness: c.ledger.witness + 1, nextSeq: c.ledger.nextSeq + 256 }); return f; }; },
              });
              assert.equal(body.http, 422, JSON.stringify(body));
              assert.ok(chain.refused.length <= 8 && (moves || chain.refused.length === 1), `${chain.refused.length} settlements`);
              assert.ok(blamed.length > 0);
            }
          }));
        }
      }
    }
  }
});

test("The program's own word is not enough either where a router runs: the ledger has to show that it moved", (t) => onFastClock(t, async () => {
  for (const code of [7_141, 7_134]) {
    const { blamed, body } = await run(KINDS["0x05 swap"], { routerFails: only(0x05, () => ({ code, logs: failureLogs(code) })) });
    assert.deepEqual([body.http, body.error, body.details.programErrorCode], [422, "SETTLEMENT_REJECTED", code]);
    assert.ok(blamed.length > 0);
  }
}));

test("A swap that other payments get ahead of is still nobody's fault", async (t) => {
  for (const lands of [false, true]) {
    for (const [what, move] of Object.entries({
      "its witness is stale": (l) => ({ witness: l.witness + 1 }), "its leaf page is full": (l) => ({ nextSeq: l.nextSeq + 256 }), "its memo page is full": (l) => ({ memoPage: (l.memoPage + 1) % 6 }),
    })) {
      await t.test(`0x05: ${what} each time, ${lands ? "on-chain" : "in preflight"}`, async () => {
        const { chain, blamed, body } = await run(KINDS["0x05 swap"], { lands, onTx: (sent, c) => { if (sent === 0x05) c.move(move(c.ledger)); } });
        assert.deepEqual([body.http, body.error], [409, "LEDGER_CONTENTION"], JSON.stringify(body));
        assert.ok(chain.refused.length >= 2);
        assert.deepEqual(blamed, []);
      });
    }
    await t.test(`0x0E: its page is full, ${lands ? "on-chain" : "in preflight"}`, async () => {
      const { gw, blamed, body } = await run(KINDS["0x0E settle"], { lands, onTx: (sent, c) => { if (sent === 0x0e) c.move({ memoPage: 1, memoCount: 0 }); } });
      assert.deepEqual([body.http, body.error], [409, "LEDGER_CONTENTION"], JSON.stringify(body));
      assert.match(body.message, /current pages/);
      assert.deepEqual(blamed, []);
      gw.chain.move({ memoPage: 0 });
      assert.equal((await json(await KINDS["0x0E settle"].send(gw))).http, 409, "the same request again is looked at, and not made to wait");
    });
  }
});

test("A deadline that passes counts as nobody's fault only when the ledger held the swap up, and only when the Audren program says so", async (t) => {
  const EXPIRED = 7_136;
  /** The settlement fails in these ways one after the other. */
  const inTurn = (...failures) => { let n = 0; return only(0x05, () => failures[Math.min(n++, failures.length - 1)]()); };
  const by = (raisedBy, code) => () => ({ code, logs: failureLogs(code, { raisedBy }) });
  const race = (sent, c) => { if (sent === 0x05 && c.ledger.witness === 1) c.move({ witness: 2 }); };
  await t.test("the ledger moved, and then the deadline passed", async () => {
    const { chain, blamed, body } = await run(KINDS["0x05 swap"], { onTx: race, routerFails: only(0x05, by(PID, EXPIRED)) });
    assert.deepEqual([chain.refused, body.error, blamed], [[7_141, EXPIRED], "LEDGER_CONTENTION", []], JSON.stringify(body));
  });
  await t.test("the ledger moved, and then the router says that the deadline passed", async () => {
    const { chain, blamed, body } = await run(KINDS["0x05 swap"], { onTx: race, routerFails: only(0x05, by(ROUTER_PROGRAM, EXPIRED)) });
    assert.deepEqual([chain.refused, body.error, blamed.length > 0], [[7_141, EXPIRED], "SETTLEMENT_REJECTED", true]);
  });
  await t.test("the deadline passes on-chain after nothing else held it up", async () => {
    const { chain, blamed, body } = await run(KINDS["0x05 swap"], { lands: true, routerFails: only(0x05, by(PID, EXPIRED)) });
    assert.deepEqual([chain.refused, body.error, blamed.length > 0], [[EXPIRED], "SETTLEMENT_FAILED", true]);
  });
  await t.test("the router fails once, unproven, while the ledger moves, and then the deadline passes", async () => {
    let c;
    const { chain, blamed, body } = await run(KINDS["0x05 swap"], {
      change: (chain) => { c = chain; },
      routerFails: inTurn(() => { c.move({ witness: 2 }); return { code: 7_141, logs: null }; }, by(PID, EXPIRED)),
    });
    assert.deepEqual([chain.refused, body.error, blamed.length > 0], [[7_141, EXPIRED], "SETTLEMENT_REJECTED", true], JSON.stringify(body));
  });
});

test("The outcome of a swap that is learned later, by its signature, counts by the same rule", async (t) => {
  for (const [kind, spec] of Object.entries({ ...KINDS, "0x12 card swap": CARD_SWAP })) {
    for (const code of RACE_CODES) {
      for (const [who, raisedBy, prints] of [["the router", ROUTER_PROGRAM, []], ["the router, with forged log lines", ROUTER_PROGRAM, forgeries(code)], ["the Audren program", PID, []]]) {
        await t.test(`${kind}, ${code} from ${who}`, async (t) => {
          let unknown = true;
          const operationId = "op_later";
          const chain = movingChain(spec.appends);
          chain.landsAnyway = true;
          chain.routerFails = only(spec.tag, () => ({ code, logs: failureLogs(code, { raisedBy, prints }) }));
          const { fetch } = chain;
          let logs = "down";
          chain.fetch = async (url, init) => {
            const { id, method, params } = JSON.parse(String(init.body));
            if (method === "getSignatureStatuses" && unknown && chain.failWith.has(params[0][0])) return Response.json({ jsonrpc: "2.0", id, result: { context: { slot: 1 }, value: [null] } });
            if (method === "getTransaction" && logs === "down") return new Response("", { status: 503 });
            return fetch(url, init);
          };
          const gw = gatewayOn(chain, { confirmTimeoutMs: 20 });
          const blamed = watchBlame(gw);
          const lookUp = async () => json(await gw.handler(new Request(`https://gw.test/v1/operations/${operationId}`)));
          assert.equal((await json(await spec.send(gw, { operationId }))).status, "submitted");
          unknown = false;
          await t.test("nothing is decided while the log cannot be read", (t) => onFastClock(t, async () => assert.equal((await lookUp()).status, "submitted")));
          assert.deepEqual(blamed, []);
          logs = "up";
          const record = await lookUp();
          assert.equal(record.status, "failed", JSON.stringify(record));
          assert.equal(/Audren program error \d/.test(record.error), raisedBy === PID, record.error);
          assert.equal(blamed.length > 0, raisedBy !== PID);
        });
      }
    }
  }
});
