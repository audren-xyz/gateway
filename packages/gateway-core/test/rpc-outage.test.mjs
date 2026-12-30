// The gateway's own Solana RPC fails, or answers from before what it has shown already, while the operator is
// already paying for a relay. The relay goes on as soon as it answers again, and nobody waits for a failure of the gateway's.
import test from "node:test";
import assert from "node:assert/strict";
import { GmaSyncEngine, LedgerReadError, SolanaRpcGmaProvider, UpstreamError } from "../dist/index.js";
import { post } from "./fixtures.mjs";
import { gatewayOn, movingChain } from "./moving-chain.mjs";
import { atomicSwap, BIG_PROOF, nf, onFastClock, PID, relayVault, resumableSpend, transfer, watchBlame } from "./relay-harness.mjs";
import { SimulatedLedger } from "./simulated-ledger.mjs";

const from = (gw) => (req) => gw.handler(req, { clientAddress: "198.51.100.1" });
const KINDS = {
  "0x04 transfer": { tag: 0x04, spend: nf(0x11), appends: { notes: 2, memos: 2, mails: 0 }, send: (gw) => relayVault(from(gw), "spend", transfer(gw.op, 0x11), { proofBase64: BIG_PROOF }) },
  "0x05 swap": { tag: 0x05, spend: nf(0x13), appends: { notes: 3, memos: 3, mails: 0 }, send: (gw) => relayVault(from(gw), "escrow", atomicSwap(gw.op, 0x13), { proofBase64: BIG_PROOF }) },
  "0x14 in two stages": { tag: 0x14, spend: nf(0x71), appends: { notes: 2, memos: 2, mails: 0 }, send: (gw) => from(gw)(post("/v1/relay/vault", resumableSpend(gw.op))) },
};
const json = async (res) => ({ http: res.status, ...(await res.json()) });
const tagsOf = (chain) => chain.sent.map((e) => e.tx.instructions.filter((i) => i.programId === PID).at(-1).data[0]);
const UPLOADED = { 0x04: 0x09, 0x05: 0x09, 0x14: 0x13 };
const rpcError = (code) => () => ({ error: { code, message: "node trouble" } });
const status = (code) => () => new Response("busy", { status: code });

/**
 * A relay on a Solana RPC that answers `method` with `reply` the first `times` times it is asked once the upload of the
 * proof is complete. `down(params)` tells which calls of that method it is about.
 */
async function interrupted({ tag, appends, send }, { method, reply, times, down = () => true }) {
  const chain = movingChain(appends);
  const { fetch } = chain;
  let asked = 0;
  const uploads = tag === 0x14 ? 1 : 4;
  chain.fetch = async (url, init) => {
    const body = JSON.parse(String(init.body));
    const uploaded = tagsOf(chain).filter((x) => x === UPLOADED[tag]).length >= uploads;
    if (!uploaded || body.method !== method || !down(body.params) || asked >= times) return fetch(url, init);
    asked += 1;
    const answer = reply();
    return answer instanceof Response ? answer : Response.json({ jsonrpc: "2.0", id: body.id, ...answer });
  };
  const gw = gatewayOn(chain);
  const blamed = watchBlame(gw);
  const startedAt = Date.now();
  const body = await json(await send(gw));
  return { gw, chain, blamed, body, asked: () => asked, tookMs: Date.now() - startedAt };
}

const OUTAGES = {
  "the ledger's cursor cannot be read": { method: "getMultipleAccounts", reply: status(502) },
  "the node that is asked for the ledger is behind": { method: "getMultipleAccounts", reply: rpcError(-32_016) },
  "no blockhash is given out": { method: "getLatestBlockhash", reply: status(503) },
  "the node is unhealthy": { method: "sendTransaction", reply: rpcError(-32_005) },
  "the RPC is asked too often": { method: "sendTransaction", reply: status(429) },
};

test("An RPC that fails for a while after the upload holds a relay up, and does not end it", async (t) => {
  for (const [kind, spec] of Object.entries(KINDS)) {
    for (const [what, outage] of Object.entries(OUTAGES)) {
      await t.test(`${kind}: ${what}`, (t) => onFastClock(t, async () => {
        const { chain, blamed, body, asked } = await interrupted(spec, { ...outage, times: 6 });
        assert.deepEqual([body.http, body.status], [200, "confirmed"], JSON.stringify(body));
        assert.equal(asked(), 6);
        assert.equal(tagsOf(chain).filter((x) => x === spec.tag).length, 1, "one settlement");
        assert.deepEqual(blamed, []);
      }));
    }
  }
});

test("An RPC that keeps failing ends the relay after a while, and neither the note nor its client has to wait for that", async (t) => {
  for (const [kind, spec] of Object.entries(KINDS)) {
    for (const [what, outage] of Object.entries(OUTAGES)) {
      await t.test(`${kind}: ${what}`, (t) => onFastClock(t, async () => {
        const { gw, chain, blamed, body, tookMs } = await interrupted(spec, { ...outage, times: Infinity });
        assert.deepEqual([body.http, body.error], [503, "RPC_UNAVAILABLE"], JSON.stringify(body));
        assert.ok(tookMs > 80_000 && tookMs < 130_000, `${tookMs} ms`);
        assert.equal(tagsOf(chain).includes(spec.tag), false);
        assert.deepEqual(blamed, []);
        assert.equal(await gw.policy.state.get(`wait|note|${Buffer.from(spec.spend).toString("hex")}`), 0);
        assert.ok((await gw.policy.getDailySponsoredLamports("relay")) > 0n, "the upload is on the books all the same");
      }));
    }
  }
});

test("An upload that Solana RPC does not take, or says nothing about, is not held against the client", async (t) => {
  const uploadFails = async (method, reply, extra = {}) => {
    const chain = movingChain(KINDS["0x04 transfer"].appends);
    const { fetch } = chain;
    chain.fetch = async (url, init) => {
      const { id, method: asked } = JSON.parse(String(init.body));
      if (chain.sent.length === 0 || asked !== method) return fetch(url, init);
      const answer = reply();
      return answer instanceof Response ? answer : Response.json({ jsonrpc: "2.0", id, ...answer });
    };
    const gw = gatewayOn(chain, extra);
    const blamed = watchBlame(gw);
    return { blamed, body: await json(await KINDS["0x04 transfer"].send(gw)) };
  };
  await t.test("the second chunk is not taken", async () => {
    const { blamed, body } = await uploadFails("sendTransaction", status(429));
    assert.deepEqual([body.http, body.error, blamed], [503, "RPC_UNAVAILABLE", []]);
  });
  await t.test("no question about it is answered", (t) => onFastClock(t, async () => {
    const { blamed, body } = await uploadFails("getSignatureStatuses", status(500));
    assert.deepEqual([body.error, blamed], ["CONFIRMATION_TIMEOUT", []]);
  }));
  await t.test("Solana refuses it", async () => {
    const { blamed, body } = await uploadFails("sendTransaction", rpcError(-32_002));
    assert.deepEqual([body.http, body.error, blamed.length > 0], [422, "SETTLEMENT_REJECTED", true]);
  });
});

test("What a settlement is built from is never older than the upload it settles", async () => {
  const { send, appends } = KINDS["0x04 transfer"];
  const chain = movingChain(appends);
  const { fetch } = chain;
  const floors = [];
  chain.fetch = async (url, init) => {
    const { method, params } = JSON.parse(String(init.body));
    if (method === "getMultipleAccounts") floors.push(params[1].minContextSlot);
    if (method !== "getSignatureStatuses") return fetch(url, init);
    const answer = await (await fetch(url, init)).json();
    answer.result.value[0].slot = 5_000 + chain.sent.length;
    return Response.json(answer);
  };
  const gw = gatewayOn(chain);
  const asked = [];
  const { refreshWitness } = gw.executor;
  gw.executor.refreshWitness = (nullifiers, minContextSlot) => { asked.push(minContextSlot); return refreshWitness(nullifiers); };
  assert.equal((await json(await send(gw))).http, 200);
  assert.deepEqual(asked, [undefined, 5_004], "any node will do to size it, and only one that has the upload to settle it");
  assert.deepEqual(floors.slice(-2), [5_004, 5_004], "the ledger's cursor and its pages, too");
});

test("A ledger read with a slot is answered by a node that has reached it, and never by a read that asked for less", async () => {
  const ledger = new SimulatedLedger().addNotes(3).addMemos(3);
  const requests = [];
  let reached = 100;
  const fetch = async (_url, init) => {
    const { id, params: [addresses, config] } = JSON.parse(String(init.body));
    requests.push(config.minContextSlot);
    const answeredAt = reached;
    await new Promise((r) => setImmediate(r));
    if ((config.minContextSlot ?? 0) > answeredAt) { reached += 10; return Response.json({ jsonrpc: "2.0", id, error: { code: -32_016, message: "Minimum context slot has not been reached" } }); }
    const value = ledger.read(addresses).map((data) => data && { owner: PID, lamports: 1, data: [Buffer.from(data).toString("base64"), "base64"] });
    return Response.json({ jsonrpc: "2.0", id, result: { value } });
  };
  const sync = new GmaSyncEngine(new SolanaRpcGmaProvider("https://rpc.test", fetch, { expectedOwner: PID }), ledger.addrs, { cluster: "mainnet-beta" });
  const early = sync.sync();
  const late = sync.sync({ minContextSlot: 120 });
  assert.equal((await early).nextSeq, 3);
  ledger.addNotes(1);
  assert.equal((await late).nextSeq, 4, "not the answer the other one got");
  assert.deepEqual(requests, [undefined, 120, 120, 120], "asked again until the node was there");
  reached = -1_000;
  await assert.rejects(sync.sync({ minContextSlot: 500 }), LedgerReadError);

  const provider = new SolanaRpcGmaProvider("https://rpc.test", async () => new Response("", { status: 500 }));
  await assert.rejects(provider.getMultipleAccounts([PID], { minContextSlot: 5 }), UpstreamError);
});
