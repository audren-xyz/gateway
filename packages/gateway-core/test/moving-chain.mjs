// A Solana whose ledger other payments move on while a relay is under way, and a gateway on it.
import {
  COMPACT_MEMO_CAP, COMPACT_MEMO_PAGE_SIZE, CT_PAGE_CAP, CT_PAGE_SIZE, ctPagePda, LEAF_PAGE_SIZE, leafPagePda, MAGIC, MASP_POOL_SIZE, maspPoolPda, memoPagePda, poolConfigPda,
} from "@audren-xyz/sdk";
import { blankWitness, OPEN_PAGES, poolConfigData, usedLedger } from "./fixtures.mjs";
import { audrenIx, failureLogs, liveGateway, mockChain, PID, preflightError } from "./relay-harness.mjs";

const PAGE = { leaf: leafPagePda, memo: memoPagePda, ct: ctPagePda };
export const PAGE_SIZE = { leaf: LEAF_PAGE_SIZE, memo: COMPACT_MEMO_PAGE_SIZE, ct: CT_PAGE_SIZE };
export const OPEN_TAG = { leaf: 0x0b, memo: 0x08, ct: 0x07 };
export const page = (kind, id) => PAGE[kind](PID, 0, id).address;
const account = (size, magic, u32s = {}, u16s = {}) => {
  const data = new Uint8Array(size);
  data.set(new TextEncoder().encode(magic));
  const view = new DataView(data.buffer);
  for (const [at, v] of Object.entries(u32s)) view.setUint32(Number(at), v, true);
  for (const [at, v] of Object.entries(u16s)) view.setUint16(Number(at), v, true);
  return { owner: PID, lamports: 1n, data };
};
const SETTLEMENTS = [0x04, 0x05, 0x0d, 0x0e, 0x14];

/**
 * A Solana with a ledger that other payments move on. Like the program, it refuses a settlement that names
 * other pages than the ones its outputs go to now, or whose witness is not the current one. `onTx(tag, chain)`
 * runs before each transaction is looked at. `routerFails(tag)` may return the `{ code, logs }` with which the
 * router program inside a swap ends it.
 */
export function movingChain({ notes, memos, mails, onTx = () => {}, slot = 1_000, ...start }) {
  const accounts = new Map();
  const chain = mockChain({ accounts });
  const { fetch } = chain;
  const ledger = { nextSeq: 8, memoPage: 0, memoCount: 8, ctPage: 0, witness: 1, closed: new Set(), ...start };
  chain.ledger = ledger;
  chain.refused = [];
  chain.failWith = new Map();
  chain.slot = slot;
  chain.logsOf = (signature) => chain.failWith.get(signature).logs;
  chain.routerFails = () => undefined;
  chain.move = (changes) => {
    Object.assign(ledger, changes);
    accounts.set(maspPoolPda(PID, 0).address, account(MASP_POOL_SIZE, MAGIC.POOL, { 16: ledger.nextSeq }));
    accounts.set(poolConfigPda(PID, 0).address, { owner: PID, lamports: 1n, data: poolConfigData({ memos: ledger.memoPage * COMPACT_MEMO_CAP, mails: ledger.ctPage * CT_PAGE_CAP }) });
    for (const kind of ["leaf", "memo", "ct"]) {
      for (let id = 0; id < 6; id++) {
        // One that is closed does not exist yet: the mock's stand-in for an unknown account is not the program's.
        if (ledger.closed.has(`${kind}${id}`)) accounts.delete(page(kind, id));
        else accounts.set(page(kind, id), account(PAGE_SIZE[kind], MAGIC.LEAF, {}, { 16: kind === "memo" && id === ledger.memoPage ? ledger.memoCount : 0 }));
      }
    }
  };
  chain.move({});
  // Told apart by its first byte, and unlike anything else in these instructions.
  chain.witness = () => blankWitness(1).fill(0xa5, 0, 72).fill(ledger.witness, 0, 1);
  chain.pagesNow = (settle = false) => {
    if (settle) return [page("leaf", ledger.nextSeq >>> 8), page("memo", ledger.memoPage)];
    const leaf = ledger.nextSeq >>> 8;
    return [
      ...(notes > 0 ? [page("leaf", leaf)] : []),
      ...((ledger.nextSeq & 255) + notes > 256 ? [page("leaf", leaf + 1)] : []),
      ...(memos > 0 ? [page("memo", ledger.memoPage)] : []),
      ...(memos > 1 && ledger.memoCount + memos > 128 ? [page("memo", ledger.memoPage + 1)] : []),
      ...(mails > 0 ? [page("ct", ledger.ctPage)] : []),
    ];
  };
  /** The error the program gives this settlement now, if any. */
  const problem = (ix, entry) => {
    const named = ix.accounts;
    const pages = [0, 1, 2, 3, 4, 5].flatMap((id) => [page("leaf", id), page("memo", id), page("ct", id)]);
    const got = named.filter((a) => pages.includes(a));
    const settle = ix.data[0] === 0x0e;
    const want = chain.pagesNow(settle);
    if (got.join() !== want.join()) return got[0] !== want[0] ? 7_134 : 7_142;
    const opened = entry.tx.instructions.filter((i) => i.programId === PID && Object.values(OPEN_TAG).includes(i.data[0])).map((i) => entry.tx.accountKeys[i.accountIndexes.at(-2)]);
    const closed = [...ledger.closed].map((k) => page(k.slice(0, -1), Number(k.at(-1))));
    if (want.some((p) => closed.includes(p) && !opened.includes(p))) return 7_104;
    if (!settle && !Buffer.from(ix.data).includes(Buffer.from(chain.witness()))) return 7_141;
    return undefined;
  };
  let blockhash = 0;
  chain.fetch = async (url, init) => {
    const { id, method, params } = JSON.parse(String(init.body));
    if (method === "getSlot") return Response.json({ jsonrpc: "2.0", id, result: chain.slot });
    // Every transaction gets a signature of its own.
    if (method === "getLatestBlockhash") return Response.json({ jsonrpc: "2.0", id, result: { value: { blockhash: ctPagePda(PID, 9, blockhash++).address } } });
    if (method === "getSignatureStatuses" && chain.failWith.has(params[0][0])) {
      const err = { InstructionError: [0, { Custom: chain.failWith.get(params[0][0]).code }] };
      return Response.json({ jsonrpc: "2.0", id, result: { value: [{ slot: chain.slot, err, confirmationStatus: "confirmed" }] } });
    }
    if (method !== "sendTransaction") return fetch(url, init);
    const res = await fetch(url, init);
    const entry = chain.sent.at(-1);
    const tag = entry.tx.instructions.filter((i) => i.programId === PID).at(-1).data[0];
    await onTx(tag, chain, entry);
    const own = SETTLEMENTS.includes(tag) ? problem(audrenIx(entry, tag), entry) : undefined;
    const failure = own === undefined ? chain.routerFails(tag) : { code: own, logs: failureLogs(own) };
    if (failure === undefined) return res;
    const { code, logs } = failure;
    chain.refused.push(code);
    if (chain.landsAnyway) {
      chain.failWith.set(entry.tx.signature, failure);
      return res;
    }
    chain.sent.pop();
    return Response.json({ jsonrpc: "2.0", id, error: preflightError(code, logs) });
  };
  return chain;
}

/** The ledger as the router saw it when it accepted the request. */
export const seen = (ledger = {}) => usedLedger({ ...ledger, pages: { ...OPEN_PAGES, nextLeafPageExists: true, nextMemoPageExists: true, ...ledger.pages } });
export const gatewayOn = (chain, extra = {}) => liveGateway({ chain, sync: seen(), imt: { buildWitness: () => chain.witness() }, ...extra });
