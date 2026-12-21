// Fixtures shared by the gateway-core test files: a rent-aware mint inspector, a synced-ledger
// stand-in, a recording relay executor, request helpers and a JSON-RPC mock.
import {
  base58Decode,
  createGmaAddressDeriver,
  DEFAULT_PROGRAM_ID,
  ImtClient,
  parseOnChainMintData,
  RedundantForestClient,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SYSTEM_PROGRAM_ID,
  WSOL_MINT,
} from "../dist/index.js";
import { ASSET_KIND, deriveNativeSolAssetId, ixSpendMasp } from "@audren-xyz/sdk";

const TE = new TextEncoder();

export function rentInspector(overrides = {}) {
  return {
    async inspectMint(m) {
      if (m === SYSTEM_PROGRAM_ID) {
        return {
          mint: SYSTEM_PROGRAM_ID, tokenProgram: SYSTEM_PROGRAM_ID, isToken2022: false, decimals: 9,
          initialized: true, hasPermanentDelegate: false, isNonTransferable: false, defaultFrozen: false,
          hasTransferFee: false, transferFeeBps: 0, transferFeeMax: 0n, hasTransferHook: false, ataSpace: 0,
        };
      }
      return parseOnChainMintData(m, SPL_TOKEN_PROGRAM_ID, Object.assign(new Uint8Array(82), { 44: m === WSOL_MINT ? 9 : 6, 45: 1 }));
    },
    async accountExists() { return true; },
    async getMinimumBalanceForRentExemption(space) { return BigInt(space + 128) * 2575n; },
    ...overrides,
  };
}

export function ledgerSync(snapOverrides = {}) {
  const snap = {
    epoch: 0, forestRootHex: "00".repeat(32), cmRootHex: "00".repeat(32), nfRootHex: "00".repeat(32),
    nextSeq: 8, nfCount: 0, leafPageSeq: 0, nfPageSeq: 0, memoPageSeq: 0, ctPageSeq: 0,
    leafPageFillPct: 1, memoPageFillPct: 1, ctPageFillPct: 0, checkpointSeqs: [], paused: 0,
    lastCheckpointSlot: "0", minCkptIntervalSlots: "0", preopenActions: [],
    ...snapOverrides,
  };
  const empty = new RedundantForestClient();
  return {
    addrs: createGmaAddressDeriver(DEFAULT_PROGRAM_ID, { epoch: 0 }),
    snapshot: () => snap,
    async sync() { return snap; },
    async syncWithTtl() { return snap; },
    getLedger: () => ({ leaves: [], spentNullifiers: [] }),
    getImt: () => new ImtClient(),
    getForestSnapshotAt: () => ({ forestRoots: empty.forestRoots(), forestBasePos: empty.forestBasePos() }),
    isNullifierSpent: () => false,
    maxImtWitnessBytes: () => 72,
    ledgerAgeMs: () => 0,
    prepareWitnessPair: (a, b) => [new ImtClient().buildWitness(a), new ImtClient().buildWitness(b)],
  };
}

/** An IMT in which every one of the 256 shards already holds a nullifier, as on a pool that has been in use. */
export const USED_IMT = (() => {
  const imt = new ImtClient();
  for (let shard = 0; shard < 256; shard++) {
    const spent = new Uint8Array(32).fill(0xee);
    spent[0] = shard;
    imt.insert(spent);
  }
  return imt;
})();

/** A synced ledger over `USED_IMT`: no relay against it is the first to write a shard. */
export function usedLedger(snapOverrides = {}) {
  return {
    ...ledgerSync(snapOverrides),
    getImt: () => USED_IMT,
    maxImtWitnessBytes: () => 72 + 32,
    prepareWitnessPair: (a, b) => [USED_IMT.buildWitness(a), USED_IMT.buildWitness(b)],
  };
}

export function relayExecutorMock(overrides = {}) {
  const calls = { vault: 0, card: 0, cardParams: [], vaultParams: [] };
  const executor = {
    isOperatorSigned: true,
    async getOperatorBalanceLamports() { return 500_000_000n; },
    async getSlot() { return 1_000n; },
    async findMissingAccounts(addrs) { return addrs; },
    async relayVault(p) { calls.vault += 1; calls.vaultParams.push(p); return { status: "confirmed", signatures: ["vaultSig"], finalSignature: "vaultSig", slot: 9 }; },
    async relayCard(p) { calls.card += 1; calls.cardParams.push(p); return { status: "confirmed", signatures: ["cardSig"], finalSignature: "cardSig", slot: 9 }; },
    ...overrides,
  };
  return { executor, calls };
}

export const post = (path, body, init = {}) =>
  new Request(`https://gw.test${path}`, { method: "POST", body: typeof body === "string" ? body : JSON.stringify(body), ...init });
export const b64 = (bytes) => Buffer.from(bytes).toString("base64");

export function nativeSpendIx(op, nfByte, overrides = {}) {
  return ixSpendMasp({
    programId: DEFAULT_PROGRAM_ID,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    liveNextSeq: 8,
    liveNfCount: 0,
    nf1: new Uint8Array(32).fill(nfByte),
    imtWit1: new Uint8Array(72),
    pubAmount: 1_000_000n,
    relayerFee: 0n,
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: deriveNativeSolAssetId(),
    recipient: op.publicKey,
    proofBuf: { address: WSOL_MINT, autoClose: true },
    proofInline: new Uint8Array(0),
    ...overrides,
  });
}

export function vaultBody(ix, extra = {}) {
  return {
    kind: "exit",
    suiteId: SUITE_1IN_UNION,
    proofBase64: b64(new Uint8Array(64).fill(7)),
    settlementIxBase64: b64(ix.data),
    settlementAccounts: ix.keys,
    ...extra,
  };
}

export function cardAccountData({ assetKind, mint, tokenProgram = SPL_TOKEN_PROGRAM_ID }) {
  const buf = new Uint8Array(288);
  buf.set(TE.encode("AUDRCRD1"), 0);
  buf[72] = assetKind;
  if (assetKind !== 0) {
    buf.set(base58Decode(mint), 80);
    buf.set(base58Decode(tokenProgram), 112);
  }
  return { owner: DEFAULT_PROGRAM_ID, lamports: 3_000_000n, data: buf };
}

export function cardPayIx(fee = 0n) {
  const data = new Uint8Array(924);
  data[0] = 0x0f;
  new DataView(data.buffer).setBigUint64(12, fee, true);
  return data;
}

export function rpcFetch(handlers, log = []) {
  return async (_url, init) => {
    const req = JSON.parse(String(init?.body ?? "{}"));
    log.push(req);
    const h = handlers[req.method];
    if (!h) throw new Error(`unexpected ${req.method}`);
    const out = await h(req.params, req);
    return new Response(JSON.stringify(out && out.__raw ? out.__raw : { jsonrpc: "2.0", id: 1, result: out }), { status: 200 });
  };
}
