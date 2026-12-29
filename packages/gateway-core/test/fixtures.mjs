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
import { createHash } from "node:crypto";
import {
  ASSET_KIND,
  CARD_FLAGS,
  CARD_RESHIELD_TAIL_LEN,
  computeCardSwapReshieldDst,
  deriveNativeSolAssetId,
  hashRouterSpec,
  ixSpendMasp,
  normalizeRouterAccountsForHash,
  PqSpendingCard,
} from "@audren-xyz/sdk";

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

/** A ledger whose current pages all exist, with room left on each. */
export const OPEN_PAGES = {
  leafPages: 1, nextLeafPageExists: false, activeMemoPageExists: true, nextMemoPageExists: false,
  activeMemoCount: 8, activeCtPageExists: true, nextCtPageExists: false,
};

export function ledgerSync(snapOverrides = {}) {
  const snap = {
    epoch: 0, forestRootHex: "00".repeat(32), cmRootHex: "00".repeat(32), nfRootHex: "00".repeat(32),
    nextSeq: 8, nfCount: 0, leafPageSeq: 0, nfPageSeq: 0, memoPageSeq: 0, ctPageSeq: 0,
    leafPageFillPct: 1, memoPageFillPct: 1, ctPageFillPct: 0, checkpointSeqs: [], paused: 0,
    lastCheckpointSlot: "0", minCkptIntervalSlots: "0", pagesToOpen: [],
    ...snapOverrides,
    pages: { ...OPEN_PAGES, ...snapOverrides.pages },
  };
  const empty = new RedundantForestClient();
  return {
    addrs: createGmaAddressDeriver(DEFAULT_PROGRAM_ID, { epoch: 0 }),
    snapshot: () => snap,
    async sync() { return snap; },
    async syncWithTtl() { return snap; },
    ledgerChanged() {},
    getLedger: () => ({ leaves: [], spentNullifiers: [] }),
    getImt: () => new ImtClient(),
    getForestSnapshotAt: () => ({ forestRoots: empty.forestRoots(), forestBasePos: empty.forestBasePos() }),
    isNullifierSpent: () => false,
    maxImtWitnessBytes: () => 72,
    ledgerAgeMs: () => 0,
    lastReadAgeMs: () => 0,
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

/** A synced ledger over `USED_IMT`: no relay against it is the first to write a shard or the nullifier page. */
export function usedLedger(snapOverrides = {}) {
  return {
    ...ledgerSync({ nfCount: 1, ...snapOverrides }),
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
    async getAccountInfo(address) { return CHAIN_ACCOUNTS.get(address) ?? null; },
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

/** The keys behind every Card in these tests. A signature names its Card's address, so one key tree serves them all. */
const cardKeys = () => PqSpendingCard.fromPersistedState(new Uint8Array(32).fill(0xc1), new Uint8Array(32).fill(0xc2), new Uint8Array(32).fill(0xc3));
const CARD_KEYS = cardKeys();

export function cardAccountData({ assetKind, mint, tokenProgram = SPL_TOKEN_PROGRAM_ID, cardAta = WSOL_MINT, nextTap = 0, reclaimDest = WSOL_MINT, inactivitySlots = 1n, reclaimAfterSlot = 0n }) {
  const buf = new Uint8Array(288);
  const view = new DataView(buf.buffer);
  buf.set(TE.encode("AUDRCRD1"), 0);
  buf.set(CARD_KEYS.cardId, 8);
  buf.set(CARD_KEYS.root, 40);
  buf[72] = assetKind;
  view.setUint16(76, nextTap, true);
  if (assetKind !== 0) {
    buf.set(base58Decode(mint), 80);
    buf.set(base58Decode(tokenProgram), 112);
    buf.set(base58Decode(cardAta), 224);
  }
  buf.set(CARD_KEYS.recoveryRoot, 144);
  buf.set(base58Decode(reclaimDest), 176);
  view.setBigUint64(208, inactivitySlots, true);
  view.setBigUint64(216, reclaimAfterSlot, true);
  return { owner: DEFAULT_PROGRAM_ID, lamports: 3_000_000n, data: buf };
}

/** The Card's cold signature for reclaiming everything to `reclaimDest`. The SDK lets one signer reclaim one Card only, so each gets its own. */
export const signCardReclaim = (cardPda, reclaimDest) => cardKeys().signReclaim(cardPda, reclaimDest);

/** The instruction with its signature filled in by the Card's holder, for exactly these accounts. Anything but a complete tap or swap stays as it is. */
export function signCardIx(ix, accounts) {
  const signed = Uint8Array.from(ix);
  const swap = ix[0] === 0x12;
  if (swap ? ix.length < 926 || accounts.length < 9 : ix[0] !== 0x0f || ix.length < 924 || accounts.length < 3) return signed;
  const view = new DataView(signed.buffer);
  const key = (i) => base58Decode(accounts[i].pubkey);
  const leafIdx = view.getUint16(2, true);
  const native = !swap && accounts.length <= 4;
  const payer = (signed[1] & 2) !== 0 ? key(0) : new Uint8Array(32);
  const rand16 = new Uint8Array(16).fill(0x5c);
  const message = [TE.encode(swap ? "AUDR-CARD-SWP|" : "AUDR-CARD-MSG|"), key(1), signed.subarray(2, 4), signed.subarray(20, 28), rand16];
  if (swap) {
    const isReShield = (signed[1] & CARD_FLAGS.RE_SHIELD) !== 0;
    const routerIxLen = view.getUint16(28, true);
    const routerIxEnd = 30 + 896 + routerIxLen;
    let routeEnd = accounts.length;
    let dstCommitment = key(3);
    if (isReShield && signed.length >= routerIxEnd + CARD_RESHIELD_TAIL_LEN) {
      const tail = signed.subarray(routerIxEnd, routerIxEnd + CARD_RESHIELD_TAIL_LEN);
      const tailView = new DataView(tail.buffer, tail.byteOffset, tail.byteLength);
      const nRouter = tail[0];
      const epoch = tailView.getUint32(1, true);
      routeEnd = 9 + nRouter;
      dstCommitment = computeCardSwapReshieldDst({
        dstAta: accounts[3].pubkey,
        epoch,
        ownerPk: tail.subarray(5, 37),
        rho: tail.subarray(37, 69),
        defiNonce: tail.subarray(69, 81),
        viewTag: tail.subarray(81, 84),
        mask16: tail.subarray(84, 100),
      });
    }
    const outerWritablePubkeys = new Set(
      [...accounts.slice(0, 9), ...accounts.slice(routeEnd)].filter((a) => a.isWritable).map((a) => a.pubkey),
    );
    const route = normalizeRouterAccountsForHash(accounts.slice(9, routeEnd), {
      outerWritablePubkeys,
      demoteCardPda: accounts[1].pubkey,
    });
    const { routerIxHash, routerAccsHash } = hashRouterSpec(signed.subarray(30 + 896, routerIxEnd), route);
    message.push(dstCommitment, key(8), payer, signed.subarray(4, 20), signed.subarray(1, 2), routerIxHash, routerAccsHash);
  } else {
    const paysFee = view.getBigUint64(12, true) > 0n;
    message.push(key(native ? 2 : 5), paysFee ? key(native ? 3 : 6) : payer, signed.subarray(4, 20), signed.subarray(1, 2));
  }
  const digest = createHash("sha256").update(Buffer.concat(message)).digest();
  const digits = [...digest.subarray(0, 16)].flatMap((byte) => [byte & 15, byte >>> 4]);
  const checksum = digits.reduce((sum, d) => sum + 15 - d, 0);
  digits.push((checksum >>> 8) & 15, (checksum >>> 4) & 15, checksum & 15);
  signed.set(CARD_KEYS.computeProofForDigits(leafIdx, rand16, Uint8Array.from(digits)), swap ? 30 : 28);
  return signed;
}

/** A `/v1/relay/card` body whose instruction the Card's holder signed. */
export const signedCardBody = (body) => ({
  ...body,
  instructionBase64: b64(signCardIx(Buffer.from(body.instructionBase64, "base64"), body.accounts)),
});

/** Accounts on the test chain that any gateway can read: a swap ticket is there once its settlement has been built. */
export const CHAIN_ACCOUNTS = new Map();

export function cardPayIx(fee = 0n) {
  const data = new Uint8Array(924);
  data[0] = 0x0f;
  const dv = new DataView(data.buffer);
  dv.setBigUint64(4, 1_000_000n, true);
  dv.setBigUint64(12, fee, true);
  dv.setBigUint64(20, 900_000n, true);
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
