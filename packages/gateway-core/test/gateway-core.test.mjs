import test from "node:test";
import { holdLamports, remoteStore } from "./relay-harness.mjs";
import assert from "node:assert/strict";
import {
  AudrenLedgerState,
  base58Encode,
  bytesToHex,
  compileAndSignV1Tx,
  computeToken2022TransferFee,
  createBoundedProofVerifier,
  createGatewayHandler,
  createGmaAddressDeriver,
  fetchJsonBounded,
  InMemoryCounterStore,
  InMemoryOperationStore,
  inspectSerializedTransaction,
  JsonRpcClient,
  JupiterPriceOracle,
  LruMap,
  MAX_INSPECTED_MINT_BYTES,
  rateLimitKeyForAddress,
  resolveClientAddress,
  SolanaRpcGmaProvider,
  SolanaRpcMintInspector,
  UpstreamBudget,
  UpstreamError,
  VERIFIER_PROOF_BUFFER_BYTES,
  DEFAULT_PROGRAM_ID,
  deriveAssociatedTokenAddress,
  GatewayPolicyEngine,
  GmaSyncEngine,
  grossUpForToken2022Fee,
  hexToBytes,
  ImtClient,
  measureV1TxSize,
  ML_DSA_44_TYPED_SIG_LEN,
  parseOnChainMintData,
  parseOperatorSecretKey,
  parseSettlementPlan,
  ProofBufSlotAllocator,
  RedundantForestClient,
  SOLANA_TX_SIZE_12KB,
  SOLANA_TX_SIZE_SIMD_0742,
  SOLANA_TX_V1_MAX_SIZE,
  SOLANA_TX_V1_ZK_HEAP_SIZE,
  SOLANA_TX_V2_PREFIX,
  SolanaRpcRelayExecutor,
  spliceFreshSettlementIx,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT_MAINNET,
  WSOL_MINT,
} from "../dist/index.js";
import {
  buildAndSignLegacyTransaction,
  buildAndSignV1Transaction,
  buildAndSignV2Transaction,
  buildSetComputeUnitLimitIx,
  buildSystemTransferIx,
  CHECKPOINT_RING_SIZE,
  COMPACT_MEMO_CAP,
  COMPACT_MEMO_ENTRY,
  COMPACT_MEMO_HDR,
  COMPACT_MEMO_PAGE_SIZE,
  computeHistoryChainStep,
  CT_PAGE_HDR,
  CT_PAGE_SIZE,
  digestToBytes,
  DOM_MEMO_CHAIN,
  generateEd25519Signer,
  IMT_SHARD_SIZE,
  ixExecViaEscrowMasp,
  ixFinishResumableSpend,
  ixOpenDefiEscrow,
  ixSpendMasp,
  ixStartResumableSpend,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  MASP_ACT_BP_OFF,
  MASP_POOL_SIZE,
  MASP_ROOTS_OFF,
  MEMO_FLAG,
  NF_PAGE_HDR,
  NF_PAGE_SIZE,
  nfPagePda,
  POOL_CFG_AUTH_MEMO_COUNT_OFF,
  POOL_CFG_AUTH_VERSION_OFF,
  POOL_CFG_AUTH_VERSION_V1,
  POOL_CFG_MEMO_HEAD_OFF,
  POOL_CONFIG_SIZE,
  ASSET_KIND,
  deriveNativeSolAssetId,
  deriveAssetId,
  SPEND_FLAGS,
  STEALTH_XWING_MAIL_LEN,
} from "@audren-xyz/sdk";

import {
  b64,
  cardAccountData,
  cardPayIx,
  signedCardBody,
  ledgerSync,
  OPEN_PAGES,
  nativeSpendIx,
  post,
  relayExecutorMock,
  rentInspector,
  rpcFetch,
  usedLedger,
  vaultBody,
} from "./fixtures.mjs";

const TE = new TextEncoder();

function buildMockEpochAccounts({ leafCount = 225, spentNfs = [], memoCount = 0 } = {}) {
  const forest = new RedundantForestClient();
  const imt = new ImtClient();

  const leafPage = new Uint8Array(LEAF_PAGE_SIZE);
  leafPage.set(TE.encode(MAGIC.LEAF), 0);
  const ldv = new DataView(leafPage.buffer);
  ldv.setUint32(8, 0, true);
  ldv.setUint32(12, 0, true);
  ldv.setUint16(16, leafCount, true);
  for (let i = 0; i < leafCount; i++) {
    const cm = [i + 1, 2, 3, 4, 5, 6, 7, 8];
    forest.append(cm);
    leafPage.set(digestToBytes(cm), LEAF_PAGE_HDR + i * 32);
  }

  const nfPage = new Uint8Array(NF_PAGE_SIZE);
  nfPage.set(TE.encode(MAGIC.NF_PAGE), 0);
  const ndv = new DataView(nfPage.buffer);
  ndv.setUint32(8, 0, true);
  ndv.setUint32(12, 0, true);
  ndv.setUint16(16, spentNfs.length, true);
  const touchedShards = new Map();
  for (let i = 0; i < spentNfs.length; i++) {
    const nf = spentNfs[i];
    imt.insert(nf);
    nfPage.set(nf, NF_PAGE_HDR + i * 32);
    touchedShards.set(nf[0], true);
  }

  const shardAccounts = new Map();
  for (const s of touchedShards.keys()) {
    const sh = imt.shards[s];
    const buf = new Uint8Array(IMT_SHARD_SIZE);
    buf.set(TE.encode(MAGIC.IMT), 0);
    const sdv = new DataView(buf.buffer);
    sdv.setUint32(8, 0, true);
    buf[12] = s;
    sdv.setUint32(16, sh.nextIdx(), true);
    buf.set(sh.root(), 32);
    shardAccounts.set(s, buf);
  }

  const pool = new Uint8Array(MASP_POOL_SIZE);
  pool.set(TE.encode(MAGIC.POOL), 0);
  const pdv = new DataView(pool.buffer);
  pdv.setUint32(8, 0, true);
  pool[14] = forest.sealedCount;
  pdv.setUint32(16, forest.nextSeq, true);
  pool.set(forest.digits, 20);
  pdv.setUint32(32, spentNfs.length, true);
  for (let i = 0; i < 44; i++) pdv.setUint32(MASP_ACT_BP_OFF + i * 4, forest.activeBasePos[i], true);
  for (let i = 0; i < 256; i++) pool.set(digestToBytes(forest.roots[i]), MASP_ROOTS_OFF + i * 32);

  const cfg = new Uint8Array(POOL_CONFIG_SIZE);
  cfg.set(TE.encode(MAGIC.CFG), 0);
  const cdv = new DataView(cfg.buffer);
  cdv.setUint32(8, 0, true);
  cfg[13] = 0; // PAUSE_LIVE

  const ckpt = new Uint8Array(CHECKPOINT_RING_SIZE);
  ckpt.set(TE.encode(MAGIC.CKPT), 0);
  const kdv = new DataView(ckpt.buffer);
  kdv.setUint32(8, 0, true);
  ckpt[13] = 1; // head = 1
  ckpt[14] = 1; // count = 1
  kdv.setBigUint64(16, 420n, true); // last_pin_slot
  // Entry 0 at CKPT_RING_HDR (64): seq = leafCount, slot = 420
  kdv.setUint32(64, leafCount, true);
  kdv.setBigUint64(68, 420n, true);

  const memo0 = new Uint8Array(COMPACT_MEMO_PAGE_SIZE);
  memo0.set(TE.encode(MAGIC.CMP), 0);
  new DataView(memo0.buffer).setUint16(16, memoCount, true);

  const ct0 = new Uint8Array(CT_PAGE_SIZE);
  ct0.set(TE.encode(MAGIC.CTP), 0);
  new DataView(ct0.buffer).setUint16(16, CT_PAGE_HDR, true);

  return { pool, cfg, ckpt, leafPage, nfPage, memo0, ct0, shardAccounts, forest, imt };
}

test("A fresh witness is refused with 409 for a nullifier that has been spent, and built for one that has not", async () => {
  const addrs = createGmaAddressDeriver(DEFAULT_PROGRAM_ID, { epoch: 0 });
  const spent = new Uint8Array(32).fill(0x11);
  const mock = buildMockEpochAccounts({ leafCount: 4, spentNfs: [spent] });
  const priorities = [];
  const engine = new GmaSyncEngine(
    {
      async getMultipleAccounts(list, opts) {
        priorities.push(opts?.priority);
        return list.map((k) => {
          if (k === addrs.maspPoolPda) return mock.pool;
          if (k === addrs.poolConfigPda) return mock.cfg;
          if (k === addrs.checkpointRingPda) return mock.ckpt;
          if (k === addrs.leafPagePda(0).address) return mock.leafPage;
          if (k === addrs.nfPagePda(0).address) return mock.nfPage;
          if (k === addrs.memoPagePda(0).address) return mock.memo0;
          if (k === addrs.ctPagePda(0).address) return mock.ct0;
          for (const [shard, data] of mock.shardAccounts) {
            if (k === addrs.imtShardPda(shard).address) return data;
          }
          return null;
        });
      },
    },
    addrs,
  );
  let outcome;
  try {
    outcome = await engine.freshWitnesses(spent);
  } catch (e) {
    outcome = e;
  }
  if (outcome instanceof Error && outcome.code !== "NULLIFIER_ALREADY_SPENT") throw outcome;
  assert.equal(outcome.status, 409);
  assert.equal(outcome.code, "NULLIFIER_ALREADY_SPENT");
  const unspent = new Uint8Array(32).fill(0x33);
  const fresh = await engine.freshWitnesses(unspent, new Uint8Array(32).fill(0x34));
  assert.equal((fresh.wit1.length - 72) % 32, 0);
  assert.equal((fresh.wit2.length - 72) % 32, 0);
  assert.ok(priorities.every((p) => p === "relay"), "a settlement's ledger read uses the calls reserved for relays");
});

test("GmaSyncEngine verifies O(1) Forest + 256-Shard IMT via NullifierPage, names the pages to open from 85% full, and relays adaptive 4/8/12 kB & ML-DSA-44", async () => {
  const pid = DEFAULT_PROGRAM_ID;
  const addrs = createGmaAddressDeriver(pid, { epoch: 0 });
  const nfA = new Uint8Array(32).fill(0x11);
  const nfB = new Uint8Array(32).fill(0x22);
  const mock = buildMockEpochAccounts({ leafCount: 225, spentNfs: [nfA, nfB], memoCount: 112 }); // 87.9% leaf, 87.5% memo!

  const provider = {
    async getMultipleAccounts(list) {
      return list.map((k) => {
        if (k === addrs.maspPoolPda) return mock.pool;
        if (k === addrs.poolConfigPda) return mock.cfg;
        if (k === addrs.checkpointRingPda) return mock.ckpt;
        if (k === addrs.leafPagePda(0).address) return mock.leafPage;
        if (k === addrs.nfPagePda(0).address) return mock.nfPage;
        if (k === addrs.memoPagePda(0).address) return mock.memo0;
        if (k === addrs.ctPagePda(0).address) return mock.ct0;
        for (const [s, d] of mock.shardAccounts) {
          if (k === addrs.imtShardPda(s).address) return d;
        }
        return null;
      });
    },
  };

  const sync = new GmaSyncEngine(provider, addrs);
  const snap = await sync.sync();
  assert.equal(snap.nextSeq, 225);
  assert.equal(snap.nfCount, 2);
  assert.equal(snap.forestRootHex, bytesToHex(mock.forest.snapshotHash()));
  assert.deepEqual(snap.checkpointSeqs, [225]);
  assert.ok(snap.leafPageFillPct >= 85 && snap.memoPageFillPct >= 85);
  assert.deepEqual(
    snap.pagesToOpen.map((p) => [p.kind, p.pageId, p.address]),
    [["leaf", 1, addrs.leafPagePda(1).address], ["memo", 1, addrs.memoPagePda(1).address]],
    "a LeafPage and a CompactMemoPage that are 85% full call for the page after them",
  );

  // The program moves on to the next memo or mail page when one fills, whether or not that page
  // exists yet. A missing current page is the first thing to open, and never stops the sync.
  const missingActive = new GmaSyncEngine(
    { getMultipleAccounts: async (list) => (await provider.getMultipleAccounts(list)).map((acc, i) => ([addrs.memoPagePda(0).address, addrs.ctPagePda(0).address].includes(list[i]) ? null : acc)) },
    addrs,
  );
  const gap = await missingActive.sync();
  assert.deepEqual(gap.pagesToOpen.map((p) => [p.kind, p.pageId]), [["leaf", 1], ["memo", 0], ["ct", 0]]);
  assert.equal(gap.pages.activeMemoPageExists, false);
  assert.equal(gap.pages.activeCtPageExists, false);

  // Verify live operator-signed 4 kB (chunked 0x09 + 0x04) AND 8/12 kB (2-TX!) AND SIMD-0759 ML-DSA-44 on zero-conjecture SUITE_1IN_UNION!
  const opEd = parseOperatorSecretKey("11".repeat(32), "ed25519");
  const nfNew = new Uint8Array(32).fill(0x55);
  const witNew = sync.getImt().buildWitness(nfNew);
  assert.equal(witNew.length, 72, "Empty shard Depth-30 witness is 72 B (72 + 0*32)");
  const baseIx = ixSpendMasp({
    programId: pid,
    payer: opEd.publicKey,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    liveNextSeq: 225,
    liveNfCount: 2,
    nf1: nfNew,
    imtWit1: witNew,
    pubAmount: 500_000n,
    relayerFee: 50_000n,
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: deriveNativeSolAssetId(),
    recipient: WSOL_MINT,
    feeDest: opEd.publicKey,
    proofInline: new Uint8Array(0),
  });

  // 4 kB: 15,103 B SUITE_1IN_UNION -> 4 chunk upload txs + 1 final 0x04 = 5 TX!
  const sent4k = [];
  const exec4k = new SolanaRpcRelayExecutor({
    rpcUrl: "https://mock.local",
    programId: pid,
    operatorSigner: opEd,
    maxTxSize: SOLANA_TX_V1_MAX_SIZE,
    refreshWitness: async (n1) => ({ wit1: sync.getImt().buildWitness(n1), nfCount: 2 }),
    async fetch(_u, init) {
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.method === "getLatestBlockhash") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { blockhash: WSOL_MINT } } }));
      if (body.method === "sendTransaction") {
        const raw = Uint8Array.from(atob(body.params[0]), (c) => c.charCodeAt(0));
        assert.equal(raw[0], 0x81);
        assert.ok(raw.length <= SOLANA_TX_V1_MAX_SIZE);
        sent4k.push(raw.length);
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `sig4k_${sent4k.length}` }));
      }
      if (body.method === "getSignatureStatuses") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [{ slot: 500, err: null, confirmationStatus: "confirmed" }] } }));
      throw new Error(`unexpected ${body.method}`);
    },
  });
  const res4k = await exec4k.relayVault({
    kind: "exit",
    suiteId: SUITE_1IN_UNION,
    bufNonce: 77n,
    bufferAddress: pid,
    bufferBump: 255,
    sessionId: 1,
    proofBytes: new Uint8Array(15_103),
    settlementIxBytes: baseIx.data,
    settlementAccounts: baseIx.keys,
  });
  assert.equal(res4k.status, "confirmed");
  assert.equal(res4k.signatures.length, 5, "15.1 KB zero-conjecture SUITE_1IN_UNION at 4 kB fits in 5 TX (4 upload + 1 settle)!");
  assert.equal(res4k.uploadTxCount, 4);

  // 12 kB (Feb 2027): SAME 15,103 B SUITE_1IN_UNION settles in 2 TX (1 chunk + 1 settle)!
  const sent12k = [];
  const exec12k = new SolanaRpcRelayExecutor({
    rpcUrl: "https://mock.local",
    programId: pid,
    operatorSigner: opEd,
    maxTxSize: SOLANA_TX_SIZE_12KB,
    refreshWitness: async (n1) => ({ wit1: sync.getImt().buildWitness(n1), nfCount: 2 }),
    async fetch(_u, init) {
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.method === "getLatestBlockhash") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { blockhash: WSOL_MINT } } }));
      if (body.method === "sendTransaction") {
        const raw = Uint8Array.from(atob(body.params[0]), (c) => c.charCodeAt(0));
        assert.ok(raw.length <= SOLANA_TX_SIZE_12KB);
        sent12k.push(raw.length);
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `sig12k_${sent12k.length}` }));
      }
      if (body.method === "getSignatureStatuses") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [{ slot: 501, err: null, confirmationStatus: "confirmed" }] } }));
      throw new Error(`unexpected ${body.method}`);
    },
  });
  const res12k = await exec12k.relayVault({
    kind: "exit",
    suiteId: SUITE_1IN_UNION,
    bufNonce: 78n,
    bufferAddress: pid,
    bufferBump: 255,
    sessionId: 2,
    proofBytes: new Uint8Array(15_103),
    settlementIxBytes: baseIx.data,
    settlementAccounts: baseIx.keys,
  });
  assert.equal(res12k.signatures.length, 2, "15.1 KB SUITE_1IN_UNION at 12 kB settles in 2 TX (1 upload + 1 settle)!");
  assert.equal(res12k.uploadTxCount, 1);

  // SIMD-0759 ML-DSA-44 operator signer on 12 kB -> Tx v2 (0x82) with 3,734 B PQ signature!
  const opPq = parseOperatorSecretKey("22".repeat(32), "ml-dsa-44");
  assert.equal(opPq.typedSignatureLength, ML_DSA_44_TYPED_SIG_LEN);
  const sentPq = [];
  const execPq = new SolanaRpcRelayExecutor({
    rpcUrl: "https://mock.local",
    programId: pid,
    operatorSigner: opPq,
    maxTxSize: SOLANA_TX_SIZE_12KB,
    refreshWitness: async (n1) => ({ wit1: sync.getImt().buildWitness(n1), nfCount: 2 }),
    async fetch(_u, init) {
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.method === "getLatestBlockhash") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { blockhash: WSOL_MINT } } }));
      if (body.method === "sendTransaction") {
        const raw = Uint8Array.from(atob(body.params[0]), (c) => c.charCodeAt(0));
        assert.equal(raw[0], SOLANA_TX_V2_PREFIX);
        assert.ok(raw.length <= SOLANA_TX_SIZE_12KB);
        sentPq.push(raw.length);
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `sigpq_${sentPq.length}` }));
      }
      if (body.method === "getSignatureStatuses") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [{ slot: 502, err: null, confirmationStatus: "confirmed" }] } }));
      throw new Error(`unexpected ${body.method}`);
    },
  });
  const resPq = await execPq.relayVault({
    kind: "exit",
    suiteId: SUITE_1IN_UNION,
    bufNonce: 79n,
    bufferAddress: pid,
    bufferBump: 255,
    sessionId: 3,
    proofBytes: new Uint8Array(15_103),
    settlementIxBytes: baseIx.data,
    settlementAccounts: baseIx.keys,
  });
  assert.equal(resPq.signatures.length, 2, "ML-DSA-44 15.1 KB zero-conjecture proof at 12 kB settles cleanly in 2 TX (1 chunk + 1 settle)!");
});

test("Policy hardening: dynamic SPL & Token-2022 Card+Vault support, PermanentDelegate rejection, pre-upload fee check, CORS, idempotency", async () => {
  const pid = DEFAULT_PROGRAM_ID;
  const addrs = createGmaAddressDeriver(pid);
  const op = parseOperatorSecretKey("33".repeat(32));
  const mock = buildMockEpochAccounts({ leafCount: 5 });
  const sync = new GmaSyncEngine(
    {
      async getMultipleAccounts(list) {
        return list.map((k) =>
          k === addrs.maspPoolPda
            ? mock.pool
            : k === addrs.poolConfigPda
              ? mock.cfg
              : k === addrs.leafPagePda(0).address
                ? mock.leafPage
                : k === addrs.memoPagePda(0).address
                  ? mock.memo0
                  : k === addrs.ctPagePda(0).address
                    ? mock.ct0
                    : null,
        );
      },
    },
    addrs,
  );
  await sync.sync();

  // Token-2022 TransferFee (5%) + PermanentDelegate parsing
  const feeData = new Uint8Array(166 + 4 + 108);
  feeData[44] = 6;
  feeData[45] = 1;
  feeData[165] = 1;
  const fdv = new DataView(feeData.buffer);
  fdv.setUint16(166, 1, true);
  fdv.setUint16(168, 108, true);
  fdv.setBigUint64(170 + 98, 1_000_000_000n, true);
  fdv.setUint16(170 + 106, 500, true);
  const t22Mint = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
  const t22Info = parseOnChainMintData(t22Mint, TOKEN_2022_PROGRAM_ID, feeData);
  assert.equal(t22Info.transferFeeBps, 500);
  const gross = grossUpForToken2022Fee(10_000n, 500, 1_000_000_000n);
  assert.ok(gross - computeToken2022TransferFee(gross, 500, 1_000_000_000n) >= 10_000n);

  const pdData = new Uint8Array(166 + 4 + 32);
  pdData[44] = 6;
  pdData[45] = 1;
  pdData[165] = 1;
  new DataView(pdData.buffer).setUint16(166, 12, true);
  new DataView(pdData.buffer).setUint16(168, 32, true);
  pdData[170] = 9;
  const pdMint = generateEd25519Signer().signer.publicKey;
  const pdInfo = parseOnChainMintData(pdMint, TOKEN_2022_PROGRAM_ID, pdData);

  const inspector = {
    async inspectMint(m) {
      if (m === pdMint) return pdInfo;
      if (m === t22Mint) return t22Info;
      if (m === WSOL_MINT) return parseOnChainMintData(WSOL_MINT, SPL_TOKEN_PROGRAM_ID, Object.assign(new Uint8Array(82), { 44: 9, 45: 1 }));
      return parseOnChainMintData(m, SPL_TOKEN_PROGRAM_ID, Object.assign(new Uint8Array(82), { 44: 6, 45: 1 }));
    },
    async accountExists() { return false; },
    async getMinimumBalanceForRentExemption(space) { return BigInt(space + 128) * 2575n; },
  };

  let execCalls = 0;
  const policy = new GatewayPolicyEngine({
    cluster: "mainnet-beta",
    programId: pid,
    poolPda: addrs.maspPoolPda,
    poolConfigPda: addrs.poolConfigPda,
    feePayer: op.publicKey,
    mintPolicy: "any",
    pricingMode: "cost-recovery",
    solPriceUsd: 160,
    mintRates: { [t22Mint]: { usdPrice: 1.0 } },
    corsOrigins: ["https://audren.xyz"],
    inspector,
  });
  const pool = new ProofBufSlotAllocator({ programId: pid, feePayer: op.publicKey, maxConcurrent: 2 });
  const handler = createGatewayHandler({
    sync,
    pool,
    policy,
    verifyProof: () => true,
    executor: {
      isOperatorSigned: true,
      async getOperatorBalanceLamports() { return 500_000_000n; },
      async relayVault() { execCalls++; return { status: "confirmed", signatures: ["s1"], finalSignature: "s1", slot: 77 }; },
      async relayCard() { return { status: "confirmed", signatures: ["c1"], finalSignature: "c1", slot: 78 }; },
    },
  });

  // CORS
  assert.equal((await handler(new Request("https://gw.test/v1/info", { headers: { origin: "https://evil.test" } }))).status, 403);
  assert.equal((await handler(new Request("https://gw.test/v1/info", { headers: { origin: "https://audren.xyz" } }))).status, 200);

  // Health ready=true with zero blockers
  const h = await (await handler(new Request("https://gw.test/v1/health"))).json();
  assert.equal(h.ready, true);
  assert.deepEqual(h.blockers, []);

  // Token-2022 mint works for BOTH Vault spend AND Spending Card!
  const qT22SpendNoKem = await (await handler(new Request("https://gw.test/v1/quote", { method: "POST", body: JSON.stringify({ operation: "spend", mint: t22Mint, hasXwing: false }) }))).json();
  const qT22Spend = await (await handler(new Request("https://gw.test/v1/quote", { method: "POST", body: JSON.stringify({ operation: "spend", mint: t22Mint, hasXwing: true }) }))).json();
  assert.equal(qT22Spend.tokenProgram, TOKEN_2022_PROGRAM_ID);
  assert.equal(qT22Spend.transferFeeBps, 500);
  assert.equal(BigInt(qT22SpendNoKem.amortizedKemRentLamports), 0n);
  assert.ok(BigInt(qT22Spend.amortizedKemRentLamports) > 0n, "hasXwing=true must include amortizedKemRentLamports");
  assert.ok(BigInt(qT22Spend.totalFeeAtomic) > BigInt(qT22SpendNoKem.totalFeeAtomic), "hasXwing=true quote must cover X-Wing relay overhead");
  const qT22Card = await handler(new Request("https://gw.test/v1/quote", { method: "POST", body: JSON.stringify({ operation: "card_pay", mint: t22Mint }) }));
  assert.equal(qT22Card.status, 200, "Spending Card MUST support allowlisted Token-2022 mints!");

  // `spliceFreshSettlementIx` on `0x04 SpendMasp` MUST set `SPEND_FLAGS.AUTO_CLOSE_PROOF` (0x40),
  // NEVER `0x10` (`SPEND_FLAGS.HAS_BOB_CH55`), and preserve `USE_CHECKPOINT` account cleanly!
  const xwingSpendIx = ixSpendMasp({
    programId: pid,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    targetSeq: 5,
    useCheckpoint: true,
    liveNextSeq: 5,
    liveNfCount: 0,
    nf1: new Uint8Array(32).fill(9),
    imtWit1: new Uint8Array(72),
    relayerFee: 50_000n,
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: deriveNativeSolAssetId(),
    feeDest: op.publicKey,
    cmChg: [1, 2, 3, 4, 5, 6, 7, 8],
    cmBob: [9, 10, 11, 12, 13, 14, 15, 16],
    sb55: { viewTag: new Uint8Array([1, 2, 3]), backup55: new Uint8Array(55).fill(3) },
    bobXwing: new Uint8Array(STEALTH_XWING_MAIL_LEN).fill(4),
    memoPage1: 0,
    ctPage: 0,
    proofInline: new Uint8Array(0),
  });
  const xwingPlan = parseSettlementPlan({
    kind: "spend",
    settlementIxBytes: xwingSpendIx.data,
    settlementAccounts: xwingSpendIx.keys,
    feeOwner: op.publicKey,
  });
  assert.equal(xwingPlan.feeDest, op.publicKey, "USE_CHECKPOINT 0x04 MUST resolve feeDest cleanly!");
  const splicedXwing = spliceFreshSettlementIx({
    plan: xwingPlan,
    programId: pid,
    epoch: 0,
    baseIxBytes: xwingSpendIx.data,
    baseAccounts: xwingSpendIx.keys,
    operator: op.publicKey,
    freshWit1: new Uint8Array(72),
    freshNfCount: 0,
    proofInlineTail: new Uint8Array(16).fill(0xab),
    proofBuf: { address: WSOL_MINT, autoClose: true },
  });
  const splicedFlags = splicedXwing.data[2];
  assert.notEqual(splicedFlags & SPEND_FLAGS.PROOF_IN_ACC, 0, "PROOF_IN_ACC must be set");
  assert.notEqual(splicedFlags & SPEND_FLAGS.AUTO_CLOSE_PROOF, 0, "0x04 AUTO_CLOSE_PROOF (0x40) must be set");
  assert.equal(splicedFlags & SPEND_FLAGS.HAS_BOB_CH55, 0, "0x04 HAS_BOB_CH55 (0x10) must NOT be set on X-Wing spend");
  assert.notEqual(splicedFlags & SPEND_FLAGS.HAS_BOB_XWING, 0, "HAS_BOB_XWING (0x20) must be preserved");

  // PermanentDelegate rejected 422
  assert.equal((await handler(new Request("https://gw.test/v1/quote", { method: "POST", body: JSON.stringify({ operation: "spend", mint: pdMint }) }))).status, 422);

  // Pre-upload fee bypass rejected 402 BEFORE calling executor
  const zeroFeeIx = ixSpendMasp({
    programId: pid,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    liveNextSeq: 5,
    liveNfCount: 0,
    nf1: new Uint8Array(32).fill(7),
    imtWit1: new Uint8Array(104),
    pubAmount: 1000n,
    relayerFee: 0n,
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: deriveNativeSolAssetId(),
    recipient: WSOL_MINT,
    proofInline: new Uint8Array(0),
  });
  const rBypass = await handler(
    new Request("https://gw.test/v1/relay/vault", {
      method: "POST",
      body: JSON.stringify({
        kind: "exit",
        suiteId: SUITE_1IN_UNION,
        proofBase64: Buffer.from(new Uint8Array(64)).toString("base64"),
        settlementIxBase64: Buffer.from(zeroFeeIx.data).toString("base64"),
        settlementAccounts: zeroFeeIx.keys,
      }),
    }),
  );
  assert.equal(rBypass.status, 402);
  assert.equal(execCalls, 0);

  // Witness endpoint supports both 1-in and 2-in, including checkpointSeqs on single-input!
  const w1 = await (await handler(new Request("https://gw.test/v1/witness", { method: "POST", body: JSON.stringify({ nf0Hex: "aa".repeat(32) }) }))).json();
  assert.equal(Buffer.from(w1.witness0Base64, "base64").length, 72);
  assert.ok(Array.isArray(w1.checkpointSeqs), "Single-input /v1/witness MUST include checkpointSeqs");
  const w2 = await (await handler(new Request("https://gw.test/v1/witness", { method: "POST", body: JSON.stringify({ nf0Hex: "aa".repeat(32), nf1Hex: "bb".repeat(32) }) }))).json();
  assert.equal(Buffer.from(w2.witness1Base64, "base64").length, 72);
  assert.ok(Array.isArray(w2.checkpointSeqs));

  // Unused imports check
  assert.ok(AudrenLedgerState && hexToBytes("0011").length === 2 && SUITE_2IN_UNION === 3 && SOLANA_TX_SIZE_SIMD_0742 === 8192);
  assert.ok(USDC_MINT_MAINNET && deriveAssociatedTokenAddress(op.publicKey, USDC_MINT_MAINNET) && deriveAssetId(USDC_MINT_MAINNET));
  assert.ok(measureV1TxSize({ feePayer: op.publicKey, instructions: [], heapSize: SOLANA_TX_V1_ZK_HEAP_SIZE }).fits);
  const v1WithHeap = compileAndSignV1Tx({
    signer: op,
    recentBlockhash: "11111111111111111111111111111111",
    instructions: [{ programId: pid, keys: [{ pubkey: op.publicKey, isSigner: true, isWritable: true }], data: new Uint8Array([0x04]) }],
    computeUnitLimit: 1_400_000,
    heapSize: SOLANA_TX_V1_ZK_HEAP_SIZE,
  });
  const cfgMask = new DataView(v1WithHeap.wire.buffer, v1WithHeap.wire.byteOffset + 4, 4).getUint32(0, true);
  assert.equal(
    v1WithHeap.signature,
    base58Encode(v1WithHeap.wire.subarray(v1WithHeap.wire.length - 64)),
    "the transaction signature is computed from the signed bytes",
  );
  assert.notEqual(cfgMask & 0b10000, 0, "V1 tx with heapSize MUST set CONFIG_MASK_HEAP_SIZE (0b10000)");

  // Zero-conjecture 2-Stage Resumable Spend (`0x09` full upload -> `0x13` TX A -> live IMT refresh -> `0x14` TX B at nfCount=255!)
  const nf1R = new Uint8Array(32).fill(1);
  const nf2R = new Uint8Array(32).fill(2);
  const startBuild = ixStartResumableSpend({
    programId: pid,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_2IN_UNION,
    pstateNonce: 99n,
    targetSeq: 5,
    useCheckpoint: true,
    nf1: nf1R,
    nf2: nf2R,
    cmChg: [1, 2, 3, 4, 5, 6, 7, 8],
    cmBob: [9, 10, 11, 12, 13, 14, 15, 16],
    relayerFee: 50_000n,
    assetId: deriveNativeSolAssetId(),
    feeDest: op.publicKey,
    sb55: { viewTag: new Uint8Array([1, 2, 3]), backup55: new Uint8Array(55).fill(7) },
    proofBuf: WSOL_MINT,
  });
  const finIx = ixFinishResumableSpend({
    programId: pid,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_2IN_UNION,
    proofState: startBuild.proofStateAddress,
    proofBuf: WSOL_MINT,
    liveNextSeq: 255,
    liveNfCount: 255,
    nf1: nf1R,
    imtWit1: new Uint8Array(72),
    nf2: { nf: nf2R, imtWit: new Uint8Array(72) },
    hasChg: true,
    hasBob: true,
    relayerFee: 50_000n,
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: deriveNativeSolAssetId(),
    feeDest: op.publicKey,
    sb55: { viewTag: new Uint8Array([1, 2, 3]), backup55: new Uint8Array(55).fill(7) },
    memoPage1: 0,
  });
  const resPlan = parseSettlementPlan({
    kind: "resumable_spend",
    startIxBytes: startBuild.instruction.data,
    startAccounts: startBuild.instruction.keys,
    settlementIxBytes: finIx.data,
    settlementAccounts: finIx.keys,
    feeOwner: op.publicKey,
  });
  assert.equal(resPlan.suiteId, SUITE_2IN_UNION);
  assert.equal(resPlan.is2In, true);
  assert.equal(resPlan.feeAmount, 50_000n);
  assert.equal(resPlan.feeDest, op.publicKey);

  const sentAtRefresh = [];
  const sentResumable = [];
  const execResumable = new SolanaRpcRelayExecutor({
    rpcUrl: "https://mock.local",
    programId: pid,
    operatorSigner: op,
    maxTxSize: SOLANA_TX_V1_MAX_SIZE,
    refreshWitness: async () => {
      sentAtRefresh.push(sentResumable.length);
      return { wit1: new Uint8Array(72), wit2: new Uint8Array(72), nfCount: 255 };
    },
    async fetch(_u, init) {
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.method === "getLatestBlockhash") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { blockhash: WSOL_MINT } } }));
      if (body.method === "sendTransaction") {
        const raw = Uint8Array.from(atob(body.params[0]), (c) => c.charCodeAt(0));
        assert.ok(raw.length <= SOLANA_TX_V1_MAX_SIZE);
        sentResumable.push(raw);
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `sig_res_${sentResumable.length}` }));
      }
      if (body.method === "getSignatureStatuses") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [{ slot: 777, err: null, confirmationStatus: "confirmed" }] } }));
      throw new Error(`unexpected ${body.method}`);
    },
  });
  const res2In = await execResumable.relayVault({
    kind: "resumable_spend",
    suiteId: SUITE_2IN_UNION,
    bufNonce: 88n,
    bufferAddress: pid,
    bufferBump: 255,
    sessionId: 4,
    proofBytes: new Uint8Array(18_293),
    startIxBytes: startBuild.instruction.data,
    startAccounts: startBuild.instruction.keys,
    settlementIxBytes: finIx.data,
    settlementAccounts: finIx.keys,
  });
  assert.equal(res2In.status, "confirmed");
  assert.deepEqual(
    sentAtRefresh,
    [0, 6],
    "witnesses are read once to size TX A / TX B before chunk 0, and once more after TX A (5 uploads + 0x13) confirms",
  );
  assert.equal(res2In.uploadTxCount, 5, "18,293 B SUITE_2IN_UNION uploads in 5 chunks at 4 kB");
  assert.equal(res2In.signatures.length, 7, "5 upload + TX A (0x13) + TX B (0x14) = 7 TX at 4 kB!");

  // 0x05 ExecViaEscrowMasp & 0x0D OpenDefiEscrow with USE_CHECKPOINT preserve exact feeDest & nfPage
  const escCkpt = ixExecViaEscrowMasp({
    programId: pid,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    targetSeq: 10,
    useCheckpoint: true,
    liveNextSeq: 10,
    liveNfCount: 255,
    nf1: new Uint8Array(32).fill(1),
    imtWit1: new Uint8Array(72),
    swapInAmount: 100n,
    relayerFee: 500n,
    minOut: 90n,
    refundLeftover: false,
    srcAssetId: deriveAssetId(USDC_MINT_MAINNET),
    srcMint: USDC_MINT_MAINNET,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: op.publicKey,
    escrowDstAta: WSOL_MINT,
    dstAssetId: deriveAssetId(WSOL_MINT),
    dstMint: WSOL_MINT,
    dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: USDC_MINT_MAINNET,
    routerAccs: [{ pubkey: op.publicKey, isSigner: false, isWritable: false }],
    routerIxData: new Uint8Array([1]),
    recBundle: new Uint8Array(146).fill(1),
    feeAta: op.publicKey,
    memoPage1: 0,
    proofInline: new Uint8Array(0),
  });
  const planEsc = parseSettlementPlan({ kind: "escrow", settlementIxBytes: escCkpt.data, settlementAccounts: escCkpt.keys });
  assert.equal(planEsc.feeDest, op.publicKey, "0x05 with USE_CHECKPOINT must resolve feeDest");
  const splicedEsc = spliceFreshSettlementIx({
    plan: planEsc,
    programId: pid,
    epoch: 0,
    baseIxBytes: escCkpt.data,
    baseAccounts: escCkpt.keys,
    operator: op.publicKey,
    freshWit1: new Uint8Array(72),
    freshNfCount: 256,
    proofInlineTail: new Uint8Array(0),
  });
  assert.equal(splicedEsc.accounts.length, escCkpt.keys.length);
  assert.equal(splicedEsc.accounts.at(-1).pubkey, nfPagePda(pid, 0, 1).address);

  const openCkpt = ixOpenDefiEscrow({
    programId: pid,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    targetSeq: 10,
    useCheckpoint: true,
    liveNextSeq: 10,
    liveNfCount: 255,
    nf1: new Uint8Array(32).fill(1),
    imtWit1: new Uint8Array(72),
    swapInAmount: 100n,
    relayerFee: 500n,
    minOut: 90n,
    expirySlot: 1000n,
    refundLeftover: false,
    nRouter: 1,
    srcAssetId: deriveAssetId(USDC_MINT_MAINNET),
    srcMint: USDC_MINT_MAINNET,
    srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: op.publicKey,
    escrowDstAta: WSOL_MINT,
    dstAssetId: deriveAssetId(WSOL_MINT),
    routerProg: USDC_MINT_MAINNET,
    routerIxHash: new Uint8Array(32),
    routerAccsHash: new Uint8Array(32),
    recBundle: new Uint8Array(146).fill(1),
    feeAta: op.publicKey,
    proofInline: new Uint8Array(0),
  });
  const planOpen = parseSettlementPlan({ kind: "heavy_open", settlementIxBytes: openCkpt.data, settlementAccounts: openCkpt.keys });
  assert.equal(planOpen.feeDest, op.publicKey, "0x0D with USE_CHECKPOINT must resolve feeDest");
  const splicedOpen = spliceFreshSettlementIx({
    plan: planOpen,
    programId: pid,
    epoch: 0,
    baseIxBytes: openCkpt.data,
    baseAccounts: openCkpt.keys,
    operator: op.publicKey,
    freshWit1: new Uint8Array(72),
    freshNfCount: 256,
    proofInlineTail: new Uint8Array(0),
  });
  assert.equal(splicedOpen.accounts.length, openCkpt.keys.length);
  assert.equal(splicedOpen.accounts.at(-1).pubkey, nfPagePda(pid, 0, 1).address);

  // cost-recovery card_pay with createRecipientAta=true MUST quote non-zero fee
  const qCardAta = await (
    await handler(
      new Request("https://gw.test/v1/quote", {
        method: "POST",
        body: JSON.stringify({ operation: "card_pay", mint: t22Mint, createRecipientAta: true }),
      }),
    )
  ).json();
  assert.ok(BigInt(qCardAta.totalFeeAtomic) > 0n, "cost-recovery card_pay with createRecipientAta must quote >0 fee");

  // cost-recovery card_pay with createRecipientAta=true under live oracle (no static SOL_PRICE_USD) MUST fetch oracle price instead of returning 503
  let oracleLookupCount = 0;
  const oraclePolicy = new GatewayPolicyEngine({
    cluster: "mainnet-beta",
    programId: pid,
    epoch: 0,
    poolPda: op.publicKey,
    poolConfigPda: op.publicKey,
    feePayer: op.publicKey,
    feeOwner: op.publicKey,
    pricingMode: "cost-recovery",
    mintPolicy: "any",
    priceOracle: {
      async getUsdPrices(mints) {
        oracleLookupCount += 1;
        const out = {};
        for (const m of mints) out[m] = { priceUsd: m === WSOL_MINT ? 150 : 1, timestampMs: Date.now() };
        return out;
      },
    },
  });
  const qCardLiveOracle = await oraclePolicy.quoteAsync({
    operation: "card_pay",
    mint: USDC_MINT_MAINNET,
    createRecipientAta: true,
  });
  assert.equal(oracleLookupCount, 1, "card_pay with createRecipientAta=true must consult live oracle");
  assert.ok(BigInt(qCardLiveOracle.totalFeeAtomic) > 0n, "live-oracle card_pay with ATA creation must quote >0 USDC fee");
  assert.equal(qCardLiveOracle.pricingSource, "stablecoin");
});

test("Setup instructions are refused, an intermediate timeout cleans up and throws, native SOL and SPL WSOL fee destinations are told apart, a spent nullifier is 409 and a suite mismatch is refused", async () => {
  const pid = DEFAULT_PROGRAM_ID;
  const addrs = createGmaAddressDeriver(pid, { epoch: 0 });
  const op = parseOperatorSecretKey("44".repeat(32));
  const spentNf = new Uint8Array(32).fill(0xaa);
  const mock = buildMockEpochAccounts({ leafCount: 8, spentNfs: [spentNf] });
  const sync = new GmaSyncEngine(
    {
      async getMultipleAccounts(list) {
        return list.map((k) => {
          if (k === addrs.maspPoolPda) return mock.pool;
          if (k === addrs.poolConfigPda) return mock.cfg;
          if (k === addrs.checkpointRingPda) return mock.ckpt;
          if (k === addrs.leafPagePda(0).address) return mock.leafPage;
          if (k === addrs.nfPagePda(0).address) return mock.nfPage;
          if (k === addrs.memoPagePda(0).address) return mock.memo0;
          if (k === addrs.ctPagePda(0).address) return mock.ct0;
          for (const [s, d] of mock.shardAccounts) {
            if (k === addrs.imtShardPda(s).address) return d;
          }
          return null;
        });
      },
    },
    addrs,
  );
  await sync.sync();

  const inspector = {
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
    async accountExists() { return false; },
    async getMinimumBalanceForRentExemption(space) { return BigInt(space + 128) * 2575n; },
  };

  let execCalls = 0;
  const policy = new GatewayPolicyEngine({
    cluster: "mainnet-beta",
    programId: pid,
    poolPda: addrs.maspPoolPda,
    poolConfigPda: addrs.poolConfigPda,
    feePayer: op.publicKey,
    mintPolicy: "any",
    pricingMode: "cost-recovery",
    solPriceUsd: 150,
    inspector,
  });
  const pool = new ProofBufSlotAllocator({ programId: pid, feePayer: op.publicKey, maxConcurrent: 2 });
  const handler = createGatewayHandler({
    sync,
    pool,
    policy,
    // With a verifier wired the executor is reachable, so `execCalls === 0` below shows a refusal.
    verifyProof: () => true,
    executor: {
      isOperatorSigned: true,
      async getOperatorBalanceLamports() { return 500_000_000n; },
      async relayVault() { execCalls++; return { status: "confirmed", signatures: ["s1"], finalSignature: "s1", slot: 99 }; },
      async relayCard() { return { status: "confirmed", signatures: ["c1"], finalSignature: "c1", slot: 99 }; },
    },
  });

  // A-3: Native SOL (SYSTEM_PROGRAM_ID) returns feeOwner; SPL WSOL returns operator WSOL ATA!
  const qNative = await (await handler(new Request("https://gw.test/v1/quote", {
    method: "POST",
    body: JSON.stringify({ operation: "spend", mint: SYSTEM_PROGRAM_ID, suiteId: SUITE_1IN_UNION }),
  }))).json();
  const qWsol = await (await handler(new Request("https://gw.test/v1/quote", {
    method: "POST",
    body: JSON.stringify({ operation: "spend", mint: WSOL_MINT, suiteId: SUITE_1IN_UNION }),
  }))).json();
  const expectedWsolAta = deriveAssociatedTokenAddress(op.publicKey, WSOL_MINT, SPL_TOKEN_PROGRAM_ID);
  assert.equal(qNative.feeMint, SYSTEM_PROGRAM_ID);
  assert.equal(qNative.feeAta, op.publicKey, "Native SOL feeAta MUST be operator feeOwner");
  assert.equal(qNative.tokenProgram, SYSTEM_PROGRAM_ID);
  assert.equal(qWsol.feeMint, WSOL_MINT);
  assert.equal(qWsol.feeAta, expectedWsolAta, "SPL WSOL feeAta MUST be operator WSOL ATA, NOT raw feeOwner");
  assert.notEqual(qWsol.feeAta, op.publicKey);
  assert.equal(qWsol.tokenProgram, SPL_TOKEN_PROGRAM_ID);

  // G-1: Arbitrary SystemProgram::Transfer setupInstruction MUST be rejected 400 with 0 executor calls!
  const nfFresh = new Uint8Array(32).fill(0x55);
  const nfFresh2 = new Uint8Array(32).fill(0x66);
  const startGood = ixStartResumableSpend({
    programId: pid,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_2IN_UNION,
    pstateNonce: 1n,
    targetSeq: 8,
    nf1: nfFresh,
    nf2: nfFresh2,
    relayerFee: BigInt(qNative.totalFeeAtomic) * 2n,
    assetId: deriveNativeSolAssetId(),
    feeDest: op.publicKey,
    proofBuf: WSOL_MINT,
  });
  const finGood = ixFinishResumableSpend({
    programId: pid,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_2IN_UNION,
    proofState: startGood.proofStateAddress,
    proofBuf: WSOL_MINT,
    liveNextSeq: 8,
    liveNfCount: 1,
    nf1: nfFresh,
    imtWit1: new Uint8Array(72),
    nf2: { nf: nfFresh2, imtWit: new Uint8Array(72) },
    hasChg: false,
    hasBob: false,
    relayerFee: BigInt(qNative.totalFeeAtomic) * 2n,
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: deriveNativeSolAssetId(),
    feeDest: op.publicKey,
  });
  const maliciousTransfer = new Uint8Array(12);
  new DataView(maliciousTransfer.buffer).setUint32(0, 2, true);
  new DataView(maliciousTransfer.buffer).setBigUint64(4, 1_000_000_000n, true);
  const rEvil = await handler(new Request("https://gw.test/v1/relay/vault", {
    method: "POST",
    body: JSON.stringify({
      kind: "resumable_spend",
      suiteId: SUITE_2IN_UNION,
      proofBase64: Buffer.from(new Uint8Array(64)).toString("base64"),
      startIxBase64: Buffer.from(startGood.instruction.data).toString("base64"),
      startAccounts: startGood.instruction.keys,
      settlementIxBase64: Buffer.from(finGood.data).toString("base64"),
      settlementAccounts: finGood.keys,
      setupInstructions: [
        {
          programId: SYSTEM_PROGRAM_ID,
          keys: [
            { pubkey: op.publicKey, isSigner: true, isWritable: true },
            { pubkey: WSOL_MINT, isSigner: false, isWritable: true },
          ],
          dataBase64: Buffer.from(maliciousTransfer).toString("base64"),
        },
      ],
    }),
  }));
  assert.equal(rEvil.status, 400, "setupInstructions are rejected");
  assert.equal((await rEvil.json()).error, "SETUP_INSTRUCTIONS_NOT_ALLOWED");
  assert.equal(execCalls, 0, "and the executor is never invoked for them");

  // Suite-1 quote used on Suite-3 relay MUST be rejected 422!
  const rWrongSuite = await handler(new Request("https://gw.test/v1/relay/vault", {
    method: "POST",
    body: JSON.stringify({
      kind: "resumable_spend",
      suiteId: SUITE_2IN_UNION,
      quoteId: qNative.quoteId,
      proofBase64: Buffer.from(new Uint8Array(64)).toString("base64"),
      startIxBase64: Buffer.from(startGood.instruction.data).toString("base64"),
      startAccounts: startGood.instruction.keys,
      settlementIxBase64: Buffer.from(finGood.data).toString("base64"),
      settlementAccounts: finGood.keys,
    }),
  }));
  assert.equal(rWrongSuite.status, 422, "suiteId=1 quote MUST be rejected for suiteId=3 relay");
  assert.equal(execCalls, 0);

  // G-4: Already-spent nullifier MUST be rejected 409 BEFORE uploading chunk 0!
  const spentIx = ixSpendMasp({
    programId: pid,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    liveNextSeq: 8,
    liveNfCount: 1,
    nf1: spentNf,
    imtWit1: new Uint8Array(72),
    pubAmount: 500_000n,
    relayerFee: BigInt(qNative.totalFeeAtomic),
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: deriveNativeSolAssetId(),
    recipient: op.publicKey,
    feeDest: op.publicKey,
    proofInline: new Uint8Array(0),
  });
  const rSpent = await handler(new Request("https://gw.test/v1/relay/vault", {
    method: "POST",
    body: JSON.stringify({
      kind: "exit",
      suiteId: SUITE_1IN_UNION,
      quoteId: qNative.quoteId,
      proofBase64: Buffer.from(new Uint8Array(64)).toString("base64"),
      settlementIxBase64: Buffer.from(spentIx.data).toString("base64"),
      settlementAccounts: spentIx.keys,
    }),
  }));
  assert.equal(rSpent.status, 409, "an already-spent nullifier MUST fail closed with 409 before upload");
  assert.equal(execCalls, 0);

  // G-2: Intermediate TX A (0x13) confirmation timeout MUST run 0x15/0x0A cleanup and throw (NEVER return status="submitted")!
  let sendCount = 0;
  let txASignature = null;
  const cleanupOpcodes = [];
  const execTimeout = new SolanaRpcRelayExecutor({
    rpcUrl: "https://mock.local",
    programId: pid,
    operatorSigner: op,
    confirmTimeoutMs: 50,
    refreshWitness: async () => ({ wit1: new Uint8Array(72), wit2: new Uint8Array(72), nfCount: 1 }),
    async fetch(_u, init) {
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.method === "getLatestBlockhash") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { blockhash: WSOL_MINT } } }));
      if (body.method === "sendTransaction") {
        sendCount++;
        const raw = Uint8Array.from(atob(body.params[0]), (c) => c.charCodeAt(0));
        // Cleanup txs (0x15 CloseProofState / 0x0A CloseProofBuf) have 1-byte ix data right before the 64-byte Ed25519 sig
        if (sendCount > 6) cleanupOpcodes.push(raw[raw.length - 65]);
        // TX A is the 6th broadcast; the executor polls the signature it computed from these bytes.
        if (sendCount === 6) txASignature = base58Encode(raw.subarray(raw.length - 64));
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `sig_to_${sendCount}` }));
      }
      if (body.method === "getSignatureStatuses") {
        const sig = body.params[0][0];
        // Time out specifically on TX A; confirm chunks 1..5 and cleanup txs >6
        if (sig === txASignature) {
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [null] } }));
        }
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [{ slot: 800, err: null, confirmationStatus: "confirmed" }] } }));
      }
      throw new Error(`unexpected ${body.method}`);
    },
  });
  await assert.rejects(
    () =>
      execTimeout.relayVault({
        kind: "resumable_spend",
        suiteId: SUITE_2IN_UNION,
        bufNonce: 55n,
        bufferAddress: pid,
        bufferBump: 255,
        sessionId: 9,
        proofBytes: new Uint8Array(18_293),
        startIxBytes: startGood.instruction.data,
        startAccounts: startGood.instruction.keys,
        settlementIxBytes: finGood.data,
        settlementAccounts: finGood.keys,
      }),
    /confirmation timed out/i,
    "a TX A timeout MUST throw instead of returning fake submitted status",
  );
  assert.deepEqual(cleanupOpcodes, [0x15, 0x0a], "a TX A timeout MUST run BOTH 0x15 CloseProofState and 0x0A CloseProofBuf cleanup");
});

test("CardPay security & ATA accounting: native-vs-token spoof rejected, stateless cross-isolate CardPay succeeds, Vault non-fee ATA smuggling rejected, DeFi suite=3 rejected, Card respects baseTxFeeLamports", async () => {
  const { signer: op } = generateEd25519Signer();
  const { signer: merchant } = generateEd25519Signer();
  const { signer: attacker } = generateEd25519Signer();
  const { signer: splCardPda } = generateEd25519Signer();
  const { signer: solCardPda } = generateEd25519Signer();
  const { signer: cardAta } = generateEd25519Signer();
  const pid = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
  const usdcMint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const opFeeAta = deriveAssociatedTokenAddress(op.publicKey, usdcMint, SPL_TOKEN_PROGRAM_ID);
  const merchantAta = deriveAssociatedTokenAddress(merchant.publicKey, usdcMint, SPL_TOKEN_PROGRAM_ID);

  // On-chain CardAccount layout: asset_kind at 72, mint at 80..112, token program at 112..144, card_ata at 224..256.
  const mkCardAccount = (assetKind, mint = usdcMint) => cardAccountData({ assetKind, mint, cardAta: cardAta.publicKey });
  const cardAccounts = new Map([
    [splCardPda.publicKey, mkCardAccount(1)],
    [solCardPda.publicKey, mkCardAccount(0)],
  ]);

  const inspector = {
    async inspectMint(m) {
      return parseOnChainMintData(m, SPL_TOKEN_PROGRAM_ID, Object.assign(new Uint8Array(82), { 44: 6, 45: 1 }));
    },
    async accountExists() { return false; },
    async getMinimumBalanceForRentExemption(space) { return BigInt(space + 128) * 2575n; },
  };
  const policy = new GatewayPolicyEngine({
    programId: pid,
    cluster: "mainnet-beta",
    feePayer: op.publicKey,
    mintPolicy: "any",
    pricingMode: "cost-recovery",
    autoCreateAtas: true,
    solPriceUsd: 150,
    maxDailySponsoredLamports: 50_000_000n,
    inspector,
  });

  // Separate stateless policy instance (simulates a different Cloudflare Worker isolate with empty storedQuotes!)
  const statelessPolicy = new GatewayPolicyEngine({
    programId: pid,
    cluster: "mainnet-beta",
    feePayer: op.publicKey,
    mintPolicy: "any",
    pricingMode: "cost-recovery",
    autoCreateAtas: true,
    solPriceUsd: 150,
    maxDailySponsoredLamports: 50_000_000n,
    inspector,
  });

  let capturedEnsureAtas = null;
  const makeHandler = (pol) =>
    createGatewayHandler({
      sync: {
        snapshot: () => ({
          epoch: 0,
          nextSeq: 8,
          nfCount: 0,
          cmRootHex: "11".repeat(32),
          nfRootHex: "22".repeat(32),
          forestRootsHex: [],
          checkpointSeqs: [],
          pages: OPEN_PAGES,
        }),
        async syncWithTtl() { return this.snapshot(); },
        ledgerChanged() {},
        isNullifierSpent: () => false,
        getImt: () => new ImtClient(),
        ledgerAgeMs: () => 0,
      },
      policy: pol,
      pool: new ProofBufSlotAllocator({ programId: pid, feePayer: op.publicKey, maxConcurrent: 2 }),
      executor: {
        isOperatorSigned: true,
        relayMode: "operator-signed",
        async getSlot() { return 1_000n; },
        async getOperatorBalanceLamports() { return 500_000_000n; },
        async getAccountInfo(addr) { return cardAccounts.get(addr) ?? null; },
        async findMissingAccounts(addrs) { return addrs; },
        async relayCard(p) {
          capturedEnsureAtas = p.createAtas;
          return { status: "confirmed", signatures: ["sig_card_ok"], finalSignature: "sig_card_ok", slot: 900 };
        },
        async relayVault() { throw new Error("not used"); },
      },
    });
  const handler = makeHandler(policy);
  const statelessHandler = makeHandler(statelessPolicy);

  // swap & heavy_swap MUST reject SUITE_2IN_UNION (3) with 422
  const badSwapQ = await handler(new Request("https://gw.test/v1/quote", {
    method: "POST",
    body: JSON.stringify({ operation: "swap", mint: usdcMint, suiteId: SUITE_2IN_UNION }),
  }));
  assert.equal(badSwapQ.status, 400, "a swap quoted for suite 3 is a malformed request");

  // A card_pay quote uses the configured baseTxFeeLamports
  const highFeePol = new GatewayPolicyEngine({
    programId: pid, cluster: "mainnet-beta", feePayer: op.publicKey,
    mintPolicy: "any", pricingMode: "cost-recovery", solPriceUsd: 150,
    baseTxFeeLamports: 11_000n, inspector,
  });
  const qHigh = await highFeePol.quoteAsync({ operation: "card_pay", mint: usdcMint });
  assert.equal(qHigh.baseFeeLamports, "11000");

  // Vault quote without createRecipientAta MUST NOT allow smuggling a missing recipient ATA when fee_ata is missing!
  const qNoRecip = await policy.quoteAsync({ operation: "exit", mint: usdcMint, createRecipientAta: false });
  assert.equal(qNoRecip.feeAtaExists, false);
  await assert.rejects(
    () =>
      policy.checkRelay({
        operation: "exit",
        suiteId: SUITE_1IN_UNION,
        quoteId: qNoRecip.quoteId,
        feeMint: usdcMint,
        feeDest: opFeeAta,
        feeAmount: BigInt(qNoRecip.totalFeeAtomic),
        nOut: 0,
        kemCount: 0,
        missingAtaCount: 1, // Smuggled recipient ATA!
      }),
    /QUOTE_SCOPE_MISMATCH|does not cover/i,
  );

  const q = await (await handler(new Request("https://gw.test/v1/quote", {
    method: "POST",
    body: JSON.stringify({ operation: "card_pay", mint: usdcMint, createRecipientAta: true }),
  }))).json();
  assert.equal(q.feeAtaExists, false);
  const cardData = cardPayIx(BigInt(q.totalFeeAtomic)); // exact 0x0F CardPay length with valid amount & expirySlot

  // 1. Trailing dummy account attack: rejected 400
  const spoofAccounts = [
    { pubkey: op.publicKey, isSigner: true, isWritable: true },
    { pubkey: splCardPda.publicKey, isSigner: false, isWritable: true },
    { pubkey: cardAta.publicKey, isSigner: false, isWritable: true },
    { pubkey: usdcMint, isSigner: false, isWritable: false },
    { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: merchantAta, isSigner: false, isWritable: true },
    { pubkey: attacker.publicKey, isSigner: false, isWritable: true },
    { pubkey: opFeeAta, isSigner: false, isWritable: true },
  ];
  const rSpoof = await handler(new Request("https://gw.test/v1/relay/card", {
    method: "POST",
    body: JSON.stringify(signedCardBody({
      quoteId: q.quoteId,
      instructionBase64: Buffer.from(cardData).toString("base64"),
      accounts: spoofAccounts,
      ensureAtas: [{ owner: merchant.publicKey, mint: usdcMint, tokenProgram: SPL_TOKEN_PROGRAM_ID }],
    })),
  }));
  assert.equal(rSpoof.status, 400);
  assert.equal(capturedEnsureAtas, null);

  // 2. Native SOL card dressed in 7-account token layout (puts mint at [3] and opFeeAta at [6]) -> rejected 400!
  const nativeAsTokenAccounts = [
    { pubkey: op.publicKey, isSigner: true, isWritable: true },
    { pubkey: solCardPda.publicKey, isSigner: false, isWritable: true }, // Native SOL CardAccount (asset_kind=0)!
    { pubkey: cardAta.publicKey, isSigner: false, isWritable: true },
    { pubkey: usdcMint, isSigner: false, isWritable: false },
    { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: merchantAta, isSigner: false, isWritable: true },
    { pubkey: opFeeAta, isSigner: false, isWritable: true },
  ];
  const rNativeSpoof = await handler(new Request("https://gw.test/v1/relay/card", {
    method: "POST",
    body: JSON.stringify(signedCardBody({
      quoteId: q.quoteId,
      instructionBase64: Buffer.from(cardData).toString("base64"),
      accounts: nativeAsTokenAccounts,
      ensureAtas: [{ owner: merchant.publicKey, mint: usdcMint, tokenProgram: SPL_TOKEN_PROGRAM_ID }],
    })),
  }));
  assert.equal(rNativeSpoof.status, 400, "Native SOL CardPay using 7-account token layout MUST be rejected 400");

  // 3. Valid 7-account SPL CardPay on BOTH warm isolate AND stateless cross-isolate (empty storedQuotes, no quoteId match)!
  const validAccounts = [
    { pubkey: op.publicKey, isSigner: true, isWritable: true },
    { pubkey: splCardPda.publicKey, isSigner: false, isWritable: true },
    { pubkey: cardAta.publicKey, isSigner: false, isWritable: true },
    { pubkey: usdcMint, isSigner: false, isWritable: false },
    { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: merchantAta, isSigner: false, isWritable: true },
    { pubkey: opFeeAta, isSigner: false, isWritable: true },
  ];
  const rStateless = await statelessHandler(new Request("https://gw.test/v1/relay/card", {
    method: "POST",
    body: JSON.stringify(signedCardBody({
      instructionBase64: Buffer.from(cardData).toString("base64"),
      accounts: validAccounts,
      ensureAtas: [
        { owner: merchant.publicKey, mint: usdcMint, tokenProgram: SPL_TOKEN_PROGRAM_ID },
        { owner: attacker.publicKey, mint: usdcMint, tokenProgram: SPL_TOKEN_PROGRAM_ID }, // Unrelated ATA MUST be dropped!
      ],
    })),
  }));
  assert.equal(rStateless.status, 200, "a 7-account 0x0F CardPay whose fee pays for both missing token accounts relays on an instance that never issued the quote");
  assert.deepEqual(
    capturedEnsureAtas.map((s) => s.owner),
    [merchant.publicKey, op.publicKey],
    "a fee-paying tap creates the recipient's token account and the operator's missing fee token account for the card's mint, and nothing else",
  );

  // 4. Cost-recovery 0-ATA CardPay with fee=1 of unpriced mint MUST NOT create opFeeAta and MUST respect maxDailySponsoredLamports!
  const { signer: junkMint } = generateEd25519Signer();
  const junkOpFeeAta = deriveAssociatedTokenAddress(op.publicKey, junkMint.publicKey, SPL_TOKEN_PROGRAM_ID);
  const junkMerchantAta = deriveAssociatedTokenAddress(merchant.publicKey, junkMint.publicKey, SPL_TOKEN_PROGRAM_ID);
  const { signer: junkCardPda } = generateEd25519Signer();
  cardAccounts.set(junkCardPda.publicKey, mkCardAccount(1, junkMint.publicKey));
  const oneUnitCardData = cardPayIx(1n);
  capturedEnsureAtas = null;
  // On a gateway whose daily budget is zero, a tap that carries a fee but creates nothing is held like
  // any other transaction the operator fronts, and refused.
  const zeroBudgetHandler = makeHandler(new GatewayPolicyEngine({
    programId: pid, cluster: "mainnet-beta", feePayer: op.publicKey, mintPolicy: "any", pricingMode: "cost-recovery",
    autoCreateAtas: true, solPriceUsd: 150, maxDailySponsoredLamports: 0n, inspector,
  }));
  const rZeroAtaDrain = await zeroBudgetHandler(new Request("https://gw.test/v1/relay/card", {
    method: "POST",
    body: JSON.stringify(signedCardBody({
      instructionBase64: Buffer.from(oneUnitCardData).toString("base64"),
      accounts: [
        { pubkey: op.publicKey, isSigner: true, isWritable: true },
        { pubkey: junkCardPda.publicKey, isSigner: false, isWritable: true },
        { pubkey: cardAta.publicKey, isSigner: false, isWritable: true },
        { pubkey: junkMint.publicKey, isSigner: false, isWritable: false },
        { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: junkMerchantAta, isSigner: false, isWritable: true },
        { pubkey: junkOpFeeAta, isSigner: false, isWritable: true },
      ],
      ensureAtas: [],
    })),
  }));
  assert.equal(rZeroAtaDrain.status, 429, "a tap with a 1-unit fee and no account to create is not waved through as fee-paid");
  assert.equal((await rZeroAtaDrain.json()).error, "DAILY_BUDGET_REACHED");
  assert.equal(capturedEnsureAtas, null);

  // Even when daily sponsorship cap > 0, 0-ATA CardPay MUST NEVER create an unsolicited operator fee ATA for junkMint!
  const cappedPolicy = new GatewayPolicyEngine({
    programId: pid, cluster: "mainnet-beta", feePayer: op.publicKey,
    mintPolicy: "any", pricingMode: "cost-recovery", autoCreateAtas: true, solPriceUsd: 150,
    maxDailySponsoredLamports: 1_000_000n, inspector,
  });
  const cappedHandler = makeHandler(cappedPolicy);
  capturedEnsureAtas = null;
  const rZeroAtaCapped = await cappedHandler(new Request("https://gw.test/v1/relay/card", {
    method: "POST",
    body: JSON.stringify(signedCardBody({
      instructionBase64: Buffer.from(oneUnitCardData).toString("base64"),
      accounts: [
        { pubkey: op.publicKey, isSigner: true, isWritable: true },
        { pubkey: junkCardPda.publicKey, isSigner: false, isWritable: true },
        { pubkey: cardAta.publicKey, isSigner: false, isWritable: true },
        { pubkey: junkMint.publicKey, isSigner: false, isWritable: false },
        { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: junkMerchantAta, isSigner: false, isWritable: true },
        { pubkey: junkOpFeeAta, isSigner: false, isWritable: true },
      ],
      ensureAtas: [],
    })),
  }));
  assert.equal(rZeroAtaCapped.status, 200);
  assert.equal(capturedEnsureAtas?.length, 0, "0-ATA CardPay MUST NOT auto-create operator fee ATA");
  assert.equal(
    await cappedPolicy.getDailySponsoredLamports("card"),
    cappedPolicy.config.baseTxFeeLamports,
    "an unpaid tap's transaction fee is fronted and never reimbursed, so it stays in the daily budget",
  );

  // 5. CardAccount RPC failure returns 503 RPC_UNAVAILABLE (not 500)
  const rpcErrHandler = createGatewayHandler({
    sync: {
      snapshot: () => ({ epoch: 0, nextSeq: 8, nfCount: 0, cmRootHex: "11".repeat(32), nfRootHex: "22".repeat(32), forestRootsHex: [], checkpointSeqs: [] }),
      isNullifierSpent: () => false,
      getImt: () => new ImtClient(),
      ledgerAgeMs: () => 0,
    },
    policy: cappedPolicy,
    pool: new ProofBufSlotAllocator({ programId: pid, feePayer: op.publicKey, maxConcurrent: 2 }),
    executor: {
      isOperatorSigned: true,
      relayMode: "operator-signed",
      async getOperatorBalanceLamports() { return 500_000_000n; },
      async getAccountInfo() { throw new Error("upstream 504"); },
      async findMissingAccounts(addrs) { return addrs; },
      async relayCard() { throw new Error("should not reach relayCard"); },
      async relayVault() { throw new Error("not used"); },
    },
  });
  const rRpcErr = await rpcErrHandler(new Request("https://gw.test/v1/relay/card", {
    method: "POST",
    body: JSON.stringify(signedCardBody({ instructionBase64: Buffer.from(cardData).toString("base64"), accounts: validAccounts })),
  }));
  assert.equal(rRpcErr.status, 503, "RPC error fetching CardAccount MUST return 503 RPC_UNAVAILABLE");

  // 6. The executor keeps no memory of which token accounts exist: it creates exactly the ones it is given, every time
  let ataExists = false;
  let cardTxCount = 0;
  let lastCardTxIxLen = 0;
  const warmExec = new SolanaRpcRelayExecutor({
    rpcUrl: "https://mock.local",
    programId: pid,
    operatorSigner: op,
    autoCreateAtas: true,
    async fetch(_u, init) {
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.method === "getMultipleAccounts") {
        const addrs = body.params[0];
        return new Response(JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: { value: addrs.map(() => (ataExists ? { data: ["", "base64"], owner: SPL_TOKEN_PROGRAM_ID, lamports: 2_039_280 } : null)) },
        }));
      }
      if (body.method === "getLatestBlockhash") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { blockhash: WSOL_MINT } } }));
      if (body.method === "sendTransaction") {
        cardTxCount++;
        lastCardTxIxLen = Uint8Array.from(atob(body.params[0]), (c) => c.charCodeAt(0)).length;
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `sig_warm_${cardTxCount}` }));
      }
      if (body.method === "getSignatureStatuses") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [{ slot: 901, err: null, confirmationStatus: "confirmed" }] } }));
      }
      throw new Error(`unexpected ${body.method}`);
    },
  });
  // First relay creates merchantAta and caches it
  await warmExec.relayCard({
    serializedTxBytes: cardData,
    accounts: validAccounts,
    ensureAtas: [{ owner: merchant.publicKey, mint: usdcMint, tokenProgram: SPL_TOKEN_PROGRAM_ID }],
  });
  const lenWithCreate = lastCardTxIxLen;
  // Simulate merchantAta closed on-chain -> router calls findMissingAccounts -> MUST evict cache so 2nd relay recreates it!
  ataExists = false;
  const missingAfterClose = await warmExec.findMissingAccounts([merchantAta]);
  assert.deepEqual(missingAfterClose, [merchantAta]);
  await warmExec.relayCard({
    serializedTxBytes: cardData,
    accounts: validAccounts,
    ensureAtas: [{ owner: merchant.publicKey, mint: usdcMint, tokenProgram: SPL_TOKEN_PROGRAM_ID }],
  });
  assert.equal(lastCardTxIxLen, lenWithCreate, "an account that was closed since the last relay is created again when the router prices it");
});

test("parseSettlementPlan validUntilSlot (0x04/0x05/0x13), strict wire guards, fail-fast 422 PROOF_EXPIRED, and Token-2022 Group extensions (20..23)", async () => {
  const {
    ASSET_KIND,
    SUITE_1IN_UNION,
    SUITE_2IN_UNION,
    deriveAssetId,
    ixSpendMasp,
    ixExecViaEscrowMasp,
    ixStartResumableSpend,
    ixFinishResumableSpend,
    SYSTEM_PROGRAM_ID,
  } = await import("@audren-xyz/sdk");
  const { signer: op } = generateEd25519Signer();
  const pid = "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt";
  const usdcMint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const solAsset = deriveAssetId(SYSTEM_PROGRAM_ID);
  const nf1 = new Uint8Array(32).fill(0x31);
  const nf2 = new Uint8Array(32).fill(0x32);

  // 1. 0x04 SpendMasp with validUntilSlot + relayerFee parses exact offsets & validUntilSlot!
  const ix04 = ixSpendMasp({
    programId: pid, payer: op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION,
    targetSeq: 7, liveNextSeq: 7, liveNfCount: 0, nf1, imtWit1: new Uint8Array(72),
    pubAmount: 500_000n, relayerFee: 10_000n, assetKind: ASSET_KIND.NATIVE_SOL, assetId: solAsset,
    recipient: op.publicKey, feeDest: op.publicKey, proofInline: new Uint8Array(32),
    validUntilSlot: 482_500n,
  });
  const p04 = parseSettlementPlan({
    kind: "spend", settlementIxBytes: ix04.data, settlementAccounts: ix04.keys, feeOwner: op.publicKey,
  });
  assert.equal(p04.validUntilSlot, 482_500n);
  assert.equal(p04.feeAmount, 10_000n);
  assert.equal(p04.offsets.imtWit1Start, 40 + 4 + 8 + 8 + 8); // hdr(40) + targetSeq(4) + vus(8) + pub(8) + fee(8)

  // 2. 0x13/0x14 ResumableSpend with validUntilSlot parses exact nf2, feeAmount & validUntilSlot!
  const { instruction: ix13, proofStateAddress } = ixStartResumableSpend({
    programId: pid, payer: op.publicKey, epoch: 0, suiteId: SUITE_2IN_UNION,
    pstateNonce: 9n, ttlSlots: 600n, targetSeq: 7, nf1, nf2,
    pubAmount: 500_000n, relayerFee: 12_000n, assetId: solAsset,
    recipient: op.publicKey, feeDest: op.publicKey, proofBuf: op.publicKey,
    validUntilSlot: 482_600n,
  });
  const ix14 = ixFinishResumableSpend({
    programId: pid, payer: op.publicKey, epoch: 0, suiteId: SUITE_2IN_UNION,
    proofState: proofStateAddress, proofBuf: op.publicKey, autoCloseProof: true,
    liveNextSeq: 7, liveNfCount: 0, nf1, imtWit1: new Uint8Array(72),
    nf2: { nf: nf2, imtWit: new Uint8Array(72) }, hasChg: false, hasBob: false,
    pubAmount: 500_000n, relayerFee: 12_000n, assetKind: ASSET_KIND.NATIVE_SOL, assetId: solAsset,
    recipient: op.publicKey, feeDest: op.publicKey,
  });
  const p13 = parseSettlementPlan({
    kind: "resumable_spend",
    startIxBytes: ix13.data, startAccounts: ix13.keys,
    settlementIxBytes: ix14.data, settlementAccounts: ix14.keys,
    feeOwner: op.publicKey,
  });
  assert.equal(p13.validUntilSlot, 482_600n);
  assert.equal(p13.feeAmount, 12_000n);
  assert.equal(p13.nf2?.[0], 0x32);

  // 3. 0x05 ExecViaEscrowMasp with validUntilSlot parses trailing validUntilSlot!
  const ix05 = ixExecViaEscrowMasp({
    programId: pid, payer: op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: 7, liveNextSeq: 7, liveNfCount: 0,
    nf1, imtWit1: new Uint8Array(72), swapInAmount: 100n, relayerFee: 5n, minOut: 50n, refundLeftover: true,
    srcAssetId: solAsset, srcMint: usdcMint, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: op.publicKey, escrowDstAta: WSOL_MINT, dstAssetId: solAsset,
    dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: op.publicKey,
    routerAccs: [{ pubkey: WSOL_MINT, isSigner: false, isWritable: false }], routerIxData: new Uint8Array([1, 2]), recBundle: new Uint8Array(146), memoPage1: 0,
    proofInline: new Uint8Array(16), validUntilSlot: 482_700n,
  });
  const p05 = parseSettlementPlan({
    kind: "escrow", settlementIxBytes: ix05.data, settlementAccounts: ix05.keys, feeOwner: op.publicKey,
  });
  assert.equal(p05.validUntilSlot, 482_700n);
  assert.equal(p05.feeAmount, 5n);

  // 3b. Strict wire guards: unknown extFlags, trailing-byte spoofing on 0x05, and truncated validUntilSlot -> 400 INVALID_SETTLEMENT_IX
  const badExt04 = ix04.data.slice();
  badExt04[3] |= 0x40;
  assert.throws(
    () => parseSettlementPlan({ kind: "spend", settlementIxBytes: badExt04, settlementAccounts: ix04.keys, feeOwner: op.publicKey }),
    (err) => err?.status === 400 && err?.code === "INVALID_SETTLEMENT_IX",
  );
  const badExt13 = ix13.data.slice();
  badExt13[3] |= 0x80;
  assert.throws(
    () => parseSettlementPlan({ kind: "resumable_spend", startIxBytes: badExt13, startAccounts: ix13.keys, settlementIxBytes: ix14.data, settlementAccounts: ix14.keys, feeOwner: op.publicKey }),
    (err) => err?.status === 400 && err?.code === "INVALID_SETTLEMENT_IX",
  );
  const spoof05 = new Uint8Array(ix05.data.length + 8);
  spoof05.set(ix05.data, 0);
  spoof05.fill(0xff, ix05.data.length);
  assert.throws(
    () => parseSettlementPlan({ kind: "escrow", settlementIxBytes: spoof05, settlementAccounts: ix05.keys, feeOwner: op.publicKey }),
    (err) => err?.status === 400 && err?.code === "INVALID_SETTLEMENT_IX",
  );
  const trunc04 = ix04.data.slice(0, 46);
  assert.throws(
    () => parseSettlementPlan({ kind: "spend", settlementIxBytes: trunc04, settlementAccounts: ix04.keys, feeOwner: op.publicKey }),
    (err) => err?.status === 400 && err?.code === "INVALID_SETTLEMENT_IX",
  );

  // 4. Router rejects already-expired validUntilSlot with 422 PROOF_EXPIRED BEFORE uploading chunks!
  const pol = new GatewayPolicyEngine({
    programId: pid, cluster: "mainnet-beta", feePayer: op.publicKey,
    mintPolicy: "any", pricingMode: "subsidized", solPriceUsd: 150,
  });
  let uploaded = false;
  let currentSlot = 482_501n;
  // The relayed instruction carries no inline proof bytes: the whole proof travels in proofBase64.
  const ix04Relay = ixSpendMasp({
    programId: pid, payer: op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION,
    targetSeq: 7, liveNextSeq: 7, liveNfCount: 0, nf1, imtWit1: new Uint8Array(72),
    pubAmount: 500_000n, relayerFee: 10_000n, assetKind: ASSET_KIND.NATIVE_SOL, assetId: solAsset,
    recipient: op.publicKey, feeDest: op.publicKey, proofInline: new Uint8Array(0),
    validUntilSlot: 482_500n,
  });
  const ledgerSnap = { epoch: 0, nextSeq: 7, nfCount: 0, memoPageSeq: 0, ctPageSeq: 0, checkpointSeqs: [], pages: OPEN_PAGES };
  const gwHandler = createGatewayHandler({
    sync: {
      getLedger: () => ({}),
      snapshot: () => ledgerSnap,
      async syncWithTtl() { return ledgerSnap; },
      ledgerChanged() {},
      getForestSnapshotAt: () => {
        const f = new RedundantForestClient();
        return { forestRoots: f.forestRoots(), forestBasePos: f.forestBasePos() };
      },
      isNullifierSpent: () => false,
      getImt: () => new ImtClient(),
      ledgerAgeMs: () => 0,
    },
    policy: pol,
    verifyProof: () => true,
    pool: new ProofBufSlotAllocator({ programId: pid, feePayer: op.publicKey, maxConcurrent: 2 }),
    executor: {
      isOperatorSigned: true,
      async getSlot() { return currentSlot; },
      async relayVault() { uploaded = true; return { status: "confirmed", signatures: ["s"], finalSignature: "s" }; },
      async relayCard() { throw new Error("unused"); },
    },
  });
  const expResp = await gwHandler(new Request("https://gw.test/v1/relay/vault", {
    method: "POST",
    body: JSON.stringify({
      kind: "spend",
      suiteId: SUITE_1IN_UNION,
      proofBase64: Buffer.from(new Uint8Array(64)).toString("base64"),
      settlementIxBase64: Buffer.from(ix04Relay.data).toString("base64"),
      settlementAccounts: ix04Relay.keys,
    }),
  }));
  assert.equal(expResp.status, 422);
  const expJson = await expResp.json();
  assert.equal(expJson.error, "PROOF_EXPIRED");
  assert.equal(uploaded, false, "Expired proof MUST be rejected before chunk upload");

  // 4b. A deadline that is still ahead, but by less than the relay safety margin, is refused before any upload:
  // the settlement would land after the chunk uploads, past the deadline, with the operator's fees already spent.
  currentSlot = 482_400n;
  const soonResp = await gwHandler(new Request("https://gw.test/v1/relay/vault", {
    method: "POST",
    body: JSON.stringify({
      kind: "spend",
      suiteId: SUITE_1IN_UNION,
      proofBase64: Buffer.from(new Uint8Array(64)).toString("base64"),
      settlementIxBase64: Buffer.from(ix04Relay.data).toString("base64"),
      settlementAccounts: ix04Relay.keys,
    }),
  }));
  assert.equal(soonResp.status, 422);
  assert.equal((await soonResp.json()).error, "PROOF_EXPIRES_TOO_SOON");
  assert.equal(uploaded, false);
  currentSlot = 482_000n;
  const okResp = await gwHandler(new Request("https://gw.test/v1/relay/vault", {
    method: "POST",
    body: JSON.stringify({
      kind: "spend",
      suiteId: SUITE_1IN_UNION,
      proofBase64: Buffer.from(new Uint8Array(64)).toString("base64"),
      settlementIxBase64: Buffer.from(ix04Relay.data).toString("base64"),
      settlementAccounts: ix04Relay.keys,
    }),
  }));
  assert.equal(okResp.status, 200, "A deadline comfortably ahead of the current slot relays");
  assert.equal(uploaded, true);

  // 5. Mint inspector allows Token-2022 Group/Member extensions (20..23) and blocks Pausable (26)!
  const mkT22 = (exts) => {
    const extLen = exts.reduce((s, [, len]) => s + 4 + len, 0);
    const buf = new Uint8Array(166 + extLen);
    buf[44] = 6; buf[45] = 1; buf[165] = 1;
    const dv = new DataView(buf.buffer);
    let off = 166;
    for (const [t, l] of exts) { dv.setUint16(off, t, true); dv.setUint16(off + 2, l, true); off += 4 + l; }
    return buf;
  };
  assert.equal(parseOnChainMintData("Grp1111111111111111111111111111111111111111", TOKEN_2022_PROGRAM_ID, mkT22([[20, 64], [21, 80], [22, 64], [23, 72]])).unsupportedReason, undefined);
  assert.match(parseOnChainMintData("Pau1111111111111111111111111111111111111111", TOKEN_2022_PROGRAM_ID, mkT22([[26, 33]])).unsupportedReason ?? "", /26/);
});

test("GET /v1/ledger/pages serves paginated public raw pages verified locally with zero user keys", async () => {
  const pid = DEFAULT_PROGRAM_ID;
  const op = parseOperatorSecretKey(JSON.stringify(Array.from(new Uint8Array(32).fill(0x7c))));
  const poolRaw = new Uint8Array(MASP_POOL_SIZE);
  poolRaw.set(new TextEncoder().encode(MAGIC.POOL), 0);
  const cfgRaw = new Uint8Array(POOL_CONFIG_SIZE);
  cfgRaw.set(new TextEncoder().encode(MAGIC.CFG), 0);
  const leaf0 = new Uint8Array(LEAF_PAGE_SIZE);
  leaf0.set(new TextEncoder().encode(MAGIC.LEAF), 0);
  const leaf1 = new Uint8Array(LEAF_PAGE_SIZE);
  leaf1.set(new TextEncoder().encode(MAGIC.LEAF), 0);
  const memo0 = new Uint8Array(COMPACT_MEMO_PAGE_SIZE);
  memo0.set(new TextEncoder().encode(MAGIC.CMP), 0);
  const ct0 = new Uint8Array(CT_PAGE_SIZE);
  ct0.set(new TextEncoder().encode(MAGIC.CTP), 0);

  const rawPages = {
    epoch: 0,
    poolData: poolRaw,
    cfgData: cfgRaw,
    ckptData: null,
    leafPages: [leaf0, leaf1],
    nfPages: [],
    memoPages: [memo0],
    ctPages: [ct0],
  };

  let ttlSyncCalls = 0;
  let fullSyncCalls = 0;
  const handler = createGatewayHandler({
    sync: {
      async sync() {
        fullSyncCalls += 1;
        return { epoch: 0, nextSeq: 7, nfCount: 0, checkpointSeqs: [] };
      },
      ledgerChanged() {},
      async syncWithTtl() {
        ttlSyncCalls += 1;
        return { epoch: 0, nextSeq: 7, nfCount: 0, checkpointSeqs: [] };
      },
      getRawPages: () => rawPages,
      getLedger: () => ({}),
      snapshot: () => ({ epoch: 0, nextSeq: 7, nfCount: 0, checkpointSeqs: [] }),
      isNullifierSpent: () => false,
      getImt: () => new ImtClient(),
      ledgerAgeMs: () => 0,
    },
    policy: new GatewayPolicyEngine({
      programId: pid,
      cluster: "mainnet-beta",
      feePayer: op.publicKey,
      mintPolicy: "any",
      pricingMode: "subsidized",
      solPriceUsd: 150,
    }),
    pool: new ProofBufSlotAllocator({ programId: pid, feePayer: op.publicKey, maxConcurrent: 2 }),
    executor: {
      isOperatorSigned: true,
      async relayVault() { throw new Error("unused"); },
      async relayCard() { throw new Error("unused"); },
    },
  });

  // Page 1 (limit=1) -> returns snapshotNextSeq=7, leaf0, memo0, ct0 and hasMore=true because leaf1 remains!
  const r1 = await handler(new Request("https://gw.test/v1/ledger/pages?limit=1"));
  assert.equal(r1.status, 200);
  assert.match(r1.headers.get("cache-control") ?? "", /public/i);
  const j1 = await r1.json();
  assert.equal(j1.protocol, "audren-gateway/v1");
  assert.equal(j1.snapshotNextSeq, 7);
  assert.equal(j1.nextSeq, 7);
  assert.equal(j1.leafPageCount, 2);
  assert.equal(j1.leafPages.length, 1);
  assert.equal(j1.leafPages[0].pageId, 0);
  assert.equal(j1.hasMore, true);
  assert.deepEqual(j1.nextCursor, { fromLeafPage: 1, fromNfPage: 0, fromMemoPage: 1, fromCtPage: 1 });
  assert.equal(ttlSyncCalls, 1);
  assert.equal(fullSyncCalls, 0);

  // Page 2 using nextCursor + matching snapshotNextSeq -> returns leaf1 and hasMore=false!
  const r2 = await handler(
    new Request(
      `https://gw.test/v1/ledger/pages?fromLeafPage=${j1.nextCursor.fromLeafPage}&fromNfPage=${j1.nextCursor.fromNfPage}&fromMemoPage=${j1.nextCursor.fromMemoPage}&fromCtPage=${j1.nextCursor.fromCtPage}&snapshotNextSeq=${j1.snapshotNextSeq}&limit=1`,
    ),
  );
  assert.equal(r2.status, 200);
  const j2 = await r2.json();
  assert.equal(j2.snapshotNextSeq, 7);
  assert.equal(j2.leafPages.length, 1);
  assert.equal(j2.leafPages[0].pageId, 1);
  assert.equal(j2.memoPages.length, 0);
  assert.equal(j2.hasMore, false);

  // Mismatched snapshotNextSeq MUST return 409 SNAPSHOT_CHANGED!
  const rConflict = await handler(new Request("https://gw.test/v1/ledger/pages?snapshotNextSeq=6&limit=1"));
  assert.equal(rConflict.status, 409);
  const jConflict = await rConflict.json();
  assert.equal(jConflict.error, "SNAPSHOT_CHANGED");
  assert.equal(jConflict.details.snapshotNextSeq, 7);

  // Invalid limit=0 and limit=101 MUST BOTH be rejected strictly with 400!
  assert.equal((await handler(new Request("https://gw.test/v1/ledger/pages?limit=0"))).status, 400);
  assert.equal((await handler(new Request("https://gw.test/v1/ledger/pages?limit=101"))).status, 400);

  // Real GmaSyncEngine.syncWithTtl(2_000) MUST reuse cached raw pages without re-calling RPC!
  let rpcBatchCalls = 0;
  const addrs = createGmaAddressDeriver(pid, 0);
  const emptyForest = new RedundantForestClient();
  const emptyPool = new Uint8Array(MASP_POOL_SIZE);
  emptyPool.set(new TextEncoder().encode(MAGIC.POOL), 0);
  const epdv = new DataView(emptyPool.buffer);
  emptyPool[14] = emptyForest.sealedCount;
  epdv.setUint32(16, emptyForest.nextSeq, true);
  emptyPool.set(emptyForest.digits, 20);
  for (let i = 0; i < emptyForest.activeBasePos.length; i++) epdv.setUint32(MASP_ACT_BP_OFF + i * 4, emptyForest.activeBasePos[i], true);
  for (let i = 0; i < emptyForest.roots.length; i++) emptyPool.set(digestToBytes(emptyForest.roots[i]), MASP_ROOTS_OFF + i * 32);
  const emptyCfg = new Uint8Array(POOL_CONFIG_SIZE);
  emptyCfg.set(new TextEncoder().encode(MAGIC.CFG), 0);
  const ttlEngine = new GmaSyncEngine(
    {
      async getMultipleAccounts(keys) {
        rpcBatchCalls += 1;
        return keys.map((k) =>
          k === addrs.maspPoolPda ? emptyPool : k === addrs.poolConfigPda ? emptyCfg : null,
        );
      },
    },
    addrs,
  );
  await ttlEngine.syncWithTtl(2_000);
  const callsAfterFirst = rpcBatchCalls;
  assert.ok(callsAfterFirst >= 1);
  await ttlEngine.syncWithTtl(2_000);
  assert.equal(rpcBatchCalls, callsAfterFirst, "syncWithTtl within 2s MUST serve cached raw pages without extra RPC calls");
  // A transaction of this gateway makes the cached read too old at any age, and nobody joins a read
  // that was already under way when it landed.
  ttlEngine.ledgerChanged();
  await new Promise((resolve) => setTimeout(resolve, 2));
  const underWay = ttlEngine.syncWithTtl(30_000);
  ttlEngine.ledgerChanged();
  await new Promise((resolve) => setTimeout(resolve, 2));
  await ttlEngine.syncWithTtl(30_000);
  await underWay;
  assert.equal(rpcBatchCalls, 3 * callsAfterFirst, "the read that was under way, and one that began after the change");
  await ttlEngine.syncWithTtl(30_000);
  assert.equal(rpcBatchCalls, 3 * callsAfterFirst, "after which the cache serves again");
});

test("A proof is verified before any upload, a card relay that never broadcast returns its hold, heavy_settle accepts only 0x0E, and a 12 KiB chunk 0 stays within 10,192 B", async () => {
  const { readFileSync } = await import("node:fs");
  const { createRequire } = await import("node:module");
  const { AudrenWasmProver } = await import("@audren-xyz/sdk/prover");
  const {
    ASSET_KIND,
    AudrenWallet,
    computeSpendCtx,
    deriveAssetId,
    ixSpendMasp,
    ixStartResumableSpend,
    ixFinishResumableSpend,
    sealSelfBackupRandom,
    SPEND_FLAGS,
    SYSTEM_PROGRAM_ID,
  } = await import("@audren-xyz/sdk");

  const req = createRequire(import.meta.url);
  const prover = await AudrenWasmProver.fromBytes(
    new Uint8Array(readFileSync(req.resolve("@audren-xyz/sdk/wasm/audren_prover.wasm"))),
    true,
  );
  const pid = DEFAULT_PROGRAM_ID;
  const op = parseOperatorSecretKey(JSON.stringify(Array.from(new Uint8Array(32).fill(0x88))));
  const alice = AudrenWallet.fromSeed(new Uint8Array(32).fill(0x33));
  const solAsset = deriveAssetId(SYSTEM_PROGRAM_ID);
  const dep = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 1_000_000_000n, solAsset);
  const forest = new RedundantForestClient();
  const pos = forest.append(dep.cm);
  const chg = sealSelfBackupRandom(alice.selfBackupKey, alice.ownerPk, 400_000_000n, solAsset);

  const assetVaultAddr = (await import("@audren-xyz/sdk")).assetVaultPda(pid, 0, solAsset).address;
  const spendFlags = SPEND_FLAGS.PROOF_IN_ACC | SPEND_FLAGS.AUTO_CLOSE_PROOF | SPEND_FLAGS.HAS_CHG | SPEND_FLAGS.HAS_SB55;
  const domainCtx = computeSpendCtx({
    programId: pid,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    flags: spendFlags,
    targetSeq: 1,
    pubAmount: 600_000_000n,
    relayerFee: 0n,
    recipient: op.publicKey,
    assetVault: assetVaultAddr,
    sb55: { viewTag: chg.viewTag, backup55: chg.backup55 },
  });
  const proved = prover.proveSpend({
    suiteId: SUITE_1IN_UNION,
    forestRoots: forest.forestRoots(),
    forestBasePos: forest.forestBasePos(),
    domainCtx,
    in1: forest.witnessFor(alice.spendSk, alice.nk, dep.rho, 1_000_000_000n, solAsset, pos),
    chgOwnerPk: alice.ownerPk,
    chgRho: chg.rho,
    chgAmount: 400_000_000n,
    hasChg: true,
    pubTotal: 600_000_000n,
    pubAsset: solAsset,
  });

  const validIx = ixSpendMasp({
    programId: pid,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    targetSeq: 1,
    liveNextSeq: 1,
    liveNfCount: 0,
    nf1: proved.nf1,
    imtWit1: new Uint8Array(72),
    cmChg: chg.cm,
    pubAmount: 600_000_000n,
    relayerFee: 0n,
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: solAsset,
    recipient: op.publicKey,
    sb55: { viewTag: chg.viewTag, backup55: chg.backup55 },
    memoPage1: 0,
    proofBuf: { address: op.publicKey, autoClose: true },
    proofInline: new Uint8Array(0),
  });

  const policy = new GatewayPolicyEngine({
    programId: pid,
    cluster: "mainnet-beta",
    feePayer: op.publicKey,
    mintPolicy: "any",
    pricingMode: "subsidized",
    solPriceUsd: 150,
    maxDailySponsoredLamports: 100_000_000n,
  });

  let relayVaultCalls = 0;
  let cardFail = true;
  const nativeCard = generateEd25519Signer().signer.publicKey;
  const mockSync = {
    addrs: createGmaAddressDeriver(pid, 0),
    getLedger: () => ({ leaves: [dep.cm], spentNullifiers: [] }),
    getForestSnapshotAt: (targetSeq) =>
      targetSeq === 1 || targetSeq === 0xffffffff
        ? { forestRoots: forest.forestRoots(), forestBasePos: forest.forestBasePos() }
        : null,
    isNullifierSpent: () => false,
    getImt: () => new ImtClient(),
    ledgerAgeMs: () => 0,
    snapshot: () => ({ epoch: 0, nextSeq: 1, nfCount: 0, memoPageSeq: 0, ctPageSeq: 0, checkpointSeqs: [], pages: OPEN_PAGES }),
    async sync() {
      return this.snapshot();
    },
    ledgerChanged() {},
    async syncWithTtl() {
      return this.snapshot();
    },
  };
  const handler = createGatewayHandler({
    sync: mockSync,
    pool: new ProofBufSlotAllocator({ programId: pid, feePayer: op.publicKey, maxConcurrent: 2 }),
    policy,
    verifyProof: (vreq) => prover.verifySpend(vreq),
    executor: {
      isOperatorSigned: true,
      async getSlot() { return 1_000n; },
      async getAccountInfo(addr) {
        return addr === nativeCard ? cardAccountData({ assetKind: 0 }) : null;
      },
      async relayVault() {
        relayVaultCalls += 1;
        return { status: "confirmed", signatures: ["okSig"], finalSignature: "okSig" };
      },
      async relayCard() {
        if (cardFail) throw new Error("Simulated pre-broadcast card failure");
        return { status: "confirmed", signatures: ["cardSig"], finalSignature: "cardSig" };
      },
    },
  });

  // 1. Junk 15 KB proof MUST fail locally with 422 INVALID_PROOF and 0 relayVault calls (0 SOL spent)!
  const junkProof = new Uint8Array(15_100).fill(0xab);
  const badRes = await handler(
    new Request("https://gw.test/v1/relay/vault", {
      method: "POST",
      body: JSON.stringify({
        kind: "spend",
        suiteId: SUITE_1IN_UNION,
        proofBase64: Buffer.from(junkProof).toString("base64"),
        settlementIxBase64: Buffer.from(validIx.data).toString("base64"),
        settlementAccounts: validIx.keys,
      }),
    }),
  );
  assert.equal(badRes.status, 422);
  assert.equal((await badRes.json()).error, "INVALID_PROOF");
  assert.equal(relayVaultCalls, 0, "Junk proof MUST NEVER reach relayVault / upload chunks!");

  // 2. An oversized 17 KB proof for SUITE_1IN_UNION is rejected with 400 FIELD_TOO_LARGE before the verifier runs.
  const tooBigRes = await handler(
    new Request("https://gw.test/v1/relay/vault", {
      method: "POST",
      body: JSON.stringify({
        kind: "spend",
        suiteId: SUITE_1IN_UNION,
        proofBase64: Buffer.from(new Uint8Array(17_000)).toString("base64"),
        settlementIxBase64: Buffer.from(validIx.data).toString("base64"),
        settlementAccounts: validIx.keys,
      }),
    }),
  );
  assert.equal(tooBigRes.status, 400);
  assert.equal((await tooBigRes.json()).error, "FIELD_TOO_LARGE");

  // 3. Valid SmallWood+GKR proof PASSES local verification and relays cleanly!
  const goodRes = await handler(
    new Request("https://gw.test/v1/relay/vault", {
      method: "POST",
      body: JSON.stringify({
        kind: "spend",
        suiteId: SUITE_1IN_UNION,
        proofBase64: Buffer.from(proved.proofBytes).toString("base64"),
        settlementIxBase64: Buffer.from(validIx.data).toString("base64"),
        settlementAccounts: validIx.keys,
      }),
    }),
  );
  assert.equal(goodRes.status, 200);
  assert.equal(relayVaultCalls, 1);

  // 4. Failed CardPay relay MUST refund daily sponsorship reservation so repeated failures cannot drain budget!
  const dummyCardIx = cardPayIx();
  const beforeSpent = await policy.getDailySponsoredLamports();
  const failCardRes = await handler(
    new Request("https://gw.test/v1/relay/card", {
      method: "POST",
      body: JSON.stringify(signedCardBody({
        instructionBase64: Buffer.from(dummyCardIx).toString("base64"),
        accounts: [
          { pubkey: op.publicKey, isSigner: true, isWritable: true },
          { pubkey: nativeCard, isSigner: false, isWritable: true },
          { pubkey: op.publicKey, isSigner: false, isWritable: true },
        ],
      })),
    }),
  );
  assert.equal(failCardRes.status, 500);
  assert.equal(
    await policy.getDailySponsoredLamports(),
    beforeSpent,
    "Failed pre-broadcast CardPay MUST refund daily sponsorship budget",
  );

  // 5. heavy_settle accepts only a 0x0E instruction: any other opcode over a full account list is refused by the opcode check.
  const eighteenAccounts = Array.from({ length: 18 }, (_, i) => ({ pubkey: i === 0 ? op.publicKey : generateEd25519Signer().signer.publicKey, isSigner: i === 0, isWritable: true }));
  const badHeavy = await handler(
    new Request("https://gw.test/v1/relay/vault", {
      method: "POST",
      body: JSON.stringify({
        kind: "heavy_settle",
        settlementIxBase64: Buffer.from(new Uint8Array([0x04, 0x01])).toString("base64"),
        settlementAccounts: eighteenAccounts,
      }),
    }),
  );
  assert.equal(badHeavy.status, 400);
  assert.equal((await badHeavy.json()).error, "INVALID_SETTLEMENT_IX");

  // 6. 12 KiB (MAX_TX_SIZE = 12_288) chunking caps every 0x09 WriteProofChunk payload at <= 10,192 B!
  const sentChunkLens = [];
  const exec12k = new SolanaRpcRelayExecutor({
    rpcUrl: "https://mock-12k.rpc",
    programId: pid,
    epoch: 0,
    operatorSigner: op,
    maxTxSize: 12_288,
    txVersion: 1,
    fetch: async (_url, init) => {
      const rpcReq = JSON.parse(String(init.body));
      if (rpcReq.method === "getLatestBlockhash") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { blockhash: "11111111111111111111111111111111" } } }),
          { status: 200 },
        );
      }
      if (rpcReq.method === "sendTransaction") {
        const wire = Buffer.from(rpcReq.params[0], "base64");
        // Find 0x09 WriteProofChunk instruction payload length in wire (or inspect wire size <= 10,500 B for upload chunks)
        sentChunkLens.push(wire.length);
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: "5".repeat(88) }),
          { status: 200 },
        );
      }
      if (rpcReq.method === "getSignatureStatuses") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [{ slot: 10, confirmationStatus: "confirmed", err: null }] } }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: null } }), { status: 200 });
    },
  });
  const start2 = ixStartResumableSpend({
    programId: pid,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_2IN_UNION,
    pstateNonce: 1n,
    nf1: proved.nf1,
    nf2: new Uint8Array(32).fill(0x44),
    assetId: solAsset,
    proofBuf: op.publicKey,
  });
  const fin2 = ixFinishResumableSpend({
    programId: pid,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_2IN_UNION,
    proofState: start2.proofStateAddress,
    proofBuf: op.publicKey,
    liveNextSeq: 1,
    liveNfCount: 0,
    nf1: proved.nf1,
    imtWit1: new Uint8Array(72),
    nf2: { nf: new Uint8Array(32).fill(0x44), imtWit: new Uint8Array(72) },
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: solAsset,
  });
  await exec12k.relayVault({
    kind: "resumable_spend",
    suiteId: SUITE_2IN_UNION,
    bufNonce: 1n,
    bufferAddress: op.publicKey,
    bufferBump: 255,
    sessionId: 1,
    proofBytes: new Uint8Array(18_293).fill(0x55),
    startIxBytes: start2.instruction.data,
    startAccounts: start2.instruction.keys,
    settlementIxBytes: fin2.data,
    settlementAccounts: fin2.keys,
  });
  // First 2 txs are upload chunks (10,192 B + 8,101 B); chunk 0 wire MUST stay <= 10,192 + ~260 B header (< 10,600 B)!
  assert.ok(sentChunkLens.length >= 4, `Expected 2 upload chunks + Start + Finish, got ${sentChunkLens.length}`);
  assert.ok(
    sentChunkLens[0] <= 10_600,
    `12 KiB chunk 0 wire (${sentChunkLens[0]} B) must respect 10,192 B CPI create_account cap`,
  );
  prover.clearSecrets();
});

test("0x05 fail-closed verify, heavy_settle timeout -> submitted, post-broadcast budget retention, malformed JSON/base64 400, spent witness 400, card instructionBase64 accounts required, and historical targetSeq DoS cap", async () => {
  const pid = DEFAULT_PROGRAM_ID;
  const op = generateEd25519Signer().signer;
  const imt = new ImtClient();
  const spentNf = new Uint8Array(32).fill(0x99);
  imt.insert(spentNf);

  const policy = new GatewayPolicyEngine({
    programId: pid,
    cluster: "devnet",
    feePayer: op.publicKey,
    pricingMode: "subsidized",
    maxDailySponsoredSol: 0.1,
    mintPolicy: "any",
  });

  let verifyCalls = 0;
  let relayVaultCalls = 0;
  let failPostBroadcast = false;

  const mockSync = {
    getImt: () => imt,
    getLedger: () => null,
    getForestSnapshotAt: () => ({ forestRoots: new RedundantForestClient().forestRoots(), forestBasePos: new RedundantForestClient().forestBasePos() }),
    prepareWitnessPair: (nf0, nf1) => {
      const w0 = imt.buildWitness(nf0);
      const w1 = imt.buildWitness(nf1);
      return [w0, w1];
    },
    isNullifierSpent: (nf) => nf.every((b) => b === 0x99),
    snapshot: () => ({
      epoch: 0,
      forestRootHex: "00".repeat(32),
      cmRootHex: "00".repeat(32),
      nfRootHex: "00".repeat(32),
      nextSeq: 1,
      nfCount: 1,
      leafPageSeq: 0,
      nfPageSeq: 0,
      memoPageSeq: 0,
      ctPageSeq: 0,
      leafPageFillPct: 1,
      memoPageFillPct: 1,
      ctPageFillPct: 0,
      paused: 0,
      checkpointSeqs: [],
      lastCheckpointSlot: "0",
      minCkptIntervalSlots: "64",
      pagesToOpen: [],
      pages: OPEN_PAGES,
    }),
    async sync() { return this.snapshot(); },
    async syncWithTtl() { return this.snapshot(); },
    ledgerChanged() {},
  };

  const handler = createGatewayHandler({
    sync: mockSync,
    pool: new ProofBufSlotAllocator({ programId: pid, feePayer: op.publicKey, maxConcurrent: 2 }),
    policy,
    verifyProof: () => {
      verifyCalls += 1;
      return true;
    },
    executor: {
      isOperatorSigned: true,
      async relayVault({ onBroadcast }) {
        relayVaultCalls += 1;
        if (failPostBroadcast) {
          ["s1", "s2"].forEach((s) => onBroadcast(s, false));
          throw new Error("Settlement reverted after chunks were broadcast");
        }
        return { status: "confirmed", signatures: ["ok"], finalSignature: "ok" };
      },
      async relayCard() {
        return { status: "confirmed", signatures: ["cardOk"], finalSignature: "cardOk" };
      },
    },
  });

  // 1. Live Red-Team Find: malformed JSON returns 400 INVALID_JSON (never 500)
  const badJsonRes = await handler(
    new Request("https://gw.test/v1/quote", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{bad-json",
    }),
  );
  assert.equal(badJsonRes.status, 400);
  assert.equal((await badJsonRes.json()).error, "INVALID_JSON");

  // 2. An already-spent nullifier on /v1/witness answers 409 NULLIFIER_ALREADY_SPENT, the same status a relay of it gets.
  const spentWitRes = await handler(
    new Request("https://gw.test/v1/witness", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ nf0Hex: "99".repeat(32) }),
    }),
  );
  assert.equal(spentWitRes.status, 409);
  assert.equal((await spentWitRes.json()).error, "NULLIFIER_ALREADY_SPENT");

  // 3. /v1/relay/card with instructionBase64 and missing accounts[] returns 400 INVALID_REQUEST
  const noAccCardRes = await handler(
    new Request("https://gw.test/v1/relay/card", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(signedCardBody({ instructionBase64: Buffer.from(new Uint8Array(64)).toString("base64") })),
    }),
  );
  assert.equal(noAccCardRes.status, 400);
  assert.equal((await noAccCardRes.json()).error, "INVALID_REQUEST");

  // 4. 0x05 ExecViaEscrowMasp crafted with nRouter=5 & 22 accounts (omitting dstVault) MUST fail closed with 400 and 0 uploads!
  const crafted05 = new Uint8Array(260);
  crafted05[0] = 0x05; // ExecViaEscrowMasp
  crafted05[1] = SUITE_1IN_UNION;
  crafted05[2] = 0x08; // proof in buffer
  crafted05[5] = 5;    // nRouter = 5 -> cur = 22
  const accs22 = Array.from({ length: 22 }, (_, i) => ({
    pubkey: i === 10 || i === 15 ? SPL_TOKEN_PROGRAM_ID : op.publicKey,
    isSigner: i === 0,
    isWritable: true,
  }));
  const bypassRes = await handler(
    new Request("https://gw.test/v1/relay/vault", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        kind: "escrow",
        suiteId: SUITE_1IN_UNION,
        proofBase64: Buffer.from(new Uint8Array(15_000).fill(0xab)).toString("base64"),
        settlementIxBase64: Buffer.from(crafted05).toString("base64"),
        settlementAccounts: accs22,
      }),
    }),
  );
  assert.equal(bypassRes.status, 400);
  assert.equal((await bypassRes.json()).error, "INVALID_SETTLEMENT_IX");
  assert.equal(relayVaultCalls, 0);
  assert.equal(verifyCalls, 0);

  // 5. Post-broadcast error (something was broadcast) MUST NOT refund daily sponsorship budget!
  const validSpendIx = ixSpendMasp({
    programId: pid,
    payer: op.publicKey,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    targetSeq: 0,
    liveNextSeq: 1,
    liveNfCount: 1,
    nf1: new Uint8Array(32).fill(0x41),
    imtWit1: new Uint8Array(72),
    pubAmount: 100_000n,
    relayerFee: 0n,
    assetKind: ASSET_KIND.NATIVE_SOL,
    assetId: deriveAssetId(SYSTEM_PROGRAM_ID),
    recipient: op.publicKey,
    proofBuf: { address: op.publicKey, autoClose: true },
    proofInline: new Uint8Array(0),
  });
  failPostBroadcast = true;
  const spentBefore = await policy.getDailySponsoredLamports();
  const postBcRes = await handler(
    new Request("https://gw.test/v1/relay/vault", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        kind: "spend",
        suiteId: SUITE_1IN_UNION,
        proofBase64: Buffer.from(new Uint8Array(15_000).fill(0xab)).toString("base64"),
        settlementIxBase64: Buffer.from(validSpendIx.data).toString("base64"),
        settlementAccounts: validSpendIx.keys,
      }),
    }),
  );
  assert.equal(postBcRes.status, 500);
  assert.ok(
    (await policy.getDailySponsoredLamports()) > spentBefore,
    "Post-broadcast failure must retain sponsorship budget charge!",
  );

  // 6. heavy_settle ConfirmationTimeoutError returns status="submitted" with preserved signature (never failed!)
  const heavyOp = parseOperatorSecretKey("5a".repeat(32));
  let heavyWire = null;
  const timeoutExec = new SolanaRpcRelayExecutor({
    rpcUrl: "https://rpc.mock",
    operatorSigner: heavyOp,
    programId: pid,
    epoch: 0,
    confirmTimeoutMs: 1,
    fetch: async (_u, init) => {
      const req = JSON.parse(String(init?.body ?? "{}"));
      if (req.method === "getLatestBlockhash") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { blockhash: "11111111111111111111111111111111" } } }),
          { status: 200 },
        );
      }
      if (req.method === "sendTransaction") {
        heavyWire = Buffer.from(req.params[0], "base64");
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "heavyTimeoutSig123" }), { status: 200 });
      }
      if (req.method === "getSignatureStatuses") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [null] } }), { status: 200 });
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: null } }), { status: 200 });
    },
  });
  const heavySettleIx = new Uint8Array([0x0e, 0, 0]);
  const heavyOut = await timeoutExec.relayVault({
    kind: "heavy_settle",
    suiteId: SUITE_1IN_UNION,
    bufNonce: 1n,
    bufferAddress: op.publicKey,
    bufferBump: 255,
    sessionId: 1,
    proofBytes: new Uint8Array(0),
    settlementIxBytes: heavySettleIx,
    settlementAccounts: [{ pubkey: heavyOp.publicKey, isSigner: true, isWritable: true }],
  });
  assert.equal(heavyOut.status, "submitted");
  // The reported signature is the one in the bytes the gateway signed, never the string the RPC returned.
  const heavyLocalSig = base58Encode(heavyWire.subarray(heavyWire.length - 64));
  assert.deepEqual(heavyOut.signatures, [heavyLocalSig]);
  assert.equal(heavyOut.finalSignature, heavyLocalSig);

  // 7. GmaSyncEngine.getForestSnapshotAt rejects targetSeq > 256 behind nextSeq unless pinned in checkpointSeqs
  const dummySync = new GmaSyncEngine(
    { getMultipleAccounts: async () => [] },
    {
      maspPoolPda: () => op.publicKey,
      poolConfigPda: () => op.publicKey,
      checkpointRingPda: () => op.publicKey,
      leafPagePda: () => op.publicKey,
      nfPagePda: () => op.publicKey,
      memoPagePda: () => op.publicKey,
      ctPagePda: () => op.publicKey,
      imtShardPda: () => op.publicKey,
    },
  );
  dummySync["ledger"] = { leaves: Array.from({ length: 400 }, () => new Uint32Array(8)) };
  dummySync["nextSeq"] = 400;
  dummySync["checkpointSeqs"] = [50];
  assert.equal(dummySync.getForestSnapshotAt(10), null, "Unpinned targetSeq > 256 behind nextSeq must return null immediately");
  assert.ok(dummySync.getForestSnapshotAt(50) !== null, "Pinned checkpointSeq must still be allowed");

  // 8. /v1/relay/card MUST reject simultaneous instructionBase64 + serializedTxBase64 with 400 INVALID_REQUEST
  const bothCardResp = await handler(
    new Request("https://gw.test/v1/relay/card", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(signedCardBody({ instructionBase64: "Dw==", serializedTxBase64: "AAAA", accounts: [] })),
    }),
  );
  assert.equal(bothCardResp.status, 400);
  const bothCardJson = await bothCardResp.json();
  assert.equal(bothCardJson.error, "INVALID_REQUEST");
});

test("Pubkeys, byte lengths, proofs and compute limits are bounded before any decode, derivation or verifier call", async () => {
  const op = parseOperatorSecretKey("61".repeat(32));
  let verifyCalls = 0;
  const { executor, calls } = relayExecutorMock({
    async getAccountInfo() { throw new Error("no account may be read for a malformed request"); },
  });
  const policy = new GatewayPolicyEngine({
    programId: DEFAULT_PROGRAM_ID, cluster: "devnet", feePayer: op.publicKey, pricingMode: "subsidized", mintPolicy: "any",
    maxRequestsPerMinute: 10_000,
  });
  const handler = createGatewayHandler({
    sync: ledgerSync(),
    pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey }),
    policy,
    verifyProof: () => { verifyCalls += 1; return true; },
    executor,
    logger: () => {},
  });

  // A 200,000-character "pubkey" is refused by pattern; decoding it with the SDK's BigInt base58 loop costs seconds.
  const huge = "2".repeat(200_000);
  const t0 = performance.now();
  const hugeOwner = await handler(post("/v1/relay/card", signedCardBody({
    instructionBase64: "EQ==",
    accounts: [{ pubkey: op.publicKey, isSigner: true, isWritable: true }, { pubkey: op.publicKey, isSigner: false, isWritable: true }, { pubkey: op.publicKey, isSigner: false, isWritable: true }],
    ensureAtas: [{ owner: huge, mint: WSOL_MINT }],
  })));
  assert.equal(hugeOwner.status, 400);
  assert.equal((await hugeOwner.json()).error, "INVALID_PUBKEY");
  assert.ok(performance.now() - t0 < 1_000, "an oversized pubkey string must be rejected without decoding it");

  const ix = nativeSpendIx(op, 0x21);
  const badAccounts = ix.keys.map((k, i) => (i === 3 ? { ...k, pubkey: huge } : k));
  const hugeAccount = await handler(post("/v1/relay/vault", vaultBody({ data: ix.data, keys: badAccounts })));
  assert.equal(hugeAccount.status, 400);
  assert.equal((await hugeAccount.json()).error, "INVALID_PUBKEY");
  const notBool = await handler(post("/v1/relay/vault", vaultBody({ data: ix.data, keys: ix.keys.map((k, i) => (i === 2 ? { ...k, isWritable: "yes" } : k)) })));
  assert.equal(notBool.status, 400);
  const badQuoteMint = await handler(post("/v1/quote", { operation: "spend", mint: "not-a-pubkey-but-forty-characters-long-xx" }));
  assert.equal(badQuoteMint.status, 400);
  assert.equal((await badQuoteMint.json()).error, "INVALID_PUBKEY");

  // Whitespace base64 decodes to an empty proof under forgiving decoders; here it is not base64 at all.
  const wsProof = await handler(post("/v1/relay/vault", vaultBody(ix, { proofBase64: " " })));
  assert.equal(wsProof.status, 400);
  assert.equal((await wsProof.json()).error, "INVALID_BASE64");
  const emptyProof = await handler(post("/v1/relay/vault", vaultBody(ix, { proofBase64: "" })));
  assert.equal(emptyProof.status, 400);

  // Inline proof bytes inside the instruction never reach the verifier's fixed buffer.
  const inlineIx = nativeSpendIx(op, 0x22, { proofBuf: undefined, proofInline: new Uint8Array(3_000).fill(1) });
  const inline = await handler(post("/v1/relay/vault", vaultBody(inlineIx)));
  assert.equal(inline.status, 400);
  assert.equal((await inline.json()).error, "INVALID_SETTLEMENT_IX");

  // Instruction bytes are capped at the maximum transaction size, proofs at their suite cap.
  const bigIx = await handler(post("/v1/relay/vault", vaultBody(ix, { settlementIxBase64: b64(new Uint8Array(4_097)) })));
  assert.equal(bigIx.status, 400);
  assert.equal((await bigIx.json()).error, "FIELD_TOO_LARGE");
  const bigProof = await handler(post("/v1/relay/vault", vaultBody(ix, { proofBase64: b64(new Uint8Array(16_385)) })));
  assert.equal((await bigProof.json()).error, "FIELD_TOO_LARGE");

  for (const cu of ["1400000", 1.5, 0, 1_400_001, -1]) {
    const r = await handler(post("/v1/relay/vault", vaultBody(ix, { computeUnitLimit: cu })));
    assert.equal(r.status, 400, `computeUnitLimit=${JSON.stringify(cu)} must be rejected`);
    const rc = await handler(post("/v1/relay/card", signedCardBody({ instructionBase64: b64(cardPayIx()), accounts: ix.keys.slice(0, 3), computeUnitLimit: cu })));
    assert.equal(rc.status, 400, `card computeUnitLimit=${JSON.stringify(cu)} must be rejected`);
  }
  assert.throws(() => compileAndSignV1Tx({
    signer: op, recentBlockhash: WSOL_MINT, computeUnitLimit: 2_000_000,
    instructions: [{ programId: DEFAULT_PROGRAM_ID, keys: [{ pubkey: op.publicKey, isSigner: true, isWritable: true }], data: new Uint8Array([1]) }],
  }), /computeUnitLimit/);
  assert.equal(verifyCalls, 0, "no malformed request reaches the proof verifier");
  assert.equal(calls.vault + calls.card, 0, "no malformed request reaches the executor");

  // The verifier wrapper itself refuses anything its buffers cannot hold.
  let rawVerifierCalls = 0;
  const bounded = createBoundedProofVerifier(() => { rawVerifierCalls += 1; return true; });
  const f = new RedundantForestClient();
  const base = {
    suiteId: 1, forestRoots: f.forestRoots(), forestBasePos: f.forestBasePos(), domainCtx: new Uint8Array(32),
    nf1: new Uint8Array(32), hasChg: false, hasBob: false, pubTotal: 0n, pubAsset: [0, 0],
  };
  assert.equal(await bounded({ ...base, proofBytes: new Uint8Array(VERIFIER_PROOF_BUFFER_BYTES + 1) }), false);
  assert.equal(await bounded({ ...base, proofBytes: new Uint8Array(0) }), false);
  assert.equal(await bounded({ ...base, proofBytes: new Uint8Array(100), domainCtx: new Uint8Array(5_000) }), false);
  assert.equal(await bounded({ ...base, proofBytes: new Uint8Array(100), forestRoots: [] }), false);
  assert.equal(rawVerifierCalls, 0);
  assert.equal(await bounded({ ...base, proofBytes: new Uint8Array(100) }), true);
  assert.equal(rawVerifierCalls, 1);

  // Forest snapshots are memoised per ledger state, and spent nullifiers are an O(1) lookup.
  const addrs = createGmaAddressDeriver(DEFAULT_PROGRAM_ID, { epoch: 0 });
  const spent = new Uint8Array(32).fill(0x77);
  const mock = buildMockEpochAccounts({ leafCount: 12, spentNfs: [spent] });
  const engine = new GmaSyncEngine({
    async getMultipleAccounts(list) {
      return list.map((k) => {
        if (k === addrs.maspPoolPda) return mock.pool;
        if (k === addrs.poolConfigPda) return mock.cfg;
        if (k === addrs.leafPagePda(0).address) return mock.leafPage;
        if (k === addrs.nfPagePda(0).address) return mock.nfPage;
        if (k === addrs.memoPagePda(0).address) return mock.memo0;
        if (k === addrs.ctPagePda(0).address) return mock.ct0;
        for (const [sh, d] of mock.shardAccounts) if (k === addrs.imtShardPda(sh).address) return d;
        return null;
      });
    },
  }, addrs);
  await engine.sync();
  const snapA = engine.getForestSnapshotAt(10);
  assert.ok(snapA);
  assert.equal(engine.getForestSnapshotAt(10), snapA, "a repeated historical snapshot is served from the memo, not replayed");
  assert.equal(engine.isNullifierSpent(spent), true);
  assert.equal(engine.isNullifierSpent(new Uint8Array(32).fill(0x78)), false);
});

test("Every upstream call has a deadline and a byte cap, account reads use dataSlice, and a mint is validated before any RPC call", async () => {
  // Deadline covers a fetch that never answers.
  await assert.rejects(
    () => fetchJsonBounded(() => new Promise(() => {}), "https://rpc.test", {}, { upstream: "rpc", timeoutMs: 40 }),
    (e) => e instanceof UpstreamError && e.kind === "timeout",
  );
  // Deadline also covers a body that stalls after the headers arrived.
  const stalled = () => Promise.resolve(new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode("{")); } })));
  await assert.rejects(
    () => fetchJsonBounded(stalled, "https://rpc.test", {}, { upstream: "rpc", timeoutMs: 40 }),
    (e) => e instanceof UpstreamError && e.kind === "timeout",
  );
  // Streamed byte cap, with and without a content-length.
  const bigBody = () => Promise.resolve(new Response(new ReadableStream({
    start(c) { for (let i = 0; i < 64; i++) c.enqueue(new Uint8Array(32 * 1024).fill(0x20)); c.close(); },
  })));
  await assert.rejects(
    () => fetchJsonBounded(bigBody, "https://rpc.test", {}, { upstream: "rpc", maxBytes: 100_000 }),
    (e) => e instanceof UpstreamError && e.kind === "too_large",
  );
  await assert.rejects(
    () => fetchJsonBounded(() => Promise.resolve(new Response("{}", { headers: { "content-length": "999999999" } })), "https://rpc.test", {}, { upstream: "rpc", maxBytes: 1_000 }),
    (e) => e instanceof UpstreamError && e.kind === "too_large",
  );
  await assert.rejects(
    () => fetchJsonBounded(() => Promise.resolve(new Response(null, { status: 302, headers: { location: "https://elsewhere.test" } })), "https://rpc.test", {}, { upstream: "rpc" }),
    (e) => e instanceof UpstreamError && e.kind === "redirect",
  );
  let seenInit = null;
  await fetchJsonBounded((_u, init) => { seenInit = init; return Promise.resolve(new Response("{}")); }, "https://rpc.test", {}, { upstream: "rpc" });
  assert.equal(seenInit.redirect, "manual");
  assert.ok(seenInit.signal instanceof AbortSignal);

  // The mint inspector asks the RPC for a bounded slice of whatever account a caller names.
  const log = [];
  let mintBytes = Object.assign(new Uint8Array(82), { 44: 6, 45: 1 });
  const inspector = new SolanaRpcMintInspector("https://rpc.test", rpcFetch({
    getMultipleAccounts: (params) => ({
      value: params[0].map(() => ({ owner: SPL_TOKEN_PROGRAM_ID, lamports: 1, data: [b64(mintBytes.subarray(0, params[1].dataSlice.length)), "base64"] })),
    }),
  }, log));
  const info = await inspector.inspectMint(USDC_MINT_MAINNET);
  assert.equal(info.decimals, 6);
  assert.deepEqual(log[0].params[1].dataSlice, { offset: 0, length: MAX_INSPECTED_MINT_BYTES + 1 });
  assert.equal(await inspector.accountExists(WSOL_MINT), true);
  assert.deepEqual(log[1].params[1].dataSlice, { offset: 0, length: 0 }, "an existence probe requests zero data bytes");

  // An account too large to be a mint is never treated as a supported one.
  mintBytes = new Uint8Array(5_000_000);
  const giant = await inspector.inspectMint(generateEd25519Signer().signer.publicKey);
  assert.match(giant.unsupportedReason ?? "", /larger than any mint/);

  // A malformed mint never reaches the RPC.
  const before = log.length;
  await assert.rejects(() => inspector.inspectMint("0OIl-not-base58-0OIl-not-base58-0OIl"), (e) => e.code === "INVALID_PUBKEY");
  assert.equal(log.length, before);

  // The executor's probes and account reads are sliced too.
  const execLog = [];
  const exec = new SolanaRpcRelayExecutor({
    rpcUrl: "https://rpc.test",
    programId: DEFAULT_PROGRAM_ID,
    operatorSigner: parseOperatorSecretKey("62".repeat(32)),
    fetch: rpcFetch({ getMultipleAccounts: (params) => ({ value: params[0].map(() => null) }) }, execLog),
  });
  await exec.findMissingAccounts([WSOL_MINT]);
  await exec.getAccountInfo(WSOL_MINT, { maxDataBytes: 289 });
  assert.deepEqual(execLog[0].params[1].dataSlice, { offset: 0, length: 0 });
  assert.deepEqual(execLog[1].params[1].dataSlice, { offset: 0, length: 289 });

  // The price oracle remembers "no price" too, so an unpriced mint costs no repeated upstream calls.
  let oracleCalls = 0;
  const oracle = new JupiterPriceOracle({ fetch: async () => { oracleCalls += 1; return new Response("{}"); } });
  const unpriced = generateEd25519Signer().signer.publicKey;
  assert.deepEqual(await oracle.getUsdPrices([unpriced]), {});
  const afterFirst = oracleCalls;
  assert.deepEqual(await oracle.getUsdPrices([unpriced]), {});
  assert.equal(oracleCalls, afterFirst);
  const priced = new JupiterPriceOracle({ fetch: async () => Response.json({ [WSOL_MINT]: { usdPrice: 151.25, decimals: 9 } }) });
  assert.equal((await priced.getUsdPrices([WSOL_MINT]))[WSOL_MINT].priceUsd, 151.25);
});

test("IPv6 clients are limited per /64, live buckets are never evicted, a quote costs 4 units, upstream calls have ceilings, proxies are handled, the balance is cached, card relays have a concurrency limit, and the store is injectable", async () => {
  assert.equal(rateLimitKeyForAddress("2001:db8:1:2::1"), rateLimitKeyForAddress("2001:db8:1:2:ffff:ffff:ffff:ffff"));
  assert.notEqual(rateLimitKeyForAddress("2001:db8:1:2::1"), rateLimitKeyForAddress("2001:db8:1:3::1"));
  assert.equal(rateLimitKeyForAddress("::ffff:203.0.113.9"), rateLimitKeyForAddress("203.0.113.9"));
  assert.equal(rateLimitKeyForAddress("[2001:db8::1%eth0]"), "v6:2001:db8:0:0");
  assert.equal(rateLimitKeyForAddress("definitely not an ip"), "unknown");
  assert.equal(rateLimitKeyForAddress("x".repeat(5_000)), "unknown");

  // A full limiter refuses new keys; it never drops a live bucket to admit one.
  const tiny = new InMemoryCounterStore({ maxKeys: 2 });
  assert.equal(tiny.add("a", 5, 5, 60_000), true);
  assert.equal(tiny.add("b", 1, 5, 60_000), true);
  assert.equal(tiny.add("c", 1, 5, 60_000), false, "a third live key is refused");
  assert.equal(tiny.add("a", 1, 5, 60_000), false, "the exhausted bucket is still exhausted");
  assert.equal(tiny.get("a"), 5);

  const op = parseOperatorSecretKey("63".repeat(32));
  const seenKeys = [];
  const backing = new InMemoryCounterStore();
  const recordingStore = remoteStore(backing, {
    before: async (m, [first]) => void seenKeys.push(...(m === "apply" ? first.map((step) => step.key) : [first])),
  });
  let balanceReads = 0;
  let releaseCard;
  const cardGate = new Promise((res) => { releaseCard = res; });
  const nativeCard = generateEd25519Signer().signer.publicKey;
  const { executor } = relayExecutorMock({
    async getOperatorBalanceLamports() { balanceReads += 1; return 500_000_000n; },
    async getAccountInfo(addr) { return addr === nativeCard ? cardAccountData({ assetKind: 0 }) : null; },
    async relayCard() { await cardGate; return { status: "confirmed", signatures: ["c"], finalSignature: "c" }; },
  });
  const policy = new GatewayPolicyEngine({
    programId: DEFAULT_PROGRAM_ID, cluster: "devnet", feePayer: op.publicKey, pricingMode: "subsidized", mintPolicy: "any",
    maxRequestsPerMinute: 25, rateLimitStore: recordingStore, inspector: rentInspector(),
  });
  const handler = createGatewayHandler({
    sync: ledgerSync(),
    pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey, maxConcurrentCard: 1 }),
    policy,
    verifyProof: () => true,
    executor,
    logger: () => {},
  });
  const quoteReq = () => post("/v1/quote", { operation: "spend", mint: SYSTEM_PROGRAM_ID });

  // A quote costs 4 units: six fit in 25, the seventh does not, for the whole /64.
  for (let i = 0; i < 6; i++) {
    assert.equal((await handler(quoteReq(), { clientAddress: `2001:db8:aa:bb::${i + 1}` })).status, 200);
  }
  const limited = await handler(quoteReq(), { clientAddress: "2001:db8:aa:bb:1234::9" });
  assert.equal(limited.status, 429);
  assert.match(limited.headers.get("retry-after"), /^([1-9]|[1-5][0-9]|60)$/, "retry-after is the seconds left in the limiter's minute");
  assert.equal((await handler(quoteReq(), { clientAddress: "2001:db8:aa:cc::1" })).status, 200, "another /64 has its own bucket");

  // The router takes the client address from its adapter only: forwarding headers sent by a client change nothing.
  const spoofPolicy = new GatewayPolicyEngine({
    programId: DEFAULT_PROGRAM_ID, cluster: "devnet", feePayer: op.publicKey, pricingMode: "subsidized", maxRequestsPerMinute: 2,
  });
  const spoofHandler = createGatewayHandler({ sync: ledgerSync(), pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey }), policy: spoofPolicy, executor, logger: () => {} });
  const spoofed = (ip) => new Request("https://gw.test/v1/info", { headers: { "cf-connecting-ip": ip, "x-forwarded-for": ip, "x-audren-remote-addr": ip } });
  assert.equal((await spoofHandler(spoofed("198.51.100.1"))).status, 200);
  assert.equal((await spoofHandler(spoofed("198.51.100.2"))).status, 200);
  assert.equal((await spoofHandler(spoofed("198.51.100.3"))).status, 429);

  // Behind proxies, the client is the right-most entry the trusted proxies did not append.
  const hdr = (h) => ({ get: (n) => h[n] ?? null });
  assert.equal(resolveClientAddress(hdr({ "x-forwarded-for": "6.6.6.6, 198.51.100.7" }), "10.0.0.1", { kind: "x-forwarded-for", trustedHops: 1 }), "198.51.100.7");
  assert.equal(resolveClientAddress(hdr({ "x-forwarded-for": "6.6.6.6, 198.51.100.7, 10.0.0.2" }), "10.0.0.1", { kind: "x-forwarded-for", trustedHops: 2 }), "198.51.100.7");
  assert.equal(resolveClientAddress(hdr({}), "10.0.0.1", { kind: "x-forwarded-for", trustedHops: 1 }), "10.0.0.1");
  assert.equal(resolveClientAddress(hdr({ "cf-connecting-ip": "203.0.113.5", "x-forwarded-for": "6.6.6.6" }), "10.0.0.1", { kind: "socket" }), "10.0.0.1");
  assert.equal(resolveClientAddress(hdr({ "cf-connecting-ip": "203.0.113.5" }), "10.0.0.1", { kind: "cf-connecting-ip" }), "203.0.113.5");

  // One operator balance read serves repeated health checks.
  const healthPolicy = new GatewayPolicyEngine({ programId: DEFAULT_PROGRAM_ID, cluster: "devnet", feePayer: op.publicKey, pricingMode: "subsidized", maxRequestsPerMinute: 1_000 });
  const healthHandler = createGatewayHandler({ sync: ledgerSync(), pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey }), policy: healthPolicy, executor, verifyProof: () => true, logger: () => {} });
  for (let i = 0; i < 5; i++) assert.equal((await healthHandler(new Request("https://gw.test/v1/health"))).status, 200);
  assert.equal(balanceReads, 1);

  // Card relays have their own concurrency ceiling.
  const cardBody = { instructionBase64: b64(cardPayIx()), accounts: [
    { pubkey: op.publicKey, isSigner: true, isWritable: true },
    { pubkey: nativeCard, isSigner: false, isWritable: true },
    { pubkey: op.publicKey, isSigner: false, isWritable: true },
  ] };
  const cardPolicy = new GatewayPolicyEngine({ programId: DEFAULT_PROGRAM_ID, cluster: "devnet", feePayer: op.publicKey, pricingMode: "subsidized", maxRequestsPerMinute: 1_000 });
  const cardHandler = createGatewayHandler({
    sync: ledgerSync(),
    pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey, maxConcurrentCard: 1 }),
    policy: cardPolicy, executor, logger: () => {},
  });
  const first = cardHandler(post("/v1/relay/card", signedCardBody(cardBody)));
  await new Promise((r) => setTimeout(r, 20));
  const second = await cardHandler(post("/v1/relay/card", signedCardBody(cardBody)));
  assert.equal(second.status, 503);
  assert.equal((await second.json()).error, "SLOTS_BUSY");
  releaseCard();
  assert.equal((await first).status, 200);

  // The limiter and the daily budget each live in the store they were given.
  assert.ok(seenKeys.some((k) => k.startsWith("rate|v6:2001:db8:aa:bb|")));
  const budgetPolicy = new GatewayPolicyEngine({ programId: DEFAULT_PROGRAM_ID, cluster: "devnet", feePayer: op.publicKey, stateStore: recordingStore });
  await holdLamports(budgetPolicy, 5_000n);
  assert.ok(seenKeys.some((k) => k.startsWith("budget|")));
  assert.equal(await budgetPolicy.getDailySponsoredLamports(), 5_000n);

  // A per-upstream ceiling refuses calls made for uncommitted requests, and still sends a running relay's calls.
  let rpcCalls = 0;
  const rpc = new JsonRpcClient({
    url: "https://rpc.test",
    fetch: async () => { rpcCalls += 1; return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: 1 })); },
    budget: new UpstreamBudget({ name: "rpc", callsPerMinute: 2 }),
  });
  await rpc.call("getSlot", []);
  await rpc.call("getSlot", []);
  await assert.rejects(() => rpc.call("getSlot", []), (e) => e.status === 503 && e.code === "UPSTREAM_BUSY");
  assert.equal(rpcCalls, 2);
  await rpc.call("getSlot", [], { priority: "relay" });
  assert.equal(rpcCalls, 3);
});

test("The mint allow-list applies on every relay path, 503 when the ledger cannot be synced, no relay without accounts, passthrough forwards only Audren transactions", async () => {
  const op = parseOperatorSecretKey("64".repeat(32));
  const usdc = USDC_MINT_MAINNET;
  const splCard = generateEd25519Signer().signer.publicKey;
  const { executor, calls } = relayExecutorMock({
    async getAccountInfo(addr) { return addr === splCard ? cardAccountData({ assetKind: 1, mint: usdc, cardAta: op.publicKey }) : null; },
  });
  const allowlistPolicy = new GatewayPolicyEngine({
    programId: DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "subsidized",
    mintPolicy: "allowlist", supportedMints: [WSOL_MINT], inspector: rentInspector(), maxRequestsPerMinute: 10_000,
  });
  const mk = (policy, sync = ledgerSync(), exec = executor) => createGatewayHandler({
    sync, pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey }), policy, verifyProof: () => true, executor: exec, logger: () => {},
  });
  const handler = mk(allowlistPolicy);

  // Subsidized Vault relay of a mint outside the allow-list.
  const usdcAsset = deriveAssetId(usdc);
  const recipientAta = deriveAssociatedTokenAddress(op.publicKey, usdc, SPL_TOKEN_PROGRAM_ID);
  const usdcIx = nativeSpendIx(op, 0x31, { assetKind: ASSET_KIND.SPL_TOKEN, assetId: usdcAsset, mint: usdc, tokenProg: SPL_TOKEN_PROGRAM_ID, recipient: recipientAta });
  const blocked = await handler(post("/v1/relay/vault", vaultBody(usdcIx)));
  assert.equal(blocked.status, 422);
  assert.equal((await blocked.json()).error, "MINT_NOT_ALLOWED");
  // The same relay names a token program that does not own the mint.
  const anyPolicy = new GatewayPolicyEngine({ programId: DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "subsidized", mintPolicy: "any", inspector: rentInspector(), maxRequestsPerMinute: 10_000 });
  const wrongProgIx = nativeSpendIx(op, 0x32, { assetKind: ASSET_KIND.TOKEN_2022, assetId: usdcAsset, mint: usdc, tokenProg: TOKEN_2022_PROGRAM_ID, recipient: recipientAta });
  const wrongProg = await mk(anyPolicy)(post("/v1/relay/vault", vaultBody(wrongProgIx)));
  assert.equal(wrongProg.status, 400);
  assert.equal((await wrongProg.json()).error, "INVALID_TOKEN_PROGRAM");

  // A card whose mint is outside the allow-list is refused even when the tap carries no fee and needs no token account.
  const cardBlocked = await handler(post("/v1/relay/card", signedCardBody({
    instructionBase64: b64(cardPayIx()),
    accounts: [
      { pubkey: op.publicKey, isSigner: true, isWritable: true },
      { pubkey: splCard, isSigner: false, isWritable: true },
      { pubkey: op.publicKey, isSigner: false, isWritable: true },
      { pubkey: usdc, isSigner: false, isWritable: false },
      { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
      { pubkey: recipientAta, isSigner: false, isWritable: true },
    ],
  })));
  assert.equal(cardBlocked.status, 422);
  assert.equal((await cardBlocked.json()).error, "MINT_NOT_ALLOWED");
  assert.equal(calls.vault + calls.card, 0);

  // A ledger that cannot be synced is a 503, never "nothing is spent".
  const downSync = { ...ledgerSync(), async syncWithTtl() { throw new Error("rpc down: https://secret-rpc.example/key"); } };
  const down = await mk(anyPolicy, downSync)(post("/v1/relay/vault", vaultBody(nativeSpendIx(op, 0x33))));
  assert.equal(down.status, 503);
  const downBody = await down.json();
  assert.equal(downBody.error, "RPC_UNAVAILABLE");
  assert.doesNotMatch(JSON.stringify(downBody), /secret-rpc/);
  assert.equal(calls.vault, 0);

  // An operator-signed gateway never relays a request that carries no accounts.
  const noAccounts = await mk(anyPolicy)(post("/v1/relay/vault", { kind: "spend", proofBase64: "AA==", settlementIxBase64: b64(new Uint8Array(200).fill(5)) }));
  assert.equal(noAccounts.status, 400);
  const emptyAccounts = await mk(anyPolicy)(post("/v1/relay/vault", { kind: "spend", proofBase64: "AA==", settlementIxBase64: b64(new Uint8Array(200).fill(5)), settlementAccounts: [] }));
  assert.equal(emptyAccounts.status, 400);
  assert.equal((await emptyAccounts.json()).error, "INVALID_REQUEST");
  const signedTxOnOperator = await mk(anyPolicy)(post("/v1/relay/card", { serializedTxBase64: b64(new Uint8Array(200).fill(5)) }));
  assert.equal(signedTxOnOperator.status, 400);
  assert.match((await signedTxOnOperator.json()).message, /does not forward pre-signed transactions/);
  assert.equal(calls.vault + calls.card, 0);

  // Passthrough gateway (no operator key): only well-formed transactions that invoke the Audren program are forwarded.
  const passthrough = relayExecutorMock({ isOperatorSigned: false });
  const pHandler = mk(anyPolicy, ledgerSync(), passthrough.executor);
  const vaultOnPassthrough = await pHandler(post("/v1/relay/vault", vaultBody(nativeSpendIx(op, 0x34))));
  assert.equal(vaultOnPassthrough.status, 503);
  assert.equal((await vaultOnPassthrough.json()).error, "RELAY_UNAVAILABLE");

  const client = generateEd25519Signer().signer;
  const audrenIx = { programId: DEFAULT_PROGRAM_ID, keys: [{ pubkey: client.publicKey, isSigner: true, isWritable: true }], data: new Uint8Array(120).fill(3) };
  const systemTransfer = buildSystemTransferIx({ from: client.publicKey, to: op.publicKey, lamports: 5n });
  const cfg = { computeUnitLimit: 200_000 };
  const v1Audren = buildAndSignV1Transaction({ feePayer: client, recentBlockhash: WSOL_MINT, instructions: [audrenIx], config: cfg });
  const v1System = buildAndSignV1Transaction({ feePayer: client, recentBlockhash: WSOL_MINT, instructions: [systemTransfer], config: cfg });
  const v1Mixed = buildAndSignV1Transaction({ feePayer: client, recentBlockhash: WSOL_MINT, instructions: [audrenIx, systemTransfer], config: cfg });
  const legacyAudren = buildAndSignLegacyTransaction({ feePayer: client, recentBlockhash: WSOL_MINT, instructions: [buildSetComputeUnitLimitIx(200_000), audrenIx] });
  const v2Audren = buildAndSignV2Transaction({ feePayer: client, recentBlockhash: WSOL_MINT, instructions: [audrenIx], config: cfg });

  assert.equal(inspectSerializedTransaction(v1Audren.wireBytes).signature, v1Audren.signature);
  assert.equal(inspectSerializedTransaction(legacyAudren.wireBytes).signature, legacyAudren.signature);
  assert.equal(inspectSerializedTransaction(v2Audren.wireBytes).signature, v2Audren.signature);
  assert.equal(inspectSerializedTransaction(legacyAudren.wireBytes).instructions.length, 2);

  for (const ok of [v1Audren, legacyAudren, v2Audren]) {
    const r = await pHandler(post("/v1/relay/card", { serializedTxBase64: b64(ok.wireBytes) }));
    assert.equal(r.status, 200);
  }
  assert.equal(passthrough.calls.card, 3);
  for (const [bad, code, status] of [
    [v1System.wireBytes, "TRANSACTION_NOT_ALLOWED", 422],
    [v1Mixed.wireBytes, "TRANSACTION_NOT_ALLOWED", 422],
    [new Uint8Array(128).fill(5), "INVALID_TRANSACTION", 400],
    [v1Audren.wireBytes.subarray(0, v1Audren.wireBytes.length - 1), "INVALID_TRANSACTION", 400],
  ]) {
    const r = await pHandler(post("/v1/relay/card", { serializedTxBase64: b64(bad) }));
    assert.equal(r.status, status);
    assert.equal((await r.json()).error, code);
  }
  assert.equal(passthrough.calls.card, 3, "nothing but an Audren transaction reaches the RPC");
  const withAccounts = await pHandler(post("/v1/relay/card", signedCardBody({ instructionBase64: b64(cardPayIx()), accounts: [{ pubkey: op.publicKey, isSigner: true, isWritable: true }] })));
  assert.equal(withAccounts.status, 503);

  // The executor enforces the same rule on its own, tracks the signature in the signed bytes, and
  // reports "confirmed" only when it observed the confirmation.
  let confirmNow = false;
  const sent = [];
  const polled = [];
  const realPassthrough = new SolanaRpcRelayExecutor({
    rpcUrl: "https://rpc.test", programId: DEFAULT_PROGRAM_ID, confirmTimeoutMs: 30,
    fetch: rpcFetch({
      sendTransaction: (params) => { sent.push(params[0]); return "SignatureInventedByTheRpc"; },
      getSignatureStatuses: (params) => { polled.push(params[0][0]); return { value: [confirmNow ? { slot: 5, err: null, confirmationStatus: "confirmed" } : null] }; },
    }),
  });
  await assert.rejects(() => realPassthrough.relayCard({ serializedTxBytes: v1System.wireBytes }), (e) => e.code === "TRANSACTION_NOT_ALLOWED");
  assert.equal(sent.length, 0);
  const unconfirmed = await realPassthrough.relayCard({ serializedTxBytes: v1Audren.wireBytes });
  assert.equal(unconfirmed.status, "submitted", "no observed confirmation, no confirmed status");
  assert.deepEqual(unconfirmed.signatures, [v1Audren.signature]);
  assert.ok(polled.every((sig) => sig === v1Audren.signature));
  confirmNow = true;
  const confirmed = await realPassthrough.relayCard({ serializedTxBytes: v1Audren.wireBytes });
  assert.equal(confirmed.status, "confirmed");
  assert.equal(confirmed.finalSignature, v1Audren.signature);
});

test("A card relay creates no token account for a native-SOL card, for another mint, or under a foreign token program, and an unpaid cost-recovery tap gets none", async () => {
  const op = parseOperatorSecretKey("65".repeat(32));
  const usdc = USDC_MINT_MAINNET;
  const otherMint = generateEd25519Signer().signer.publicKey;
  const attacker = generateEd25519Signer().signer.publicKey;
  const nativeCard = generateEd25519Signer().signer.publicKey;
  const splCard = generateEd25519Signer().signer.publicKey;
  const cardAta = generateEd25519Signer().signer.publicKey;
  const { executor, calls } = relayExecutorMock({
    async getAccountInfo(addr) {
      if (addr === nativeCard) return cardAccountData({ assetKind: 0 });
      if (addr === splCard) return cardAccountData({ assetKind: 1, mint: usdc, cardAta });
      return null;
    },
  });
  const policy = new GatewayPolicyEngine({
    programId: DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "cost-recovery", mintPolicy: "any",
    solPriceUsd: 150, inspector: rentInspector({ async accountExists() { return false; } }), maxRequestsPerMinute: 10_000,
  });
  const handler = createGatewayHandler({
    sync: ledgerSync(), pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey }), policy, executor, logger: () => {},
  });

  // Token-account rent is never quoted for an asset that has no token accounts.
  const nativeAtaQuote = await handler(post("/v1/quote", { operation: "card_pay", mint: SYSTEM_PROGRAM_ID, createRecipientAta: true }));
  assert.equal(nativeAtaQuote.status, 400);
  await assert.rejects(
    () => policy.quoteAsync({ operation: "spend", mint: WSOL_MINT, isNativeSol: true, extraAtaCount: 1 }),
    (e) => e.status === 400,
  );

  // Native-SOL card whose "recipient" is the address of a token account the attacker would own and later close:
  // the tap is relayed (lamports can be credited anywhere) but the operator creates nothing.
  const attackerAta = deriveAssociatedTokenAddress(attacker, usdc, SPL_TOKEN_PROGRAM_ID);
  const fee = BigInt((await policy.quoteAsync({ operation: "card_pay", mint: SYSTEM_PROGRAM_ID })).quotedLamportsTotal);
  const budgetBefore = await policy.getDailySponsoredLamports("card");
  const nativeTap = await handler(post("/v1/relay/card", signedCardBody({
    instructionBase64: b64(cardPayIx(fee)),
    accounts: [
      { pubkey: op.publicKey, isSigner: true, isWritable: true },
      { pubkey: nativeCard, isSigner: false, isWritable: true },
      { pubkey: attackerAta, isSigner: false, isWritable: true },
      { pubkey: op.publicKey, isSigner: false, isWritable: true },
    ],
    ensureAtas: [{ owner: attacker, mint: usdc, tokenProgram: SPL_TOKEN_PROGRAM_ID }],
  })));
  assert.equal(nativeTap.status, 200);
  assert.deepEqual(calls.cardParams.at(-1).createAtas, [], "no token account is ever created for a native-SOL card");
  assert.ok((await policy.getDailySponsoredLamports("card")) > budgetBefore, "the tap's gas is charged to the budget for free taps, not waved through as fee-paid");
  assert.equal(await policy.getDailySponsoredLamports("relay"), 0n, "and never to the budget vault relays run on");

  // Token card: a hint for another mint, even when it derives the recipient slot's address, is not created.
  const foreignAta = deriveAssociatedTokenAddress(attacker, otherMint, SPL_TOKEN_PROGRAM_ID);
  const tokenAccounts = (recipient) => [
    { pubkey: op.publicKey, isSigner: true, isWritable: true },
    { pubkey: splCard, isSigner: false, isWritable: true },
    { pubkey: cardAta, isSigner: false, isWritable: true },
    { pubkey: usdc, isSigner: false, isWritable: false },
    { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: recipient, isSigner: false, isWritable: true },
  ];
  const foreignHint = await handler(post("/v1/relay/card", signedCardBody({
    instructionBase64: b64(cardPayIx()),
    accounts: tokenAccounts(foreignAta),
    ensureAtas: [{ owner: attacker, mint: otherMint, tokenProgram: SPL_TOKEN_PROGRAM_ID }],
  })));
  assert.equal(foreignHint.status, 200);
  assert.deepEqual(calls.cardParams.at(-1).createAtas, []);

  // Accounts #3/#4 must be the card's own mint and token program.
  const wrongMint = tokenAccounts(foreignAta);
  wrongMint[3] = { pubkey: otherMint, isSigner: false, isWritable: false };
  const wrongMintRes = await handler(post("/v1/relay/card", signedCardBody({ instructionBase64: b64(cardPayIx()), accounts: wrongMint })));
  assert.equal(wrongMintRes.status, 400);
  assert.equal((await wrongMintRes.json()).error, "INVALID_CARD_ACCOUNTS");

  // The recipient's own-mint token account in the recipient slot may be created, and on a cost-recovery
  // gateway only by a tap whose fee pays for it (that tap also creates the operator's own fee token
  // account for the mint when it is missing; the paid case is in sdk-built-relays.test.mjs).
  const merchantAta = deriveAssociatedTokenAddress(attacker, usdc, SPL_TOKEN_PROGRAM_ID);
  const unpaid = await handler(post("/v1/relay/card", signedCardBody({
    instructionBase64: b64(cardPayIx()),
    accounts: tokenAccounts(merchantAta),
    ensureAtas: [{ owner: attacker, mint: usdc, tokenProgram: SPL_TOKEN_PROGRAM_ID }],
  })));
  assert.equal(unpaid.status, 402);

  // The executor itself never builds an ATA instruction under a program that is not SPL Token / Token-2022.
  const fakeTokenProgram = generateEd25519Signer().signer.publicKey;
  const fakeAta = deriveAssociatedTokenAddress(attacker, usdc, fakeTokenProgram);
  const sent = [];
  const exec = new SolanaRpcRelayExecutor({
    rpcUrl: "https://rpc.test", programId: DEFAULT_PROGRAM_ID, operatorSigner: op,
    fetch: rpcFetch({
      getMultipleAccounts: (params) => ({ value: params[0].map(() => null) }),
      getLatestBlockhash: () => ({ value: { blockhash: WSOL_MINT } }),
      sendTransaction: (params) => { sent.push(Buffer.from(params[0], "base64")); return "x"; },
      getSignatureStatuses: () => ({ value: [{ slot: 5, err: null, confirmationStatus: "confirmed" }] }),
    }),
  });
  const cardAccs = [
    { pubkey: op.publicKey, isSigner: true, isWritable: true },
    { pubkey: nativeCard, isSigner: false, isWritable: true },
    { pubkey: fakeAta, isSigner: false, isWritable: true },
  ];
  await assert.rejects(
    () => exec.relayCard({ serializedTxBytes: cardPayIx(), accounts: cardAccs, createAtas: [{ owner: attacker, mint: usdc, tokenProgram: fakeTokenProgram }] }),
    (e) => e.status === 400,
    "an account under a foreign token program is refused, not created",
  );
  assert.equal(sent.length, 0, "and nothing is sent");
  // Control: the same request under SPL Token does bundle the account creation.
  const realAta = deriveAssociatedTokenAddress(attacker, usdc, SPL_TOKEN_PROGRAM_ID);
  await exec.relayCard({
    serializedTxBytes: cardPayIx(),
    accounts: [cardAccs[0], cardAccs[1], { pubkey: realAta, isSigner: false, isWritable: true }],
    createAtas: [{ owner: attacker, mint: usdc, tokenProgram: SPL_TOKEN_PROGRAM_ID }],
  });
  assert.equal(inspectSerializedTransaction(sent[0]).instructions.length, 2);
});

test("Settlement accounts are checked before chunk 0, fronted fees are reserved in cost-recovery mode, and a failed note cools down", async () => {
  const op = parseOperatorSecretKey("67".repeat(32));
  let midRelayBudget = null;
  let failAfterBroadcast = false;
  const policy = new GatewayPolicyEngine({
    programId: DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "cost-recovery", mintPolicy: "any",
    solPriceUsd: 150, inspector: rentInspector(), maxRequestsPerMinute: 10_000,
  });
  const { executor, calls } = relayExecutorMock({
    async relayVault({ onBroadcast }) {
      calls.vault += 1;
      midRelayBudget = await policy.getDailySponsoredLamports();
      if (failAfterBroadcast) {
        ["s1", "s2", "s3", "s4"].forEach((s) => onBroadcast(s, s === "s4"));
        throw new Error("settlement reverted after the chunks were paid for");
      }
      return { status: "confirmed", signatures: ["a", "b"], finalSignature: "b", slot: 3 };
    },
  });
  const handler = createGatewayHandler({
    sync: usedLedger(), pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey }),
    policy, verifyProof: () => true, executor, logger: () => {},
  });
  const fee = BigInt((await policy.quoteAsync({ operation: "exit", mint: SYSTEM_PROGRAM_ID, nOut: 0 })).totalFeeAtomic);
  const paid = (nfByte, overrides = {}) => nativeSpendIx(op, nfByte, { relayerFee: fee, feeDest: op.publicKey, ...overrides });

  // Every program-determined account must be the PDA the gateway derives.
  const good = paid(0x41);
  for (const idx of [1, 2, 3, 4, 5, 6, 7]) {
    const keys = good.keys.map((k, i) => (i === idx ? { ...k, pubkey: generateEd25519Signer().signer.publicKey } : k));
    const r = await handler(post("/v1/relay/vault", vaultBody({ data: good.data, keys })));
    assert.equal(r.status, 400, `a foreign account at index ${idx} must be refused`);
    const j = await r.json();
    assert.equal(j.error, "INVALID_SETTLEMENT_ACCOUNTS");
    assert.equal(j.details.index, idx);
  }
  const readonlyPool = good.keys.map((k, i) => (i === 1 ? { ...k, isWritable: false } : k));
  assert.equal((await handler(post("/v1/relay/vault", vaultBody({ data: good.data, keys: readonlyPool })))).status, 400);
  const extraSigner = good.keys.map((k, i) => (i === 8 ? { ...k, isSigner: true } : k));
  assert.equal((await handler(post("/v1/relay/vault", vaultBody({ data: good.data, keys: extraSigner })))).status, 400);
  const extraAccount = [...good.keys.slice(0, -1), { pubkey: op.publicKey, isSigner: false, isWritable: true }, good.keys.at(-1)];
  assert.equal((await handler(post("/v1/relay/vault", vaultBody({ data: good.data, keys: extraAccount })))).status, 400);

  // A ledger page that is not the active page of the gateway's verified cursor is a stale request.
  const stalePage = paid(0x42, { liveNextSeq: 600, cmChg: [1, 2, 3, 4, 5, 6, 7, 8] });
  const staleRes = await handler(post("/v1/relay/vault", vaultBody(stalePage, { kind: "spend" })));
  assert.equal(staleRes.status, 409);
  assert.equal((await staleRes.json()).error, "STALE_LEDGER_ACCOUNTS");
  assert.equal(calls.vault, 0, "nothing was uploaded for any of the malformed account lists");

  // A valid relay holds the fees it fronts in the daily budget while it runs and returns them when it settles.
  assert.equal(await policy.getDailySponsoredLamports(), 0n);
  const okRes = await handler(post("/v1/relay/vault", vaultBody(good)));
  assert.equal(okRes.status, 200);
  assert.ok(midRelayBudget > 0n, "fronted transaction fees are reserved before the first chunk in cost-recovery mode");
  assert.equal(await policy.getDailySponsoredLamports(), 0n, "a confirmed settlement repays the operator and frees the reservation");

  // A relay that fails after the operator paid keeps its reservation, and the note cools down.
  failAfterBroadcast = true;
  const failing = paid(0x43);
  const failRes = await handler(post("/v1/relay/vault", vaultBody(failing)));
  assert.equal(failRes.status, 500);
  assert.equal(await policy.getDailySponsoredLamports(), midRelayBudget, "fees burned by a failed relay stay charged to the daily budget");
  const callsAfterFailure = calls.vault;
  const retry = await handler(post("/v1/relay/vault", vaultBody(failing)));
  assert.equal(retry.status, 429);
  const retryBody = await retry.json();
  assert.equal(retryBody.error, "NULLIFIER_COOLDOWN");
  assert.ok(retryBody.details.retryAfterMs > 0);
  assert.equal(calls.vault, callsAfterFailure, "the cooling note is not relayed again");

  // With the budget exhausted, cost-recovery relays stop instead of burning fees without bound.
  const broke = new GatewayPolicyEngine({
    programId: DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "cost-recovery", mintPolicy: "any",
    solPriceUsd: 150, inspector: rentInspector(), maxDailySponsoredLamports: 1_000n,
  });
  const brokeHandler = createGatewayHandler({
    sync: usedLedger(), pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey }),
    policy: broke, verifyProof: () => true, executor: relayExecutorMock().executor, logger: () => {},
  });
  const brokeRes = await brokeHandler(post("/v1/relay/vault", vaultBody(paid(0x44))));
  assert.equal(brokeRes.status, 429);
  assert.equal((await brokeRes.json()).error, "DAILY_BUDGET_REACHED");
});

test("Fees are only collected in SOL, verified stablecoins, operator-listed rates or opted-in live-priced mints, and the live SOL price is band-checked", async () => {
  const op = parseOperatorSecretKey("68".repeat(32));
  const worthless = generateEd25519Signer().signer.publicKey;
  const market = generateEd25519Signer().signer.publicKey;
  let solUsd = 150;
  let lookups = [];
  const priceOracle = {
    async getUsdPrices(mints) {
      lookups.push(mints);
      const out = {};
      for (const m of mints) out[m] = { priceUsd: m === WSOL_MINT ? solUsd : m === worthless ? 1e-18 : 0.5, timestampMs: Date.now() };
      return out;
    },
  };
  const mk = (extra = {}) => new GatewayPolicyEngine({
    programId: DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "cost-recovery", mintPolicy: "any",
    inspector: rentInspector(), priceOracle, ...extra,
  });

  // The oracle has a price for the mint, but the operator never opted in: no fee is collected in it.
  await assert.rejects(() => mk().quoteAsync({ operation: "spend", mint: market }), (e) => e.status === 422 && e.code === "UNPRICED_MINT");
  assert.equal(lookups.length, 0, "the oracle is not even asked about a mint that is not opted in");
  const optedIn = await mk({ livePriceMints: [market] }).quoteAsync({ operation: "spend", mint: market });
  assert.equal(optedIn.pricingSource, "jupiter-price");
  // A token worth so little that the fee does not fit a token account is no way to pay it.
  await assert.rejects(() => mk({ livePriceMints: [worthless] }).quoteAsync({ operation: "spend", mint: worthless }), (e) => e.status === 422 && e.code === "UNPRICED_MINT" && /more than a token account can hold/.test(e.message));
  const listed = await mk({ mintRates: { [market]: { tokensPerSol: 300 } } }).quoteAsync({ operation: "spend", mint: market });
  assert.equal(listed.pricingSource, "operator-rate");
  // The rate of a token worth billions of SOL is used as it is.
  const precious = (tokensPerSol, decimals) => mk({
    mintRates: { [market]: { tokensPerSol } },
    inspector: rentInspector({ async inspectMint(m) { return { ...(await rentInspector().inspectMint(m)), decimals }; } }),
  }).quoteAsync({ operation: "spend", mint: market });
  for (const [tokensPerSol, decimals] of [[3e-10, 18], [1.5e-9, 18], [300, 18], [1, 19]]) {
    const q = await precious(tokensPerSol, decimals);
    const exact = Number(q.quotedLamportsTotal) * tokensPerSol * 10 ** (decimals - 9);
    assert.ok(Math.abs(Number(q.totalFeeAtomic) - exact) <= 1 + exact * 1e-12, `${tokensPerSol}: ${q.totalFeeAtomic} against ${exact}`);
  }
  // Only a rate the gateway prices with makes it advertise a mint.
  assert.ok(mk({ mintRates: { [market]: { tokensPerSol: 300 } } }).config.supportedMints.includes(market));
  assert.ok(!mk({ mintRates: { [market]: { tokensPerSol: -1 } } }).config.supportedMints.includes(market));
  assert.equal((await mk().quoteAsync({ operation: "spend", mint: USDC_MINT_MAINNET })).pricingSource, "stablecoin");
  assert.equal((await mk().quoteAsync({ operation: "spend", mint: SYSTEM_PROGRAM_ID })).pricingSource, "native-sol");

  // A live SOL/USD price outside the operator's reference band is refused, in either direction.
  const banded = mk({ solPriceUsd: 150, solPriceBandBps: 2_000 });
  solUsd = 160;
  const inBand = await banded.quoteAsync({ operation: "spend", mint: USDC_MINT_MAINNET });
  solUsd = 20; // a crashed (or manipulated) feed would let the fee be underpaid 7.5x
  await assert.rejects(() => banded.quoteAsync({ operation: "spend", mint: USDC_MINT_MAINNET }), (e) => e.status === 503 && e.code === "SOL_PRICE_OUT_OF_BAND");
  solUsd = 400;
  await assert.rejects(() => banded.quoteAsync({ operation: "spend", mint: USDC_MINT_MAINNET }), (e) => e.code === "SOL_PRICE_OUT_OF_BAND");
  // Within the band the live price is the one used.
  solUsd = 160;
  const refOnly = await new GatewayPolicyEngine({
    programId: DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "cost-recovery", mintPolicy: "any",
    inspector: rentInspector(), solPriceUsd: 150,
  }).quoteAsync({ operation: "spend", mint: USDC_MINT_MAINNET });
  assert.ok(BigInt(inBand.totalFeeAtomic) > BigInt(refOnly.totalFeeAtomic), "an in-band live price (160) is used instead of the reference (150)");
  // The oracle having no answer falls back to the operator's reference, never to an unpriced fee.
  const silent = new GatewayPolicyEngine({
    programId: DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "cost-recovery", mintPolicy: "any",
    inspector: rentInspector(), solPriceUsd: 150, priceOracle: { async getUsdPrices() { return {}; } },
  });
  assert.equal((await silent.quoteAsync({ operation: "spend", mint: USDC_MINT_MAINNET })).totalFeeAtomic, refOnly.totalFeeAtomic);
});

test("Operation records are bound to their request, signatures come from the signed bytes, and the contract tells clients to verify on-chain", async () => {
  const op = parseOperatorSecretKey("6a".repeat(32));
  const nativeCard = generateEd25519Signer().signer.publicKey;
  let gate;
  let gated = false;
  const { executor, calls } = relayExecutorMock({
    async getAccountInfo(addr) { return addr === nativeCard ? cardAccountData({ assetKind: 0 }) : null; },
    async relayCard() {
      calls.card += 1;
      if (gated) await new Promise((res) => { gate = res; });
      return { status: "confirmed", signatures: ["cardSig"], finalSignature: "cardSig", slot: 4 };
    },
  });
  const policy = new GatewayPolicyEngine({ programId: DEFAULT_PROGRAM_ID, cluster: "devnet", feePayer: op.publicKey, pricingMode: "subsidized", maxRequestsPerMinute: 10_000 });
  const handler = createGatewayHandler({ sync: ledgerSync(), pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey }), policy, executor, logger: () => {} });
  const cardBody = (recipient, operationId) => ({
    operationId,
    instructionBase64: b64(cardPayIx()),
    accounts: [
      { pubkey: op.publicKey, isSigner: true, isWritable: true },
      { pubkey: nativeCard, isSigner: false, isWritable: true },
      { pubkey: recipient, isSigner: false, isWritable: true },
    ],
  });
  const alice = generateEd25519Signer().signer.publicKey;
  const mallory = generateEd25519Signer().signer.publicKey;

  const first = await handler(post("/v1/relay/card", signedCardBody(cardBody(alice, "op_shared_0001"))));
  assert.equal(first.status, 200);
  // Same id, same request: an idempotent replay of the stored outcome, with no second relay.
  const replay = await handler(post("/v1/relay/card", signedCardBody(cardBody(alice, "op_shared_0001"))));
  const replayBody = await replay.json();
  assert.equal(replayBody.idempotentReplay, true);
  assert.equal(replayBody.status, "confirmed");
  assert.equal(calls.card, 1);
  // Same id, different request: a conflict, never someone else's "confirmed".
  const conflict = await handler(post("/v1/relay/card", signedCardBody(cardBody(mallory, "op_shared_0001"))));
  assert.equal(conflict.status, 409);
  assert.equal((await conflict.json()).error, "OPERATION_ID_CONFLICT");
  assert.equal(calls.card, 1);
  // The stored record never exposes its fingerprint.
  const status = await (await handler(new Request("https://gw.test/v1/operations/op_shared_0001"))).json();
  assert.equal(status.status, "confirmed");
  assert.equal("requestHash" in status, false);

  // While a relay is running, the same request is "in progress" and a different one conflicts.
  gated = true;
  const running = handler(post("/v1/relay/card", signedCardBody(cardBody(alice, "op_running_0001"))));
  await new Promise((r) => setTimeout(r, 20));
  assert.equal((await handler(post("/v1/relay/card", signedCardBody(cardBody(alice, "op_running_0001"))))).status, 202);
  assert.equal((await handler(post("/v1/relay/card", signedCardBody(cardBody(mallory, "op_running_0001"))))).status, 409);
  gate();
  assert.equal((await running).status, 200);

  // The published contract states who is responsible for settlement truth.
  const { readFileSync } = await import("node:fs");
  const spec = JSON.parse(readFileSync(new URL("../../../spec/openapi.json", import.meta.url), "utf8"));
  for (const schema of ["RelayResponse", "OperationStatusResponse"]) {
    assert.match(spec.components.schemas[schema].description, /MUST confirm .* on Solana/i, `${schema} carries the normative verification text`);
  }
  assert.match(readFileSync(new URL("../../../README.md", import.meta.url), "utf8"), /MUST confirm .* on Solana/i);
  assert.equal(spec.components.schemas.RelayVaultRequest.properties.proofStateAccountIndex, undefined);
});

test("Errors are generic with an error id, only Audren program error codes are passed on, key parsing errors are redacted, and JSON responses carry nosniff with no-store on everything but the public ledger pages", async () => {
  const op = parseOperatorSecretKey("6b".repeat(32));
  const SECRET = "https://private-rpc.example/v1/SUPERSECRETKEY";
  const nativeCard = generateEd25519Signer().signer.publicKey;
  let cardError = new Error(`connect ECONNREFUSED ${SECRET}`);
  const logged = [];
  const { executor } = relayExecutorMock({
    async getAccountInfo(addr) { return addr === nativeCard ? cardAccountData({ assetKind: 0 }) : null; },
    async relayCard() { throw cardError; },
    async getOperatorBalanceLamports(priority) {
      if (priority === "relay") return 500_000_000n;
      throw new UpstreamError({ upstream: "rpc", method: "getBalance", kind: "rpc", upstreamDetail: `denied for ${SECRET}` });
    },
  });
  const policy = new GatewayPolicyEngine({ programId: DEFAULT_PROGRAM_ID, cluster: "devnet", feePayer: op.publicKey, pricingMode: "subsidized", maxRequestsPerMinute: 10_000 });
  const handler = createGatewayHandler({
    sync: ledgerSync(), pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey }), policy, executor,
    verifyProof: () => true, logger: (entry) => logged.push(entry),
  });
  const card = () => post("/v1/relay/card", signedCardBody({
    operationId: `op_${Math.random().toString(36).slice(2, 12)}`,
    instructionBase64: b64(cardPayIx()),
    accounts: [
      { pubkey: op.publicKey, isSigner: true, isWritable: true },
      { pubkey: nativeCard, isSigner: false, isWritable: true },
      { pubkey: op.publicKey, isSigner: false, isWritable: true },
    ],
  }));

  // An unexpected exception: generic body + error id; the detail is in the server log only.
  const internal = await handler(card());
  assert.equal(internal.status, 500);
  const internalBody = await internal.json();
  assert.equal(internalBody.error, "INTERNAL_ERROR");
  assert.match(internalBody.details.errorId, /^[0-9a-f]{16}$/);
  assert.doesNotMatch(JSON.stringify(internalBody), /SUPERSECRET|ECONNREFUSED/);
  const entry = logged.find((l) => l.errorId === internalBody.details.errorId);
  assert.ok(entry && entry.message.includes("ECONNREFUSED"), "the detail is logged under the same id");

  // Upstream RPC text never reaches the client...
  cardError = new UpstreamError({ upstream: "rpc", method: "sendTransaction", kind: "rpc", rpcCode: -32002, upstreamDetail: `Transaction simulation failed at ${SECRET}` });
  // A preflight refusal is the request's failure, not an RPC outage: 422, whichever program refused.
  const upstream = await handler(card());
  assert.equal(upstream.status, 422);
  const upstreamBody = await upstream.json();
  assert.equal(upstreamBody.error, "SETTLEMENT_REJECTED");
  assert.equal(upstreamBody.details.programErrorCode, undefined);
  assert.doesNotMatch(JSON.stringify(upstreamBody), /SUPERSECRET|simulation failed/);
  const refusal = logged.find((l) => l.errorId === upstreamBody.details.errorId);
  assert.ok(refusal && refusal.level === "warn" && refusal.upstreamDetail.includes("SUPERSECRET"), "the refusal is logged, with the RPC's detail, under the id the client got");
  // An RPC error that is not a preflight refusal is an upstream failure.
  cardError = new UpstreamError({ upstream: "rpc", method: "sendTransaction", kind: "rpc", rpcCode: -32005, upstreamDetail: `node is behind ${SECRET}` });
  const outage = await handler(card());
  assert.equal(outage.status, 503);
  const outageBody = await outage.json();
  assert.equal(outageBody.error, "RPC_UNAVAILABLE");
  assert.match(outageBody.details.errorId, /^[0-9a-f]{16}$/);
  assert.doesNotMatch(JSON.stringify(outageBody), /SUPERSECRET/);
  // ...except as a known Audren program error number.
  cardError = new UpstreamError({ upstream: "rpc", method: "sendTransaction", kind: "rpc", programErrorCode: 7141, upstreamDetail: `log line ${SECRET}` });
  const known = await handler(card());
  assert.equal(known.status, 422);
  const knownBody = await known.json();
  assert.equal(knownBody.error, "SETTLEMENT_REJECTED");
  assert.equal(knownBody.details.programErrorCode, 7141);
  assert.doesNotMatch(JSON.stringify(knownBody), /SUPERSECRET/);
  assert.ok(logged.some((l) => l.errorId === knownBody.details.errorId && l.name === "SETTLEMENT_REJECTED"), "a refused settlement leaves a log line");
  // A custom code outside the Audren range (another program's error) is not echoed.
  cardError = new UpstreamError({ upstream: "rpc", method: "sendTransaction", kind: "rpc", programErrorCode: 6001 });
  const foreign = await (await handler(card())).json();
  assert.equal(foreign.error, "RPC_UNAVAILABLE");
  assert.doesNotMatch(JSON.stringify(foreign), /6001/);

  // The real RPC client keeps the RPC's message and logs out of Error.message and extracts only the code.
  const rpc = new JsonRpcClient({
    url: "https://rpc.test",
    fetch: async () => new Response(JSON.stringify({
      jsonrpc: "2.0", id: 1,
      error: { code: -32002, message: `Transaction simulation failed: ${SECRET}: custom program error: 0x1be5`, data: { err: { InstructionError: [0, { Custom: 7141 }] }, logs: ["Program log: secret state"] } },
    })),
  });
  await assert.rejects(() => rpc.call("sendTransaction", ["AA=="]), (e) => {
    assert.ok(e instanceof UpstreamError);
    assert.equal(e.programErrorCode, 7141);
    assert.doesNotMatch(e.message, /SUPERSECRET|simulation|secret state/);
    return true;
  });

  // Health blockers describe the failure without the upstream's words.
  const health = await (await handler(new Request("https://gw.test/v1/health"))).json();
  assert.ok(health.blockers.some((b) => /operator SOL balance/.test(b)));
  assert.doesNotMatch(JSON.stringify(health), /SUPERSECRET|denied for/);

  // A malformed operator key raises one fixed message: no fragment of the secret, no parser error built from it.
  for (const bad of ['[12,34,"LEAKED-FRAGMENT"', "zz".repeat(32) + "LEAKEDFRAGMENT0OIl", "[1,2,3]", "5".repeat(200)]) {
    assert.throws(() => parseOperatorSecretKey(bad), (e) => {
      assert.equal(e.message, "RELAYER_SECRET_KEY is malformed (expected a 32- or 64-byte key as base58, hex, or a JSON byte array).");
      return true;
    });
  }

  // Every JSON response, success or error, forbids sniffing and caching.
  const responses = [
    await handler(new Request("https://gw.test/v1/info")),
    await handler(new Request("https://gw.test/v1/nope")),
    await handler(post("/v1/quote", "{bad")),
    await handler(post("/v1/quote", { operation: "spend", mint: SYSTEM_PROGRAM_ID })),
    await handler(new Request("https://gw.test/v1/info", { method: "OPTIONS" })),
    await handler(card()),
  ];
  for (const r of responses) {
    assert.equal(r.headers.get("x-content-type-options"), "nosniff");
    assert.equal(r.headers.get("cache-control"), "no-store");
  }
  // The raw ledger pages are public data and the one response a cache may keep, for two seconds.
  const pages = await handler(new Request("https://gw.test/v1/ledger/pages"));
  assert.equal(pages.headers.get("x-content-type-options"), "nosniff");
  assert.equal(pages.headers.get("cache-control"), pages.status === 200 ? "public, max-age=2" : "no-store");
});

test("Caller-keyed maps are bounded, in-flight operation records survive eviction, a malformed percent-escape is a 400", async () => {
  const op = parseOperatorSecretKey("6c".repeat(32));

  const lru = new LruMap(3);
  for (const k of ["a", "b", "c"]) lru.set(k, k);
  lru.get("a");
  lru.set("d", "d");
  assert.equal(lru.size, 3);
  assert.equal(lru.has("b"), false, "the least recently used entry is the one dropped");
  assert.equal(lru.has("a"), true);

  // Quoting many mints does not grow what /v1/info advertises (or any per-mint table without bound).
  const policy = new GatewayPolicyEngine({
    programId: DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "subsidized", mintPolicy: "any",
    inspector: rentInspector(), maxRequestsPerMinute: 100_000,
  });
  const { executor } = relayExecutorMock();
  const handler = createGatewayHandler({ sync: ledgerSync(), pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey }), policy, executor, logger: () => {} });
  const feeAtasBefore = Object.keys((await (await handler(new Request("https://gw.test/v1/info"))).json()).feeAtas).length;
  for (let i = 0; i < 40; i++) {
    assert.equal((await handler(post("/v1/quote", { operation: "spend", mint: generateEd25519Signer().signer.publicKey }))).status, 200);
  }
  const info = await (await handler(new Request("https://gw.test/v1/info"))).json();
  assert.equal(Object.keys(info.feeAtas).length, feeAtasBefore);

  // Operation store: terminal records are evicted first; unsettled ones never are.
  const store = new InMemoryOperationStore({ maxEntries: 3 });
  const rec = (operationId, status, revision = 1) => ({ operationId, revision, requestHash: "h", kind: "card", status, signatures: [], createdAtMs: Date.now(), updatedAtMs: Date.now() });
  store.set(rec("live-1", "in_progress"));
  store.set(rec("done-1", "confirmed"));
  store.set(rec("live-2", "submitted"));
  store.set(rec("new-1", "in_progress"));
  assert.equal(store.get("done-1"), null, "the settled record made room");
  assert.ok(store.get("live-1") && store.get("live-2") && store.get("new-1"));
  assert.throws(() => store.set(rec("new-2", "in_progress")), (e) => e.status === 503 && e.code === "OPERATIONS_BUSY");
  assert.ok(store.get("live-1") && store.get("live-2"), "another client's in-flight record is never dropped to admit a new one");
  assert.equal(store.set(rec("live-1", "confirmed", 2)), true);
  assert.equal(store.get("live-1").status, "confirmed", "an existing record can always be updated");

  const badEscape = await handler(new Request("https://gw.test/v1/operations/%E0%A4%A"));
  assert.equal(badEscape.status, 400);
  assert.equal((await badEscape.json()).error, "INVALID_OPERATION_ID");
});

test("Item 3.5: Whole-card lock contention (maxConcurrentCard >= 2), in-flight operationId 202, assertCardAccepts before lock/budget, and unresolved settlement", async () => {
  const op = parseOperatorSecretKey("6d".repeat(32));
  const nativeCard = generateEd25519Signer().signer.publicKey;
  let releaseFirst;
  let relayCalls = 0;
  let nextOutcome = { status: "confirmed", signatures: ["cardSig1"], finalSignature: "cardSig1", slot: 100 };
  const firstGate = new Promise((resolve) => { releaseFirst = resolve; });
  const { executor } = relayExecutorMock({
    async getAccountInfo(addr) { return addr === nativeCard ? cardAccountData({ assetKind: 0 }) : null; },
    async relayCard({ onBroadcast }) {
      relayCalls += 1;
      onBroadcast?.(nextOutcome.finalSignature, true);
      if (relayCalls === 1) await firstGate;
      return nextOutcome;
    },
  });
  const policy = new GatewayPolicyEngine({
    programId: DEFAULT_PROGRAM_ID,
    cluster: "devnet",
    feePayer: op.publicKey,
    pricingMode: "subsidized",
    maxRequestsPerMinute: 1_000,
  });
  const handler = createGatewayHandler({
    sync: ledgerSync(),
    // maxConcurrentCard >= 2 so the whole-card lock fires (409 RELAY_IN_FLIGHT) instead of global 503 SLOTS_BUSY!
    pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey, maxConcurrentCard: 2 }),
    policy,
    executor,
    logger: () => {},
  });

  const makeCardBody = (extra = {}) =>
    signedCardBody({
      instructionBase64: b64(cardPayIx()),
      accounts: [
        { pubkey: op.publicKey, isSigner: true, isWritable: true },
        { pubkey: nativeCard, isSigner: false, isWritable: true },
        { pubkey: op.publicKey, isSigner: false, isWritable: true },
      ],
      ...extra,
    });

  // 1. Invalid card signature fails via assertCardAccepts BEFORE whole-card lock or budget hold,
  //    and releases its optional operationId claim so a valid retry with the same operationId succeeds!
  const badBody = makeCardBody({ operationId: "op_card_retry_clean_1" });
  const badBytes = Buffer.from(badBody.instructionBase64, "base64");
  badBytes[badBytes.length - 1] ^= 0xff; // corrupt WOTS+ signature byte
  badBody.instructionBase64 = badBytes.toString("base64");
  const badRes = await handler(post("/v1/relay/card", badBody));
  assert.equal(badRes.status, 400);
  assert.equal((await badRes.json()).error, "INVALID_CARD_SIGNATURE");
  assert.equal(await policy.getDailySponsoredLamports(), 0n, "invalid card sig must hold zero daily budget");

  // 2. Start a valid relay using that same operationId -> succeeds past beginOperation and acquires whole-card lock
  const validWithOp = makeCardBody({ operationId: "op_card_retry_clean_1" });
  const inFlightP = handler(post("/v1/relay/card", validWithOp));
  await new Promise((r) => setTimeout(r, 25));

  // 3. Identical in-flight retry with the SAME operationId answers 202 status='in_progress'
  const dupOpRes = await handler(post("/v1/relay/card", validWithOp));
  assert.equal(dupOpRes.status, 202);
  const dupOpJson = await dupOpRes.json();
  assert.equal(dupOpJson.status, "in_progress");
  assert.equal(dupOpJson.operationId, "op_card_retry_clean_1");

  // 4. Concurrent request to the SAME card WITHOUT operationId reaches the held whole-card lock -> 409 RELAY_IN_FLIGHT (not 503!)
  const concurrentNoOp = await handler(post("/v1/relay/card", makeCardBody()));
  assert.equal(concurrentNoOp.status, 409);
  assert.equal((await concurrentNoOp.json()).error, "RELAY_IN_FLIGHT");

  // Release first relay and confirm it settled cleanly
  releaseFirst();
  const firstDone = await inFlightP;
  assert.equal(firstDone.status, 200);
  const firstJson = await firstDone.json();
  assert.equal(firstJson.status, "confirmed");
  assert.equal(firstJson.operationId, "op_card_retry_clean_1");

  // Exact replay after completion replays the stored confirmed outcome without invoking relayCard again
  const replayDone = await handler(post("/v1/relay/card", validWithOp));
  assert.equal(replayDone.status, 200);
  assert.equal((await replayDone.json()).finalSignature, "cardSig1");
  assert.equal(relayCalls, 1);

  // 5. Unresolved ("submitted") settlement retains operation record and serves it on GET /v1/operations/:id
  nextOutcome = { status: "submitted", signatures: ["cardSigUnresolved"], finalSignature: "cardSigUnresolved" };
  const unresolvedBody = makeCardBody({ operationId: "op_card_unresolved_1" });
  const unresolvedRes = await handler(post("/v1/relay/card", unresolvedBody));
  assert.equal(unresolvedRes.status, 200);
  assert.equal((await unresolvedRes.json()).status, "submitted");
  const polled = await handler(new Request("https://gw.test/v1/operations/op_card_unresolved_1"));
  assert.equal(polled.status, 200);
  assert.equal((await polled.json()).status, "submitted");
});

test("Item 4: Owner-verified session page cache, single cold retry on corruption, SolanaRpcGmaProvider owner check, and /v1/ledger/pages snapshotId interop", async () => {
  const addrs = createGmaAddressDeriver(DEFAULT_PROGRAM_ID, { epoch: 0 });
  const forest = new RedundantForestClient();

  // Build 260 leaves (LeafPage #0 full [256], LeafPage #1 active [4]) and 130 authenticated memos (MemoPage #0 full [128], MemoPage #1 active [2])
  const leafPages = [new Uint8Array(LEAF_PAGE_SIZE), new Uint8Array(LEAF_PAGE_SIZE)];
  for (let p = 0; p < 2; p++) {
    leafPages[p].set(TE.encode(MAGIC.LEAF), 0);
    const dv = new DataView(leafPages[p].buffer);
    dv.setUint32(8, 0, true);
    dv.setUint32(12, p, true);
    dv.setUint16(16, p === 0 ? 256 : 4, true);
  }
  for (let i = 0; i < 260; i++) {
    const cm = [i + 1, 11, 22, 33, 44, 55, 66, 77];
    forest.append(cm);
    const p = Math.floor(i / 256);
    const slot = i % 256;
    leafPages[p].set(digestToBytes(cm), LEAF_PAGE_HDR + slot * 32);
  }

  const memoPages = [new Uint8Array(COMPACT_MEMO_PAGE_SIZE), new Uint8Array(COMPACT_MEMO_PAGE_SIZE)];
  let memoHead = new Uint8Array(32);
  for (let p = 0; p < 2; p++) {
    memoPages[p].set(TE.encode(MAGIC.CMP), 0);
    const dv = new DataView(memoPages[p].buffer);
    dv.setUint32(8, 0, true);
    dv.setUint32(12, p, true);
    const count = p === 0 ? COMPACT_MEMO_CAP : 2;
    dv.setUint16(16, count, true);
    for (let i = 0; i < count; i++) {
      const ord = p * COMPACT_MEMO_CAP + i;
      const off = COMPACT_MEMO_HDR + i * COMPACT_MEMO_ENTRY;
      memoPages[p][off] = 0; // canonical tree_idx = 0
      dv.setUint32(off + 1, ord, true);
      memoPages[p][off + 5] = MEMO_FLAG.DEPOSIT_SB;
      memoPages[p][off + 6] = ord & 0xff;
      memoPages[p][off + 9] = (ord * 7) & 0xff;
      memoHead = computeHistoryChainStep(
        DOM_MEMO_CHAIN,
        DEFAULT_PROGRAM_ID,
        0,
        ord,
        memoHead,
        memoPages[p].subarray(off, off + COMPACT_MEMO_ENTRY),
      );
    }
  }

  const ctPage0 = new Uint8Array(CT_PAGE_SIZE);
  ctPage0.set(TE.encode(MAGIC.CTP), 0);
  new DataView(ctPage0.buffer).setUint16(16, CT_PAGE_HDR, true);

  const pool = new Uint8Array(MASP_POOL_SIZE);
  pool.set(TE.encode(MAGIC.POOL), 0);
  const pdv = new DataView(pool.buffer);
  pool[14] = forest.sealedCount;
  pdv.setUint32(16, forest.nextSeq, true);
  pool.set(forest.digits, 20);
  for (let i = 0; i < 44; i++) pdv.setUint32(MASP_ACT_BP_OFF + i * 4, forest.activeBasePos[i], true);
  for (let i = 0; i < 256; i++) pool.set(digestToBytes(forest.roots[i]), MASP_ROOTS_OFF + i * 32);

  const mkCfg = (authMemoCount, headBytes, authVer = POOL_CFG_AUTH_VERSION_V1) => {
    const cfg = new Uint8Array(POOL_CONFIG_SIZE);
    cfg.set(TE.encode(MAGIC.CFG), 0);
    const cdv = new DataView(cfg.buffer);
    cdv.setUint32(160, 1, true); // activeMemoPage = 1
    cdv.setUint32(164, 0, true); // activeCtPage = 0
    if (authVer === POOL_CFG_AUTH_VERSION_V1) {
      cfg.set(headBytes, POOL_CFG_MEMO_HEAD_OFF);
      cdv.setUint32(POOL_CFG_AUTH_MEMO_COUNT_OFF, authMemoCount, true);
      cfg[POOL_CFG_AUTH_VERSION_OFF] = POOL_CFG_AUTH_VERSION_V1;
    }
    return cfg;
  };
  let currentCfg = mkCfg(130, memoHead, POOL_CFG_AUTH_VERSION_V1);

  const store = () =>
    new Map([
      [addrs.maspPoolPda, pool],
      [addrs.poolConfigPda, currentCfg],
      [addrs.leafPagePda(0).address, leafPages[0]],
      [addrs.leafPagePda(1).address, leafPages[1]],
      [addrs.memoPagePda(0).address, memoPages[0]],
      [addrs.memoPagePda(1).address, memoPages[1]],
      [addrs.ctPagePda(0).address, ctPage0],
    ]);

  // 1. Owner-verified provider caches completed LeafPage #0 & MemoPage #0 on sync 1 and skips fetching them on sync 2!
  const fetchedHistory = [];
  const ownedProvider = {
    async getMultipleAccounts(keys) { return keys.map((k) => store().get(k) ?? null); },
    async getMultipleAccountsOwned(keys, expectedOwner) {
      assert.equal(expectedOwner, DEFAULT_PROGRAM_ID);
      fetchedHistory.push([...keys]);
      return keys.map((k) => store().get(k) ?? null);
    },
  };
  const cachedSync = new GmaSyncEngine(ownedProvider, addrs);
  const snap1 = await cachedSync.sync();
  assert.match(snap1.snapshotId, /^[0-9a-f]{64}$/);
  assert.ok(fetchedHistory.flat().includes(addrs.leafPagePda(0).address), "cold sync 1 fetches completed LeafPage #0");
  assert.ok(fetchedHistory.flat().includes(addrs.memoPagePda(0).address), "cold sync 1 fetches completed MemoPage #0");

  fetchedHistory.length = 0;
  const snap2 = await cachedSync.sync();
  assert.equal(snap2.snapshotId, snap1.snapshotId);
  assert.equal(fetchedHistory.flat().includes(addrs.leafPagePda(0).address), false, "warm sync 2 reuses cached LeafPage #0");
  assert.equal(fetchedHistory.flat().includes(addrs.memoPagePda(0).address), false, "warm sync 2 reuses cached MemoPage #0");
  assert.ok(fetchedHistory.flat().includes(addrs.leafPagePda(1).address), "warm sync 2 ALWAYS fetches active LeafPage #1");
  assert.ok(fetchedHistory.flat().includes(addrs.memoPagePda(1).address), "warm sync 2 ALWAYS fetches active MemoPage #1");

  // 2. Raw-only provider (no getMultipleAccountsOwned) NEVER caches completed pages!
  const rawFetched = [];
  const rawSync = new GmaSyncEngine(
    {
      async getMultipleAccounts(keys) {
        rawFetched.push([...keys]);
        return keys.map((k) => store().get(k) ?? null);
      },
    },
    addrs,
  );
  await rawSync.sync();
  rawFetched.length = 0;
  await rawSync.sync();
  assert.ok(rawFetched.flat().includes(addrs.leafPagePda(0).address), "raw-only provider stays on fresh reads");
  assert.ok(rawFetched.flat().includes(addrs.memoPagePda(0).address), "raw-only provider stays on fresh reads");

  // 3. Stale/corrupted cache entry triggers at most ONE cold retry inside runSync and recovers cleanly!
  // Simulate cached page mismatch by flipping a byte inside the private cache entry via a second sync after corrupting the live cache
  // (we verify by mutating a cached entry via an equivalent stale-chain swap: keep nextSeq identical, roll back authVersion to 0 and back, or tamper internal cache)
  const internalMap = cachedSync["pageCache"]["entries"];
  const leaf0Key = Array.from(internalMap.keys()).find((k) => k.endsWith("|leaf|0"));
  assert.ok(leaf0Key);
  internalMap.get(leaf0Key).data[LEAF_PAGE_HDR] ^= 0xff; // corrupt cached completed LeafPage #0
  fetchedHistory.length = 0;
  const recoveredSnap = await cachedSync.sync();
  assert.equal(recoveredSnap.snapshotId, snap1.snapshotId, "bounded single cold retry evicted corrupt cache and recovered!");
  assert.ok(fetchedHistory.flat().includes(addrs.leafPagePda(0).address), "cold retry re-fetched LeafPage #0 fresh");

  // 4. SolanaRpcGmaProvider.getMultipleAccountsOwned rejects foreign owner!
  const foreignRpcProvider = new SolanaRpcGmaProvider(
    "https://rpc.test",
    async () =>
      Response.json({
        jsonrpc: "2.0",
        id: 1,
        result: {
          value: [{ data: [Buffer.from(pool).toString("base64"), "base64"], owner: SYSTEM_PROGRAM_ID }],
        },
      }),
  );
  await assert.rejects(
    () => foreignRpcProvider.getMultipleAccountsOwned([addrs.maspPoolPda], DEFAULT_PROGRAM_ID),
    /owner mismatch/i,
  );

  // 5. GET /v1/ledger/pages snapshotId interop: omitted (old client) works, matching works, mismatched (even with same nextSeq!) returns 409 SNAPSHOT_CHANGED!
  const op = parseOperatorSecretKey("6e".repeat(32));
  const policy = new GatewayPolicyEngine({
    programId: DEFAULT_PROGRAM_ID,
    cluster: "devnet",
    feePayer: op.publicKey,
    pricingMode: "subsidized",
    maxRequestsPerMinute: 1_000,
  });
  const { executor } = relayExecutorMock();
  const handler = createGatewayHandler({
    sync: cachedSync,
    pool: new ProofBufSlotAllocator({ programId: DEFAULT_PROGRAM_ID, feePayer: op.publicKey }),
    policy,
    executor,
    logger: () => {},
  });

  // Old client omitting snapshotId
  const p0 = await handler(new Request("https://gw.test/v1/ledger/pages?limit=1"));
  assert.equal(p0.status, 200);
  const p0Json = await p0.json();
  assert.equal(p0Json.snapshotNextSeq, 260);
  assert.equal(p0Json.snapshotId, snap1.snapshotId);

  // New client passing matching snapshotId
  const p1 = await handler(new Request(`https://gw.test/v1/ledger/pages?fromLeafPage=1&snapshotNextSeq=260&snapshotId=${p0Json.snapshotId}`));
  assert.equal(p1.status, 200);

  // Malformed snapshotId -> 400 INVALID_REQUEST
  const badSnapId = await handler(new Request("https://gw.test/v1/ledger/pages?snapshotId=not-a-hex-digest"));
  assert.equal(badSnapId.status, 400);
  assert.equal((await badSnapId.json()).error, "INVALID_REQUEST");

  // Simulate history catch-up advancing PoolConfig (authVersion 0 -> 1 or authMemoCount change) WITHOUT changing nextSeq!
  currentCfg = mkCfg(0, new Uint8Array(32), 0); // different snapshotId, identical nextSeq=260!
  cachedSync.ledgerChanged();
  const shifted = await handler(
    new Request(`https://gw.test/v1/ledger/pages?fromLeafPage=1&snapshotNextSeq=260&snapshotId=${p0Json.snapshotId}`),
  );
  assert.equal(shifted.status, 409, "changed PoolConfig auth state with same nextSeq MUST return 409 SNAPSHOT_CHANGED");
  const shiftedJson = await shifted.json();
  assert.equal(shiftedJson.error, "SNAPSHOT_CHANGED");
  assert.equal(shiftedJson.details.snapshotNextSeq, 260);
  assert.notEqual(shiftedJson.details.snapshotId, p0Json.snapshotId);
});

test("Hardening regression: GmaSyncEngine retries cold moving-ledger snapshot races when MaspPool advances mid-sync", async () => {
  const addrs = createGmaAddressDeriver(DEFAULT_PROGRAM_ID);
  const s1 = buildMockEpochAccounts({ leafCount: 1 });
  const s2 = buildMockEpochAccounts({ leafCount: 2 });
  const leaf0Key = addrs.leafPagePda(0).address;
  const memo0Key = addrs.memoPagePda(0).address;
  const ct0Key = addrs.ctPagePda(0).address;

  let headerReads = 0;
  const racingProvider = {
    async getMultipleAccounts(keys) {
      if (keys[0] === addrs.maspPoolPda) headerReads++;
      // First header read returns s1 (nextSeq=1), while leaf fetch sees s2 (2 leaves -> mismatch!);
      // subsequent header re-read & retry see s2 (nextSeq=2) and converge!
      const cur = headerReads === 1 ? s1 : s2;
      return keys.map((k) => {
        if (k === addrs.maspPoolPda) return cur.pool;
        if (k === addrs.poolConfigPda) return cur.cfg;
        if (k === leaf0Key) return s2.leafPage;
        if (k === memo0Key) return cur.memoPage;
        if (k === ct0Key) return cur.ctPage;
        return null;
      });
    },
  };
  const sync = new GmaSyncEngine(racingProvider, addrs);
  const snap = await sync.sync({ force: true });
  assert.equal(snap.nextSeq, 2, "cold moving-ledger race must converge to nextSeq=2 instead of failing 503");
  assert.ok(headerReads >= 3, `expected header re-read + retry, got ${headerReads} header reads`);
});
