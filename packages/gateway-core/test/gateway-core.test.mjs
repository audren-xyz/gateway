import test from "node:test";
import assert from "node:assert/strict";
import {
  GmaSyncEngine,
  GatewayCommitmentTree,
  GatewayImtSequencer,
  ProofBufferPool,
  GatewayPolicyEngine,
  SolanaRpcRelayExecutor,
  SOLANA_TX_V1_MAX_SIZE,
  SOLANA_TX_SIZE_SIMD_0742,
  SOLANA_TX_SIZE_12KB,
  SOLANA_TX_V2_PREFIX,
  ML_DSA_44_TYPED_SIG_LEN,
  parseOperatorSecretKey,
  createGatewayHandler,
  createGmaAddressDeriver,
  DEFAULT_PROGRAM_ID,
  WSOL_MINT,
  USDC_MINT_MAINNET,
  USDT_MINT_MAINNET,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  deriveAssociatedTokenAddress,
  deriveDeterministicProofBuffers,
  buildCreateAccountWithSeedIx,
  measureV1TxSize,
  parseOnChainMintData,
  SolanaRpcMintInspector,
  grossUpForToken2022Fee,
  computeToken2022TransferFee,
  JupiterPriceOracle,
  bytesToHex,
  hexToBytes,
  POOL_LEN,
  PAGE_LEN,
  PAGE_HDR_LEN,
} from "../dist/index.js";

function makeFullPoolAndPages(ledgerFillBytes, kemPagesCount) {
  const cmTree = new GatewayCommitmentTree();
  const imt = new GatewayImtSequencer();

  const page = new Uint8Array(PAGE_LEN);
  page.set(new TextEncoder().encode("AUDRLEDG"), 0);
  const ldv = new DataView(page.buffer);
  ldv.setUint32(8, 0, true);
  let cur = PAGE_HDR_LEN;
  let i = 1;
  while (cur + 56 <= PAGE_HDR_LEN + ledgerFillBytes && cur + 56 <= PAGE_LEN) {
    ldv.setUint16(cur, 54, true);
    page[cur + 2] = 1; // Kind = Deposit
    const cm = new Uint8Array(32);
    new DataView(cm.buffer).setUint32(0, i++, true);
    page.set(cm, cur + 3);
    cmTree.appendBundleBytes(cm, new Uint8Array(32), new Uint8Array(32));
    cur += 56;
  }
  ldv.setUint32(12, cur, true);

  const kemPages = [];
  for (let kp = 0; kp < kemPagesCount; kp++) {
    const k = new Uint8Array(PAGE_LEN);
    k.set(new TextEncoder().encode("AUDRKEMP"), 0);
    const kdv = new DataView(k.buffer);
    kdv.setUint32(8, kp, true);
    let q = PAGE_HDR_LEN;
    const count = kp === 0 ? 9 : 1; // 10 KEM entries across 2 pages!
    for (let e = 0; e < count; e++) {
      kdv.setUint16(q, 1129, true);
      q += 2 + 1129;
    }
    kdv.setUint32(12, q, true);
    kemPages.push(k);
  }

  const pool = new Uint8Array(POOL_LEN);
  pool.set(new TextEncoder().encode("AUDRPOOL"), 0);
  pool[8] = 1;
  pool.set(cmTree.rootBytes(), 24);
  pool.set(imt.root(), 72);
  const pdv = new DataView(pool.buffer);
  pdv.setBigUint64(16, BigInt(i - 1), true);
  pdv.setUint32(112, 0, true);
  pdv.setUint32(116, Math.max(0, kemPagesCount - 1), true);
  return { pool, page, kemPages, cmTree, imt };
}

test("GmaSyncEngine uses base58 PDAs, verifies BOTH cm_root & nf_root, syncs ALL KemPages (#0 & #1), executes OpenPage, and relays via SolanaRpcRelayExecutor", async () => {
  const pid = "11111111111111111111111111111111";
  const addrs = createGmaAddressDeriver(pid);
  assert.ok(!addrs.ledgerPagePda(0).includes(":"), "Ledger PDA must be valid base58, not colon label");
  assert.ok(!addrs.kemPagePda(0).includes(":"), "Kem PDA must be valid base58, not colon label");

  const { pool, page, kemPages, cmTree, imt } = makeFullPoolAndPages(9000, 2);
  const fetched = [];
  const mockProvider = {
    async getMultipleAccounts(list) {
      fetched.push(...list);
      return list.map((a) => {
        if (a === addrs.poolPda) return pool;
        if (a === addrs.ledgerPagePda(0)) return page;
        if (a === addrs.kemPagePda(0)) return kemPages[0];
        if (a === addrs.kemPagePda(1)) return kemPages[1];
        return null;
      });
    },
  };

  const sync = new GmaSyncEngine(mockProvider, addrs);
  const snap = await sync.sync();
  assert.equal(snap.cmRootHex, bytesToHex(cmTree.rootBytes()));
  assert.equal(snap.nfRootHex, bytesToHex(imt.root()));
  assert.equal(snap.totalKems, 10, "Must sync ALL 10 KEM entries across BOTH KemPage #0 and #1!");
  assert.ok(fetched.includes(addrs.kemPagePda(0)) && fetched.includes(addrs.kemPagePda(1)));
  assert.ok(snap.ledgerPageFillPct >= 85);
  assert.equal(snap.preopenActions.length, 1);
  assert.equal(snap.preopenActions[0].targetPagePda, addrs.ledgerPagePda(1));

  // Verify executePreopenActions actually dispatches OpenPage!
  const submitted = [];
  const sigs = await sync.executePreopenActions(async (a) => {
    submitted.push(a);
    return `open_sig_${a.kind}_${a.targetSeq}`;
  });
  assert.deepEqual(sigs, ["open_sig_0_1"]);
  assert.equal(submitted[0].ixData[0], 0x03);

  // Verify real SolanaRpcRelayExecutor (passthrough + confirmation) over mocked JSON-RPC fetch!
  let sendCalls = 0;
  const executor = new SolanaRpcRelayExecutor({
    rpcUrl: "https://mock-rpc.local",
    async fetch(_url, init) {
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.method === "sendTransaction") {
        sendCalls++;
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `rpc_sig_${sendCalls}` }), { status: 200 });
      }
      if (body.method === "getSignatureStatuses") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [{ slot: 123456, err: null, confirmationStatus: "confirmed" }] } }),
          { status: 200 },
        );
      }
      throw new Error(`unexpected RPC method ${body.method}`);
    },
  });

  const bufPool = new ProofBufferPool(["BUF_0", "BUF_1"]);
  const policy = new GatewayPolicyEngine({
    cluster: "mainnet-beta",
    programId: DEFAULT_PROGRAM_ID,
    poolPda: addrs.poolPda,
    feePayer: DEFAULT_PROGRAM_ID,
    feeAta: DEFAULT_PROGRAM_ID,
    supportedMints: [WSOL_MINT, USDC_MINT_MAINNET],
    solPriceUsd: 200,
  });
  // Verify distinct per-mint fee ATAs & SOL -> USDC denomination conversion!
  const qWsol = policy.quote({ operation: "transact", mint: WSOL_MINT, kemCount: 0 });
  const qUsdc = policy.quote({ operation: "transact", mint: USDC_MINT_MAINNET, kemCount: 0 });
  assert.notEqual(qWsol.feeAta, qUsdc.feeAta, "WSOL and USDC must have distinct fee ATAs!");
  assert.equal(qWsol.feeDenomination, "lamports");
  assert.equal(qUsdc.feeDenomination, "micro-usdc");
  assert.notEqual(qWsol.totalFeeAtomic, qUsdc.totalFeeAtomic, "USDC quote must convert from lamports!");
  // Verify 3-output (/50) > 2-output (/64) rent amortization & card base >= 6,000 lamports
  const qWsol3 = policy.quote({ operation: "transact", mint: WSOL_MINT, kemCount: 0, nOut: 3 });
  assert.ok(BigInt(qWsol3.amortizedLedgerRentLamports) > BigInt(qWsol.amortizedLedgerRentLamports));
  const qCard = policy.quote({ operation: "card_pay", mint: WSOL_MINT });
  assert.equal(qCard.baseFeeLamports, "6000");

  const handler = createGatewayHandler({ sync, pool: bufPool, policy, executor });

  const rv = await handler(new Request("https://gw.test/v1/relay/vault", {
    method: "POST",
    body: JSON.stringify({
      kind: "transact",
      mode: 2,
      proofBase64: btoa("proof"),
      pubInputsBase64: btoa("pub"),
      settlementIxBase64: btoa("signed_tx_bytes"),
    }),
  }));
  assert.equal(rv.status, 200);
  const rvJson = await rv.json();
  assert.equal(rvJson.finalSignature, "rpc_sig_1");
  assert.equal(rvJson.status, "confirmed");
  assert.equal(rvJson.slot, 123456);
  assert.equal(bufPool.availableCount(), 2);

  const rc = await handler(new Request("https://gw.test/v1/relay/card", {
    method: "POST",
    body: JSON.stringify({ serializedTxBase64: btoa("card_tx_bytes") }),
  }));
  assert.equal(rc.status, 200);
  assert.equal((await rc.json()).finalSignature, "rpc_sig_2");

  // Verify FULL operator-signed chunked upload (0x04 + 0x05*N + 0x08 + 0x09) + confirmation!
  const opSeedHex = "11".repeat(32);
  const opSigner = parseOperatorSecretKey(opSeedHex);
  const sentTxTags = [];
  const opExecutor = new SolanaRpcRelayExecutor({
    rpcUrl: "https://mock-rpc.local",
    programId: DEFAULT_PROGRAM_ID,
    operatorSigner: opSigner,
    async fetch(_url, init) {
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.method === "getLatestBlockhash") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { blockhash: WSOL_MINT } } }), { status: 200 });
      }
      if (body.method === "getAccountInfo") {
        const buf = new Uint8Array(36_048);
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: { value: { owner: DEFAULT_PROGRAM_ID, lamports: 93_153_200, data: [Buffer.from(buf).toString("base64"), "base64"] } },
          }),
          { status: 200 },
        );
      }
      if (body.method === "getMultipleAccounts") {
        const ks = body.params?.[0] ?? [];
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: ks.map(() => ({ owner: SPL_TOKEN_PROGRAM_ID, lamports: 2039280, data: ["", "base64"] })) } }),
          { status: 200 },
        );
      }
      if (body.method === "sendTransaction") {
        const raw = Uint8Array.from(atob(body.params[0]), (c) => c.charCodeAt(0));
        assert.equal(raw[0], 0x81, "Operator must compile Solana Tx v1 (0x81)");
        assert.ok(raw.length <= 4096, "Compiled V1 tx must fit in 4,096 B");
        sentTxTags.push(raw.length);
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `op_sig_${sentTxTags.length}` }), { status: 200 });
      }
      if (body.method === "getSignatureStatuses") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [{ slot: 999999, err: null, confirmationStatus: "confirmed" }] } }),
          { status: 200 },
        );
      }
      throw new Error(`unexpected method ${body.method}`);
    },
  });
  const opRes = await opExecutor.relayVault({
    kind: "transact",
    mode: 2,
    bufferAddress: DEFAULT_PROGRAM_ID,
    sessionId: 7,
    proofBytes: new Uint8Array(28_586),
    pubInputsBytes: new Uint8Array(272),
    settlementIxBytes: new Uint8Array([0x09, 2, 0, 0, ...new Uint8Array(26 + 2080)]),
    settlementAccounts: [
      { pubkey: opSigner.publicKey, isSigner: true, isWritable: true },
      { pubkey: addrs.poolPda, isSigner: false, isWritable: true },
      { pubkey: DEFAULT_PROGRAM_ID, isSigner: false, isWritable: true },
      { pubkey: opSigner.publicKey, isSigner: false, isWritable: true },
      { pubkey: addrs.ledgerPagePda(0), isSigner: false, isWritable: true },
      { pubkey: "11111111111111111111111111111111", isSigner: false, isWritable: false },
    ],
  });
  assert.equal(opRes.status, "confirmed");
  assert.equal(opRes.slot, 999999);
  assert.equal(opRes.uploadTxCount, 8, "28,586 B proof -> 8 upload txs + 1 verify (0x08) + 1 settle (0x09) = 10 txs");
  assert.equal(opRes.signatures.length, 10);
});

test("ProofBufferPool enforces session-tokened release, renewal, lease exhaustion, and TTL reclaim", () => {
  const pool = new ProofBufferPool(["B1"], 100);
  const l1 = pool.acquire(1000);
  assert.ok(l1 && l1.bufferAddress === "B1");
  assert.equal(pool.acquire(1050), null);
  // Renew extends lease past original 1100 expiry
  assert.equal(pool.renew("B1", l1.sessionId, 1080), true);
  assert.equal(pool.acquire(1150), null);
  // After 1180 expiry, l2 acquires B1; stale l1 release MUST NOT evict l2!
  const l2 = pool.acquire(1200);
  assert.ok(l2 && l2.bufferAddress === "B1" && l2.sessionId !== l1.sessionId);
  pool.release("B1", l1.sessionId);
  assert.equal(pool.availableCount(1210), 0, "Stale sessionId release MUST NOT release newer lease!");
  pool.release("B1", l2.sessionId);
  assert.equal(pool.availableCount(1210), 1);
  assert.equal(hexToBytes("0011").length, 2);
});

test("Pass 2 hardening: missing KEM page fails closed, HTTP 503 fails closed, oversized settlement rejected BEFORE upload", async () => {
  const pid = "11111111111111111111111111111111";
  const addrs = createGmaAddressDeriver(pid);
  const { pool, page, kemPages } = makeFullPoolAndPages(200, 2);
  // C2: Missing KemPage #1 MUST reject!
  const missingKemSync = new GmaSyncEngine(
    {
      async getMultipleAccounts(list) {
        return list.map((a) => {
          if (a === addrs.poolPda) return pool;
          if (a === addrs.ledgerPagePda(0)) return page;
          if (a === addrs.kemPagePda(0)) return kemPages[0];
          return null;
        });
      },
    },
    addrs,
  );
  await assert.rejects(() => missingKemSync.sync(), /Missing KemPage #1/);
  // Fresh deposit-only pool with KemPage #0 uninitialized (null) MUST succeed cleanly (0 KEMs)!
  const { pool: pool1, page: page1 } = makeFullPoolAndPages(200, 1);
  const freshDepositSync = new GmaSyncEngine(
    {
      async getMultipleAccounts(list) {
        return list.map((a) => {
          if (a === addrs.poolPda) return pool1;
          if (a === addrs.ledgerPagePda(0)) return page1;
          return null;
        });
      },
    },
    addrs,
  );
  const freshSnap = await freshDepositSync.sync();
  assert.equal(freshSnap.totalKems, 0);
  assert.ok(freshSnap.nextBundleIdx > 0n);

  // C2 (page 0): When ledger contains a Transact referencing >=1 X-Wing KEM, missing KemPage #0 MUST fail closed!
  {
    const txCmTree = new GatewayCommitmentTree();
    const txImt = new GatewayImtSequencer();
    const nf0 = new Uint8Array(32); nf0[0] = 0x11;
    const nf1 = new Uint8Array(32); nf1[0] = 0x22;
    txImt.insert(nf0);
    txImt.insert(nf1);
    const cm0 = new Uint8Array(32); cm0[0] = 0x05;
    txCmTree.appendBundleBytes(cm0, new Uint8Array(32), new Uint8Array(32));
    const txPage = new Uint8Array(PAGE_LEN);
    txPage.set(new TextEncoder().encode("AUDRLEDG"), 0);
    const dv = new DataView(txPage.buffer);
    let q = PAGE_HDR_LEN;
    const rlen = 2 + 64 + 1 * (32 + 13);
    dv.setUint16(q, rlen, true); q += 2;
    txPage[q++] = 2; // Kind = Transact
    txPage[q++] = 1 | (1 << 2); // nOut = 1, nKem = 1!
    txPage.set(nf0, q); q += 32;
    txPage.set(nf1, q); q += 32;
    txPage.set(cm0, q); q += 32;
    q += 13;
    dv.setUint32(12, q, true);
    const txPool = new Uint8Array(POOL_LEN);
    txPool.set(new TextEncoder().encode("AUDRPOOL"), 0);
    txPool[8] = 1;
    new DataView(txPool.buffer).setBigUint64(16, 1n, true);
    txPool.set(txCmTree.rootBytes(), 24);
    txPool.set(txImt.root(), 72);
    const missingKem0Sync = new GmaSyncEngine(
      {
        async getMultipleAccounts(list) {
          return list.map((a) => {
            if (a === addrs.poolPda) return txPool;
            if (a === addrs.ledgerPagePda(0)) return txPage;
            return null;
          });
        },
      },
      addrs,
    );
    await assert.rejects(() => missingKem0Sync.sync(), /Missing KemPage #0/);
  }

  // C3 + H2: Confirmation HTTP 503 MUST NOT falsely report "confirmed" AND MUST preserve the broadcast signature as "submitted"!
  const failConfirmExec = new SolanaRpcRelayExecutor({
    rpcUrl: "https://mock-rpc.local",
    confirmTimeoutMs: 800,
    async fetch(_url, init) {
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.method === "sendTransaction") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "sig_unconfirmed" }), { status: 200 });
      }
      return new Response("Service Unavailable", { status: 503 });
    },
  });
  const unconfirmedRes = await failConfirmExec.relayCard({ serializedTxBytes: new Uint8Array([1, 2, 3]) });
  assert.equal(unconfirmedRes.status, "submitted");
  assert.equal(unconfirmedRes.finalSignature, "sig_unconfirmed");
  assert.deepEqual(unconfirmedRes.signatures, ["sig_unconfirmed"]);

  // H9: Oversized settlement (>4096 B) MUST fail BEFORE uploading any proof chunks (0 sendTransaction calls)!
  let sends = 0;
  const opSigner = parseOperatorSecretKey("22".repeat(32));
  const oversizedExec = new SolanaRpcRelayExecutor({
    rpcUrl: "https://mock-rpc.local",
    programId: DEFAULT_PROGRAM_ID,
    operatorSigner: opSigner,
    async fetch(_url, init) {
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.method === "sendTransaction") sends++;
      if (body.method === "getAccountInfo") {
        const buf = new Uint8Array(36_048);
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: { value: { owner: DEFAULT_PROGRAM_ID, lamports: 93_153_200, data: [Buffer.from(buf).toString("base64"), "base64"] } },
          }),
          { status: 200 },
        );
      }
      if (body.method === "getMultipleAccounts") {
        const ks = body.params?.[0] ?? [];
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: ks.map(() => null) } }), { status: 200 });
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { blockhash: WSOL_MINT } } }), { status: 200 });
    },
  });
  await assert.rejects(
    () =>
      oversizedExec.relayVault({
        kind: "escrow",
        mode: 2,
        bufferAddress: DEFAULT_PROGRAM_ID,
        sessionId: 1,
        proofBytes: new Uint8Array(28_586),
        pubInputsBytes: new Uint8Array(272),
        settlementIxBytes: (() => {
          const b = new Uint8Array(4_000);
          b[0] = 0x0a;
          return b;
        })(),
        settlementAccounts: Array.from({ length: 20 }, (_, i) => ({
          pubkey: i === 0 ? opSigner.publicKey : i === 1 ? addrs.poolPda : DEFAULT_PROGRAM_ID,
          isSigner: i === 0,
          isWritable: true,
        })),
      }),
    /requires.*4096|exceeds.*4,096|4096/i,
  );
  assert.equal(sends, 0, "Oversized settlement MUST fail BEFORE any upload sendTransaction!");
});

test("Idempotent operationId prevents duplicate relay submissions and exposes GET /v1/operations/:id", async () => {
  const pid = DEFAULT_PROGRAM_ID;
  const addrs = createGmaAddressDeriver(pid);
  const { pool, page, kemPages } = makeFullPoolAndPages(200, 1);
  const sync = new GmaSyncEngine(
    {
      async getMultipleAccounts(list) {
        return list.map((a) => {
          if (a === addrs.poolPda) return pool;
          if (a === addrs.ledgerPagePda(0)) return page;
          if (a === addrs.kemPagePda(0)) return kemPages[0];
          return null;
        });
      },
    },
    addrs,
  );
  await sync.sync();
  let vaultCalls = 0;
  let cardCalls = 0;
  const handler = createGatewayHandler({
    sync,
    pool: new ProofBufferPool(["Buf1"]),
    policy: new GatewayPolicyEngine({
      cluster: "devnet",
      programId: pid,
      poolPda: addrs.poolPda,
      feePayer: pid,
      feeAtas: { [WSOL_MINT]: pid },
      supportedMints: [WSOL_MINT],
    }),
    executor: {
      isOperatorSigned: true,
      async relayVault() {
        vaultCalls++;
        return { status: "confirmed", signatures: ["u1", "v1", "s1"], finalSignature: "s1", slot: 42, uploadTxCount: 1 };
      },
      async relayCard() {
        cardCalls++;
        return { status: "confirmed", signatures: ["c1"], finalSignature: "c1", slot: 43 };
      },
    },
  });

  // 1. Vault relay with operationId executes once and replays idempotently!
  const vaultBody = JSON.stringify({
    operationId: "op_vault_1234",
    kind: "transact",
    mode: 2,
    proofBase64: "AA==",
    pubInputsBase64: "AA==",
    settlementIxBase64: "AA==",
  });
  const r1 = await (await handler(new Request("https://gw.test/v1/relay/vault", { method: "POST", body: vaultBody }))).json();
  const r2 = await (await handler(new Request("https://gw.test/v1/relay/vault", { method: "POST", body: vaultBody }))).json();
  assert.equal(vaultCalls, 1, "Idempotent retry MUST NOT re-execute vault relay!");
  assert.equal(r1.finalSignature, "s1");
  assert.equal(r2.finalSignature, "s1");
  assert.equal(r2.idempotentReplay, true);

  // 2. GET /v1/operations/:id recovers exact operation state; unknown returns 404!
  const opGet = await (await handler(new Request("https://gw.test/v1/operations/op_vault_1234"))).json();
  assert.equal(opGet.status, "confirmed");
  assert.equal(opGet.finalSignature, "s1");
  assert.equal((await handler(new Request("https://gw.test/v1/operations/op_unknown_999"))).status, 404);

  // 3. Card relay with operationId is also idempotent!
  const cardBody = JSON.stringify({ operationId: "op_card_5678", serializedTxBase64: "AQID" });
  const c1 = await (await handler(new Request("https://gw.test/v1/relay/card", { method: "POST", body: cardBody }))).json();
  const c2 = await (await handler(new Request("https://gw.test/v1/relay/card", { method: "POST", body: cardBody }))).json();
  assert.equal(cardCalls, 1);
  assert.equal(c1.finalSignature, "c1");
  assert.equal(c2.idempotentReplay, true);
});

test("Multi-asset & zero-config hardening: Token-2022 TLV, unpriced 422, subsidized cap, pre-upload fee enforcement, CORS, atomic seeded buffer + ATA", async () => {
  const pid = DEFAULT_PROGRAM_ID;
  const addrs = createGmaAddressDeriver(pid);
  const opSigner = parseOperatorSecretKey("33".repeat(32));
  const { pool, page, kemPages } = makeFullPoolAndPages(200, 1);
  const sync = new GmaSyncEngine(
    {
      async getMultipleAccounts(list) {
        return list.map((a) => {
          if (a === addrs.poolPda) return pool;
          if (a === addrs.ledgerPagePda(0)) return page;
          if (a === addrs.kemPagePda(0)) return kemPages[0];
          return null;
        });
      },
    },
    addrs,
  );
  await sync.sync();

  // 1. Token-2022 mint TLV parser: PermanentDelegate rejected, 5% TransferFee parsed + gross-up exact!
  const permDelData = new Uint8Array(166 + 4 + 32);
  permDelData[44] = 6;
  permDelData[45] = 1;
  permDelData[165] = 1;
  new DataView(permDelData.buffer).setUint16(166, 12, true); // PermanentDelegate
  new DataView(permDelData.buffer).setUint16(168, 32, true);
  permDelData[170] = 7; // non-zero delegate pubkey
  const pdMint = parseOnChainMintData("PermDelMint11111111111111111111111111111111", TOKEN_2022_PROGRAM_ID, permDelData);
  assert.equal(pdMint.hasPermanentDelegate, true);
  assert.ok(pdMint.unsupportedReason?.includes("PermanentDelegate"));

  const feeData = new Uint8Array(166 + 4 + 108);
  feeData[44] = 6;
  feeData[45] = 1;
  feeData[165] = 1;
  const fdv = new DataView(feeData.buffer);
  fdv.setUint16(166, 1, true); // TransferFeeConfig
  fdv.setUint16(168, 108, true);
  fdv.setBigUint64(170 + 90 + 8, 1_000_000_000n, true); // newer max fee
  fdv.setUint16(170 + 90 + 16, 500, true); // 5% = 500 bps
  const t22FeeMint = parseOnChainMintData("FeeMint111111111111111111111111111111111111", TOKEN_2022_PROGRAM_ID, feeData);
  assert.equal(t22FeeMint.hasPermanentDelegate, false);
  assert.equal(t22FeeMint.transferFeeBps, 500);
  assert.equal(t22FeeMint.ataSpace, 182);
  const gross = grossUpForToken2022Fee(10_000n, 500, 1_000_000_000n);
  assert.ok(gross - computeToken2022TransferFee(gross, 500, 1_000_000_000n) >= 10_000n);

  // 2. Deterministic CreateAccountWithSeed buffers + exact 104-byte instruction layout
  const detBufs = deriveDeterministicProofBuffers(opSigner.publicKey, pid, 2);
  assert.equal(detBufs.length, 2);
  assert.notEqual(detBufs[0].address, detBufs[1].address);
  const seedIx = buildCreateAccountWithSeedIx({
    payer: opSigner.publicKey,
    newAccount: detBufs[0].address,
    base: detBufs[0].base,
    seed: detBufs[0].seed,
    lamports: 93_153_200n,
    space: 36_048,
    owner: pid,
  });
  assert.equal(seedIx.data.length, 104); // 4+32+8+12+8+8+32 = 104 B!

  // 3. Cost-recovery policy with mock inspector:
  //    - rejects PermanentDelegate (422 UNSUPPORTED_MINT)
  //    - rejects unpriced unknown mint (422 UNPRICED_MINT — NO silent lamports fallback!)
  //    - quotes Token-2022 TransferFee mint when priced via operator rate, deriving Token-2022 ATA + gross-up!
  //    - enforces fee & feeAta BEFORE uploading chunk 0 (402 FEE_REQUIRED / 402 INSUFFICIENT_FEE / 422 INVALID_FEE_ACCOUNT)
  const customT22Mint = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"; // valid 32B base58
  const unpricedSplMint = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN";
  const mockInspector = {
    async inspectMint(m) {
      if (m === pdMint.mint) return pdMint;
      if (m === customT22Mint) return { ...t22FeeMint, mint: customT22Mint };
      if (m === WSOL_MINT) return parseOnChainMintData(WSOL_MINT, SPL_TOKEN_PROGRAM_ID, Object.assign(new Uint8Array(82), { 44: 9, 45: 1 }));
      return parseOnChainMintData(m, SPL_TOKEN_PROGRAM_ID, Object.assign(new Uint8Array(82), { 44: 6, 45: 1 }));
    },
    async getAccountInfo() {
      return null; // Simulate missing fee ATA to verify ATA rent inclusion!
    },
    async getMultipleAccountInfos(xs) {
      return xs.map(() => null);
    },
    async getBalanceLamports() {
      return 500_000_000n;
    },
    async getMinimumBalanceForRentExemption(space) {
      return BigInt(space + 128) * 2575n;
    },
  };

  let relayExecCalls = 0;
  const costPolicy = new GatewayPolicyEngine({
    cluster: "mainnet-beta",
    programId: pid,
    poolPda: addrs.poolPda,
    feePayer: opSigner.publicKey,
    mintPolicy: "any",
    pricingMode: "cost-recovery",
    solPriceUsd: 160,
    mintRates: { [customT22Mint]: { usdPrice: 1.0 } },
    corsOrigins: ["https://audren.xyz"],
    inspector: mockInspector,
  });

  const costHandler = createGatewayHandler({
    sync,
    pool: new ProofBufferPool([], 120_000, detBufs),
    policy: costPolicy,
    executor: {
      isOperatorSigned: true,
      async getOperatorBalanceLamports() {
        return 500_000_000n;
      },
      async relayVault() {
        relayExecCalls++;
        return { status: "confirmed", signatures: ["s1"], finalSignature: "s1", slot: 77 };
      },
      async relayCard() {
        return { status: "confirmed", signatures: ["c1"], finalSignature: "c1", slot: 78 };
      },
    },
  });

  // CORS enforcement blocks disallowed origin with 403
  const badOrigin = await costHandler(new Request("https://gw.test/v1/info", { headers: { origin: "https://evil.test" } }));
  assert.equal(badOrigin.status, 403);
  const okOrigin = await costHandler(new Request("https://gw.test/v1/info", { headers: { origin: "https://audren.xyz" } }));
  assert.equal(okOrigin.status, 200);
  assert.equal(okOrigin.headers.get("access-control-allow-origin"), "https://audren.xyz");

  // Health reports ready=true & balance
  const h = await (await costHandler(new Request("https://gw.test/v1/health"))).json();
  assert.equal(h.ready, true);
  assert.deepEqual(h.blockers, []);
  assert.equal(h.operatorBalanceLamports, "500000000");

  // PermanentDelegate mint rejected 422 UNSUPPORTED_MINT
  const rPd = await costHandler(
    new Request("https://gw.test/v1/quote", {
      method: "POST",
      body: JSON.stringify({ operation: "transact", mint: pdMint.mint }),
    }),
  );
  assert.equal(rPd.status, 422);
  assert.equal((await rPd.json()).error, "UNSUPPORTED_MINT");

  // Unpriced SPL mint rejected 422 UNPRICED_MINT (never mispriced as lamports!)
  const rUn = await costHandler(
    new Request("https://gw.test/v1/quote", {
      method: "POST",
      body: JSON.stringify({ operation: "transact", mint: unpricedSplMint }),
    }),
  );
  assert.equal(rUn.status, 422);
  assert.equal((await rUn.json()).error, "UNPRICED_MINT");

  // Token-2022 TransferFee mint priced cleanly with Token-2022 ATA + missing ATA rent!
  const rT22 = await costHandler(
    new Request("https://gw.test/v1/quote", {
      method: "POST",
      body: JSON.stringify({ operation: "transact", mint: customT22Mint, createRecipientAta: true }),
    }),
  );
  assert.equal(rT22.status, 200);
  const qT22 = await rT22.json();
  assert.equal(qT22.tokenProgram, TOKEN_2022_PROGRAM_ID);
  assert.equal(qT22.feeAta, deriveAssociatedTokenAddress(opSigner.publicKey, customT22Mint, TOKEN_2022_PROGRAM_ID));
  assert.equal(qT22.feeAtaExists, false);
  assert.ok(BigInt(qT22.ataCreationRentLamports) > 0n);
  assert.equal(qT22.feeDenomination, "atomic");
  assert.equal(qT22.transferFeeBps, 500);

  // Pre-upload fee enforcement: modified client sending fee=0 to cost-recovery gateway is REJECTED 402 BEFORE relay!
  const zeroFeePub = new Uint8Array(272);
  const zeroFeeIx = new Uint8Array([0x09, 2, 0, 0, ...new Uint8Array(26 + 2080)]);
  const rBypass = await costHandler(
    new Request("https://gw.test/v1/relay/vault", {
      method: "POST",
      body: JSON.stringify({
        kind: "transact",
        mode: 2,
        proofBase64: Buffer.from(new Uint8Array(64)).toString("base64"),
        pubInputsBase64: Buffer.from(zeroFeePub).toString("base64"),
        settlementIxBase64: Buffer.from(zeroFeeIx).toString("base64"),
        settlementAccounts: [
          { pubkey: opSigner.publicKey, isSigner: true, isWritable: true },
          { pubkey: addrs.poolPda, isSigner: false, isWritable: true },
          { pubkey: pid, isSigner: false, isWritable: true },
          { pubkey: opSigner.publicKey, isSigner: false, isWritable: true },
          { pubkey: addrs.ledgerPagePda(0), isSigner: false, isWritable: true },
          { pubkey: "11111111111111111111111111111111", isSigner: false, isWritable: false },
        ],
      }),
    }),
  );
  assert.equal(rBypass.status, 402);
  assert.equal(relayExecCalls, 0, "Fee bypass MUST be rejected BEFORE calling executor!");

  // 4. Subsidized policy accepts ANY compatible mint (even unpriced!) at totalFeeAtomic="0" and enforces daily SOL cap!
  const subPolicy = new GatewayPolicyEngine({
    cluster: "devnet",
    programId: pid,
    poolPda: addrs.poolPda,
    feePayer: opSigner.publicKey,
    mintPolicy: "any",
    pricingMode: "subsidized",
    maxDailySponsoredLamports: 1_000_000n,
    inspector: mockInspector,
  });
  const qSub = await subPolicy.quoteAsync({ operation: "transact", mint: unpricedSplMint, kemCount: 1 });
  assert.equal(qSub.totalFeeAtomic, "0");
  assert.equal(qSub.pricingSource, "subsidized");
  assert.ok(BigInt(qSub.amortizedKemRentLamports) > 0n, "Transparent underlying rent still reported in subsidized mode");
  subPolicy.reserveSponsoredLamports(900_000n);
  assert.throws(() => subPolicy.reserveSponsoredLamports(200_000n), /daily sponsorship budget/i);

  // 5. measureV1TxSize does not throw even above 4,096 B
  const huge = measureV1TxSize({
    feePayer: opSigner.publicKey,
    instructions: [{ programId: pid, keys: [], data: new Uint8Array(5000) }],
  });
  assert.equal(huge.fits, false);
  assert.ok(huge.wireLength > 4096);

  // 6. Token-2022 maximumFee === 0n caps transfer fee to exact 0n (never treats 0n as uncapped!)
  assert.equal(computeToken2022TransferFee(1_000_000n, 500, 0n), 0n);
  assert.equal(grossUpForToken2022Fee(10_000n, 500, 0n), 10_000n);

  // 7. Strict quote parameter validation & quote-scope binding (rejects kemCount=-1 and cheap card_pay quote on transact!)
  const badKem = await costHandler(
    new Request("https://gw.test/v1/quote", {
      method: "POST",
      body: JSON.stringify({ operation: "transact", mint: WSOL_MINT, kemCount: -1 }),
    }),
  );
  assert.equal(badKem.status, 400);
  const qCard = await (
    await costHandler(
      new Request("https://gw.test/v1/quote", {
        method: "POST",
        body: JSON.stringify({ operation: "card_pay", mint: WSOL_MINT }),
      }),
    )
  ).json();
  const wsolFeeAta = deriveAssociatedTokenAddress(opSigner.publicKey, WSOL_MINT, SPL_TOKEN_PROGRAM_ID);
  const cheapPub = new Uint8Array(272);
  new DataView(cheapPub.buffer).setBigUint64(232, BigInt(qCard.totalFeeAtomic), true);
  const txWithFeeIx = new Uint8Array([0x09, 2, 1, 0x04, ...new Uint8Array(26 + 2080)]);
  const rCheapSub = await costHandler(
    new Request("https://gw.test/v1/relay/vault", {
      method: "POST",
      body: JSON.stringify({
        kind: "transact",
        mode: 2,
        quoteId: qCard.quoteId,
        proofBase64: Buffer.from(new Uint8Array(64)).toString("base64"),
        pubInputsBase64: Buffer.from(cheapPub).toString("base64"),
        settlementIxBase64: Buffer.from(txWithFeeIx).toString("base64"),
        settlementAccounts: [
          { pubkey: opSigner.publicKey, isSigner: true, isWritable: true },
          { pubkey: addrs.poolPda, isSigner: false, isWritable: true },
          { pubkey: pid, isSigner: false, isWritable: true },
          { pubkey: opSigner.publicKey, isSigner: false, isWritable: true },
          { pubkey: addrs.ledgerPagePda(0), isSigner: false, isWritable: true },
          { pubkey: "11111111111111111111111111111111", isSigner: false, isWritable: false },
          { pubkey: addrs.kemPagePda(0), isSigner: false, isWritable: true },
          { pubkey: "11111111111111111111111111111111", isSigner: false, isWritable: false },
          { pubkey: pid, isSigner: false, isWritable: false },
          { pubkey: pid, isSigner: false, isWritable: true },
          { pubkey: WSOL_MINT, isSigner: false, isWritable: false },
          { pubkey: wsolFeeAta, isSigner: false, isWritable: true },
          { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
          { pubkey: pid, isSigner: false, isWritable: true },
        ],
      }),
    }),
  );
  assert.equal(rCheapSub.status, 422);
  assert.equal((await rCheapSub.json()).error, "QUOTE_OPERATION_MISMATCH");

  // 8. Paid 0x0B Full Exit flag parity (`EXIT_FLAG_HAS_FEE=0x08`, `EXIT_FLAG_NEXT_LEDGER=0x10`, `EXIT_FLAG_TOKEN_2022=0x20`, `EXIT_FLAG_UNWRAP_SOL=0x40`)
  //    MUST succeed across SOL (UNWRAP_SOL | HAS_FEE), USDC (HAS_FEE), AND Token-2022 (TOKEN_2022 | HAS_FEE)!
  const usdcMint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  for (const tc of [
    { label: "SOL", mint: WSOL_MINT, tp: SPL_TOKEN_PROGRAM_ID, flags: 0x08 | 0x40, unwrap: true },
    { label: "USDC", mint: usdcMint, tp: SPL_TOKEN_PROGRAM_ID, flags: 0x08, unwrap: false },
    { label: "T22", mint: customT22Mint, tp: TOKEN_2022_PROGRAM_ID, flags: 0x08 | 0x20, unwrap: false },
  ]) {
    const qExit = await (
      await costHandler(
        new Request("https://gw.test/v1/quote", {
          method: "POST",
          body: JSON.stringify({ operation: "exit", mint: tc.mint }),
        }),
      )
    ).json();
    const exitPub = new Uint8Array(272);
    new DataView(exitPub.buffer).setBigUint64(232, BigInt(qExit.totalFeeAtomic), true);
    const exitIx = new Uint8Array([0x0b, tc.flags, 2, ...new Uint8Array(64)]);
    const exitAccs = [
      { pubkey: opSigner.publicKey, isSigner: true, isWritable: true },
      { pubkey: addrs.poolPda, isSigner: false, isWritable: true },
      { pubkey: detBufs[0].address, isSigner: false, isWritable: true },
      { pubkey: pid, isSigner: false, isWritable: false },
      { pubkey: pid, isSigner: false, isWritable: true },
      { pubkey: tc.mint, isSigner: false, isWritable: false },
      { pubkey: opSigner.publicKey, isSigner: false, isWritable: true },
      { pubkey: tc.tp, isSigner: false, isWritable: false },
      { pubkey: pid, isSigner: false, isWritable: true },
      { pubkey: addrs.ledgerPagePda(0), isSigner: false, isWritable: true },
      { pubkey: "11111111111111111111111111111111", isSigner: false, isWritable: false },
    ];
    if (tc.unwrap) {
      exitAccs.push(
        { pubkey: pid, isSigner: false, isWritable: true },
        { pubkey: pid, isSigner: false, isWritable: true },
      );
    }
    exitAccs.push({ pubkey: qExit.feeAta, isSigner: false, isWritable: true });
    const rExit = await costHandler(
      new Request("https://gw.test/v1/relay/vault", {
        method: "POST",
        body: JSON.stringify({
          kind: "exit",
          mode: 2,
          quoteId: qExit.quoteId,
          proofBase64: Buffer.from(new Uint8Array(64)).toString("base64"),
          pubInputsBase64: Buffer.from(exitPub).toString("base64"),
          settlementIxBase64: Buffer.from(exitIx).toString("base64"),
          settlementAccounts: exitAccs,
        }),
      }),
    );
    assert.equal(rExit.status, 200, `${tc.label} paid 0x0B Exit MUST pass pre-upload validation!`);
  }

  // 9. JupiterPriceOracle v3 schema (`{ [mint]: { usdPrice } }`) + custom usdPrice rate fetches live SOL price!
  const v3Oracle = new JupiterPriceOracle({
    fetch: async () =>
      new Response(
        JSON.stringify({
          [WSOL_MINT]: { usdPrice: 55.5, decimals: 9 },
          [unpricedSplMint]: { usdPrice: 0.25, decimals: 6 },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
  });
  const livePolicy = new GatewayPolicyEngine({
    cluster: "mainnet-beta",
    programId: pid,
    poolPda: addrs.poolPda,
    feePayer: opSigner.publicKey,
    mintPolicy: "any",
    pricingMode: "cost-recovery",
    mintRates: { [customT22Mint]: { usdPrice: 1.0 } }, // NO fixed solPriceUsd!
    inspector: mockInspector,
    priceOracle: v3Oracle,
  });
  const qCustomLive = await livePolicy.quoteAsync({ operation: "transact", mint: customT22Mint });
  assert.equal(qCustomLive.pricingSource, "operator-rate");
  assert.ok(BigInt(qCustomLive.totalFeeAtomic) > 0n);
  const qMarketLive = await livePolicy.quoteAsync({ operation: "transact", mint: unpricedSplMint });
  assert.equal(qMarketLive.pricingSource, "jupiter-price");
  assert.ok(BigInt(qMarketLive.totalFeeAtomic) > 0n);

  // 10. Health readiness accounts for unprovisioned buffer rent (0.02 SOL + 2 missing buffers => ready=false!)
  const lowBalHandler = createGatewayHandler({
    sync,
    pool: new ProofBufferPool([], 120_000, detBufs),
    policy: costPolicy,
    executor: {
      isOperatorSigned: true,
      async getOperatorBalanceLamports() {
        return 20_000_000n; // 0.020 SOL — NOT enough for 2 x 0.0932 SOL buffers!
      },
      async countMissingBuffers() {
        return 2;
      },
      async relayVault() {
        return { status: "confirmed", signatures: ["s"], finalSignature: "s" };
      },
      async relayCard() {
        return { status: "confirmed", signatures: ["c"], finalSignature: "c" };
      },
    },
  });
  const lowHealth = await (await lowBalHandler(new Request("https://gw.test/v1/health"))).json();
  assert.equal(lowHealth.ready, false);
  assert.ok(lowHealth.blockers.some((b) => b.includes("auto-provision 2 proof buffer")));

  // 11. /v1/relay/card rejects non-card opcode (e.g. 0x0C CloseProofBuf!) AND unpaid ensureAtas in cost-recovery!
  const badCardOp = await costHandler(
    new Request("https://gw.test/v1/relay/card", {
      method: "POST",
      body: JSON.stringify({
        instructionBase64: Buffer.from([0x0c]).toString("base64"),
        accounts: [{ pubkey: opSigner.publicKey, isSigner: true, isWritable: true }],
      }),
    }),
  );
  assert.equal(badCardOp.status, 400);
  const badCardAta = await costHandler(
    new Request("https://gw.test/v1/relay/card", {
      method: "POST",
      body: JSON.stringify({
        instructionBase64: Buffer.from([0x13, 0, 0, 0, 0]).toString("base64"),
        accounts: [{ pubkey: opSigner.publicKey, isSigner: true, isWritable: true }],
        ensureAtas: [{ owner: opSigner.publicKey, mint: usdcMint }],
      }),
    }),
  );
  assert.equal(badCardAta.status, 402);

  // 12. Partial SPL & Token-2022 withdrawal with EXISTING recipient ATA passes (counts ONLY missing ATAs on-chain!)
  //     while genuinely missing recipient ATA under a 1-ATA quote still fails 422 QUOTE_SCOPE_MISMATCH!
  const escOwner = parseOperatorSecretKey(JSON.stringify(Array.from({ length: 32 }, (_, i) => 0x41 + i))).publicKey;
  const dstOwner = parseOperatorSecretKey(JSON.stringify(Array.from({ length: 32 }, (_, i) => 0x51 + i))).publicKey;
  const existingSet = new Set([
    deriveAssociatedTokenAddress(dstOwner, usdcMint, SPL_TOKEN_PROGRAM_ID),
    deriveAssociatedTokenAddress(dstOwner, customT22Mint, TOKEN_2022_PROGRAM_ID),
  ]);
  const ataAwareHandler = createGatewayHandler({
    sync,
    pool: new ProofBufferPool([], 120_000, detBufs),
    policy: costPolicy,
    executor: {
      isOperatorSigned: true,
      async getOperatorBalanceLamports() {
        return 500_000_000n;
      },
      async findMissingAccounts(addresses) {
        return addresses.filter((a) => !existingSet.has(a));
      },
      async relayVault() {
        return { status: "confirmed", signatures: ["s-esc"], finalSignature: "s-esc", slot: 99 };
      },
      async relayCard() {
        return { status: "confirmed", signatures: ["c-esc"], finalSignature: "c-esc", slot: 100 };
      },
    },
  });
  for (const tc of [
    { label: "USDC", mint: usdcMint, tp: SPL_TOKEN_PROGRAM_ID, flags: 0x04 | 0x20 },
    { label: "T22", mint: customT22Mint, tp: TOKEN_2022_PROGRAM_ID, flags: 0x04 | 0x20 },
  ]) {
    const qEsc = await (
      await ataAwareHandler(
        new Request("https://gw.test/v1/quote", {
          method: "POST",
          body: JSON.stringify({
            operation: "swap",
            mint: tc.mint,
            createRecipientAta: false,
            createEscrowAta: true,
          }),
        }),
      )
    ).json();
    const escInAta = deriveAssociatedTokenAddress(escOwner, tc.mint, tc.tp);
    const dstAta = deriveAssociatedTokenAddress(dstOwner, tc.mint, tc.tp);
    const escPub = new Uint8Array(272);
    new DataView(escPub.buffer).setBigUint64(232, BigInt(qEsc.totalFeeAtomic), true);
    // 0x0A ExecViaEscrow: [0x0A, mode, shard, flags(HAS_FEE|ZERO_OUTPUT), ...body]
    const escIx = new Uint8Array([0x0a, 2, 0, tc.flags, ...new Uint8Array(256)]);
    // 20 fixed 0x0A accounts + trailing router accounts (dstAta at index 22)
    const escAccs = [
      { pubkey: opSigner.publicKey, isSigner: true, isWritable: true }, // 0 payer
      { pubkey: addrs.poolPda, isSigner: false, isWritable: true }, // 1 pool
      { pubkey: pid, isSigner: false, isWritable: true }, // 2 ticket
      { pubkey: opSigner.publicKey, isSigner: false, isWritable: true }, // 3 ticket_owner
      { pubkey: pid, isSigner: false, isWritable: false }, // 4 vault_auth
      { pubkey: escOwner, isSigner: false, isWritable: true }, // 5 escrow
      { pubkey: pid, isSigner: false, isWritable: true }, // 6 vault_in
      { pubkey: escInAta, isSigner: false, isWritable: true }, // 7 esc_in
      { pubkey: tc.mint, isSigner: false, isWritable: false }, // 8 mint_in
      { pubkey: tc.tp, isSigner: false, isWritable: false }, // 9 tp_in
      { pubkey: pid, isSigner: false, isWritable: true }, // 10 vault_out_or_dst
      { pubkey: pid, isSigner: false, isWritable: true }, // 11 esc_out
      { pubkey: tc.mint, isSigner: false, isWritable: false }, // 12 mint_out
      { pubkey: tc.tp, isSigner: false, isWritable: false }, // 13 tp_out
      { pubkey: qEsc.feeAta, isSigner: false, isWritable: true }, // 14 fee_ata
      { pubkey: pid, isSigner: false, isWritable: true }, // 15 guard_in
      { pubkey: pid, isSigner: false, isWritable: true }, // 16 guard_out
      { pubkey: addrs.ledgerPagePda(0), isSigner: false, isWritable: true }, // 17 ledger_page
      { pubkey: "11111111111111111111111111111111", isSigner: false, isWritable: false }, // 18 system
      { pubkey: tc.tp, isSigner: false, isWritable: false }, // 19 router_prog
      { pubkey: escInAta, isSigner: false, isWritable: true }, // 20 router acc 0
      { pubkey: tc.mint, isSigner: false, isWritable: false }, // 21 router acc 1
      { pubkey: dstAta, isSigner: false, isWritable: true }, // 22 router acc 2 (dstAta!)
      { pubkey: escOwner, isSigner: false, isWritable: true }, // 23 router acc 3
    ];
    const relayPayload = {
      kind: "escrow",
      mode: 2,
      quoteId: qEsc.quoteId,
      proofBase64: Buffer.from(new Uint8Array(64)).toString("base64"),
      pubInputsBase64: Buffer.from(escPub).toString("base64"),
      settlementIxBase64: Buffer.from(escIx).toString("base64"),
      settlementAccounts: escAccs,
      ensureAtas: [
        { owner: escOwner, mint: tc.mint, tokenProgram: tc.tp },
        { owner: dstOwner, mint: tc.mint, tokenProgram: tc.tp },
      ],
    };
    const rOk = await ataAwareHandler(
      new Request("https://gw.test/v1/relay/vault", {
        method: "POST",
        body: JSON.stringify(relayPayload),
      }),
    );
    assert.equal(rOk.status, 200, `${tc.label} partial withdrawal with EXISTING dst ATA MUST succeed!`);

    // Now remove dstAta from on-chain existingSet -> genuinely 2 missing ATAs vs 1-ATA quote MUST fail 422!
    existingSet.delete(dstAta);
    const rFail = await ataAwareHandler(
      new Request("https://gw.test/v1/relay/vault", {
        method: "POST",
        body: JSON.stringify(relayPayload),
      }),
    );
    assert.equal(rFail.status, 422, `${tc.label} partial withdrawal with MISSING dst ATA under 1-ATA quote MUST fail 422!`);
    assert.equal((await rFail.json()).error, "QUOTE_SCOPE_MISMATCH");
    existingSet.add(dstAta);
  }

  // 13. JupiterPriceOracle partial-response fallback: endpoint 1 returns SOL only, endpoint 2 fills missing token!
  const partialOracle = new JupiterPriceOracle({
    endpoints: ["https://ep1.test/price/v3", "https://ep2.test/price/v3"],
    fetch: async (url) => {
      const u = String(url);
      if (u.startsWith("https://ep1.test")) {
        return new Response(JSON.stringify({ [WSOL_MINT]: { usdPrice: 56.25 } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ [unpricedSplMint]: { usdPrice: 0.42 } }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    },
  });
  const mergedPrices = await partialOracle.getUsdPrices([WSOL_MINT, unpricedSplMint]);
  assert.equal(mergedPrices[WSOL_MINT]?.priceUsd, 56.25);
  assert.equal(mergedPrices[unpricedSplMint]?.priceUsd, 0.42);

  // 14. /v1/health fails closed on missing explicit POOLED_BUFFERS and on RPC balance/buffer errors!
  const explicitMissingBuf = parseOperatorSecretKey(JSON.stringify(Array.from({ length: 32 }, (_, i) => 0x77 + i))).publicKey;
  const explicitMissingHandler = createGatewayHandler({
    sync,
    pool: new ProofBufferPool([explicitMissingBuf], 120_000),
    policy: costPolicy,
    executor: {
      isOperatorSigned: true,
      async getOperatorBalanceLamports() {
        return 5_000_000_000n; // plenty of SOL, still cannot auto-provision explicit POOLED_BUFFERS!
      },
      async findMissingAccounts(addrsIn) {
        return addrsIn;
      },
      async relayVault() {
        return { status: "confirmed", signatures: ["s"], finalSignature: "s" };
      },
      async relayCard() {
        return { status: "confirmed", signatures: ["c"], finalSignature: "c" };
      },
    },
  });
  const hExp = await (await explicitMissingHandler(new Request("https://gw.test/v1/health"))).json();
  assert.equal(hExp.ready, false);
  assert.equal(hExp.unprovisionedBuffers, 1);
  assert.ok(hExp.blockers.some((b) => /POOLED_BUFFERS/i.test(b)));

  const rpcErrHealthHandler = createGatewayHandler({
    sync,
    pool: new ProofBufferPool([], 120_000, detBufs),
    policy: costPolicy,
    executor: {
      isOperatorSigned: true,
      async getOperatorBalanceLamports() {
        throw new Error("RPC timeout");
      },
      async findMissingAccounts() {
        throw new Error("RPC timeout");
      },
      async relayVault() {
        return { status: "confirmed", signatures: ["s"], finalSignature: "s" };
      },
      async relayCard() {
        return { status: "confirmed", signatures: ["c"], finalSignature: "c" };
      },
    },
  });
  const hErr = await (await rpcErrHealthHandler(new Request("https://gw.test/v1/health"))).json();
  assert.equal(hErr.ready, false);
  assert.ok(hErr.blockers.some((b) => /balance/i.test(b)));
  assert.ok(hErr.blockers.some((b) => /buffer/i.test(b)));

  // 15. /v1/health returns structured 503 { ok:false, ready:false, blockers:[...] } when Solana RPC sync is completely down!
  const downSync = {
    snapshot: () => sync.snapshot(),
    sync: async () => {
      throw new Error("RPC connection refused");
    },
    getImt: () => sync.getImt(),
  };
  const downHealthResp = await createGatewayHandler({
    sync: downSync,
    pool: new ProofBufferPool([], 120_000, detBufs),
    policy: costPolicy,
    executor: {
      isOperatorSigned: true,
      async getOperatorBalanceLamports() {
        throw new Error("RPC connection refused");
      },
      async findMissingAccounts() {
        throw new Error("RPC connection refused");
      },
      async relayVault() {
        return { status: "confirmed", signatures: ["s"], finalSignature: "s" };
      },
      async relayCard() {
        return { status: "confirmed", signatures: ["c"], finalSignature: "c" };
      },
    },
  })(new Request("https://gw.test/v1/health"));
  assert.equal(downHealthResp.status, 503);
  const downHealth = await downHealthResp.json();
  assert.equal(downHealth.ok, false);
  assert.equal(downHealth.ready, false);
  assert.ok(downHealth.blockers.some((b) => /sync pool state/i.test(b)));

  // 16. Token-2022 TransferFeeConfig epoch selection & fail-closed SolanaRpcMintInspector
  const buildScheduledT22 = (olderBps, olderMax, newerEpoch, newerBps, newerMax) => {
    const buf = new Uint8Array(166 + 4 + 108);
    buf[44] = 6;
    buf[45] = 1;
    buf[165] = 1;
    const dv = new DataView(buf.buffer);
    dv.setUint16(166, 1, true);
    dv.setUint16(168, 108, true);
    dv.setBigUint64(170 + 72, 0n, true);
    dv.setBigUint64(170 + 80, olderMax, true);
    dv.setUint16(170 + 88, olderBps, true);
    dv.setBigUint64(170 + 90, newerEpoch, true);
    dv.setBigUint64(170 + 98, newerMax, true);
    dv.setUint16(170 + 106, newerBps, true);
    return buf;
  };
  const schedBytes = buildScheduledT22(500, 1_000_000n, 900n, 1000, 1_000_000n);
  const equalBytes = buildScheduledT22(500, 1_000_000n, 900n, 500, 1_000_000n);
  assert.equal(parseOnChainMintData(customT22Mint, TOKEN_2022_PROGRAM_ID, schedBytes, 899).transferFeeBps, 500);
  assert.equal(parseOnChainMintData(customT22Mint, TOKEN_2022_PROGRAM_ID, schedBytes, 900).transferFeeBps, 1000);
  assert.equal(parseOnChainMintData(customT22Mint, TOKEN_2022_PROGRAM_ID, schedBytes).transferFeeEpochUnknown, true);
  assert.equal(parseOnChainMintData(customT22Mint, TOKEN_2022_PROGRAM_ID, equalBytes).transferFeeEpochUnknown, false);

  const makeInspector = (bytes, epochFn) => {
    const b64 = Buffer.from(bytes).toString("base64");
    let calls = 0;
    return new SolanaRpcMintInspector("https://rpc.test", async (_u, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (body.method === "getAccountInfo") {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: { value: { owner: TOKEN_2022_PROGRAM_ID, lamports: 1_500_000, data: [b64, "base64"] } },
          }),
          { status: 200 },
        );
      }
      if (body.method === "getEpochInfo") {
        calls += 1;
        const val = epochFn(calls);
        if (val === "fail") {
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32005, message: "epoch RPC down" } }), { status: 200 });
        }
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { epoch: val } }), { status: 200 });
      }
      throw new Error(`unexpected ${body.method}`);
    });
  };
  assert.equal((await makeInspector(schedBytes, () => 899).inspectMint(customT22Mint)).transferFeeBps, 500);
  assert.equal((await makeInspector(schedBytes, () => 900).inspectMint(customT22Mint)).transferFeeBps, 1000);
  assert.equal((await makeInspector(schedBytes, (c) => (c === 1 ? "fail" : 899)).inspectMint(customT22Mint)).transferFeeBps, 500);
  await assert.rejects(() => makeInspector(schedBytes, () => "fail").inspectMint(customT22Mint), /epoch RPC down/);
  assert.equal((await makeInspector(equalBytes, () => "fail").inspectMint(customT22Mint)).transferFeeBps, 500);

  // 17. Same reused SolanaRpcMintInspector + GatewayPolicyEngine reflects epoch 899 -> 900 IMMEDIATELY (0 ms cache lag!)
  let liveEpoch = 899;
  const sharedInspector = makeInspector(schedBytes, () => liveEpoch);
  const sharedPolicy = new GatewayPolicyEngine({
    cluster: "mainnet-beta",
    programId: pid,
    poolPda: addrs.poolPda,
    feePayer: opSigner.publicKey,
    feeOwner: opSigner.publicKey,
    pricingMode: "cost-recovery",
    mintPolicy: "any",
    mintRates: { [customT22Mint]: { flatFeeAtomic: "10000" } },
    solPriceUsd: 180,
    inspector: sharedInspector,
  });
  const qEp899 = await sharedPolicy.quoteAsync({ operation: "exit", mint: customT22Mint });
  assert.equal(qEp899.transferFeeBps, 500);
  assert.equal(qEp899.totalFeeAtomic, "10527"); // ceil(10000 / 0.95)
  // Epoch flips 1 ms later on the SAME reused inspector/policy instance -> MUST update immediately!
  liveEpoch = 900;
  const qEp900 = await sharedPolicy.quoteAsync({ operation: "exit", mint: customT22Mint });
  assert.equal(qEp900.transferFeeBps, 1000);
  assert.equal(qEp900.totalFeeAtomic, "11112"); // ceil(10000 / 0.90)
});

test("Final sweep hardening: timeout reconciliation, concurrent operationId, mode 2..4, 1-out rent, Card SPL/cap, rate-limit eviction, single-flight sync, unrounded preopen", async () => {
  const pid = DEFAULT_PROGRAM_ID;
  const addrs = createGmaAddressDeriver(pid);
  const cm = new GatewayCommitmentTree();
  const imt = new GatewayImtSequencer();

  const poolBuf = new Uint8Array(POOL_LEN);
  poolBuf.set(new TextEncoder().encode("AUDRPOOL"), 0);
  poolBuf.set(cm.rootBytes(), 24);
  poolBuf.set(imt.root(), 72);

  // Build real verified CompactLedgerPage records filling 8,690 / 10,224 payload bytes = 84.9961%
  // (148 deposits × 56 B = 8,288 B + 6 exits × 67 B = 402 B -> total 8,690 B; must NOT preopen at 85%!)
  const pageBuf = new Uint8Array(PAGE_LEN);
  pageBuf.set(new TextEncoder().encode("AUDRLEDG"), 0);
  const pdv = new DataView(pageBuf.buffer);
  let cur = PAGE_HDR_LEN;
  const zero32 = new Uint8Array(32);
  const appendDeposit = (idx) => {
    const rec = new Uint8Array(54);
    rec[0] = 1; // deposit
    rec[1] = idx & 0xff;
    rec[2] = (idx >> 8) & 0xff;
    rec[3] = 0x11;
    cm.appendBundleBytes(rec.subarray(1, 33), zero32, zero32);
    pdv.setUint16(cur, rec.length, true);
    pageBuf.set(rec, cur + 2);
    cur += 2 + rec.length;
  };
  const appendExit = (idx) => {
    const rec = new Uint8Array(65);
    rec[0] = 3; // exit
    const nf0 = new Uint8Array(32);
    const nf1 = new Uint8Array(32);
    nf0[0] = 0x40 + idx * 2;
    nf1[0] = 0x41 + idx * 2;
    rec.set(nf0, 1);
    rec.set(nf1, 33);
    imt.insert(nf0);
    imt.insert(nf1);
    pdv.setUint16(cur, rec.length, true);
    pageBuf.set(rec, cur + 2);
    cur += 2 + rec.length;
  };
  for (let i = 0; i < 148; i++) appendDeposit(i);
  for (let i = 0; i < 6; i++) appendExit(i);
  assert.equal(cur - PAGE_HDR_LEN, 8690);
  pdv.setUint32(12, cur, true);
  poolBuf.set(cm.rootBytes(), 24);
  poolBuf.set(imt.root(), 72);

  let gmaCalls = 0;
  const sync = new GmaSyncEngine(
    {
      async getMultipleAccounts(list) {
        gmaCalls += 1;
        await new Promise((r) => setTimeout(r, 15));
        return list.map((a) => (a === addrs.poolPda ? poolBuf.slice() : a === addrs.ledgerPagePda(0) ? pageBuf.slice() : null));
      },
    },
    addrs,
  );

  // 1. Concurrent sync() calls MUST coalesce onto a single in-flight sync (3 gMA calls: pool + ledger + kem, NOT 4×3=12)
  const [s1, s2, s3, s4] = await Promise.all([sync.sync(), sync.sync(), sync.sync(), sync.sync()]);
  assert.equal(gmaCalls, 3, "4 concurrent sync() calls must coalesce onto 1 in-flight sync (3 gMA calls, not 12)");
  assert.equal(s1.cmRootHex, s4.cmRootHex);
  assert.equal(s2.preopenActions.length, 0, "8,690/10,224 B (84.9961%) must NOT trigger 85% preopen");
  assert.equal(s3.ledgerPageFillPct, 85); // display rounded to 1 decimal, threshold uses unrounded ratio

  // Append 1 more deposit (+56 B -> 8,746 / 10,224 B = 85.5438%) -> MUST trigger preopen!
  appendDeposit(148);
  pdv.setUint32(12, cur, true);
  poolBuf.set(cm.rootBytes(), 24);
  const s5 = await sync.sync();
  assert.equal(s5.preopenActions.length, 1, "8,746/10,224 B (85.5438%) MUST trigger 85% preopen");

  // 2. Policy checks: 1-out rent (90/page), nOut > kemCount, Token-2022 emergency_sweep, 0-fee sponsored card quote
  const opSigner = parseOperatorSecretKey("99".repeat(32));
  const t22Mint = "Token22Mint11111111111111111111111111111111";
  const t22Bytes = new Uint8Array(82);
  t22Bytes[44] = 6;
  t22Bytes[45] = 1;
  const inspector = new SolanaRpcMintInspector("https://rpc.test", async (_u, init) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    if (body.method === "getAccountInfo") {
      const k = body.params?.[0];
      if (k === t22Mint) {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: { value: { owner: TOKEN_2022_PROGRAM_ID, lamports: 1_500_000, data: [Buffer.from(t22Bytes).toString("base64"), "base64"] } },
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: { value: { owner: SPL_TOKEN_PROGRAM_ID, lamports: 1_500_000, data: [Buffer.from(t22Bytes).toString("base64"), "base64"] } },
        }),
        { status: 200 },
      );
    }
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: 1_000_000 }), { status: 200 });
  });

  const policy = new GatewayPolicyEngine({
    cluster: "devnet",
    programId: pid,
    poolPda: addrs.poolPda,
    feePayer: opSigner.publicKey,
    feeOwner: opSigner.publicKey,
    pricingMode: "cost-recovery",
    mintPolicy: "any",
    solPriceUsd: 150,
    maxDailySponsoredLamports: 15_000n, // Allows 1 operator-signed card relay (10k), blocks 2nd (20k > 15k)!
    maxRequestsPerMinute: 2,
    inspector,
  });

  // 1-output ledger rent must be ceil(26_697_600 / 90) = 296,640 (< 2-output 417,150)
  const q1Out = policy.quote({ operation: "transact", mint: WSOL_MINT, nOut: 1, kemCount: 0 });
  const q2Out = policy.quote({ operation: "transact", mint: WSOL_MINT, nOut: 2, kemCount: 0 });
  assert.equal(q1Out.amortizedLedgerRentLamports, "296640");
  assert.equal(q2Out.amortizedLedgerRentLamports, "417150");
  assert.ok(BigInt(q1Out.amortizedLedgerRentLamports) < BigInt(q2Out.amortizedLedgerRentLamports));

  // nOut <= kemCount when kemCount > 0 MUST fail with 400
  assert.throws(() => policy.quote({ operation: "transact", mint: WSOL_MINT, nOut: 1, kemCount: 1 }), /must exceed kemCount/);
  assert.throws(() => policy.quote({ operation: "transact", mint: WSOL_MINT, nOut: 2, kemCount: 2 }), /must exceed kemCount/);
  assert.doesNotThrow(() => policy.quote({ operation: "transact", mint: WSOL_MINT, nOut: 3, kemCount: 2 }));

  // Token-2022 emergency_sweep MUST fail with 422 CARD_SPL_ONLY
  await assert.rejects(
    () => policy.quoteAsync({ operation: "emergency_sweep", mint: t22Mint }),
    (err) => err?.status === 422 && err?.code === "CARD_SPL_ONLY",
  );

  // Card quote is accurately labeled 0-fee sponsored with transparent 6,000 lamport network cost
  const qCard = policy.quote({ operation: "card_pay", mint: WSOL_MINT });
  assert.equal(qCard.totalFeeAtomic, "0");
  assert.equal(qCard.pricingMode, "subsidized");
  assert.equal(qCard.pricingSource, "subsidized");
  assert.equal(qCard.baseFeeLamports, "6000");

  // 3. Rate-limit eviction bounds memory (expired buckets evicted past threshold, returns false past limit)
  for (let i = 0; i < 1_100; i++) assert.equal(policy.checkRateLimit(`old_ip_${i}`, 1_000), true);
  assert.equal(policy.checkRateLimit("fresh_ip", 120_000), true);
  assert.equal(policy.checkRateLimit("fresh_ip", 120_001), true);
  assert.equal(policy.checkRateLimit("fresh_ip", 120_002), false);

  // 4. Confirmation timeout -> status "submitted" + preserved signature -> GET /v1/operations/:id reconciles -> "confirmed"
  let statusCheckCalls = 0;
  let cardRelayExecCount = 0;
  const timeoutPolicy = new GatewayPolicyEngine({
    cluster: "devnet",
    programId: pid,
    poolPda: addrs.poolPda,
    feePayer: opSigner.publicKey,
    feeOwner: opSigner.publicKey,
    pricingMode: "cost-recovery",
    mintPolicy: "any",
    solPriceUsd: 150,
    maxDailySponsoredLamports: 15_000n,
    maxRequestsPerMinute: 2,
  });
  const reconcileHandler = createGatewayHandler({
    sync,
    pool: new ProofBufferPool(["BUF0"]),
    policy: timeoutPolicy,
    trustProxy: false,
    executor: {
      isOperatorSigned: true,
      async checkSignatureStatus(sig) {
        statusCheckCalls += 1;
        return sig === "sig_pending_1" ? { status: "confirmed", slot: 190 } : { status: "submitted" };
      },
      async relayVault() {
        return { status: "confirmed", signatures: ["v1"], finalSignature: "v1", slot: 100 };
      },
      async relayCard() {
        cardRelayExecCount += 1;
        await new Promise((r) => setTimeout(r, 30));
        return { status: "submitted", signatures: ["sig_pending_1"], finalSignature: "sig_pending_1" };
      },
    },
  });

  // Concurrent duplicate operationId MUST execute strictly once (2nd gets HTTP 202 in_progress)
  const cardPayload = JSON.stringify({
    operationId: "op_concurrent_timeout_1",
    instructionBase64: Buffer.from([0x13, 1, 2, 3]).toString("base64"),
  });
  const [rA, rB] = await Promise.all([
    reconcileHandler(new Request("https://gw.test/v1/relay/card", { method: "POST", headers: { "x-audren-remote-addr": "10.0.0.1" }, body: cardPayload })),
    reconcileHandler(new Request("https://gw.test/v1/relay/card", { method: "POST", headers: { "x-audren-remote-addr": "10.0.0.1" }, body: cardPayload })),
  ]);
  const statuses = [rA.status, rB.status].sort((a, b) => a - b);
  assert.deepEqual(statuses, [200, 202], `Expected [200, 202] for concurrent duplicate operationId, got ${JSON.stringify(statuses)}`);
  assert.equal(cardRelayExecCount, 1, "Concurrent duplicate operationId must invoke executor strictly ONCE");
  const firstBody = await (rA.status === 200 ? rA : rB).json();
  assert.equal(firstBody.status, "submitted");
  assert.equal(firstBody.finalSignature, "sig_pending_1");
  assert.deepEqual(firstBody.signatures, ["sig_pending_1"]);

  // GET /v1/operations/:id MUST reconcile "submitted" -> "confirmed" with slot 190 via checkSignatureStatus!
  const opRes = await reconcileHandler(new Request("https://gw.test/v1/operations/op_concurrent_timeout_1"));
  assert.equal(opRes.status, 200);
  const opBody = await opRes.json();
  assert.equal(opBody.status, "confirmed");
  assert.equal(opBody.slot, 190);
  assert.equal(opBody.finalSignature, "sig_pending_1");
  assert.equal(statusCheckCalls, 1);

  // 5. cost-recovery gateway MUST enforce MAX_DAILY_SPONSORED_SOL on 2nd operator-signed card relay (HTTP 429)
  const secondCard = await reconcileHandler(
    new Request("https://gw.test/v1/relay/card", {
      method: "POST",
      headers: { "x-audren-remote-addr": "10.0.0.2" },
      body: JSON.stringify({
        operationId: "op_card_cap_2",
        instructionBase64: Buffer.from([0x13, 1, 2, 3]).toString("base64"),
      }),
    }),
  );
  assert.equal(secondCard.status, 429);

  // 6. Spoofed X-Forwarded-For MUST NOT bypass rate limit when trustProxy is false!
  // 10.0.0.1 already used 2/2 requests above; 3rd request with spoofed X-Forwarded-For MUST still get 429!
  const spoofedRes = await reconcileHandler(
    new Request("https://gw.test/v1/relay/vault", {
      method: "POST",
      headers: { "x-audren-remote-addr": "10.0.0.1", "x-forwarded-for": "203.0.113.99" },
      body: JSON.stringify({}),
    }),
  );
  assert.equal(spoofedRes.status, 429, "Spoofed X-Forwarded-For must NOT bypass rate limit when trustProxy=false");

  // 7. POST /v1/relay/vault MUST reject offline proof modes 0 and 1 with HTTP 400
  for (const badMode of [0, 1]) {
    const modeRes = await reconcileHandler(
      new Request("https://gw.test/v1/relay/vault", {
        method: "POST",
        headers: { "x-audren-remote-addr": `10.0.1.${badMode}` },
        body: JSON.stringify({
          kind: "transact",
          mode: badMode,
          proofBase64: Buffer.from([1, 2, 3]).toString("base64"),
          pubInputsBase64: Buffer.alloc(64).toString("base64"),
          settlementIxBase64: Buffer.from([0x09]).toString("base64"),
        }),
      }),
    );
    assert.equal(modeRes.status, 400, `Mode ${badMode} must be rejected with HTTP 400`);
    const modeErr = await modeRes.json();
    assert.equal(modeErr.error, "INVALID_REQUEST");
    assert.match(modeErr.message, /2.*3.*4|mode/i);
  }
});

test("SIMD-0742 (8 kB), Feb 2027 (12 kB), and SIMD-0759 TxV2 (0x82) ML-DSA-44 operator relay + dynamic quote scaling", async () => {
  const seedHex = "59".repeat(32);
  const edSigner = parseOperatorSecretKey(seedHex, "ed25519");
  const pqSigner = parseOperatorSecretKey(seedHex, "ml-dsa-44");
  assert.equal(edSigner.scheme, "ed25519");
  assert.equal(pqSigner.scheme, "ml-dsa-44");
  assert.equal(pqSigner.typedSignatureLength, ML_DSA_44_TYPED_SIG_LEN);
  assert.notEqual(pqSigner.publicKey, edSigner.publicKey);

  // Fail-closed: ML-DSA-44 operator signer rejected when maxTxSize < 8,192 B
  assert.throws(
    () =>
      new SolanaRpcRelayExecutor({
        rpcUrl: "https://mock.rpc",
        programId: DEFAULT_PROGRAM_ID,
        operatorSigner: pqSigner,
        maxTxSize: SOLANA_TX_V1_MAX_SIZE,
      }),
    /requires maxTxSize >= 8192/i,
  );

  // Dynamic quote scaling: baseFeeLamports drops cleanly from 65k (4 kB) -> 30k (8 kB) -> 24k (12 kB Ed25519) -> 30k (12 kB ML-DSA-44)!
  const makePolicy = (maxTxSize, signerScheme = "ed25519") =>
    new GatewayPolicyEngine({
      cluster: "devnet",
      programId: DEFAULT_PROGRAM_ID,
      poolPda: DEFAULT_PROGRAM_ID,
      feePayer: signerScheme === "ml-dsa-44" ? pqSigner.publicKey : edSigner.publicKey,
      solPriceUsd: 100,
      maxTxSize,
      signerScheme,
    });
  const q4k = await makePolicy(SOLANA_TX_V1_MAX_SIZE).quote({ operation: "transact", mint: WSOL_MINT, nOut: 2, kemCount: 0 });
  const q8k = await makePolicy(SOLANA_TX_SIZE_SIMD_0742).quote({ operation: "transact", mint: WSOL_MINT, nOut: 2, kemCount: 0 });
  const q12kEd = await makePolicy(SOLANA_TX_SIZE_12KB).quote({ operation: "transact", mint: WSOL_MINT, nOut: 2, kemCount: 0 });
  const q12kPq = await makePolicy(SOLANA_TX_SIZE_12KB, "ml-dsa-44").quote({ operation: "transact", mint: WSOL_MINT, nOut: 2, kemCount: 0 });
  assert.equal(q4k.baseFeeLamports, "65000");
  assert.equal(q8k.baseFeeLamports, "30000");
  assert.equal(q12kEd.baseFeeLamports, "24000");
  assert.equal(q12kPq.baseFeeLamports, "30000");

  // Full relayVault simulation across 8 kB Ed25519 (5 TX), 12 kB Ed25519 (4 TX), and 12 kB ML-DSA-44 TxV2 (5 TX, 0x82)!
  const runRelayCase = async ({ signer, maxTxSize, kind }) => {
    const sent = [];
    const bufAddr = deriveDeterministicProofBuffers(signer.publicKey, DEFAULT_PROGRAM_ID, 1)[0].address;
    const mockFetch = async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const m = body.method;
      if (m === "getLatestBlockhash") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { value: { blockhash: DEFAULT_PROGRAM_ID } } }));
      }
      if (m === "getAccountInfo") {
        // Pretend buffer already initialized (exact 36,048 B ProofBuffer)
        const bufData = Buffer.alloc(36_048);
        bufData.set(Buffer.from("AUDRPBUF"), 0);
        bufData.set(signer.publicKeyBytes, 8);
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { value: { owner: DEFAULT_PROGRAM_ID, lamports: 93_153_200, data: [bufData.toString("base64"), "base64"] } },
          }),
        );
      }
      if (m === "sendTransaction") {
        const wire = Uint8Array.from(Buffer.from(body.params[0], "base64"));
        sent.push(wire);
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: `sig_${sent.length}` }));
      }
      if (m === "getSignatureStatuses") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { value: [{ slot: 500_000_001, err: null, confirmationStatus: "confirmed" }] } }),
        );
      }
      throw new Error(`Unexpected RPC ${m}`);
    };

    const exec = new SolanaRpcRelayExecutor({
      rpcUrl: "https://mock.rpc",
      programId: DEFAULT_PROGRAM_ID,
      operatorSigner: signer,
      maxTxSize,
      autoCreateAtas: false,
      autoProvisionBuffers: false,
      fetch: mockFetch,
    });
    const settleData =
      kind === "exit"
        ? new Uint8Array(2 + 272 + 2080).fill(0)
        : new Uint8Array(4 + 26 + 2080).fill(0);
    settleData[0] = kind === "exit" ? 0x0b : 0x09;
    if (kind === "transact") settleData[1] = 2;
    const accCount = kind === "exit" ? 13 : 6;
    const settleAccs = Array.from({ length: accCount }, (_, idx) => ({
      pubkey: idx === 0 ? signer.publicKey : DEFAULT_PROGRAM_ID,
      isSigner: idx === 0,
      isWritable: idx !== 5,
    }));
    const res = await exec.relayVault({
      kind,
      mode: 2,
      sessionId: 7,
      bufferAddress: bufAddr,
      proofBytes: new Uint8Array(28_874).fill(0x13),
      pubInputsBytes: new Uint8Array(272).fill(0x02),
      settlementIxBytes: settleData,
      settlementAccounts: settleAccs,
    });
    return { res, sent };
  };

  const r8kTx = await runRelayCase({ signer: edSigner, maxTxSize: SOLANA_TX_SIZE_SIMD_0742, kind: "transact" });
  assert.equal(r8kTx.sent.length, 5, "8 kB SIMD-0742 Transact MUST take 5 TXs (down from 10)");
  assert.ok(r8kTx.sent.every((w) => w[0] === 0x81 && w.length <= SOLANA_TX_SIZE_SIMD_0742));

  const r12kEdTx = await runRelayCase({ signer: edSigner, maxTxSize: SOLANA_TX_SIZE_12KB, kind: "transact" });
  assert.equal(r12kEdTx.sent.length, 4, "12 kB Ed25519 Transact MUST take 4 TXs (down from 10)");
  assert.ok(r12kEdTx.sent.every((w) => w[0] === 0x81 && w.length <= SOLANA_TX_SIZE_12KB));

  const r12kEdExit = await runRelayCase({ signer: edSigner, maxTxSize: SOLANA_TX_SIZE_12KB, kind: "exit" });
  assert.equal(r12kEdExit.sent.length, 3, "12 kB Ed25519 Exit MUST take 3 TXs (down from 9)");
  assert.ok(r12kEdExit.sent.every((w) => w[0] === 0x81 && w.length <= SOLANA_TX_SIZE_12KB));

  const r12kPqTx = await runRelayCase({ signer: pqSigner, maxTxSize: SOLANA_TX_SIZE_12KB, kind: "transact" });
  assert.equal(r12kPqTx.sent.length, 5, "12 kB SIMD-0759 ML-DSA-44 Transact MUST take 5 TXs (100% end-to-end PQ!)");
  for (const wire of r12kPqTx.sent) {
    assert.equal(wire[0], SOLANA_TX_V2_PREFIX, "ML-DSA-44 relay MUST emit 0x82 TxV2");
    assert.ok(wire.length <= SOLANA_TX_SIZE_12KB);
    // Verify the trailing 3,734 B carries scheme=0x01 + canonical bump + 1,312 B pk!
    const sigOff = wire.length - ML_DSA_44_TYPED_SIG_LEN;
    assert.equal(wire[sigOff], 0x01);
    assert.equal(wire[sigOff + 1], pqSigner.bump);
  }
});
