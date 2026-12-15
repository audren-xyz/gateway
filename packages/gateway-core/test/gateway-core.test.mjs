import test from "node:test";
import assert from "node:assert/strict";
import {
  GmaSyncEngine,
  GatewayCommitmentTree,
  GatewayImtSequencer,
  ProofBufferPool,
  GatewayPolicyEngine,
  SolanaRpcRelayExecutor,
  parseOperatorSecretKey,
  createGatewayHandler,
  createGmaAddressDeriver,
  DEFAULT_PROGRAM_ID,
  WSOL_MINT,
  USDC_MINT_MAINNET,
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

  // C3: Confirmation HTTP 503 MUST reject (NEVER falsely succeed)!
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
  await assert.rejects(() => failConfirmExec.relayCard({ serializedTxBytes: new Uint8Array([1, 2, 3]) }), /not confirmed|HTTP 503/i);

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
        settlementIxBytes: new Uint8Array(4_000),
        settlementAccounts: [
          { pubkey: opSigner.publicKey, isSigner: true, isWritable: true },
          { pubkey: addrs.poolPda, isSigner: false, isWritable: true },
        ],
      }),
    /exceeds.*4,096|4096/i,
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
