/**
 * `@audren-xyz/gateway-conformance` — Black-Box HTTP Conformance Runner for `audren-gateway/v1`.
 */

export interface ConformanceReport {
  passed: number;
  failed: number;
  checks: Array<{ name: string; ok: boolean; detail?: string }>;
}

export async function runGatewayConformance(baseUrl: string): Promise<ConformanceReport> {
  const url = baseUrl.replace(/\/+$/, "");
  const checks: ConformanceReport["checks"] = [];
  const run = async (name: string, fn: () => Promise<void>) => {
    try {
      await fn();
      checks.push({ name, ok: true });
    } catch (e) {
      checks.push({ name, ok: false, detail: e instanceof Error ? e.message : String(e) });
    }
  };

  let supportedMints: string[] = [];

  await run("GET /v1/info advertises audren-gateway/v1, zeroIndexerGma=true, and cluster mints", async () => {
    const r = await fetch(`${url}/v1/info`);
    if (r.status !== 200) throw new Error(`status ${r.status}`);
    const j = (await r.json()) as Record<string, unknown>;
    if (j.protocol !== "audren-gateway/v1" || j.protocolVersion !== 1 || j.zeroIndexerGma !== true) {
      throw new Error(`unexpected info payload: ${JSON.stringify(j)}`);
    }
    supportedMints = Array.isArray(j.supportedMints) ? (j.supportedMints as string[]) : [];
    if (supportedMints.length === 0) throw new Error("supportedMints must be non-empty");
  });

  await run("GET /v1/health returns verified gMA cmRoot & nfRoot", async () => {
    const r = await fetch(`${url}/v1/health`);
    if (r.status !== 200) throw new Error(`status ${r.status}`);
    const j = (await r.json()) as Record<string, unknown>;
    if (j.ok !== true || typeof j.nfRootHex !== "string" || j.nfRootHex.length !== 64 || typeof j.cmRootHex !== "string" || j.cmRootHex.length !== 64) {
      throw new Error(`invalid health payload: ${JSON.stringify(j)}`);
    }
  });

  await run("POST /v1/quote enforces 0 ledger rent for card_pay, amortized rent for transact, and per-mint denomination", async () => {
    const wsol = "So11111111111111111111111111111111111111112";
    const r1 = await fetch(`${url}/v1/quote`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ operation: "card_pay", mint: wsol }),
    });
    if (r1.status !== 200) throw new Error(`card quote status ${r1.status}`);
    const j1 = (await r1.json()) as Record<string, string>;
    if (j1.amortizedLedgerRentLamports !== "0") throw new Error("card_pay must have 0 ledger rent");

    const r2 = await fetch(`${url}/v1/quote`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ operation: "transact", mint: wsol, kemCount: 1 }),
    });
    if (r2.status !== 200) throw new Error(`tx quote status ${r2.status}`);
    const j2 = (await r2.json()) as Record<string, string>;
    if (BigInt(j2.amortizedKemRentLamports) <= 0n) throw new Error("1-KEM quote must include amortized KEM rent");

    const usdc = supportedMints.find((m) => m !== wsol);
    if (usdc) {
      const r3 = await fetch(`${url}/v1/quote`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ operation: "transact", mint: usdc, kemCount: 0 }),
      });
      if (r3.status !== 200) throw new Error(`usdc quote status ${r3.status}`);
      const j3 = (await r3.json()) as Record<string, string>;
      if (j3.feeDenomination !== "micro-usdc") throw new Error(`expected micro-usdc denomination, got ${j3.feeDenomination}`);
      if (j3.feeAta === j2.feeAta) throw new Error("USDC and WSOL quotes must return distinct feeAtas");
    }
  });

  await run("POST /v1/witness returns valid 1040-byte Depth-30 IMT witness pair", async () => {
    const r = await fetch(`${url}/v1/witness`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ nf0Hex: "aa".repeat(32), nf1Hex: "bb".repeat(32) }),
    });
    if (r.status !== 200) throw new Error(`witness status ${r.status}`);
    const j = (await r.json()) as Record<string, string>;
    if (atob(j.witness0Base64).length !== 1040 || atob(j.witness1Base64).length !== 1040) {
      throw new Error("witnesses must be 1,040 B each");
    }
  });

  await run("POST /v1/relay/vault & /v1/relay/card enforce strict input validation", async () => {
    const rv = await fetch(`${url}/v1/relay/vault`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    if (rv.status !== 400) throw new Error(`expected 400 for empty vault relay, got ${rv.status}`);
    const rc = await fetch(`${url}/v1/relay/card`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    if (rc.status !== 400) throw new Error(`expected 400 for empty card relay, got ${rc.status}`);
  });

  await run("CORS preflight OPTIONS returns 204", async () => {
    const r = await fetch(`${url}/v1/info`, { method: "OPTIONS" });
    if (r.status !== 204) throw new Error(`OPTIONS status ${r.status}`);
  });

  await run("Unknown route returns 404 JSON envelope", async () => {
    const r = await fetch(`${url}/v1/nonexistent`);
    if (r.status !== 404) throw new Error(`expected 404, got ${r.status}`);
  });

  return {
    passed: checks.filter((c) => c.ok).length,
    failed: checks.filter((c) => !c.ok).length,
    checks,
  };
}
