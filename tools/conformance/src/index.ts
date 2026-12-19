/**
 * `@audren-xyz/gateway-conformance` — Black-Box HTTP Conformance Runner for `audren-gateway/v1`.
 *
 * Validates:
 * 1. `GET /v1/info` (`audren-gateway/v1`, `zeroIndexerGma=true`, mint policy, zero-lockup slots)
 * 2. `GET /v1/health` (verified `gMA` `forestRootHex`/`cmRootHex` & `nfRootHex`, `--require-ready`)
 * 3. `POST /v1/quote` (0 ledger rent for `card_pay` across SPL & Token-2022, amortized rent for `spend`, per-mint ATAs)
 * 4. `POST /v1/witness` (valid variable-length 256-shard Depth-30 IMT witness `72 + actD * 32` B for 1-in & 2-in)
 * 5. `POST /v1/relay/vault` & `/v1/relay/card` strict validation
 * 6. `OPTIONS` CORS preflight `204`
 * 7. Unknown route & unknown `operationId` return `404` JSON
 */

export interface ConformanceReport {
  passed: number;
  failed: number;
  checks: Array<{ name: string; ok: boolean; detail?: string }>;
}

const WSOL_MINT = "So11111111111111111111111111111111111111112";
const VALID_DENOMS = new Set(["lamports", "micro-usdc", "atomic"]);
const VALID_MINT_POLICIES = new Set(["any", "allowlist"]);
const VALID_PRICING_MODES = new Set(["cost-recovery", "subsidized"]);
const HEX_64_RE = /^[0-9a-f]{64}$/i;

export interface ConformanceOptions {
  /** When true, fail if `/v1/health` reports `ready !== true` or non-empty `blockers[]`. */
  requireReady?: boolean;
}

function isValidImtWitnessLen(byteLen: number): boolean {
  return byteLen >= 72 && byteLen <= 1_032 && (byteLen - 72) % 32 === 0;
}

export async function runGatewayConformance(
  baseUrl: string,
  opts?: ConformanceOptions,
): Promise<ConformanceReport> {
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
  let pricingMode = "cost-recovery";

  await run("GET /v1/info advertises audren-gateway/v1, zeroIndexerGma=true, and valid mint policy", async () => {
    const r = await fetch(`${url}/v1/info`);
    if (r.status !== 200) throw new Error(`status ${r.status}`);
    const j = (await r.json()) as Record<string, unknown>;
    if (j.protocol !== "audren-gateway/v1" || j.protocolVersion !== 1 || j.zeroIndexerGma !== true) {
      throw new Error(`unexpected info payload: ${JSON.stringify(j)}`);
    }
    supportedMints = Array.isArray(j.supportedMints) ? (j.supportedMints as string[]) : [];
    const mintPolicy = typeof j.mintPolicy === "string" ? j.mintPolicy : "allowlist";
    if (!VALID_MINT_POLICIES.has(mintPolicy)) {
      throw new Error(`invalid mintPolicy: ${mintPolicy}`);
    }
    if (mintPolicy !== "any" && supportedMints.length === 0) {
      throw new Error("supportedMints must be non-empty when mintPolicy is allowlist");
    }
    if (typeof j.pricingMode === "string") {
      if (!VALID_PRICING_MODES.has(j.pricingMode)) {
        throw new Error(`invalid pricingMode: ${j.pricingMode}`);
      }
      pricingMode = j.pricingMode;
    }
  });

  await run("GET /v1/health returns verified gMA forestRoot & nfRoot plus readiness envelope", async () => {
    const r = await fetch(`${url}/v1/health`);
    if (r.status !== 200) throw new Error(`status ${r.status}`);
    const j = (await r.json()) as Record<string, unknown>;
    if (
      j.ok !== true ||
      typeof j.nfRootHex !== "string" ||
      !HEX_64_RE.test(j.nfRootHex) ||
      typeof j.cmRootHex !== "string" ||
      !HEX_64_RE.test(j.cmRootHex)
    ) {
      throw new Error(`invalid health payload: ${JSON.stringify(j)}`);
    }
    if (j.ready !== undefined && typeof j.ready !== "boolean") {
      throw new Error(`health.ready must be boolean when present, got ${typeof j.ready}`);
    }
    if (opts?.requireReady) {
      if (j.ready !== true) {
        const blockers = Array.isArray(j.blockers) ? j.blockers.join("; ") : "unknown";
        throw new Error(`gateway health.ready must be true when --require-ready is set (blockers: ${blockers})`);
      }
      if (Array.isArray(j.blockers) && j.blockers.length > 0) {
        throw new Error(`gateway reported health blockers: ${j.blockers.join("; ")}`);
      }
    }
  });

  await run("POST /v1/quote enforces 0 ledger rent for card_pay, amortized rent for spend, and per-mint ATAs", async () => {
    const primaryMint = supportedMints.includes(WSOL_MINT) ? WSOL_MINT : (supportedMints[0] ?? WSOL_MINT);

    const r1 = await fetch(`${url}/v1/quote`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ operation: "card_pay", mint: primaryMint }),
    });
    if (r1.status !== 200) throw new Error(`card quote status ${r1.status}`);
    const j1 = (await r1.json()) as Record<string, unknown>;
    if (j1.amortizedLedgerRentLamports !== "0") throw new Error("card_pay must have 0 ledger rent");
    if (typeof j1.feeDenomination !== "string" || !VALID_DENOMS.has(j1.feeDenomination)) {
      throw new Error(`invalid feeDenomination: ${String(j1.feeDenomination)}`);
    }

    const r2 = await fetch(`${url}/v1/quote`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ operation: "spend", mint: primaryMint, kemCount: 1 }),
    });
    if (r2.status !== 200) throw new Error(`spend quote status ${r2.status}`);
    const j2 = (await r2.json()) as Record<string, unknown>;
    if (BigInt(String(j2.amortizedKemRentLamports ?? "0")) <= 0n) {
      throw new Error("1-KEM quote must include transparent amortized KEM rent");
    }
    if (pricingMode === "subsidized" && String(j2.totalFeeAtomic) !== "0") {
      throw new Error(`subsidized gateway must quote totalFeeAtomic="0", got ${String(j2.totalFeeAtomic)}`);
    }

    const secondMint = supportedMints.find((m) => m !== primaryMint);
    if (secondMint) {
      const r3 = await fetch(`${url}/v1/quote`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ operation: "spend", mint: secondMint, kemCount: 0 }),
      });
      if (r3.status !== 200) throw new Error(`second mint (${secondMint}) quote status ${r3.status}`);
      const j3 = (await r3.json()) as Record<string, unknown>;
      if (typeof j3.feeDenomination !== "string" || !VALID_DENOMS.has(j3.feeDenomination)) {
        throw new Error(`invalid second-mint feeDenomination: ${String(j3.feeDenomination)}`);
      }
      if (j3.feeAta === j2.feeAta) {
        throw new Error("distinct mints must resolve to distinct per-mint feeAtas");
      }
    }
  });

  await run("POST /v1/witness returns valid variable-length Depth-30 IMT witness pair (72 + actD*32 B each)", async () => {
    const r = await fetch(`${url}/v1/witness`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ nf0Hex: "aa".repeat(32), nf1Hex: "bb".repeat(32) }),
    });
    if (r.status !== 200) throw new Error(`witness status ${r.status}`);
    const j = (await r.json()) as Record<string, string>;
    const len0 = atob(j.witness0Base64).length;
    const len1 = atob(j.witness1Base64).length;
    if (!isValidImtWitnessLen(len0) || !isValidImtWitnessLen(len1)) {
      throw new Error(`invalid Depth-30 IMT witness byte lengths: ${len0}, ${len1}`);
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

  await run("Unknown route & unknown operationId return 404 JSON envelope", async () => {
    const r = await fetch(`${url}/v1/nonexistent`);
    if (r.status !== 404) throw new Error(`expected 404, got ${r.status}`);
    const j1 = (await r.json()) as Record<string, unknown>;
    if (typeof j1.error !== "string" || typeof j1.message !== "string") {
      throw new Error(`expected JSON { error, message } envelope on 404 route, got ${JSON.stringify(j1)}`);
    }
    const r2 = await fetch(`${url}/v1/operations/conformance_probe_missing`);
    if (r2.status !== 404) throw new Error(`expected 404 for unknown operationId, got ${r2.status}`);
    const j2 = (await r2.json()) as Record<string, unknown>;
    if (typeof j2.error !== "string" || typeof j2.message !== "string") {
      throw new Error(`expected JSON { error, message } envelope on 404 operationId, got ${JSON.stringify(j2)}`);
    }
  });

  return {
    passed: checks.filter((c) => c.ok).length,
    failed: checks.filter((c) => !c.ok).length,
    checks,
  };
}
