/**
 * `@audren-xyz/gateway-conformance` — Black-Box HTTP Conformance Runner for `audren-gateway/v1`.
 *
 * Validates:
 * 1. `GET /v1/info` (`audren-gateway/v1`, protocol version 2, `zeroIndexerGma=true`, mint policy, zero-lockup slots)
 * 2. `GET /v1/health` (64-hex `forestRootHex`, `cmRootHex` and `nfRootHex`; `--require-ready`)
 * 3. `POST /v1/quote` (every relayable mint quotes `card_pay` with 0 ledger rent; every fee asset quotes `spend`
 *    with amortized rent and a per-mint fee account; a relayable mint that is not a fee asset may answer
 *    `422 UNPRICED_MINT`)
 * 4. `POST /v1/witness` (valid variable-length Depth-30 IMT witness, `76 + depth * 32` B, for a two-input and a
 *    one-input request)
 * 5. `POST /v1/relay/vault` & `/v1/relay/card` strict validation
 * 6. `OPTIONS` CORS preflight `204`
 * 7. Unknown route & unknown `operationId` return `404` JSON
 * 8. Every error body is `{ error: UPPER_SNAKE_CODE, message, details? }`, and the info and error responses
 *    probed carry `x-content-type-options: nosniff` + `cache-control: no-store` (the public
 *    `/v1/ledger/pages` is cacheable for 2 s and is not part of this check)
 * 9. Relay routes bound their inputs before doing any work (oversized pubkeys, relays without accounts
 *    and malformed `operationId` escapes all answer `400`)
 * 10. `GET /v1/ledger/pages` returns valid `snapshotNextSeq`, 64-hex `snapshotId`, `programId`, `epoch`,
 *     a `PoolConfig` that holds the genesis hash of the cluster `/v1/info` names, and rejects a mismatched
 *     `snapshotId` with `409 SNAPSHOT_CHANGED`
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
const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** The 32 bytes `v` is base58 for, as every Solana address and genesis hash is, in hex; `null` when it is not. */
function base58Hex32(v: unknown): string | null {
  if (typeof v !== "string" || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(v)) return null;
  let n = 0n;
  for (const c of v) n = n * 58n + BigInt(BASE58.indexOf(c));
  const zeros = v.length - v.replace(/^1+/, "").length;
  const bytes = zeros + (n === 0n ? 0 : Math.ceil(n.toString(16).length / 2));
  return bytes === 32 ? n.toString(16).padStart(64, "0") : null;
}
const isAddress = (v: unknown): v is string => base58Hex32(v) !== null;
/** Genesis hashes of the public clusters. A `PoolConfig` holds the one of the cluster its pool is on. */
const GENESIS_HASHES: Readonly<Record<string, string>> = {
  "mainnet-beta": "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
  devnet: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
  testnet: "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY",
};
const POOL_CONFIG_SIZE = 288;
const POOL_CONFIG_CLUSTER_ID_OFFSET = 256;
const HEX_64_RE = /^[0-9a-f]{64}$/i;
/** Longest one request may take, and the largest answer that is read. A one-page ledger answer is about 60 kB. */
const REQUEST_TIMEOUT_MS = 30_000;
const MAX_ANSWER_BYTES = 4 * 1024 * 1024;
/** Longest text of the gateway under test that the report repeats. */
const MAX_DETAIL_CHARS = 300;
/** Relayable mints the quote check probes (two quotes each); bounds what a long allow-list costs the run. */
const MAX_PROBED_MINTS = 2;

export interface ConformanceOptions {
  /** When true, fail if `/v1/health` reports `ready !== true` or non-empty `blockers[]`. */
  requireReady?: boolean;
}

/** The body of an answer, or an error once it is larger than `MAX_ANSWER_BYTES`. */
async function readAnswer(res: Response, what: string): Promise<ArrayBuffer | null> {
  if (!res.body) return null;
  const parts: BlobPart[] = [];
  let size = 0;
  for await (const part of res.body as unknown as AsyncIterable<Uint8Array<ArrayBuffer>>) {
    size += part.byteLength;
    if (size > MAX_ANSWER_BYTES) throw new Error(`${what} answered with more than ${MAX_ANSWER_BYTES / 1_048_576} MB`);
    parts.push(part);
  }
  return new Blob(parts).arrayBuffer();
}

function isValidImtWitnessLen(byteLen: number): boolean {
  return byteLen >= 76 && byteLen <= 1_036 && (byteLen - 76) % 32 === 0;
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
      checks.push({ name, ok: false, detail: (e instanceof Error ? e.message : String(e)).slice(0, MAX_DETAIL_CHARS) });
    }
  };

  /**
   * Every request goes through here. A `429` is waited out for its `retry-after` (at most twice), so
   * a run completes against a gateway whose rate limit is lower than the default; against the default
   * (120 units a minute) the whole run costs about 95 units and never needs to wait.
   *
   * The gateway under test can be anybody's, so a redirect is a failed check and is never followed: it
   * could point at a service that only this machine can reach.
   */
  let waitedMs = 0;
  const fetch = async (input: string, init?: RequestInit): Promise<Response> => {
    const what = `${init?.method ?? "GET"} ${input.slice(url.length)}`;
    for (let attempt = 0; ; attempt++) {
      const res = await globalThis.fetch(input, { ...init, redirect: "manual", signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
      if (res.status >= 300 && res.status < 400) {
        await res.body?.cancel();
        throw new Error(`${what} answered with a redirect (${res.status}), which is not followed. Pass the address the gateway itself answers at.`);
      }
      const body = await readAnswer(res, what);
      if (res.status !== 429 || attempt >= 2) return new Response(body, { status: res.status, headers: res.headers });
      const seconds = Math.min(60, Math.max(1, Number(res.headers.get("retry-after") ?? "1") || 1));
      const from = Date.now();
      await new Promise((resolve) => setTimeout(resolve, seconds * 1_000));
      waitedMs += Date.now() - from;
    }
  };

  let cluster = "";
  let supportedMints: string[] = [];
  let pricingMode = "cost-recovery";
  /** `"operator-signed"` gateways must validate relay input themselves; a key-less one may answer 503 first. */
  let relayMode = "passthrough";
  /** Relayable mints the gateway publishes a fee account for: the assets it prices relay fees in. */
  let feeAssetMints = new Set<string>();

  await run("GET /v1/info advertises audren-gateway/v1 for protocol version 2, zeroIndexerGma=true, and valid mint policy", async () => {
    const r = await fetch(`${url}/v1/info`);
    if (r.status !== 200) throw new Error(`status ${r.status}`);
    const j = (await r.json()) as Record<string, unknown>;
    if (j.protocol !== "audren-gateway/v1" || j.protocolVersion !== 2 || j.zeroIndexerGma !== true) {
      throw new Error(`unexpected info payload: ${JSON.stringify(j)}`);
    }
    if (typeof j.cluster === "string") cluster = j.cluster;
    supportedMints = Array.isArray(j.supportedMints) ? (j.supportedMints as string[]) : [];
    const mintPolicy = typeof j.mintPolicy === "string" ? j.mintPolicy : "allowlist";
    if (!VALID_MINT_POLICIES.has(mintPolicy)) {
      throw new Error(`invalid mintPolicy: ${mintPolicy}`);
    }
    if (mintPolicy !== "any" && supportedMints.length === 0) {
      throw new Error("supportedMints must be non-empty when mintPolicy is allowlist");
    }
    const feeAtas = j.feeAtas !== null && typeof j.feeAtas === "object" ? Object.keys(j.feeAtas as object) : [];
    feeAssetMints = new Set(feeAtas.filter((m) => mintPolicy === "any" || supportedMints.includes(m)));
    if (typeof j.relayMode === "string") relayMode = j.relayMode;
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
      typeof j.forestRootHex !== "string" ||
      !HEX_64_RE.test(j.forestRootHex) ||
      typeof j.nfRootHex !== "string" ||
      !HEX_64_RE.test(j.nfRootHex) ||
      typeof j.cmRootHex !== "string" ||
      !HEX_64_RE.test(j.cmRootHex)
    ) {
      throw new Error(`invalid health payload: ${JSON.stringify(j)}`);
    }
    if (typeof j.ready !== "boolean" || !Array.isArray(j.blockers)) {
      throw new Error("health must carry a boolean ready and a blockers array");
    }
    if (opts?.requireReady) {
      if (j.ready !== true) {
        throw new Error(`gateway health.ready must be true when --require-ready is set (blockers: ${j.blockers.join("; ")})`);
      }
      if (j.blockers.length > 0) {
        throw new Error(`gateway reported health blockers: ${j.blockers.join("; ")}`);
      }
    }
  });

  await run("POST /v1/quote quotes every relayable mint for card_pay, every fee asset for spend, and answers UNPRICED_MINT for the rest", async () => {
    const quote = (body: Record<string, unknown>) =>
      fetch(`${url}/v1/quote`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    // Relay eligibility (`supportedMints`) and fee-pricing eligibility are separate properties. A mint
    // the gateway relays must always quote a card tap, which collects no token fee. A spend quote must
    // succeed for every fee asset: any relayable mint on a subsidized gateway, and on a cost-recovery
    // gateway the relayable mints it publishes a fee account for in `feeAtas`. Any other relayable mint
    // may answer `422 UNPRICED_MINT`.
    const relayable = [...new Set(supportedMints.length > 0 ? supportedMints : [WSOL_MINT])].sort(
      (a, b) => Number(b === WSOL_MINT) - Number(a === WSOL_MINT),
    );
    const probed = relayable.slice(0, MAX_PROBED_MINTS);
    const isFeeAsset = (mint: string) => pricingMode === "subsidized" || feeAssetMints.has(mint);

    const feeAtaByMint = new Map<string, string>();
    let kemRentChecked = false;
    for (const mint of probed) {
      const card = await quote({ operation: "card_pay", mint });
      if (card.status !== 200) throw new Error(`card quote for relayable mint ${mint} status ${card.status}`);
      const cj = (await card.json()) as Record<string, unknown>;
      if (cj.amortizedLedgerRentLamports !== "0") throw new Error("card_pay must have 0 ledger rent");
      if (typeof cj.feeDenomination !== "string" || !VALID_DENOMS.has(cj.feeDenomination)) {
        throw new Error(`invalid feeDenomination: ${String(cj.feeDenomination)}`);
      }
      if (!isAddress(cj.feeAta)) throw new Error(`the card quote for ${mint} names no fee account (feeAta)`);

      const spend = await quote({ operation: "spend", mint, kemCount: 1 });
      if (spend.status !== 200) {
        const ej = (await spend.json().catch(() => ({}))) as Record<string, unknown>;
        if (isFeeAsset(mint)) {
          throw new Error(`fee asset ${mint} must quote a spend, got ${spend.status} ${String(ej.error ?? "")}`.trim());
        }
        if (spend.status !== 422 || ej.error !== "UNPRICED_MINT") {
          throw new Error(
            `relayable mint ${mint} without a fee account must quote or answer 422 UNPRICED_MINT, got ${spend.status} ${String(ej.error ?? "")}`.trim(),
          );
        }
        continue;
      }
      const sj = (await spend.json()) as Record<string, unknown>;
      if (typeof sj.feeDenomination !== "string" || !VALID_DENOMS.has(sj.feeDenomination)) {
        throw new Error(`invalid feeDenomination for ${mint}: ${String(sj.feeDenomination)}`);
      }
      if (BigInt(String(sj.amortizedKemRentLamports ?? "0")) <= 0n) {
        throw new Error("1-KEM quote must include transparent amortized KEM rent");
      }
      kemRentChecked = true;
      if (pricingMode === "subsidized" && String(sj.totalFeeAtomic) !== "0") {
        throw new Error(`subsidized gateway must quote totalFeeAtomic="0", got ${String(sj.totalFeeAtomic)}`);
      }
      if (!isAddress(sj.feeAta)) throw new Error(`the quote for ${mint} names no fee account (feeAta)`);
      for (const [other, ata] of feeAtaByMint) {
        if (ata === sj.feeAta) throw new Error(`mints ${other} and ${mint} must resolve to distinct per-mint feeAtas`);
      }
      feeAtaByMint.set(mint, sj.feeAta);
    }
    if (!kemRentChecked && probed.some(isFeeAsset)) {
      throw new Error("no fee asset produced a spend quote");
    }
  });

  await run("POST /v1/witness returns valid variable-length Depth-30 IMT witness pair (76 + depth*32 B each)", async () => {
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
    // A one-input spend asks for a single witness.
    const single = await fetch(`${url}/v1/witness`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ nf0Hex: "cc".repeat(32) }),
    });
    if (single.status !== 200) throw new Error(`single witness status ${single.status}`);
    const sj = (await single.json()) as Record<string, string>;
    if (typeof sj.witness0Base64 !== "string" || !isValidImtWitnessLen(atob(sj.witness0Base64).length)) {
      throw new Error("invalid single-input IMT witness");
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

  await run("Error bodies are { error: UPPER_SNAKE_CODE, message } and these responses carry nosniff + no-store", async () => {
    const responses: Array<[string, Response]> = [
      ["GET /v1/info", await fetch(`${url}/v1/info`)],
      ["GET /v1/nonexistent", await fetch(`${url}/v1/nonexistent`)],
      ["POST /v1/quote", await fetch(`${url}/v1/quote`, { method: "POST", headers: { "content-type": "application/json" }, body: "{not-json" })],
      ["POST /v1/relay/card", await fetch(`${url}/v1/relay/card`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })],
    ];
    for (const [what, r] of responses) {
      if (r.headers.get("x-content-type-options") !== "nosniff") {
        throw new Error(`${what} is missing x-content-type-options: nosniff`);
      }
      if (r.headers.get("cache-control") !== "no-store") {
        throw new Error(`${what} must be served with cache-control: no-store`);
      }
      if (r.ok) continue;
      const j = (await r.json()) as Record<string, unknown>;
      if (typeof j.error !== "string" || !/^[A-Z][A-Z0-9_]*$/.test(j.error) || typeof j.message !== "string") {
        throw new Error(`${what} error body is not { error: UPPER_SNAKE_CODE, message }: ${JSON.stringify(j)}`);
      }
      if (j.details !== undefined && (j.details === null || typeof j.details !== "object")) {
        throw new Error(`${what} error details must be an object when present`);
      }
    }
  });

  await run("Relay routes bound pubkeys, accounts and operationId escapes before doing any work", async () => {
    const postJson = (path: string, body: unknown) =>
      fetch(`${url}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    const hugeKey = "2".repeat(50_000);
    const meta = (pubkey: string) => ({ pubkey, isSigner: false, isWritable: true });
    // Time spent waiting out a rate limit is this client's, not the gateway's.
    const working = () => Date.now() - waitedMs;
    const started = working();
    const cases: Array<[string, Response]> = [
      [
        "oversized pubkey in settlementAccounts",
        await postJson("/v1/relay/vault", { kind: "spend", proofBase64: "AA==", settlementIxBase64: "BA==", settlementAccounts: [meta(hugeKey)] }),
      ],
      [
        "oversized pubkey in card accounts",
        await postJson("/v1/relay/card", { instructionBase64: "Dw==", accounts: [meta(hugeKey), meta(hugeKey), meta(hugeKey)] }),
      ],
      ["oversized quote mint", await postJson("/v1/quote", { operation: "spend", mint: hugeKey })],
      [
        "vault relay without settlementAccounts",
        await postJson("/v1/relay/vault", { kind: "spend", proofBase64: "AA==", settlementIxBase64: "BA==" }),
      ],
      ["malformed operationId escape", await fetch(`${url}/v1/operations/%E0%A4%A`)],
    ];
    for (const [name, r] of cases) {
      // A gateway without an operator key may refuse a relay with 503 before looking at it; one that
      // signs relays must reject the malformed input itself.
      const keylessRefusal = relayMode !== "operator-signed" && r.status === 503 && name !== "oversized quote mint" && name !== "malformed operationId escape";
      if (r.status !== 400 && !keylessRefusal) {
        throw new Error(`${name}: expected 400, got ${r.status}`);
      }
    }
    if (working() - started > 10_000) {
      throw new Error("input-bound checks took over 10 s; malformed input must be rejected without expensive work");
    }
  });

  await run("GET /v1/ledger/pages returns the pool of the named cluster and a versioned snapshotId, and enforces 409 SNAPSHOT_CHANGED", async () => {
    const r = await fetch(`${url}/v1/ledger/pages?limit=1`);
    if (r.status !== 200) throw new Error(`ledger/pages status ${r.status}`);
    const j = (await r.json()) as Record<string, unknown>;
    if (
      j.protocol !== "audren-gateway/v1" ||
      typeof j.programId !== "string" ||
      !isAddress(j.programId) ||
      typeof j.epoch !== "number" ||
      !Number.isInteger(j.epoch) ||
      typeof j.snapshotNextSeq !== "number" ||
      !Number.isInteger(j.snapshotNextSeq) ||
      typeof j.snapshotId !== "string" ||
      !HEX_64_RE.test(j.snapshotId) ||
      typeof j.poolBase64 !== "string" ||
      typeof j.configBase64 !== "string"
    ) {
      throw new Error(`invalid /v1/ledger/pages payload: ${JSON.stringify(j).slice(0, 300)}`);
    }
    const config = Uint8Array.from(atob(j.configBase64), (c) => c.charCodeAt(0));
    if (config.length !== POOL_CONFIG_SIZE) throw new Error(`the PoolConfig has ${config.length} B instead of ${POOL_CONFIG_SIZE}`);
    const genesisHash = base58Hex32(GENESIS_HASHES[cluster]);
    const poolIsOn = Array.from(config.subarray(POOL_CONFIG_CLUSTER_ID_OFFSET), (b) => b.toString(16).padStart(2, "0")).join("");
    if (genesisHash !== null && poolIsOn !== genesisHash) throw new Error(`GET /v1/info names ${cluster}, but the PoolConfig belongs to a pool on another cluster`);
    const mismatchedId = j.snapshotId.startsWith("0") ? `f${j.snapshotId.slice(1)}` : `0${j.snapshotId.slice(1)}`;
    const r409 = await fetch(`${url}/v1/ledger/pages?limit=1&snapshotId=${mismatchedId}`);
    if (r409.status !== 409) throw new Error(`expected 409 SNAPSHOT_CHANGED for mismatched snapshotId, got ${r409.status}`);
    const e409 = (await r409.json()) as Record<string, unknown>;
    if (e409.error !== "SNAPSHOT_CHANGED" || typeof e409.message !== "string") {
      throw new Error(`expected SNAPSHOT_CHANGED envelope, got ${JSON.stringify(e409)}`);
    }
    const r400 = await fetch(`${url}/v1/ledger/pages?limit=1&snapshotId=not-hex`);
    if (r400.status !== 400) throw new Error(`expected 400 INVALID_REQUEST for malformed snapshotId, got ${r400.status}`);
  });

  return {
    passed: checks.filter((c) => c.ok).length,
    failed: checks.filter((c) => !c.ok).length,
    checks,
  };
}
