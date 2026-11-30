# Audren Gateway v1 (`audren-gateway/v1`)

Standalone, open-source, non-opinionated reference implementation and HTTP specification for **Audren Gateways** — optional third-party Solana fee payers and sole transaction signers for [Audren Protocol `v1.3.0`](https://github.com/audren-xyz/audren).

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/audren-xyz/gateway/tree/main/cloudflare)

---

## Why Gateways Exist (And Why They Are 100% Optional)

On Solana, every transaction needs a fee payer (`accounts[0]`) to pay the base transaction fee, priority fee, and account rent. Paying those fees from a user's main public wallet links that wallet to the transaction on-chain even when Audren's BN254 Groth16 proof conceals sender, recipient, asset, and amount.

An **Audren Gateway** simply acts as that optional fee payer (`accounts[0]`). Users always have **three permissionless ways to submit** (zero vendor lock-in):

1. **Direct Self-Pay:** Sign and pay Solana transaction fees, priority fees, and rent directly from your own connected wallet.
2. **One-Time Burner Wallet:** Unwrap SOL from inside Audren (`Tag 5 WITHDRAW_FLAG_UNWRAP_WSOL`) into a fresh disposable wallet or `DefiSessionKeypair` and pay your own fees with zero gateway involvement.
3. **Any Audren Gateway:** Submit to any operator's Gateway (hosted reference, RPC provider, wallet, institution, or self-hosted) implementing [`spec/gateway-v1.md`](spec/gateway-v1.md).

Because Audren `v1.3.0` updates `GlobalRootHistory` (`AUD1RT01`) inline on every note-appending write and any caller can prepend idempotent `Tag 2 OpenPage` instructions, **zero background protocol cranks** are required for liveness.

---

## Repository Layout

```text
gateway/
├── spec/
│   ├── gateway-v1.md              # Normative HTTP & 15-invariant Core Firewall specification
│   ├── openapi.yaml               # OpenAPI 3.1.0 schema
│   └── conformance/               # @audren-xyz/gateway-conformance 24-check CLI
├── tools/
│   └── screening-publisher/       # Official US Treasury OFAC SDN XML -> Ed25519 signed snapshot CLI
└── cloudflare/                    # 100% standalone Cloudflare Workers + SQLite Durable Object reference
    ├── wrangler.jsonc             # Neutral defaults (devnet, free, all compliance hooks OFF)
    └── src/
        ├── firewall.ts            # 15 non-overridable Core Firewall invariants
        ├── guard-core.ts          # 8 strictly unjoined SQLite tables + RAM-only UTC-day IP salt
        ├── guard-do.ts            # Cloudflare Durable Object wrapper
        ├── pricing.ts             # 4 commercial fee models (free, offchain, onchain, hybrid)
        ├── router.ts              # Pure HTTP router (portable to Node.js / Bun / Workers)
        ├── hooks/                 # Built-in opt-in middlewares: geo, auth, screen, audit
        │   └── examples/          # 5 recipes: tiered-toll, x402, kyc, realtime-risk, poi
        └── cron/                  # reconcile (0 RPC when idle), WSOL refill, OpenPage lookahead
```

---

## Quickstart: Deploy Your Own Gateway in Minutes

### Option A: One-Click Cloudflare Workers Deploy

Click **Deploy to Cloudflare Workers** above, or use the interactive visual policy builder at **[audren.xyz/gateways](https://audren.xyz/gateways/)** to generate your custom `wrangler.jsonc` and CLI commands.

### Option B: CLI Deployment (`cloudflare/`)

```bash
git clone https://github.com/audren-xyz/gateway.git
cd gateway/cloudflare
pnpm install

# 1. Deploy first so Cloudflare registers the Worker service
pnpm typecheck && pnpm test
pnpm run deploy

# 2. Generate and fund a dedicated hot fee-payer keypair (>= 0.02 SOL; never reuse a personal wallet)
solana-keygen new --no-bip39-passphrase -o hot-payer.json
solana airdrop 1 "$(solana-keygen pubkey hot-payer.json)" --url devnet
HOT_SECRET_B64=$(node -e 'console.log(Buffer.from(JSON.parse(require("fs").readFileSync("hot-payer.json","utf8"))).toString("base64"))')

# 3. Configure Cloudflare secrets (never commit these to git)
echo "https://your-solana-rpc.example.com" | pnpm exec wrangler secret put RPC_URL
echo "[\"${HOT_SECRET_B64}\"]" | pnpm exec wrangler secret put RELAYER_SECRETS_JSON

# 4. Verify against the 24-check conformance suite
npx --yes @audren-xyz/gateway-conformance --url https://audren-gateway.<your-subdomain>.workers.dev --cluster devnet
```

---

## Pick & Choose Your Operator Rules

`cloudflare/wrangler.jsonc` ships **100% neutral** by default (`CLUSTER="devnet"`, `FEE_MODEL="free"`, `observability.enabled=false`, and all compliance hooks disabled). Operators opt into any combination of rules without touching the 15-invariant Core Firewall:

- **4 Commercial Fee Models (`FEE_MODEL`):**
  - `free` — Sponsor Solana transaction fees, priority fees, and rent under per-IP and daily SOL budgets.
  - `offchain` — Require API key or JWT (`AUTH_REQUIRED` forced `true`) and bill customers via Stripe, subscriptions, or enterprise plans.
  - `onchain` — Collect self-paying flat tolls, percentage bps (including `EXEC_FLAG_FEE_ON_OUTPUT` swap tolls), and dynamic `costMultiplierBps` floors directly on-chain into hot payers or a cold `FEE_OWNER_PUBKEY`.
  - `hybrid` — Self-paying on-chain fees with optional bounded onboarding (`ALLOW_PUBLIC_ONBOARDING_SUBSIDY`) and micro-transaction (`ALLOW_MICRO_SUBSIDY`) sponsorship.
- **4 Built-In Opt-In Middlewares (`cloudflare/src/hooks/`):**
  - [`geo.ts`](cloudflare/src/hooks/geo.ts) — `BLOCKED_COUNTRIES`, `BLOCKED_US_STATES`, `BLOCK_TOR_EXIT`, `GEO_FAIL_CLOSED`.
  - [`auth.ts`](cloudflare/src/hooks/auth.ts) — `API_KEYS_JSON` (constant-time SHA-256 + per-caller `feeOverride` & `rateLimitPerMin`) and WebCrypto JWKS JWT verification (`EdDSA` / `ES256` / `RS256`, strictly rejecting all other RFC 7518 RSA/HMAC/`none` algorithms; set `JWT_ALLOWED_ALGS="EdDSA,ES256"` to disable `RS256` at the gateway + `JWT_REQUIRED_CLAIMS_JSON`).
  - [`screen.ts`](cloudflare/src/hooks/screen.ts) — Ed25519-verified Layer 1 address screening over post-simulation decoded SPL/Token-2022 `owner`, `delegate`, and `closeAuthority` pubkeys, returning opaque `403 POLICY_DENIED` on match and failing closed (`503 SCREENING_UNAVAILABLE`) on stale/invalid snapshots.
  - [`audit.ts`](cloudflare/src/hooks/audit.ts) — Zero-PII async R2 / webhook archival (`onAfterSubmit` inside `ctx.waitUntil()`, zero IP or nullifier fields).
- **5 Drop-In Operator Recipes (`cloudflare/src/hooks/examples/`):**
  - [`tiered-toll.ts`](cloudflare/src/hooks/examples/tiered-toll.ts) — Partner router `0 bps` discounts & caller-tier fees (`onQuoteFee`).
  - [`x402-micropayment.ts`](cloudflare/src/hooks/examples/x402-micropayment.ts) — HTTP `402 PAYMENT_REQUIRED` per-request micropayments (`onRequest`).
  - [`kyc-attestation.ts`](cloudflare/src/hooks/examples/kyc-attestation.ts) — KYC tier gating & withdrawal amount caps (`onBeforeBroadcast`).
  - [`realtime-risk-api.ts`](cloudflare/src/hooks/examples/realtime-risk-api.ts) — Fail-closed external risk API screening (`onBeforeBroadcast`).
  - [`poi-verifier.ts`](cloudflare/src/hooks/examples/poi-verifier.ts) — Layer 2 Privacy Pools Proof-of-Innocence gate consuming `tx.innocenceProof` (`onBeforeBroadcast`).

---

## Hosted Reference Profiles

| Instance | Cluster | Policy Profile |
| :--- | :--- | :--- |
| `https://gateway.audren.xyz` | Mainnet | Standalone `audren-gateway/v1` reference: `FEE_MODEL="hybrid"`, signed OFAC SDN screening (`screen.ts` via R2 `SCREENING_BUCKET`), GeoIP country blocking (`CU,IR,KP,SY` via `geo.ts`). Optional R2 audit archival (`audit.ts`) and WSOL refill cron are supported by the codebase and configurable per operator. |
| `https://devnet-relay.audren.xyz` | Devnet | Free developer sandbox (`FEE_MODEL="free"`), signed OFAC SDN screening (`screen.ts`), GeoIP country blocking (`CU,IR,KP,SY`). |

---

## Build in Any Language

Gateways are NOT tied to Cloudflare Workers or TypeScript. Implement the 3 required HTTP endpoints (`GET /health`, `GET /v1/info`, `POST /v1/relay/submit`) and 15 firewall invariants from [`spec/gateway-v1.md`](spec/gateway-v1.md) and [`spec/openapi.yaml`](spec/openapi.yaml) in Rust (`audren-core` + `audren-client`), Go, Node.js, or Bun, then verify with:

```bash
npx --yes @audren-xyz/gateway-conformance --url https://my-gateway.example.com --cluster devnet
```

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
