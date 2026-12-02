# Audren Gateway v1 (`audren-gateway/v1`)

Standalone, open-source, non-opinionated reference implementation and HTTP specification for **Audren Gateways** — optional third-party Solana fee payers and sole transaction signers for [Audren Protocol `v1.5.1`](https://github.com/audren-xyz/audren).

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/audren-xyz/gateway/tree/main/cloudflare)

---

## Why Gateways Exist (And Why They Are 100% Optional)

On Solana, every transaction needs a fee payer (`accounts[0]`) to pay the base transaction fee, priority fee, and account rent. Paying those fees from a user's main public wallet links that wallet to the transaction on-chain even when Audren's BN254 Groth16 proof conceals sender, recipient, asset, and amount.

An **Audren Gateway** simply acts as that optional fee payer (`accounts[0]`). Users always have **three permissionless ways to submit** (zero vendor lock-in):

1. **Direct Self-Pay:** Sign and pay Solana transaction fees, priority fees, and rent directly from your own connected wallet (links that wallet as fee payer on-chain).
2. **One-Time Burner Wallet:** Fund a fresh disposable wallet or `DefiSessionKeypair` via `Tag 5 WITHDRAW_FLAG_UNWRAP_WSOL` (or an external SOL source; note the initial funding withdrawal requires an initial fee payer such as a one-time Direct Self-Pay or Gateway), then sign and submit all subsequent transactions directly over Solana RPC with zero gateway involvement.
3. **Any Audren Gateway:** Submit to any operator's Gateway (hosted reference, RPC provider, wallet, institution, or self-hosted) implementing [`spec/gateway-v1.md`](spec/gateway-v1.md).

Because Audren `v1.5.1` updates `GlobalRootHistory` (`AUD1RT01`) inline on every note-appending write and any caller can prepend idempotent `Tag 2 OpenPage` instructions, **zero background protocol cranks** are required for liveness.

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
        ├── guard-core.ts          # 8 SQLite tables keeping inflight_nullifiers & open_page_locks free of ip_hash + RAM-only UTC-day IP salt
        ├── guard-do.ts            # Cloudflare Durable Object wrapper
        ├── pricing.ts             # 4 commercial fee models (free, offchain, onchain, hybrid)
        ├── router.ts              # Pure HTTP router (portable to Node.js / Bun / Workers)
        ├── hooks/                 # Built-in opt-in middlewares: geo, auth, screen, audit
        │   └── examples/          # 6 recipes: tiered-toll, x402, kyc, realtime-risk, poi, holdings-threshold-gate
        └── cron/                  # reconcile (0 RPC when idle), WSOL refill, OpenPage lookahead
```

---

## Quickstart: Deploy Your Own Gateway in Minutes

Requires **Node `>= 22.13`** (built-in `node:sqlite` for unit tests and Wrangler `>= 22.12`) and **`pnpm 10`** (`npx --yes pnpm@10`).

### Option A: One-Click Cloudflare Workers Deploy

Click **Deploy to Cloudflare Workers** above, or use the interactive visual policy builder at **[audren.xyz/gateways](https://audren.xyz/gateways/)** to generate your custom `wrangler.prod.jsonc` and CLI commands. Before pasting `RELAYER_SECRETS_JSON` in the Cloudflare setup screen, generate a dedicated hot fee-payer keypair locally (`solana-keygen new --no-bip39-passphrase -o hot-payer.json`), extract its base64 value with the `node -e` command below, wrap it as `["<base64>"]`, and fund its public key.

### Option B: Devnet CLI Quickstart (`cloudflare/`)

```bash
git clone https://github.com/audren-xyz/gateway.git
cd gateway/cloudflare
npx --yes pnpm@10 install --frozen-lockfile
npx --yes pnpm@10 run typecheck && npx --yes pnpm@10 test
npx --yes pnpm@10 exec wrangler login

# 1. Deploy first so Cloudflare registers the Worker service
npx --yes pnpm@10 run deploy

# 2. Generate and fund a dedicated hot fee-payer keypair outside the repo (>= 0.02 SOL cutoff; fund >= 0.25 SOL working float)
umask 077 && mkdir -p ~/.config/audren-gateway-devnet
solana-keygen new --no-bip39-passphrase -o ~/.config/audren-gateway-devnet/hot-payer.json
# Fund $(solana-keygen pubkey ~/.config/audren-gateway-devnet/hot-payer.json) on Devnet via https://faucet.solana.com or your Devnet RPC
HOT_SECRET_B64=$(node -e 'console.log(Buffer.from(JSON.parse(require("fs").readFileSync(process.env.HOME+"/.config/audren-gateway-devnet/hot-payer.json","utf8"))).toString("base64"))')

# 3. Configure Cloudflare secrets (never commit keypairs or secrets to git)
printf '%s' "https://your-devnet-rpc.example.com" | npx --yes pnpm@10 exec wrangler secret put RPC_URL
printf '["%s"]' "$HOT_SECRET_B64" | npx --yes pnpm@10 exec wrangler secret put RELAYER_SECRETS_JSON

# 4. Verify against the 24-check conformance suite
npx --yes @audren-xyz/gateway-conformance --url https://audren-gateway.<your-subdomain>.workers.dev --cluster devnet
```

### Option C: Mainnet Production Runbook (GeoIP + Signed OFAC Screening + Strict JWT)

```bash
cd gateway/cloudflare
cp wrangler.jsonc wrangler.prod.jsonc           # gitignored — rename "name" so Mainnet never shares Devnet DO/secrets

# 1. Generate screening signing key (keep outside repo!) & publish initial signed OFAC snapshot to R2 BEFORE deploy
umask 077 && mkdir -p ~/.config/audren-gateway-mainnet
npx --yes @audren-xyz/gateway-screening-publisher --generate-key > ~/.config/audren-gateway-mainnet/screening-key.json
# Copy signingPubkeyHex into wrangler.prod.jsonc SCREENING_SIGNING_PUBKEY_HEX (never upload signingKeySeedHex to the Worker!)
npx --yes pnpm@10 exec wrangler r2 bucket create audren-mainnet-screening --config wrangler.prod.jsonc
SCREENING_SIGNING_KEY_HEX=$(node -p 'JSON.parse(require("fs").readFileSync(process.env.HOME+"/.config/audren-gateway-mainnet/screening-key.json","utf8")).signingKeySeedHex') \
  npx --yes @audren-xyz/gateway-screening-publisher --out ~/.config/audren-gateway-mainnet/ofac-solana.json --min-addresses 1
npx --yes pnpm@10 exec wrangler r2 object put audren-mainnet-screening/screening/ofac-solana.json \
  --file ~/.config/audren-gateway-mainnet/ofac-solana.json --content-type application/json --remote --config wrangler.prod.jsonc

# 2. Edit wrangler.prod.jsonc:
#    - "name": "audren-gateway-mainnet", "r2_buckets": [{ "binding": "SCREENING_BUCKET", "bucket_name": "audren-mainnet-screening" }]
#    - "CLUSTER": "mainnet", "FEE_MODEL": "free" (or "onchain" / "offchain" / "hybrid")
#      (blank MAX_DAILY_SPONSORED_SOL / SPONSORED_* automatically uses Mainnet defaults: 0.05 SOL/d, 6/h, 12/d, 15s)
#    - GeoIP: "BLOCKED_COUNTRIES": "CU,IR,KP,SY", "GEO_FAIL_CLOSED": "true", "GEO_BLOCK_INFO": "false"
#    - Screening: "SCREENING_ENABLED": "true", "SCREENING_LIST_URL": "r2://screening/ofac-solana.json",
#                 "SCREENING_SIGNING_PUBKEY_HEX": "<64-hex>", "SCREENING_MAX_AGE_SEC": "86400"
#    - Strict JWT: "AUTH_MODE": "jwt", "AUTH_REQUIRED": "true", "JWT_JWKS_URL": "https://idp.example.com/.well-known/jwks.json",
#                  "JWT_ISSUER": "https://idp.example.com/", "JWT_AUDIENCE": "audren-gateway", "JWT_ALLOWED_ALGS": "EdDSA,ES256"

# 3. Verify bundle < 150 KiB gzip & deploy FIRST with --config wrangler.prod.jsonc
npx --yes pnpm@10 exec wrangler deploy --dry-run --config wrangler.prod.jsonc
npx --yes pnpm@10 run deploy:prod

# 4. Generate & fund dedicated Mainnet hot payer (~0.25 SOL recommended; 0.02 SOL is the LOW_BALANCE cutoff) & attach secrets
solana-keygen new --no-bip39-passphrase -o ~/.config/audren-gateway-mainnet/hot-payer.json
HOT_SECRET_B64=$(node -e 'console.log(Buffer.from(JSON.parse(require("fs").readFileSync(process.env.HOME+"/.config/audren-gateway-mainnet/hot-payer.json","utf8"))).toString("base64"))')
printf '%s' "https://your-mainnet-rpc.example.com" | npx --yes pnpm@10 exec wrangler secret put RPC_URL --config wrangler.prod.jsonc
printf '["%s"]' "$HOT_SECRET_B64" | npx --yes pnpm@10 exec wrangler secret put RELAYER_SECRETS_JSON --config wrangler.prod.jsonc

# 5. Verify all 24 conformance checks (pass --bearer / --api-key when AUTH_REQUIRED="true")
npx --yes @audren-xyz/gateway-conformance \
  --url https://audren-gateway-mainnet.<your-subdomain>.workers.dev \
  --cluster mainnet --bearer "$VALID_JWT" --test-blocked-address "<sanctioned-sol-pubkey>"
```

Schedule snapshot refreshes well within `SCREENING_MAX_AGE_SEC` (e.g. `.github/workflows/publish-screening.yml` every 6 hours). Configure `SCREENING_SIGNING_KEY_HEX`, `SCREENING_R2_BUCKET` (single bucket or comma-separated list), `CLOUDFLARE_ACCOUNT_ID`, and `CLOUDFLARE_API_TOKEN` in the GitHub **`production` environment**, and set optional variable `vars.SCREENING_R2_KEY` (default `screening/ofac-solana.json`) to match your `SCREENING_LIST_URL="r2://<key>"`. Missing secrets cause scheduled runs to silently skip (`ready=false`), while manual `workflow_dispatch` fails fast — always trigger a manual test run after setup.

---

## Pick & Choose Your Operator Rules

`cloudflare/wrangler.jsonc` ships **100% neutral** by default (`CLUSTER="devnet"`, `FEE_MODEL="free"`, `observability.enabled=false`, and all compliance hooks disabled; blank sponsorship caps inherit cluster-aware defaults: `1.0 SOL/d` on Devnet, `0.05 SOL/d` on Mainnet). Operators opt into any combination of rules without touching the 15-invariant Core Firewall:

- **4 Commercial Fee Models (`FEE_MODEL`):**
  - `free` — Sponsor Solana transaction fees, priority fees, and rent under per-IP and daily SOL budgets.
  - `offchain` — Require API key or JWT (`AUTH_REQUIRED` forced `true`) and bill customers via Stripe, subscriptions, or enterprise plans.
  - `onchain` — Collect self-paying flat tolls, percentage bps (including `EXEC_FLAG_FEE_ON_OUTPUT` swap tolls), and dynamic `costMultiplierBps` floors directly on-chain into hot payers or a cold `FEE_OWNER_PUBKEY`.
  - `hybrid` — Self-paying on-chain fees with optional bounded onboarding (`ALLOW_PUBLIC_ONBOARDING_SUBSIDY`) and micro-transaction (`ALLOW_MICRO_SUBSIDY`) sponsorship (for zero-fee non-`zeroOutput` `ExecViaEscrow` where `mintIn` is not an accepted fee mint but `mintOut` is — e.g. `JitoSOL -> WSOL` or `cUSDC -> USDC` — submit-time pricing evaluates `mintOut` against `max(simulatedVaultOutDelta, minAmountOut)` so micro-subsidy matches `GET /v1/fee-quote?mint=<mintOut>&feeOnOutput=true` while blocking whale bypasses with `402 FEE_REQUIRED`).
- **4 Built-In Opt-In Middlewares (`cloudflare/src/hooks/`):**
  - [`geo.ts`](cloudflare/src/hooks/geo.ts) — `BLOCKED_COUNTRIES` (2-letter ISO 3166-1 alpha-2 codes), `BLOCKED_US_STATES`, `BLOCK_TOR_EXIT`, `GEO_FAIL_CLOSED`, `GEO_BLOCK_INFO`.
  - [`auth.ts`](cloudflare/src/hooks/auth.ts) — `AUTH_MODE` (`none | apikey | jwt | either`), `AUTH_REQUIRED`, `REQUIRE_AUTH_ON_INFO`, `API_KEYS_JSON` (constant-time SHA-256 + per-caller `feeOverride` & `rateLimitPerMin`), and WebCrypto JWKS JWT verification (`JWT_JWKS_URL`, `JWT_ISSUER`, `JWT_AUDIENCE`, `JWT_REQUIRED_CLAIMS_JSON`, `JWT_ALLOWED_ALGS` supporting `EdDSA` / `ES256` / `RS256` while unconditionally rejecting `none` and symmetric `HS*` algorithms; set `JWT_ALLOWED_ALGS="EdDSA,ES256"` to disable `RS256`). Always set `JWT_ISSUER` and `JWT_AUDIENCE` when sharing an IdP across apps.
  - [`screen.ts`](cloudflare/src/hooks/screen.ts) — `SCREENING_ENABLED`, `SCREENING_LIST_URL` (`r2://<key>` or public `https://`), `SCREENING_SIGNING_PUBKEY_HEX`, `SCREENING_MAX_AGE_SEC`. Performs Ed25519-verified Layer 1 address screening over direct public addresses plus pre- and post-simulation decoded SPL/Token-2022 `owner`, `delegate`, and `closeAuthority` pubkeys on public-boundary transactions (`Tag 5` public withdrawals, `Tag 6 ExecViaEscrow`, and `TransferHook` CPIs; purely shielded `Tag 5` private transfers carry zero public sender, recipient, or external-CPI addresses on-chain — only the fee payer, canonical pool/lane/page PDAs, and nullifier PDAs appear, so address screening has no public counterparty addresses to check). Returns opaque `403 POLICY_DENIED` on match and fails closed (`503 SCREENING_UNAVAILABLE`) on missing/stale/invalid snapshots.
  - [`audit.ts`](cloudflare/src/hooks/audit.ts) — Async R2 / webhook archival (`onAfterSubmit` inside `ctx.waitUntil()`, omitting raw IP addresses, IP hashes, and nullifiers while recording op, status, transaction signature, optional `callerId`, and `country` only on authenticated requests — `null` when unauthenticated to prevent correlating geo with on-chain signatures).
- **6 Drop-In Operator Recipes (`cloudflare/src/hooks/examples/`):**
  - [`tiered-toll.ts`](cloudflare/src/hooks/examples/tiered-toll.ts) — Partner router `0 bps` discounts & caller-tier fees (`onQuoteFee`).
  - [`x402-micropayment.ts`](cloudflare/src/hooks/examples/x402-micropayment.ts) — HTTP `402 PAYMENT_REQUIRED` per-request micropayments (`onRequest`).
  - [`kyc-attestation.ts`](cloudflare/src/hooks/examples/kyc-attestation.ts) — KYC tier gating & withdrawal amount caps (`onBeforeBroadcast`).
  - [`realtime-risk-api.ts`](cloudflare/src/hooks/examples/realtime-risk-api.ts) — Fail-closed external risk API screening (`onBeforeBroadcast`).
  - [`poi-verifier.ts`](cloudflare/src/hooks/examples/poi-verifier.ts) — Layer 2 Privacy Pools Proof-of-Innocence gate consuming `tx.innocenceProof` (`onBeforeBroadcast`).
  - [`holdings-threshold-gate.ts`](cloudflare/src/hooks/examples/holdings-threshold-gate.ts) — **Mode 3 Live ZK Proof of Holdings & Threshold Gate** (`onRequest` + `onBeforeBroadcast`). Verifies a single-asset `X-Audren-Holdings-Proof` (`audren-balance-proof/v1`) header in pure JS (`@noble/curves/bn254`, zero WASM, pre-pairing IP throttle, 1 batched `getMultipleAccounts` RPC call checking `GlobalRootHistory` + unspent 0-byte `NullifierPDA`s) to grant fee-exempt / VIP relay to holders of hidden asset `mint` (`>= 1`) or `>= X` shielded balance (e.g., `>= 20 SOL`, `>= 300 USDC`) without revealing exact balances or addresses. Exposes `policy.holdingsGate` on `/v1/info` for 1-call SDK `proveHoldingsForGateway` auto-discovery (with `isGatewayVerifierDomainAllowed` cross-domain harvesting protection), enforces cross-isolate proof-bound rate limiting (zero IP PII), and automatically adds `"x-audren-holdings-proof"` to CORS `Access-Control-Allow-Headers`. Privacy boundary: live unspentness shares backing note nullifier(s) with the Gateway (who can observe when that note is later spent on-chain); users can rotate the note via a private `Transact` self-transfer to isolate future spends.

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
