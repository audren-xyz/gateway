# Audren Gateway v1 (`audren-gateway/v1`)

Standalone, open-source, non-opinionated reference implementation, embeddable core library ([`@audren-xyz/gateway-core`](packages/gateway-core/) on npm), and HTTP specification for **Audren Gateways** — optional third-party Solana fee payers and sole transaction signers for [Audren Protocol (`v2.0.0`, `PROTOCOL_VERSION = 2`)](https://github.com/audren-xyz/audren).

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/audren-xyz/gateway/tree/main/cloudflare)

---

## Why Gateways Exist (And Why They Are 100% Optional)

On Solana, every transaction needs a fee payer (`accounts[0]`) to pay the base transaction fee, priority fee, and account rent. Paying those fees from a user's main public wallet links that wallet to the transaction on-chain even when Audren's BLS12-381 Groth16 proof conceals sender, recipient, asset, and amount.

An **Audren Gateway** simply acts as that optional fee payer (`accounts[0]`). Users always have **three permissionless ways to submit** (zero vendor lock-in):

1. **Direct Self-Pay:** Sign and pay Solana transaction fees, priority fees, and rent directly from your own connected wallet (links that wallet as fee payer on-chain).
2. **One-Time Burner Wallet:** Fund a fresh disposable wallet or `DefiSessionKeypair` via `Tag 0x14 WITHDRAW_FLAG_UNWRAP_WSOL` (or an external SOL source; note the initial funding withdrawal requires an initial fee payer such as a one-time Direct Self-Pay or Gateway), then sign and submit all subsequent transactions directly over Solana RPC with zero gateway involvement.
3. **Any Audren Gateway:** Submit to any operator's Gateway (hosted reference, RPC provider, wallet, institution, or self-hosted) implementing [`spec/gateway-v1.md`](spec/gateway-v1.md).

Because Audren `v2.0.0` updates `GlobalRootHistory` (`AUDQRT01`) inline on every note-appending write and any caller can prepend idempotent `Tag 0x11 OpenPage` instructions across all 6 page kinds, **zero background protocol cranks** are required for liveness.

> **Architecture & Trust Boundary:** Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for why Gateways are cryptographically zero-custody (`ctx_hash` proof boundary), how `TreeState` contention & Agave `v4.5` dynamic CU reconciliation work ([`ENGINEERING_REVIEW.md`](https://github.com/audren-xyz/audren/blob/main/docs/ENGINEERING_REVIEW.md)), how to configure a Gateway for **any custom Solana program** (`ALLOWED_TARGET_PROGRAMS` + `TRUSTED_TARGET_PROGRAMS` + `ALLOWED_PRE_IX_RULES_JSON` + custom `PRICE_FEED_URL`), and how clients recover `202 sent_unconfirmed` broadcasts.

---

## Repository Layout

```text
gateway/
├── docs/
│   └── ARCHITECTURE.md            # ctx_hash zero-custody boundary, Agave 4.5 CU/TreeState model, custom-program recipe & SIMD-0742/0759 roadmap
├── spec/
│   ├── gateway-v1.md              # Normative HTTP & 15-invariant Core Firewall specification
│   ├── openapi.yaml               # OpenAPI 3.1.0 schema
│   └── conformance/               # @audren-xyz/gateway-conformance 24-check CLI
├── tools/
│   └── screening-publisher/       # Official US Treasury OFAC SDN XML -> Ed25519 signed snapshot CLI
├── packages/
│   └── gateway-core/              # @audren-xyz/gateway-core: runtime-agnostic npm library (Node 22+, Bun, Deno, Hono, Fastify)
└── cloudflare/                    # 100% standalone Cloudflare Workers + SQLite Durable Object reference
    ├── wrangler.jsonc             # Mainnet-ready starter defaults (hybrid self-paying, all compliance hooks OFF)
    └── src/
        ├── core.ts                # Pure runtime-agnostic library barrel (zero cloudflare:workers imports)
        ├── firewall.ts            # 15 non-overridable Core Firewall invariants + ALLOWED_ESCROW_SHARDS
        ├── guard-core.ts          # 10 SQLite tables with zero ip_hash/reservation_id on pending_broadcasts + RAM-only UTC-day IP salt + idempotent retries
        ├── guard-do.ts            # Cloudflare Durable Object wrapper
        ├── pricing.ts             # 4 commercial fee models (free, offchain, onchain, hybrid)
        ├── router.ts              # Pure HTTP router (pre-broadcast WAL, maxValidBlockHeight 408, SEND_RPC_HEADERS_JSON, STATS_TOKEN)
        ├── hooks/                 # Built-in opt-in middlewares: geo, auth, screen, audit
        │   └── examples/          # 6 recipes: tiered-toll, x402, kyc, realtime-risk, poi, holdings-threshold-gate
        └── cron/                  # reconcile (0 RPC when idle + block-height nullifier pruning), WSOL refill, OpenPage lookahead
```

---

## Quickstart: Deploy Your Own Gateway in Minutes

Requires **Node `>= 22.13`** (built-in `node:sqlite` for unit tests and Wrangler `>= 22.12`) and **`pnpm 10`** (`npx --yes pnpm@10`).

### Option A: One-Click Cloudflare Workers Deploy (Mainnet Out of the Gate)

Click **Deploy to Cloudflare Workers** above. `cloudflare/wrangler.jsonc` ships pre-configured for **Solana Mainnet** (`CLUSTER="mainnet"`, Pocket Network public Mainnet RPC `https://solana.api.pocket.network` which works directly from Cloudflare Workers out of the gate, `FEE_MODEL="hybrid"`, `ALLOW_PUBLIC_ONBOARDING_SUBSIDY="true"`, `CORS_ORIGINS="*"`, all compliance hooks OFF) so there are **zero blank optional fields**.

All you paste on the Cloudflare setup screen is **`RELAYER_SECRETS_JSON`** — any dedicated Solana hot fee-payer private key works verbatim:
- **Browser 1-click keypair (local):** Generate a fresh fee-payer keypair locally on **[audren.xyz/gateways](https://audren.xyz/gateways/)**, save the backup, and paste its `RELAYER_SECRETS_JSON`.
- **Phantom / Solflare export:** Paste the exported Base58 private key of a dedicated burner hot wallet directly.
- **Solana CLI (`solana-keygen`):** Set `export RELAYER_KEYPAIR_PATH="<path-to-keypair-file>"` (outside the repo), generate a keypair with `solana-keygen new --no-bip39-passphrase -o "$RELAYER_KEYPAIR_PATH"`, and paste the raw `[64 numbers]` JSON (or a JSON array of base64 keys `["..."]`).

Click **Deploy**, fund the fee-payer address with `~0.05-0.25 SOL` on Mainnet, and your Gateway is live immediately. To switch `RPC_URL` permanently to a dedicated QuickNode, Helius, or Triton endpoint on your forked repo, remove `"RPC_URL"` from `"vars"` in `cloudflare/wrangler.jsonc` and add `RPC_URL` as a Cloudflare Secret (editing `"vars"` only in the Dashboard will be overwritten on the next Git push, and converting it to a Secret while `"RPC_URL"` remains in `"vars"` causes Wrangler deploy conflicts).

### Option B: CLI Quickstart (`cloudflare/` — Mainnet Starter or Devnet)

```bash
git clone https://github.com/audren-xyz/gateway.git
cd gateway/cloudflare
npx --yes pnpm@10 install --frozen-lockfile
npx --yes pnpm@10 run typecheck && npx --yes pnpm@10 test
npx --yes pnpm@10 exec wrangler login

# 1. Deploy first so Cloudflare registers the Worker service (Mainnet starter via wrangler.jsonc).
#    For a Devnet sandbox instead:
#      cp wrangler.jsonc wrangler.prod.jsonc
#      # edit wrangler.prod.jsonc: CLUSTER="devnet", RPC_URL="https://your-devnet-rpc.example.com", FEE_MODEL="free"
#      npx --yes pnpm@10 run deploy:prod
npx --yes pnpm@10 run deploy

# 2. Generate and fund a dedicated hot fee-payer keypair outside the repo (>= 0.02 SOL cutoff; fund ~0.25 SOL working float)
export RELAYER_KEYPAIR_PATH="<path-to-keypair-file>" # keep outside repo
umask 077 && mkdir -p "$(dirname "$RELAYER_KEYPAIR_PATH")"
solana-keygen new --no-bip39-passphrase -o "$RELAYER_KEYPAIR_PATH"
# Fund $(solana-keygen pubkey "$RELAYER_KEYPAIR_PATH") with ~0.25 SOL

# 3. Attach your fee-payer secret (accepts raw solana-keygen JSON, 64-byte Phantom Base58, or ["<base64>"])
#    (add --config wrangler.prod.jsonc if you deployed a custom wrangler.prod.jsonc above)
npx --yes pnpm@10 exec wrangler secret put RELAYER_SECRETS_JSON < "$RELAYER_KEYPAIR_PATH"

# 4. Verify against the 24-check conformance suite
npx --yes @audren-xyz/gateway-conformance --url https://audren-gateway.<your-subdomain>.workers.dev --cluster mainnet
```

### Option C: Custom Production Runbook (Dedicated RPC + GeoIP + Signed OFAC Screening + Strict JWT)

```bash
cd gateway/cloudflare
cp wrangler.jsonc wrangler.prod.jsonc           # gitignored — rename "name" so production never shares starter DO/secrets

# 1. Generate screening signing key (keep outside repo!) & create signed OFAC snapshot locally
export SCREENING_KEY_PATH="<path-to-screening-signing-key-file>" # keep outside repo
export SCREENING_SNAPSHOT_PATH="<path-to-screening-snapshot-file>" # keep outside repo
umask 077 && mkdir -p "$(dirname "$SCREENING_KEY_PATH")" "$(dirname "$SCREENING_SNAPSHOT_PATH")"
npx --yes @audren-xyz/gateway-screening-publisher --generate-key > "$SCREENING_KEY_PATH"
SCREENING_SIGNING_KEY_HEX=$(node -e 'const fs=require("fs"); console.log(JSON.parse(fs.readFileSync(process.env.SCREENING_KEY_PATH,"utf8")).signingKeySeedHex)') \
  npx --yes @audren-xyz/gateway-screening-publisher --out "$SCREENING_SNAPSHOT_PATH" --min-addresses 1

# 2. Edit wrangler.prod.jsonc BEFORE provisioning R2 or deploying:
#    - "name": "audren-gateway-mainnet"
#    - "r2_buckets": [{ "binding": "SCREENING_BUCKET", "bucket_name": "audren-mainnet-screening" }]
#    - Remove "RPC_URL" from "vars" so you can attach your private QuickNode / Helius / Triton URL as a Wrangler secret
#    - "CLUSTER": "mainnet", "FEE_MODEL": "hybrid" (or "onchain" / "offchain" / "free")
#      (omitted MAX_DAILY_SPONSORED_SOL / SPONSORED_* automatically use Mainnet defaults: 0.05 SOL/d, 6/h, 12/d, 15s)
#    - GeoIP: "BLOCKED_COUNTRIES": "CU,IR,KP,SY", "GEO_FAIL_CLOSED": "true", "GEO_BLOCK_INFO": "false"
#    - Screening: "SCREENING_ENABLED": "true", "SCREENING_LIST_URL": "r2://screening/ofac-solana.json",
#                 "SCREENING_SIGNING_PUBKEY_HEX": "<signingPubkeyHex from step 1>", "SCREENING_MAX_AGE_SEC": "86400"
#    - Strict JWT: "AUTH_MODE": "jwt", "AUTH_REQUIRED": "true", "JWT_JWKS_URL": "https://idp.example.com/.well-known/jwks.json",
#                  "JWT_ISSUER": "https://idp.example.com/", "JWT_AUDIENCE": "audren-gateway", "JWT_ALLOWED_ALGS": "EdDSA,ES256"
#      (Note: JWT_ISSUER is compared by exact string match — include or omit a trailing slash to match your IdP's iss claim.)

# 3. Provision the R2 bucket & upload the initial signed OFAC snapshot BEFORE deploy
npx --yes pnpm@10 exec wrangler r2 bucket create audren-mainnet-screening --config wrangler.prod.jsonc
npx --yes pnpm@10 exec wrangler r2 object put audren-mainnet-screening/screening/ofac-solana.json \
  --file "$SCREENING_SNAPSHOT_PATH" --content-type application/json --remote --config wrangler.prod.jsonc

# 4. Verify bundle < 150 KiB gzip & deploy FIRST with --config wrangler.prod.jsonc
npx --yes pnpm@10 exec wrangler deploy --dry-run --config wrangler.prod.jsonc
npx --yes pnpm@10 run deploy:prod

# 5. Generate & fund dedicated Mainnet hot payer (~0.25 SOL recommended; 0.02 SOL is the LOW_BALANCE cutoff) & attach secrets
export RELAYER_KEYPAIR_PATH="<path-to-keypair-file>" # keep outside repo
umask 077 && mkdir -p "$(dirname "$RELAYER_KEYPAIR_PATH")"
solana-keygen new --no-bip39-passphrase -o "$RELAYER_KEYPAIR_PATH"
# Fund $(solana-keygen pubkey "$RELAYER_KEYPAIR_PATH") with ~0.25 SOL on Mainnet
printf '%s' "https://your-mainnet-rpc.example.com" | npx --yes pnpm@10 exec wrangler secret put RPC_URL --config wrangler.prod.jsonc
npx --yes pnpm@10 exec wrangler secret put RELAYER_SECRETS_JSON --config wrangler.prod.jsonc < "$RELAYER_KEYPAIR_PATH"

# 6. Verify all 24 conformance checks (add --bearer / --api-key when AUTH_REQUIRED="true",
#    and --holdings-proof when a require_proof Mode 3 holdings gate is enabled).
#    Note: On a live Solana RPC, synthetic zero-proof fixtures fail Groth16 simulation (422) BEFORE
#    post-simulation Layer-1 address screening runs, so Check #24 reports live screening as
#    "unverified" unless you supply real valid proof fixtures via --test-blocked-payload +
#    --test-control-payload (or verify screening end-to-end against a mock-RPC staging target via
#    --test-blocked-address / `pnpm --dir cloudflare test`).
npx --yes @audren-xyz/gateway-conformance \
  --url https://audren-gateway-mainnet.<your-subdomain>.workers.dev \
  --cluster mainnet --bearer "$VALID_JWT"
```

Schedule snapshot refreshes well within `SCREENING_MAX_AGE_SEC` (e.g. `.github/workflows/publish-screening.yml` every 6 hours). Configure `SCREENING_SIGNING_KEY_HEX`, `SCREENING_R2_BUCKET` (single bucket or comma-separated list), `CLOUDFLARE_ACCOUNT_ID`, and `CLOUDFLARE_API_TOKEN` in the GitHub **`production` environment**, and set optional variable `vars.SCREENING_R2_KEY` (default `screening/ofac-solana.json`) to match your `SCREENING_LIST_URL="r2://<key>"`. Missing secrets cause scheduled runs to silently skip (`ready=false`), while manual `workflow_dispatch` fails fast — always trigger a manual test run after setup.

---

## Pick & Choose Your Operator Rules

`cloudflare/wrangler.jsonc` ships **Mainnet-ready and compliance-neutral** by default (`CLUSTER="mainnet"`, public Mainnet `RPC_URL`, `FEE_MODEL="hybrid"`, `ALLOW_PUBLIC_ONBOARDING_SUBSIDY="true"`, `observability.enabled=false`, and all compliance hooks disabled; omitted sponsorship caps inherit cluster-aware defaults: `0.05 SOL/d` on Mainnet, `1.0 SOL/d` on Devnet). Operators opt into any combination of rules without touching the 15-invariant Core Firewall:

- **4 Commercial Fee Models (`FEE_MODEL`):**
  - `free` — Sponsor Solana transaction fees, priority fees, and rent under per-IP and daily SOL budgets.
  - `offchain` — Require API key or JWT (`AUTH_REQUIRED` forced `true`) and bill customers via Stripe, subscriptions, or enterprise plans.
  - `onchain` — Collect self-paying flat tolls, percentage bps (including `EXEC_FLAG_FEE_ON_OUTPUT` swap tolls), and dynamic `costMultiplierBps` floors directly on-chain into hot payers or a cold `FEE_OWNER_PUBKEY`.
  - `hybrid` — Self-paying on-chain fees with optional bounded onboarding (`ALLOW_PUBLIC_ONBOARDING_SUBSIDY`) and micro-transaction (`ALLOW_MICRO_SUBSIDY`) sponsorship. When read-only `checkSponsorEligibility` reports exhausted sponsored quota, `/v1/fee-quote` falls back automatically to `billingMode: "self_paying"` at the flat cost floor (`feeBps: 0`, `maxFeeBps: null`) whenever the operation has a payable self-pay fallback (an eligible safe fee mint, plus `RELAYER_FVK_JSON` configured for private `transfer` fees and a coverable basis amount for public exits/swaps), and submit-time pricing honors any `verifiedNetFeeUnits >= minFlatFeeUnits`. When no self-paying fallback is available (e.g. a private transfer without `RELAYER_FVK_JSON` or under withdrawal-only pricing), `/v1/fee-quote` fails fast with `429 RATE_LIMITED` + `Retry-After`. For zero-fee non-`zeroOutput` `ExecViaEscrow` where `mintIn` is not an accepted fee mint but `mintOut` is (e.g. `JitoSOL -> WSOL` or `cUSDC -> USDC`), or where both mints are eligible and output-side pricing qualifies for sponsorship, submit-time pricing evaluates `mintOut` against `max(simulatedVaultOutDelta, minAmountOut)` so micro-subsidy matches `GET /v1/fee-quote?mint=<mintOut>&feeOnOutput=true` while blocking whale bypasses with `402 FEE_REQUIRED`.
- **4 Built-In Opt-In Middlewares (`cloudflare/src/hooks/`):**
  - [`geo.ts`](cloudflare/src/hooks/geo.ts) — `BLOCKED_COUNTRIES` (2-letter ISO 3166-1 alpha-2 codes), `BLOCKED_US_STATES`, `BLOCK_TOR_EXIT`, `GEO_FAIL_CLOSED`, `GEO_BLOCK_INFO`.
  - [`auth.ts`](cloudflare/src/hooks/auth.ts) — `AUTH_MODE` (`none | apikey | jwt | either`), `AUTH_REQUIRED`, `REQUIRE_AUTH_ON_INFO`, `API_KEYS_JSON` (constant-time SHA-256 + per-caller `feeOverride` & `rateLimitPerMin`), and WebCrypto JWKS JWT verification (`JWT_JWKS_URL`, `JWT_ISSUER`, `JWT_AUDIENCE`, `JWT_REQUIRED_CLAIMS_JSON`, `JWT_ALLOWED_ALGS` supporting `EdDSA` / `ES256` / `RS256` while unconditionally rejecting `none` and symmetric `HS*` algorithms; set `JWT_ALLOWED_ALGS="EdDSA,ES256"` to disable `RS256`). Always set `JWT_ISSUER` and `JWT_AUDIENCE` when sharing an IdP across apps.
  - [`screen.ts`](cloudflare/src/hooks/screen.ts) — `SCREENING_ENABLED`, `SCREENING_LIST_URL` (`r2://<key>` or public `https://`), `SCREENING_SIGNING_PUBKEY_HEX`, `SCREENING_MAX_AGE_SEC`. Performs Ed25519-verified Layer 1 address screening over direct public addresses plus pre- and post-simulation decoded SPL/Token-2022 `owner`, `delegate`, and `closeAuthority` pubkeys on public-boundary transactions (`Tag 0x14` public withdrawals, `Tag 0x15 ExecViaEscrow`, and `TransferHook` CPIs; purely shielded `Tag 0x14` private transfers carry zero public sender, recipient, or external-CPI addresses on-chain — only the fee payer, canonical pool/tree/page PDAs, and nullifier PDAs appear, so address screening has no public counterparty addresses to check). Returns opaque `403 POLICY_DENIED` on match and fails closed (`503 SCREENING_UNAVAILABLE`) on missing/stale/invalid snapshots.
  - [`audit.ts`](cloudflare/src/hooks/audit.ts) — Async R2 / webhook archival (`onAfterSubmit` inside `ctx.waitUntil()`, omitting raw IP addresses, IP hashes, and nullifiers while recording op, status, transaction signature, optional `callerId`, and `country` only on authenticated requests — `null` when unauthenticated to prevent correlating geo with on-chain signatures).
- **6 Drop-In Operator Recipes (`cloudflare/src/hooks/examples/`):**
  - [`tiered-toll.ts`](cloudflare/src/hooks/examples/tiered-toll.ts) — Partner router `0 bps` discounts & caller-tier fees (`onQuoteFee`).
  - [`x402-micropayment.ts`](cloudflare/src/hooks/examples/x402-micropayment.ts) — HTTP `402 PAYMENT_REQUIRED` per-request micropayments (`onRequest`).
  - [`kyc-attestation.ts`](cloudflare/src/hooks/examples/kyc-attestation.ts) — KYC tier gating & withdrawal amount caps (`onBeforeBroadcast`).
  - [`realtime-risk-api.ts`](cloudflare/src/hooks/examples/realtime-risk-api.ts) — Fail-closed external risk API screening (`onBeforeBroadcast`).
  - [`poi-verifier.ts`](cloudflare/src/hooks/examples/poi-verifier.ts) — Layer 2 Privacy Pools Proof-of-Innocence gate consuming `tx.innocenceProof` (`onBeforeBroadcast`).
  - [`holdings-threshold-gate.ts`](cloudflare/src/hooks/examples/holdings-threshold-gate.ts) — **Mode 3 Live ZK Proof of Holdings & Threshold Gate** (`onRequest` + `onBeforeBroadcast`). Verifies a single-asset `X-Audren-Holdings-Proof` (`audren-balance-proof/v2`) header in pure JS (`@noble/curves/bls12-381`, zero WASM, pre-pairing IP throttle, 1 batched `getMultipleAccounts` RPC call defaulting to `commitment: "finalized"` checking `GlobalRootHistory` + optional `RootCheckpoint` + unspent 0-byte `NullifierPDA`s, plus optional `fetchMultipleAccountsWithContext` for `maxRootAgeSlots` freshness checks) to grant fee-exempt / VIP relay to holders of a disclosed token `mint` (`>= 1`, exact amount hidden) or `>= X` shielded balance (e.g., `>= 20 SOL`, `>= 300 USDC`) without revealing exact balances or addresses. Exposes `policy.holdingsGate` on `/v1/info` for 1-call SDK `proveHoldingsForGateway` auto-discovery (with `isGatewayVerifierDomainAllowed` cross-domain harvesting protection), enforces cross-isolate proof-bound rate limiting (zero IP PII), and automatically adds `"x-audren-holdings-proof"` to CORS `Access-Control-Allow-Headers`. Privacy boundary: live unspentness shares backing note nullifier(s) with the Gateway (who can observe when that note is later spent on-chain); users can rotate the note via a private `Transact` self-transfer to isolate future spends.

---

## Hosted Reference Profiles

| Instance | Cluster | Policy Profile |
| :--- | :--- | :--- |
| `https://gateway.audren.xyz` | Mainnet | Standalone `audren-gateway/v1` reference: `FEE_MODEL="hybrid"` (`allowPublicOnboardingSubsidy: true`, `allowMicroSubsidy: true`), signed OFAC SDN screening (`screen.ts` via R2 `SCREENING_BUCKET`), GeoIP country blocking (`CU,IR,KP,SY` via `geo.ts`), Minimum TLS 1.3 + hybrid PQ `X25519MLKEM768` (TLS 1.2 `kRSA` disabled). Optional R2 audit archival (`audit.ts`) and WSOL refill cron are supported by the codebase and configurable per operator. |
| `https://devnet-gateway.audren.xyz` | Devnet | Free developer sandbox (`FEE_MODEL="free"`), signed OFAC SDN screening (`screen.ts`), GeoIP country blocking (`CU,IR,KP,SY`), Minimum TLS 1.3 + hybrid PQ `X25519MLKEM768` (TLS 1.2 `kRSA` disabled). |

---

## Post-Quantum & Cryptographic Hardening

- **Edge transport (`TLS 1.3 + X25519MLKEM768`) & non-P-256 CA chain:** Enforce **Minimum TLS Version = `1.3`** and **Always Use HTTPS** (disabling TLS 1.2 `kRSA`), verify hybrid post-quantum `X25519MLKEM768` (IETF RFC 10024) key exchange negotiates for supporting clients, and avoid Workers Custom Domains that auto-provision Google `WE1` `P-256` intermediates ahead of the February 23, 2027 (Windows) and March 15, 2027 (Chrome & Edge) `P-256` CA distrust deadlines (routing via **Workers Routes (`<host>/*` + proxied `AAAA 100::`)** currently serves the observed Let's Encrypt `YE2` `P-384` CA chain on `gateway.audren.xyz` and `devnet-gateway.audren.xyz`; because Cloudflare manages Universal SSL issuer selection, use Cloudflare Advanced Certificate Manager if you require pinning a specific CA issuer).
- **`VaultGuard` pre-flight & `Tag 0x18` / `Tag 0x19` isolation:** Core Firewall enforces canonical writable `VaultGuard` PDAs on every `Tag 0x14` public withdrawal and `Tag 0x15 ExecViaEscrow`, pre-flights rolling outflow caps (including `windowSlots` protocol bounds) before simulation (`429 OUTFLOW_CAP_EXCEEDED`, zero abuse strike), enforces active `PoolState.vk_id` parity (for seamless in-place `RotateVk`), and rejects `PoolGuardian`, `VaultGuard`, permissionless `Tag 0x18 TripSoundnessCanary`, `Tag 0x19 ArchiveRoot`, and unrecognized instruction tags from relayed traffic.
- **Inbound auth (`T1` vs. `T3` guardrail):** Pin `JWT_ALLOWED_ALGS="EdDSA,ES256"` only when removing RSA-2048 (`T1`). Under a 256-bit ECC / CNSA 2.0 advisory (`T3`), switch to **`AUTH_MODE="apikey"`** (constant-time SHA-256, zero ECC) or RSA-3072+ `RS256` rather than pinning `EdDSA`/`ES256`.
- **Cold custody, zero-downtime key rotation & 2027 Solana PQ roadmap:** Route accumulated revenue to a cold hardware/multisig `FEE_OWNER_PUBKEY`, rotate `RELAYER_SECRETS_JSON` via draining overlap (step 1: deploy `["<NEW>","<OLD>"]` with `DRAINING_RELAYER_PUBKEYS="<OLD_PUBKEY>"` so `/v1/info` and `/v1/fee-quote` stop quoting `<OLD>` immediately while `/v1/relay/submit` still signs in-flight quotes -> step 2: wait `>= 90s` (`> 60s` quote TTL) -> step 3: deploy `["<NEW>"]` with `DRAINING_RELAYER_PUBKEYS=""` and wait `120s` for `refill_locks` expiry), roll `SCREENING_SIGNING_PUBKEY_HEX` via versioned R2 object keys (planning future dual Ed25519 + `ML-DSA-44` `audren-gateway-screen-v2`), register Solana **PQ Key Registry** (native PQ recovery keys, targeted March 31, 2027) on `FEE_OWNER_PUBKEY`, and track `SIMD-0742` (`8,192 B` Tx v1) and `SIMD-0759` (typed PQ signers / tx-ID evolution; see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)). Full `T1`–`T5` incident playbooks & OpenSSL 3 verification commands: [`audren-xyz/audren/docs/CRYPTOGRAPHIC_RESPONSE.md`](https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md).

---

## Build in Any Language

Gateways are NOT tied to Cloudflare Workers or TypeScript. Implement the 3 required HTTP endpoints (`GET /health`, `GET /v1/info`, `POST /v1/relay/submit`) and 15 firewall invariants from [`spec/gateway-v1.md`](spec/gateway-v1.md) and [`spec/openapi.yaml`](spec/openapi.yaml) in Rust (`audren-core` + `audren-client`), Go, Node.js, or Bun, then verify with:

```bash
npx --yes @audren-xyz/gateway-conformance --url https://my-gateway.example.com --cluster devnet
```

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
