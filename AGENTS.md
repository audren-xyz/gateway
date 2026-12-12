# Audren Gateway — Agent & Maintainer Handbook

Standalone open-source repository for the **Audren Gateway v1** specification (`audren-gateway/v1`), 24-check conformance CLI (`@audren-xyz/gateway-conformance`), signed OFAC/multi-feed screening publisher (`tools/screening-publisher/`), and 100% standalone Cloudflare Workers reference implementation (`cloudflare/`).

For architecture rationale (`ctx_hash` zero-custody boundary, `TreeState` contention vs. Agave `v4.5` dynamic CU reconciliation, `open_page_locks`, custom-program `TRUSTED_TARGET_PROGRAMS` setup, and `SIMD-0742`/`0759` touchpoints), read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`audren-xyz/audren/docs/ENGINEERING_REVIEW.md`](https://github.com/audren-xyz/audren/blob/main/docs/ENGINEERING_REVIEW.md).

---

## 1. Hard Architectural & Security Invariants

1. **Strict Standalone Boundary (`cloudflare/`):**
   - `cloudflare/` MUST remain 100% self-contained so the Cloudflare one-click Deploy button (`https://deploy.workers.cloudflare.com/?url=https://github.com/audren-xyz/gateway/tree/main/cloudflare`) works on a fresh subdirectory clone.
   - NEVER add `workspace:*`, `file:..`, or any relative import escaping `cloudflare/` (no `../` pointing above `cloudflare/`).
   - `cloudflare/package.json`, `packages/gateway-core/package.json`, and `spec/conformance/package.json` all depend on published `"@audren-xyz/sdk": "^2.0.30"` from npm (`PROTOCOL_VERSION = 2`, BLS12-381 Groth16, X-Wing hybrid memos).
   - Keep `wrangler deploy --dry-run` gzipped Worker bundle strictly **`< 150 KiB`**.
   - **Empirical Scaling & Contention Boundary (do not misstate):** Running multiple Gateways scales availability, censorship resistance, and policy diversity — **not** parallel `TreeState` on-chain throughput (`TreeState` + `RentVault` are written by every `Deposit`, `Transact`, and `ExecViaEscrow`; 16 escrow shards isolate DeFi custody/ATA contention). Agave `v4.5` dynamically reconciles CU reservations (`57.6M > 40M` proved in 1 local slot), and uncoordinated `KemEnvelopePage` (`9/page`, `slot >= 6`) burst retries (`KemPageFull 6037`) settle next-slot with **zero client re-proving** because `ctx_hash` excludes page PDAs and rollover flags.
   - **Protocol-Neutral Custom Targets:** Always pair `ALLOWED_TARGET_PROGRAMS` with `TRUSTED_TARGET_PROGRAMS` (backward-compatible alias: `AUDITED_SWAP_ROUTER_PROGRAMS`) when deploying a Gateway for custom non-swap Solana programs so callers are not throttled as `hasUntrustedCpiTarget`; `GET /v1/info` advertises `policy.allowedPreIxRules` so clients preflight preparatory instructions before proving.
2. **Strict Solana Terminology:**
   - Never use EVM fee terminology anywhere in code, config keys, tests, error messages, or docs.
   - Always use **transaction fees**, **priority fees**, **rent**, **fee-sponsored**, **zero-SOL UX**, and **`costMultiplierBps`**.
3. **Mainnet Starter Default Configuration (`cloudflare/wrangler.jsonc`):**
   - Ship working Mainnet starter defaults with zero blank optional vars so Cloudflare 1-click deploy works immediately: `CLUSTER="mainnet"`, `RPC_URL="https://solana.api.pocket.network"` (public decentralized Mainnet starter RPC verified from Cloudflare Workers edge IPs), `FEE_MODEL="hybrid"`, `ALLOW_PUBLIC_ONBOARDING_SUBSIDY="true"`, `CORS_ORIGINS="*"`, `observability.enabled=false`, and all optional compliance/auth/audit/override vars omitted from `"vars"` (documented in JSONC comments so `config.ts` applies safe cluster-aware defaults: `0.05 SOL/d`, `6/h`, `12/d`, `15s` on Mainnet; `1.0 SOL/d` on Devnet; `ALLOWED_PRE_IX_RULES_JSON="[]"`; `STATS_TOKEN` & `ADMIN_TOKEN` unset so `GET /v1/stats` & `POST /v1/admin/refill` return `404`).
   - NEVER commit private/paid RPC URLs (API keys), `account_id`, custom routes, R2 production buckets, or secrets. Keep operator overrides in gitignored `wrangler.prod.jsonc` and `.dev.vars`.
4. **15 Non-Overridable Core Firewall Invariants (`cloudflare/src/firewall.ts`):**
   - Operator hooks MUST NEVER bypass or weaken any of the 15 invariants documented in [`spec/gateway-v1.md`](spec/gateway-v1.md).
   - `onBeforeBroadcast` denials MUST ALWAYS be force-normalized by `cloudflare/src/router.ts` into opaque `403 POLICY_DENIED` (zero oracle leakage) — except explicit `402 PAYMENT_REQUIRED` payment-rail denials (e.g. `x402`) — or fail-closed `503 SCREENING_UNAVAILABLE` / `503 POLICY_ERROR`.
   - `POST /v1/relay/submit` MUST enforce a streaming `32,768 B` body cap (`413 PAYLOAD_TOO_LARGE`) before JSON parsing.
   - `GET /v1/info` MUST ALWAYS return `balanceSol: null`.
   - `RelayGuard` SQLite (`cloudflare/src/guard-core.ts`) MUST keep `inflight_nullifiers`, `open_page_locks`, and `pending_broadcasts` completely free of any `ip_hash` or `reservation_id` column on disk (ephemeral per-IP accounting metadata for in-flight broadcasts lives strictly in RAM alongside the UTC-day CSPRNG IP salt and is never persisted to SQLite). `inflight_nullifiers` stores only non-PII `(nf_hex, expires_at_ms, owner_token, payload_hash, last_valid_block_height, tx_signature, relayer_pubkey, tx_status, fee_mode)` for block-height-driven expiry and deterministic payload-matched idempotent retries (where `payload_hash` hashes ONLY client-supplied canonical inputs, excluding the server-selected fee payer key). `checkSponsorEligibility` MUST remain strictly read-only (never consuming per-IP/daily quota on `GET /v1/fee-quote` probes).
   - Pre-broadcast durable WAL: `router.ts` MUST persist `pending_broadcasts` BEFORE `sendSignedTransaction` (rolling back via `cancelPendingBroadcast` ONLY on definite preflight rejections), enforce atomic settlement idempotency via `settled_signatures` so inline `confirmSignature` and cron `reconcilePendingBroadcasts` (which skips rows `< 30 s` old and runs `pruneExpiredNullifiers` strictly after settlement while protecting unsettled `pending_broadcasts` nullifiers) never double-charge budgets, enforce `maxValidBlockHeight` (`408 DEADLINE_EXCEEDED`), require explicit `SEND_RPC_URL` whenever `SEND_RPC_HEADERS_JSON` is configured and forward those headers strictly to `SEND_RPC_URL` (`getGenesisHash` preflight and `sendTransaction`), enforce `ALLOWED_ESCROW_SHARDS` (`0..=15`), and isolate read-only `STATS_TOKEN` (`GET /v1/stats` only) from privileged `ADMIN_TOKEN` (`POST /v1/admin/refill`).
5. **Signed Screening Snapshot Parity (`audren-gateway-screen-v1`):**
   - `tools/screening-publisher/src/publish.ts` and `cloudflare/src/hooks/screen.ts` MUST stay byte-for-byte synchronized on the canonical `audren-gateway-screen-v1\n` Ed25519 signing preimage.

---

## 2. Package Layout & Verification Commands

| Package | Purpose | Verification Commands |
| :--- | :--- | :--- |
| `cloudflare/` | Standalone Cloudflare Workers reference Gateway | `pnpm --dir cloudflare typecheck && pnpm --dir cloudflare test && pnpm --dir cloudflare exec wrangler deploy --dry-run` |
| `packages/gateway-core/` | Runtime-agnostic `@audren-xyz/gateway-core` npm library (Node 22+, Bun, Deno, Fastify, Hono, Express; zero `cloudflare:workers` imports) | `pnpm --dir packages/gateway-core typecheck && pnpm --dir packages/gateway-core test && (cd packages/gateway-core && npm pack --dry-run)` |
| `tools/screening-publisher/` | Official US Treasury OFAC SDN XML + multi-feed Ed25519 publisher | `pnpm --dir tools/screening-publisher typecheck && pnpm --dir tools/screening-publisher build && pnpm --dir tools/screening-publisher test` |
| `spec/conformance/` | 24-check `@audren-xyz/gateway-conformance` CLI (integration test requires `pnpm --dir cloudflare install` first) | `pnpm --dir spec/conformance typecheck && pnpm --dir spec/conformance build && pnpm --dir spec/conformance test` |

---

## 3. Pure Portable Architecture (`guard-core.ts` & `router.ts`)

- `cloudflare/src/guard-core.ts` and `cloudflare/src/router.ts` contain ZERO `cloudflare:workers` imports so all unit tests (`cloudflare/test/*.test.mjs`) and the 24-check conformance integration test (`spec/conformance/test/conformance.test.mjs`) execute directly in Node `>= 22.13` against real in-memory SQLite (`node:sqlite` `DatabaseSync`, no experimental flag needed).
- `cloudflare/src/guard-do.ts` and `cloudflare/src/index.ts` are thin Cloudflare Workers / Durable Object wrappers around those pure modules.

---

## 4. Upgrading `@audren-xyz/sdk` & Publishing Gateway CLIs

- **Upgrading `@audren-xyz/sdk` across this repository:** After a new version of `@audren-xyz/sdk` is published from `audren-xyz/audren`, upgrade all three consumers (`cloudflare`, `packages/gateway-core`, `spec/conformance`) using CI-pinned **`pnpm 10`** (never commit `file:` or `workspace:` specifiers):
  ```bash
  CI=1 npx --yes pnpm@10 --dir cloudflare update @audren-xyz/sdk --latest
  CI=1 npx --yes pnpm@10 --dir packages/gateway-core update @audren-xyz/sdk --latest
  CI=1 npx --yes pnpm@10 --dir spec/conformance update @audren-xyz/sdk --latest
  CI=1 npx --yes pnpm@10 --dir cloudflare typecheck && CI=1 npx --yes pnpm@10 --dir cloudflare test
  CI=1 npx --yes pnpm@10 --dir cloudflare exec wrangler deploy --dry-run --outdir /tmp/gw-dry && rm -rf /tmp/gw-dry
  CI=1 npx --yes pnpm@10 --dir packages/gateway-core typecheck && CI=1 npx --yes pnpm@10 --dir packages/gateway-core test
  CI=1 npx --yes pnpm@10 --dir spec/conformance typecheck && CI=1 npx --yes pnpm@10 --dir spec/conformance build && CI=1 npx --yes pnpm@10 --dir spec/conformance test
  ```
- **Publishing `@audren-xyz/gateway-core`, `@audren-xyz/gateway-conformance` & `@audren-xyz/gateway-screening-publisher` to npm:**
  1. Bump `"version"` in `packages/gateway-core/package.json`, `spec/conformance/package.json`, and/or `tools/screening-publisher/package.json`.
  2. Run `typecheck`, `build`, `test`, and `npm pack --dry-run` inside the package directory to verify only `dist/`, `README.md`, `LICENSE`, and `package.json` are included.
  3. Publish publicly with your authenticated npm account (or pass `NPM_CONFIG_USERCONFIG=/path/to/your.npmrc` stored strictly outside git):
     ```bash
     npm publish --access public
     ```
  4. Verify live availability (`npm view @audren-xyz/gateway-conformance version` / `npx --yes @audren-xyz/gateway-conformance --help`).

---

## 5. Open-Source Hygiene

- Never commit `.dev.vars`, `wrangler.prod.jsonc`, `.npmrc` pointing to local registries, or raw keypair files.
- Before opening a PR or releasing, verify strict Solana fee terminology, zero `../` escapes in `cloudflare/src/`, valid OpenAPI 3.1 YAML in `spec/openapi.yaml`, and 24/24 green conformance tests.
- **Mandatory Cryptographic & Post-Quantum Readiness Review:** On every security review, SDK upgrade, TLS/auth/screening change, or release, verify current primary-source guidance (NIST PQC / NSA CNSA 2.0 / IETF RFC 10024 / Windows Feb 23, 2027 & Chrome/Edge Mar 15, 2027 `P-256` CA distrust / Cloudflare Project Quantum Leap / Solana PQ roadmap) and keep [`SECURITY.md`](SECURITY.md) synchronized with [`audren-xyz/audren/docs/CRYPTOGRAPHIC_RESPONSE.md`](https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md) — always preserving exact radical honesty (*"Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness."*) alongside `TLS 1.3 + X25519MLKEM768` over non-P-256 `P-384` CA chains via Workers Routes + Let's Encrypt Universal SSL rather than `WE1` `P-256` Workers Custom Domains, `AUTH_MODE="apikey"` SHA-256 recommendation under 256-bit ECC advisories, zero-downtime `RELAYER_SECRETS_JSON` / `FEE_OWNER_PUBKEY` rotation, and `VaultGuard` + active `vk_id` + tri-state pause pre-flight.

---

## 6. Mandatory GitHub CI/CD Verification & Deployment Gate

- **NEVER consider a push, SDK upgrade, or Cloudflare deployment complete until GitHub Actions CI/CD is verified 100% green** on the exact pushed commit SHA (`gh run list --repo audren-xyz/gateway --limit 5` + `gh run view <run-id> --repo audren-xyz/gateway --json status,conclusion,jobs`).
- **Inspect every individual job conclusion** (`Spec, OpenAPI & Hygiene Audit`, `Screening Publisher CLI`, `Cloudflare Reference & 24-Check Conformance`, and any `Deploy Cloudflare Gateway` run): never mistake a `skipped` deployment job for a live deployment.
- **After deploying `gateway.audren.xyz` and `devnet-gateway.audren.xyz`**, verify live `/health`, `/v1/info`, and run the 24-check `@audren-xyz/gateway-conformance` suite against both live endpoints.
