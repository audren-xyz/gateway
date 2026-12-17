# Audren Gateway (`audren-gateway/v1`)

**Zero-database, zero-indexer, zero-manual-ATA, non-custodial relay & witness gateway for Audren (`v1.0.0`) on Solana.**

Deploy to **Cloudflare Workers** (`116.50 KiB` raw / `~40 KiB` gzipped) or self-host on **Node 22+**. Gateways are **100% optional**—users and developers can always submit directly to Solana without any gateway. Any operator can run an independent, multi-asset gateway in three steps using only a funded Solana keypair and an ordinary Solana HTTPS RPC endpoint—no Postgres, no Geyser plugin, no manual fee ATAs, and no manual ProofBuffer scripts.

---

## Packages

| Directory | Package | Role |
|---|---|---|
| [`packages/gateway-core/`](packages/gateway-core/) | `@audren-xyz/gateway-core@1.4.6` | Direct `gMA` sync engine (Depth-31 CM + Depth-30 IMT), deterministic `CreateAccountWithSeed` `ProofBufferPool`, on-chain Classic SPL & Token-2022 mint inspector, Jupiter v3 price oracle, atomic `CreateAssociatedTokenAccountIdempotent` auto-creator, pre-upload quote-bound fee enforcement, `CORS_ORIGINS`, idempotent `operationId` store, Fetch-API `/v1/*` router |
| [`cloudflare/`](cloudflare/) | `@audren-xyz/gateway-cloudflare@1.0.0` | Cloudflare Workers entrypoint (`wrangler.jsonc`, isolate warm cache, cron pre-open, live Miniflare Rung-0 test suite) |
| [`node/`](node/) | `audren-gateway-node@1.0.0` | Self-hosted Node 22+ HTTP server |
| [`tools/conformance/`](tools/conformance/) | `@audren-xyz/gateway-conformance@1.2.5` | Black-box HTTP conformance suite for any `audren-gateway/v1` deployment (cost-recovery or subsidized, arbitrary SPL & Token-2022 mints, optional `--require-ready`) |
| [`spec/openapi.json`](spec/openapi.json) | OpenAPI 3.1 | Canonical `audren-gateway/v1` API contract |

## HTTP API (`audren-gateway/v1`)

- `GET /v1/info` — Advertises cluster, program ID, pool PDA, `mintPolicy` (`"any"` / `"allowlist"`), `pricingMode` (`"cost-recovery"` / `"subsidized"`), auto-ATA / auto-buffer flags, and pooled `36 KB` proof buffers.
- `GET /v1/health` — Syncs directly from Solana RPC and returns verified commitment & nullifier roots, page fill percentages, operator SOL balance, and readiness checklist (`ready`, `blockers[]`).
- `POST /v1/quote` — Inspects any Classic SPL or Token-2022 mint on-chain, rejects `PermanentDelegate`/`NonTransferable` mints upfront, derives per-mint fee ATAs automatically, and returns transparent base fee + amortized rent + one-time missing-ATA rent.
- `POST /v1/witness` — Returns a fresh Depth-30 IMT witness pair (`2 × 1,040 B = 2,080 B`, cross-verified locally by clients).
- `POST /v1/relay/vault` — Enforces fee policy before uploading chunk 0, auto-provisions deterministic `CreateAccountWithSeed` buffers & missing ATAs atomically, verifies the proof, and confirms settlement (supports optional idempotent `operationId`).
- `POST /v1/relay/card` — Relays a 1-TX Everyday Spending Card payment or swap (Classic SPL tokens).
- `GET /v1/operations/:operationId` — Recovers status & signatures for an idempotent relay request.

## Verify Locally (Unit + Node + Live Cloudflare Worker)

```bash
CI=1 npx --yes pnpm@10 install --frozen-lockfile
CI=1 npx --yes pnpm@10 -r build
CI=1 npx --yes pnpm@10 -r typecheck
CI=1 npx --yes pnpm@10 -r test
CI=1 npx --yes pnpm@10 --dir cloudflare deploy:dry-run
```

## Deploy to Cloudflare Workers in 3 Steps (Zero Manual ATAs or Buffers)

1. Generate (or reuse) a dedicated Solana operator keypair and fund it with **~0.22 SOL** (`~0.186 SOL` refundable rent for 2 auto-provisioned `36 KB` buffers + `>= 0.020 SOL` operating liquidity).
2. Clone this repository, install dependencies, and attach your secrets (never commit them):
   ```bash
   git clone https://github.com/audren-xyz/gateway.git && cd gateway
   pnpm install && pnpm -r build
   cd cloudflare
   npx wrangler secret put RELAYER_SECRET_KEY
   npx wrangler secret put SOLANA_RPC_URL
   ```
   > **Mainnet Cloudflare RPC tip:** Solana's public `api.mainnet-beta.solana.com` may rate-limit or return HTTP `403` to Cloudflare Workers IP ranges. Use a dedicated Mainnet RPC (e.g., QuickNode, Helius, Triton, or Alchemy) with sufficient `sendTransaction` throughput for proof chunk uploads.
3. Deploy and run the live conformance check:
   ```bash
   npx wrangler deploy
   npx @audren-xyz/gateway-conformance https://<your-worker>.workers.dev
   ```

Pool PDA, fee-payer address, per-mint Classic SPL & Token-2022 fee ATAs, and deterministic `36,048 B` ProofBuffers are derived and created automatically on first use. For custom policies (cold fee wallet `FEE_OWNER`, `PRICING_MODE=subsidized`, custom `MINT_RATES_JSON`, `PRICE_ORACLE=jupiter`, `CORS_ORIGINS`, or allowlists), generate a minimal config at **https://audren.xyz/gateways/**.

Never commit `wrangler.prod.jsonc`, `.dev.vars`, private RPC URLs, Cloudflare `account_id`s, or hot fee-payer secrets.
