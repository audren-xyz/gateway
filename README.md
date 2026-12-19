# Audren Gateway (`audren-gateway/v1`)

**Optional, zero-database, non-custodial relay & witness gateway for Audren private payments on Solana.**

Deploy to **Cloudflare Workers** (`217.57 KiB` raw / `77.79 KiB` gzipped) or self-host on **Node 22+**. Gateways are **100% optional** — users and developers can always submit directly to Solana without any gateway. Any operator can run an independent multi-asset gateway in three steps using only a funded Solana keypair (`~0.10 SOL` working gas) and an ordinary Solana HTTPS RPC endpoint — no database, no indexer, no manual fee ATAs, and no pre-funded proof buffers.

---

## Packages

| Directory | Package | Role |
|---|---|---|
| [`packages/gateway-core/`](packages/gateway-core/) | `@audren-xyz/gateway-core@1.7.0` | Core Fetch-API `/v1/*` router, direct Solana RPC sync (incl. `CheckpointRing`), dynamic SPL & Token-2022 inspection/quoting, Jupiter price oracle, automatic fee-ATA creation, adaptive `4/8/12 kB` chunking, 1-click 2-stage resumable `SUITE_2IN_UNION` relay (`0x13`/`0x14`), auto-closed proof buffer allocator, `SIMD-0759` TxV2 signer support, and idempotent operation tracking |
| [`cloudflare/`](cloudflare/) | `@audren-xyz/gateway-cloudflare@1.0.0` | Cloudflare Workers entrypoint (`wrangler.jsonc`, isolate warm cache, cron >= 85% page pre-open & permissionless `0x16 PinCheckpoint`, live Miniflare Rung-0 test suite) |
| [`node/`](node/) | `audren-gateway-node@1.0.0` | Self-hosted Node 22+ HTTP server |
| [`tools/conformance/`](tools/conformance/) | `@audren-xyz/gateway-conformance@1.4.0` | Black-box HTTP conformance suite for any `audren-gateway/v1` deployment (cost-recovery or subsidized, arbitrary SPL & Token-2022 mints, optional `--require-ready`) |
| [`spec/openapi.json`](spec/openapi.json) | OpenAPI 3.1 | Canonical `audren-gateway/v1` API contract |

## HTTP API (`audren-gateway/v1`)

- `GET /v1/info` — Advertises cluster, epoch, program ID, `MaspPool` & `PoolConfig` PDAs, `mintPolicy` (`"any"` / `"allowlist"`), `pricingMode` (`"cost-recovery"` / `"subsidized"`), auto-ATA flag, `maxTxSize` (`4096`/`8192`/`12288`), `txVersion` (`1`/`2`), `signerScheme` (`"ed25519"`/`"ml-dsa-44"`), concurrent proof slots, and active page cursors.
- `GET /v1/health` — Syncs directly from Solana RPC via `getMultipleAccounts`, verifies both `MaspPool` forest roots and every touched `ImtShard` root, and returns page fill percentages, operator SOL balance, and readiness checklist (`ready`, `blockers[]`).
- `POST /v1/quote` — Inspects any Classic SPL or Token-2022 mint on-chain (for Vault AND Spending Cards), rejects `PermanentDelegate`/`NonTransferable`/`Frozen` mints upfront, derives per-mint fee ATAs automatically, and returns transparent adaptive TX count, base fee, amortized rent, and one-time missing-ATA rent.
- `POST /v1/witness` — Returns fresh variable-length Depth-30 IMT non-membership witness(es) (`72 + activeDepth × 32` B each; supports both 1-in and 2-in spends, including same-shard pairs).
- `POST /v1/relay/vault` — Enforces fee policy before uploading chunk 0, chunks zero-conjecture proofs (`SUITE_1IN_UNION` / `SUITE_2IN_UNION`) adaptively into auto-created & auto-closed `ProofBuf` PDAs, refreshes IMT witness(es) & `NullifierPage` PDAs live, auto-creates missing ATAs, and confirms settlement (`0x04`, `0x05`, `0x0D`, `0x0E`, and 2-stage resumable `0x13` -> `0x14` with automatic rent refund).
- `POST /v1/relay/card` — Relays a signed Spending Card transaction (`0x0F CardPay`, `0x11 CardReclaim`, `0x12 CardSwap`) across Native SOL, Classic SPL, and compatible Token-2022 mints.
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

1. Generate (or reuse) a dedicated Solana operator keypair and fund it with **~0.10 SOL** working liquidity (transient `ProofBuf` PDA rent is auto-refunded inside every settlement transaction!).
2. Clone this repository, install dependencies, and attach your secrets (never commit them):
   ```bash
   git clone https://github.com/audren-xyz/gateway.git && cd gateway
   pnpm install && pnpm -r build
   cd cloudflare
   npx wrangler secret put RELAYER_SECRET_KEY
   npx wrangler secret put SOLANA_RPC_URL
   ```
   > **Mainnet Cloudflare RPC tip:** Solana's public `api.mainnet-beta.solana.com` may rate-limit Cloudflare Workers IP ranges. Use a dedicated Mainnet RPC (e.g., QuickNode, Helius, Triton, or Alchemy).
3. Deploy and run the live conformance check:
   ```bash
   npx wrangler deploy
   npx @audren-xyz/gateway-conformance https://<your-worker>.workers.dev --require-ready
   ```

## Self-Host on Node 22+ or Docker

```bash
pnpm install --frozen-lockfile && pnpm -r build
CLUSTER=mainnet-beta SOLANA_RPC_URL=https://... RELAYER_SECRET_KEY="[...]" pnpm --dir node start
```

Or build from the **repository root** with Docker (`node/Dockerfile` copies the monorepo workspace):

```bash
docker build -f node/Dockerfile -t audren-gateway .
docker run -p 8787:8787 -e CLUSTER=mainnet-beta -e SOLANA_RPC_URL=https://... -e RELAYER_SECRET_KEY="[...]" audren-gateway
```

### Common Environment Variables (Cloudflare Workers & Node 22+)

| Variable | Default | Purpose |
|---|---|---|
| `RELAYER_SECRET_KEY` | *(secret)* | Base58 or JSON byte-array operator signing key (`~0.10 SOL` working balance) |
| `SOLANA_RPC_URL` | Public cluster RPC | Dedicated HTTPS Solana RPC endpoint (recommended on Mainnet) |
| `CLUSTER` | `mainnet-beta` | `mainnet-beta`, `devnet`, or `localnet` |
| `PRICING_MODE` | `cost-recovery` | `cost-recovery` (user pays token fee) or `subsidized` (`0` user fee) |
| `MINT_POLICY` | `any` | `any` (all compatible SPL/Token-2022 mints) or `allowlist` |
| `SUPPORTED_MINTS` | *(empty)* | Comma-separated mint allowlist when `MINT_POLICY=allowlist` |
| `PRICE_ORACLE` | `jupiter` (Mainnet) / `static` (Devnet) | Live Jupiter Price v3 oracle or `static` operator rates |
| `SOL_PRICE_USD` | *(unset on Mainnet)* | Static SOL/USD rate when `PRICE_ORACLE=static` |
| `MARGIN_BPS` | `500` | Operator margin in basis points (`0..5000`) |
| `MAX_DAILY_SPONSORED_SOL` | `0.25` | Daily operator SOL sponsorship cap |
| `MAX_CONCURRENT_PROOFS` | `4` | Concurrent transient `ProofBuf` slots (`1..32`) |
| `MAX_TX_SIZE` | `4096` | Adaptive tx byte cap (`4096`, `8192`, or `12288`) |
| `RELAYER_SIGNER_SCHEME` | `ed25519` | `ed25519` or `ml-dsa-44` (`SIMD-0759`, requires `MAX_TX_SIZE >= 8192`) |
| `CORS_ORIGINS` | `*` | Comma-separated allowed browser origins |

`MaspPool`, `PoolConfig`, `CheckpointRing`, fee-payer address, per-mint Classic SPL & Token-2022 fee ATAs, and transient `ProofBuf`/`ProofState` PDAs are derived and managed automatically. When Solana activates planned larger transactions (`SIMD-0742` `8,192 B`, follow-on `12,288 B`, and `SIMD-0759` `ML-DSA-44`), set `MAX_TX_SIZE=8192` or `12288` (and optionally `RELAYER_SIGNER_SCHEME=ml-dsa-44`) to cut zero-conjecture `SUITE_1IN_UNION` Vault spends to **`2 TX`** (and `SUITE_2IN_UNION` 2-in merges to `4–5 TX`, while deposits and Spending Card taps remain **`1 TX`**) with zero program changes. Generate custom policy configs at **https://audren.xyz/gateways/**.

Never commit `wrangler.prod.jsonc`, `.dev.vars`, private RPC URLs, Cloudflare `account_id`s, or hot fee-payer secrets.
