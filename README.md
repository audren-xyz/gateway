# Audren Gateway (`audren-gateway/v1`)

**Zero-database, zero-indexer, zero-manual-ATA, zero-buffer-capital, non-custodial relay & witness gateway for Audren (`v1.0.0`) on Solana.**

Deploy to **Cloudflare Workers** (`168.06 KiB` raw / `60.28 KiB` gzipped — including full `@audren-xyz/sdk`, Plonky3 `Poseidon2-KoalaBear-t32`, 256-shard Depth-30 IMT, and FIPS 204 `ML-DSA-44` SIMD-0759 TxV2 signer support) or self-host on **Node 22+**. Gateways are **100% optional** — users and developers can always submit directly to Solana without any gateway. Any operator can run an independent, multi-asset gateway in three steps using only a funded Solana keypair (`~0.10 SOL` working gas) and an ordinary Solana HTTPS RPC endpoint — no Postgres, no Geyser plugin, no manual fee ATAs, and zero pre-funded static proof buffers.

---

## Packages

| Directory | Package | Role |
|---|---|---|
| [`packages/gateway-core/`](packages/gateway-core/) | `@audren-xyz/gateway-core@1.6.0` | Direct `gMA` sync engine (`O(1)` Redundant 4-ary Forest + 256-shard Depth-30 IMT via `NullifierPage`), zero-capital-lockup `ProofBufSlotAllocator` (`0x09` auto-create + auto-close), dynamic `4 kB` / `8 kB` (`SIMD-0742`) / `12 kB` proof chunking & quote scaling, `SIMD-0759` TxV2 (`0x82`) FIPS 204 `ML-DSA-44` operator signer support, on-chain Classic SPL & Token-2022 mint inspector (for BOTH Vault & Spending Cards), Jupiter v3 price oracle, atomic `CreateAssociatedTokenAccountIdempotent` auto-creator, pre-upload quote-bound fee enforcement, `CORS_ORIGINS`, idempotent `operationId` store, Fetch-API `/v1/*` router |
| [`cloudflare/`](cloudflare/) | `@audren-xyz/gateway-cloudflare@1.0.0` | Cloudflare Workers entrypoint (`wrangler.jsonc`, isolate warm cache, cron >= 85% page pre-open, live Miniflare Rung-0 test suite) |
| [`node/`](node/) | `audren-gateway-node@1.0.0` | Self-hosted Node 22+ HTTP server |
| [`tools/conformance/`](tools/conformance/) | `@audren-xyz/gateway-conformance@1.3.0` | Black-box HTTP conformance suite for any `audren-gateway/v1` deployment (cost-recovery or subsidized, arbitrary SPL & Token-2022 mints, optional `--require-ready`) |
| [`spec/openapi.json`](spec/openapi.json) | OpenAPI 3.1 | Canonical `audren-gateway/v1` API contract |

## HTTP API (`audren-gateway/v1`)

- `GET /v1/info` — Advertises cluster, epoch, program ID, `MaspPool` & `PoolConfig` PDAs, `mintPolicy` (`"any"` / `"allowlist"`), `pricingMode` (`"cost-recovery"` / `"subsidized"`), auto-ATA flag, `maxTxSize` (`4096`/`8192`/`12288`), `txVersion` (`1`/`2`), `signerScheme` (`"ed25519"`/`"ml-dsa-44"`), concurrent proof slots, and active page cursors.
- `GET /v1/health` — Syncs directly from Solana RPC via `getMultipleAccounts`, verifies both `MaspPool` forest roots and every touched `ImtShard` root, and returns page fill percentages, operator SOL balance, and readiness checklist (`ready`, `blockers[]`).
- `POST /v1/quote` — Inspects any Classic SPL or Token-2022 mint on-chain (for Vault AND Spending Cards), rejects `PermanentDelegate`/`NonTransferable`/`Frozen` mints upfront, derives per-mint fee ATAs automatically, and returns transparent adaptive TX count, base fee, amortized rent, and one-time missing-ATA rent.
- `POST /v1/witness` — Returns fresh variable-length Depth-30 IMT non-membership witness(es) (`72 + activeDepth × 32` B each; supports both 1-in and 2-in spends, including same-shard pairs).
- `POST /v1/relay/vault` — Enforces fee policy before uploading chunk 0, chunks proofs adaptively into auto-created & auto-closed `ProofBuf` PDAs (or settles in **1 TX** at `12 kB` with `0` uploads!), refreshes IMT witness(es) & `NullifierPage` PDAs live, auto-creates missing ATAs, and confirms settlement (`0x04`, `0x05`, `0x0D`, `0x0E`).
- `POST /v1/relay/card` — Relays a 1-TX post-quantum WOTS+ Spending Card instruction (`0x0F CardPay`, `0x11 CardReclaim`, `0x12 CardSwap`) across SPL & Token-2022 mints.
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

`MaspPool`, `PoolConfig`, fee-payer address, per-mint Classic SPL & Token-2022 fee ATAs, and transient `ProofBuf` PDAs are derived and managed automatically. When Solana activates `SIMD-0742` (`8,192 B`, Jan 2027) and `12,288 B` + `SIMD-0759` (`ML-DSA-44` TxV2, Feb 2027), set `MAX_TX_SIZE=8192` or `12288` (and optionally `RELAYER_SIGNER_SCHEME=ml-dsa-44`) to drop `SUITE_1IN_COMPACT` spends all the way to **`1 TX`** (`2 TX` for `SUITE_1IN_UNION` / `ML-DSA-44`) with zero program changes. Generate custom policy configs at **https://audren.xyz/gateways/**.

Never commit `wrangler.prod.jsonc`, `.dev.vars`, private RPC URLs, Cloudflare `account_id`s, or hot fee-payer secrets.
