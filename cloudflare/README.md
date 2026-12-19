# Audren Cloudflare Workers Gateway (`audren-gateway/v1`)

Zero-database Cloudflare Worker (`168.06 KiB` raw / `60.28 KiB` gzipped) implementing the full `audren-gateway/v1` specification with per-isolate warm `gMA` caching (`O(1)` Redundant Forest + 256-shard Depth-30 IMT via `NullifierPage`), adaptive `4/8/12 kB` proof chunking (reaching `1 TX` at `12 kB`), `SIMD-0759` TxV2 (`0x82`) FIPS 204 `ML-DSA-44` operator signing, on-chain SPL & Token-2022 TLV inspection (Vault & Spending Cards), zero-capital-lockup auto-closed `ProofBuf` PDAs, atomic `CreateIdempotent` ATA creation, and idempotent `operationId` reconciliation (`/v1/operations/:id`).

## Local Development & Verification

```bash
cp .dev.vars.example .dev.vars
pnpm dev
pnpm test            # Boots live wrangler dev Miniflare worker & runs full conformance + relay checks
pnpm deploy:dry-run  # Verifies production Cloudflare bundle size & bindings
```

## Production Deploy (Only 1 Required Secret!)

Copy `wrangler.jsonc` to a gitignored `wrangler.prod.jsonc`, attach `RELAYER_SECRET_KEY` (and optional private `SOLANA_RPC_URL`) via `npx wrangler secret put`, fund the derived operator address (`~0.10 SOL` working gas — transient `ProofBuf` rent is auto-refunded on settle), and run `pnpm deploy:prod`. `MaspPool`, `PoolConfig`, fee payer, and per-mint fee ATAs (Classic SPL & Token-2022) derive and create automatically on first use.
