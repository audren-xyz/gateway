# Audren Cloudflare Workers Gateway (`audren-gateway/v1`)

Zero-database Cloudflare Worker (`147.83 KiB` raw / `50.99 KiB` gzipped) implementing the full `audren-gateway/v1` specification with per-isolate warm `gMA` caching, dynamic `4/8/12 kB` proof chunking, `SIMD-0759` TxV2 (`0x82`) FIPS 204 `ML-DSA-44` operator signing, on-chain SPL & Token-2022 TLV inspection, zero-config `CreateAccountWithSeed` proof buffers, atomic `CreateIdempotent` ATA creation, and idempotent `operationId` reconciliation (`/v1/operations/:id`).

## Local Development & Verification

```bash
cp .dev.vars.example .dev.vars
pnpm dev
pnpm test            # Boots live wrangler dev Miniflare worker & runs full conformance + relay checks
pnpm deploy:dry-run  # Verifies production Cloudflare bundle size & bindings
```

## Production Deploy (Only 1 Required Secret!)

Copy `wrangler.jsonc` to a gitignored `wrangler.prod.jsonc`, attach `RELAYER_SECRET_KEY` (and optional private `SOLANA_RPC_URL`) via `npx wrangler secret put`, fund the derived operator address (`~0.22 SOL` for 2 auto-provisioned proof buffers + gas), and run `pnpm deploy:prod`. Pool PDA, fee payer, per-mint fee ATAs (Classic SPL & Token-2022), and pooled proof buffers derive and create automatically on first use.
