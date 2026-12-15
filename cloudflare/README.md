# Audren Cloudflare Workers Gateway (`audren-gateway/v1`)

Zero-database Cloudflare Worker (`72.00 KiB` raw / `~27 KiB` gzipped) implementing the full `audren-gateway/v1` specification with per-isolate warm `gMA` caching and pooled `36 KB` proof buffer leases.

## Local Development & Verification

```bash
cp .dev.vars.example .dev.vars
pnpm dev
pnpm test            # Boots live wrangler dev Miniflare worker & runs full conformance + relay checks
pnpm deploy:dry-run  # Verifies production Cloudflare bundle size & bindings
```

## Production Deploy

Copy `wrangler.jsonc` to a gitignored `wrangler.prod.jsonc`, configure your Solana RPC and hot fee-payer public keys, and run `pnpm deploy:prod`.
