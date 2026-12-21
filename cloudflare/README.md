# Audren Cloudflare Workers Gateway (`audren-gateway/v1`)

Optional zero-database Cloudflare Worker (`929.11 KiB` raw / `300.61 KiB` gzipped, including the statically bundled `audren_prover.wasm` verifier) implementing `audren-gateway/v1` for Audren private payments on Solana—handling pre-upload WASM proof verification, direct RPC state sync, dynamic SPL & Token-2022 quoting, adaptive transaction chunking, auto-closed proof buffers, automatic fee-ATA creation, and idempotent operation tracking.

## Local Development & Verification

```bash
cp .dev.vars.example .dev.vars
pnpm dev
pnpm test            # Boots the Worker under wrangler dev against a mock RPC: read routes, quotes, witness, input and proof rejection (no operator key)
pnpm deploy:dry-run  # Verifies production Cloudflare bundle size & bindings
```

## Production Deploy (Only 1 Required Secret!)

Copy `wrangler.jsonc` to a gitignored `wrangler.prod.jsonc`, attach `RELAYER_SECRET_KEY` (and optional private `SOLANA_RPC_URL`) via `npx wrangler secret put`, fund the derived operator address (`~0.10 SOL` working gas — transient `ProofBuf` rent is auto-refunded on settle), and run `pnpm deploy:prod`. `MaspPool`, `PoolConfig`, fee payer, and per-mint fee ATAs (Classic SPL & Token-2022) derive and create automatically on first use.
