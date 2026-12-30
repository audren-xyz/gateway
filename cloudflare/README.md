# Audren Cloudflare Workers Gateway (`audren-gateway/v1`)

Optional Cloudflare Worker (about 1.1 MB, 0.4 MB gzipped, with the `audren_prover.wasm` verifier inside) implementing `audren-gateway/v1` for Audren private payments on Solana—handling pre-upload WASM proof verification, direct RPC state sync, dynamic SPL & Token-2022 quoting, adaptive transaction chunking, auto-closed proof buffers, automatic fee-ATA creation, and idempotent operation tracking.

## Local Development & Verification

```bash
cp .dev.vars.example .dev.vars
pnpm dev
pnpm test            # Boots the Worker under wrangler dev against a mock RPC: read routes, quotes, witness, input and proof rejection (no operator key)
pnpm deploy:dry-run  # Verifies production Cloudflare bundle size & bindings
```

## Production Deploy

Copy `wrangler.jsonc` to a gitignored `wrangler.prod.jsonc`, attach `RELAYER_SECRET_KEY` (and a dedicated Mainnet `SOLANA_RPC_URL`—public Solana RPC may rate-limit or 403 Cloudflare Workers IPs) via `npx wrangler secret put <NAME> --config wrangler.prod.jsonc`, fund the derived operator address (about 0.10 SOL; most of it is proof-account rent that comes back when a relay settles), and run `pnpm deploy:prod`. The deploy also creates the `GatewayState` Durable Object, which keeps budgets, relay locks and operation records for all isolates; there is no database to set up. `MaspPool`, `PoolConfig`, fee payer, and per-mint fee ATAs (Classic SPL & Token-2022) derive and create automatically on first use.

The in-Worker rate limit is per isolate, so serve production from a route on your own domain with a zone rate-limiting rule in front of it. That rule does not cover `workers.dev` or preview addresses: the template leaves `workers_dev` unset, which turns the `workers.dev` address off once `routes` exists, and sets `preview_urls` to `false`. Do not set `workers_dev` to `true`: the gateway would stay reachable around the rule.
