# Audren Gateway — Standalone Cloudflare Workers Reference

100% self-contained Cloudflare Workers + SQLite Durable Object reference implementation of [`audren-gateway/v1`](https://github.com/audren-xyz/gateway/blob/main/spec/gateway-v1.md).

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/audren-xyz/gateway/tree/main/cloudflare)

## Local Development & Verification

```bash
pnpm install
cp .dev.vars.example .dev.vars
# Edit .dev.vars with your Devnet RPC_URL and generated RELAYER_SECRETS_JSON
pnpm typecheck
pnpm test
pnpm dev
```

## Production Deployment

Copy `wrangler.jsonc` to a gitignored `wrangler.prod.jsonc`, configure your policy variables (`CLUSTER`, `FEE_MODEL`, `FEE_SCHEDULE_JSON`, optional `FEE_OWNER_PUBKEY`, `BLOCKED_COUNTRIES`, `SCREENING_ENABLED`, `AUTH_MODE`), set secrets via `wrangler secret put`, and deploy:

```bash
pnpm deploy:prod
```

Never commit `wrangler.prod.jsonc`, `.dev.vars`, private RPC URLs, or keypairs to git.
