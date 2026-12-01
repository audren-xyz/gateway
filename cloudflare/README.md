# Audren Gateway — Standalone Cloudflare Workers Reference

100% self-contained Cloudflare Workers + SQLite Durable Object reference implementation of [`audren-gateway/v1`](https://github.com/audren-xyz/gateway/blob/main/spec/gateway-v1.md).

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/audren-xyz/gateway/tree/main/cloudflare)

## Local Development & Verification

Requires **Node `>= 22.13`** and **`pnpm 10`**:

```bash
npx --yes pnpm@10 install --frozen-lockfile
cp .dev.vars.example .dev.vars
# Edit .dev.vars with your Devnet RPC_URL and generated RELAYER_SECRETS_JSON
pnpm typecheck
pnpm test
pnpm dev
```

## Production Deployment

Copy `wrangler.jsonc` to a gitignored `wrangler.prod.jsonc`, rename `"name"` so Mainnet never shares Devnet Durable Objects or secrets, configure your policy variables (`CLUSTER`, `FEE_MODEL`, `FEE_SCHEDULE_JSON`, optional `FEE_OWNER_PUBKEY`, `BLOCKED_COUNTRIES`, `SCREENING_ENABLED`, `AUTH_MODE`), provision any enabled R2 buckets (and if `SCREENING_ENABLED="true"`, upload the initial signed OFAC snapshot via `@audren-xyz/gateway-screening-publisher` + configure 6-hourly refreshes in GitHub `production` secrets well within `SCREENING_MAX_AGE_SEC`), deploy first so Cloudflare registers the Worker, fund your dedicated hot fee payer (`>= 0.02 SOL`; `~0.25 SOL` recommended), and attach secrets with `--config wrangler.prod.jsonc`:

```bash
pnpm run deploy:prod
pnpm exec wrangler secret put RPC_URL --config wrangler.prod.jsonc
pnpm exec wrangler secret put RELAYER_SECRETS_JSON --config wrangler.prod.jsonc
```

Never commit `wrangler.prod.jsonc`, `.dev.vars`, private RPC URLs, or keypairs to git.
