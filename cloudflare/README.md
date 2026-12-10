# Audren Gateway — Standalone Cloudflare Workers Reference

100% self-contained Cloudflare Workers + SQLite Durable Object reference implementation of [`audren-gateway/v1`](https://github.com/audren-xyz/gateway/blob/main/spec/gateway-v1.md).

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/audren-xyz/gateway/tree/main/cloudflare)

## Local Development & Verification

Requires **Node `>= 22.13`** and **`pnpm 10`**:

```bash
npx --yes pnpm@10 install --frozen-lockfile
cp .dev.vars.example .dev.vars
# Edit .dev.vars with your RELAYER_SECRETS_JSON (accepts Phantom Base58, solana-keygen JSON, or ["<base64>"])
npx --yes pnpm@10 run typecheck
npx --yes pnpm@10 test
npx --yes pnpm@10 run dev
```

## Production Deployment

`wrangler.jsonc` already ships Mainnet-ready (`CLUSTER="mainnet"`, public Mainnet `RPC_URL`, `FEE_MODEL="hybrid"`, `ALLOW_PUBLIC_ONBOARDING_SUBSIDY="true"`) so clicking **Deploy to Cloudflare Workers** above works out of the gate with only `RELAYER_SECRETS_JSON`.

For custom policies (dedicated RPC secret, R2 OFAC screening, GeoIP, JWT, custom fee schedule), copy `wrangler.jsonc` to a gitignored `wrangler.prod.jsonc` (or generate one at [audren.xyz/gateways](https://audren.xyz/gateways/)), rename `"name"`, remove `"RPC_URL"` from `"vars"` if attaching a private RPC secret, configure your policy variables, provision any enabled R2 buckets (uploading the initial signed OFAC snapshot via `@audren-xyz/gateway-screening-publisher` when `SCREENING_ENABLED="true"`), deploy first so Cloudflare registers the Worker, fund your dedicated hot fee payer (`>= 0.02 SOL`; `~0.25 SOL` recommended), and attach secrets with `--config wrangler.prod.jsonc`:

```bash
export RELAYER_KEYPAIR_PATH="<path-to-keypair-file>" # keep outside repo
npx --yes pnpm@10 run deploy:prod
printf '%s' "https://your-mainnet-rpc.example.com" | npx --yes pnpm@10 exec wrangler secret put RPC_URL --config wrangler.prod.jsonc
npx --yes pnpm@10 exec wrangler secret put RELAYER_SECRETS_JSON --config wrangler.prod.jsonc < "$RELAYER_KEYPAIR_PATH"
```

Never commit `wrangler.prod.jsonc`, `.dev.vars`, private RPC URLs, or keypairs to git.
