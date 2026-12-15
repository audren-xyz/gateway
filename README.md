# Audren Gateway (`audren-gateway/v1`)

**Zero-database, zero-indexer, non-custodial relay & witness gateway for Audren (`v1.0.0`) on Solana.**

Deploy to **Cloudflare Workers** (`74.87 KiB` raw / `~27.5 KiB` gzipped) or self-host on **Node 22+**. Gateways are **100% optional**—users and developers can always submit directly to Solana without any gateway. Any operator can run an independent gateway using only an ordinary Solana HTTPS RPC endpoint—no Postgres, no Geyser plugin, no proprietary indexer.

---

## Packages

| Directory | Package | Role |
|---|---|---|
| [`packages/gateway-core/`](packages/gateway-core/) | `@audren-xyz/gateway-core@1.3.0` | Direct `gMA` sync engine (Depth-31 CM + Depth-30 IMT), `ProofBufferPool`, `PagePreopener`, fee policy engine, idempotent `operationId` store, Fetch-API `/v1/*` router |
| [`cloudflare/`](cloudflare/) | `@audren-xyz/gateway-cloudflare@1.0.0` | Cloudflare Workers entrypoint (`wrangler.jsonc`, isolate warm cache, cron pre-open, live Miniflare test suite) |
| [`node/`](node/) | `audren-gateway-node@1.0.0` | Self-hosted Node 22+ HTTP server |
| [`tools/conformance/`](tools/conformance/) | `@audren-xyz/gateway-conformance@1.1.2` | Black-box HTTP conformance suite for any `audren-gateway/v1` deployment |
| [`spec/openapi.json`](spec/openapi.json) | OpenAPI 3.1 | Canonical `audren-gateway/v1` API contract |

## HTTP API (`audren-gateway/v1`)

- `GET /v1/info` — Advertises cluster, program ID, pool PDA, supported mints, and pooled `36 KB` proof buffers.
- `GET /v1/health` — Syncs directly from Solana RPC and returns verified commitment & nullifier roots plus page fill percentages.
- `POST /v1/quote` — Quotes base fee + amortized page-rollover rent (`0` ledger rent for `$0.001` Spending Card taps).
- `POST /v1/witness` — Returns a fresh `1,040 B` Depth-30 IMT witness pair (cross-verified locally by clients).
- `POST /v1/relay/vault` — Leases a pooled `36 KB` proof buffer, uploads chunks, and submits settlement.
- `POST /v1/relay/card` — Relays a 1-TX Everyday Spending Card payment or swap.

## Verify Locally (Unit + Node + Live Cloudflare Worker)

```bash
CI=1 npx --yes pnpm@10 install --frozen-lockfile
CI=1 npx --yes pnpm@10 -r build
CI=1 npx --yes pnpm@10 -r typecheck
CI=1 npx --yes pnpm@10 -r test
CI=1 npx --yes pnpm@10 --dir cloudflare deploy:dry-run
```

## Deploy to Cloudflare Workers

1. Pre-create pooled `36,048 B` `ProofBuffer` accounts owned by your relayer keypair (`node scripts/bootstrap-cluster.mjs --cluster mainnet --buffers 2` from `audren-xyz/audren`).
2. Copy `cloudflare/wrangler.jsonc` to a gitignored `cloudflare/wrangler.prod.jsonc` (or generate one at `https://audren.xyz/gateways/`), setting `FEE_PAYER`, `FEE_ATA_WSOL`, `FEE_ATA_USDC`, and required `POOLED_BUFFERS`.
3. Attach your private RPC & hot signer as Cloudflare Worker secrets (`npx wrangler secret put SOLANA_RPC_URL` and `npx wrangler secret put RELAYER_SECRET_KEY`).
4. Run `pnpm --dir cloudflare deploy:prod` and verify `relayMode: "operator-signed"` + `pooledBuffersAvailable >= 1` via `@audren-xyz/gateway-conformance`.

Never commit `wrangler.prod.jsonc`, `.dev.vars`, private RPC URLs, Cloudflare `account_id`s, or hot fee-payer secrets.
