# Contributing to Audren Gateway

Audren Gateway is Apache-2.0 open source. Contributions are welcome across the normative specification (`spec/`), the runtime-agnostic core library (`packages/gateway-core/`), the standalone Cloudflare Workers reference implementation (`cloudflare/`), and the signed-snapshot screening publisher (`tools/screening-publisher/`).

## Design Principles

1. **Neutral defaults:** All compliance and commercial middlewares (`geo`, `auth`, `screen`, `audit`) MUST ship disabled by default in `cloudflare/wrangler.jsonc`.
2. **Standalone `cloudflare/` isolation:** Never introduce `workspace:*` or `../` imports inside `cloudflare/`. It MUST deploy standalone via Cloudflare's 1-click deploy URL (`deploy.workers.cloudflare.com/?url=https://github.com/audren-xyz/gateway/tree/main/cloudflare`).
3. **Solana terminology:** Always refer to Solana **transaction fees**, **priority fees**, and **rent** (never EVM fee terminology).
4. **Firewall invariants are non-overridable:** Every change to `cloudflare/src/` must preserve all 15 Core Firewall invariants and pass the full adversarial test suite plus all 24 conformance checks.
5. **Open-source credential hygiene:** Never commit secrets, private RPC URLs, Cloudflare `account_id` values, or custom domain routes.

## Local Checks Before Opening a PR

Install dependencies in `cloudflare/` first (the `spec/conformance` integration test exercises the real `cloudflare/` router + SQLite engine end-to-end):

```bash
pnpm --dir cloudflare install
pnpm --dir cloudflare typecheck && pnpm --dir cloudflare test
pnpm --dir cloudflare exec wrangler deploy --dry-run --outdir /tmp/gw-dry && rm -rf /tmp/gw-dry
pnpm --dir packages/gateway-core install && pnpm --dir packages/gateway-core typecheck && pnpm --dir packages/gateway-core test
pnpm --dir tools/screening-publisher install && pnpm --dir tools/screening-publisher typecheck && pnpm --dir tools/screening-publisher build && pnpm --dir tools/screening-publisher test
pnpm --dir spec/conformance install && pnpm --dir spec/conformance typecheck && pnpm --dir spec/conformance build && pnpm --dir spec/conformance test
```
