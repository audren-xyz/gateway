# Contributing to Audren Gateway

1. Keep `@audren-xyz/gateway-core` 100% zero-indexer (`getMultipleAccounts` only — no database requirement).
2. Never commit operator credentials, private RPC URLs, Cloudflare `account_id`s, or `wrangler.prod.jsonc`.
3. Run `pnpm typecheck && pnpm test` before opening a PR.
