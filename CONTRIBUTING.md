# Contributing to Audren Gateway

1. Keep `@audren-xyz/gateway-core` free of any indexer or database requirement: ledger state is read with `getMultipleAccounts`, and shared state goes through the `GatewayCounterStore` and `GatewayOperationStore` interfaces.
2. Never commit operator credentials, private RPC URLs, Cloudflare `account_id`s, or `wrangler.prod.jsonc`.
3. Run `pnpm typecheck && pnpm test` before opening a PR.
