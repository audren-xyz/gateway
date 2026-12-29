# `@audren-xyz/gateway-core` (`v1.17.0`)

Runtime-agnostic core engine for `audren-gateway/v1`, powering both Cloudflare Workers (`cloudflare/`) and Node 22+ (`node/`).

- **Fetch-API Router:** `createGatewayHandler()` serves `/v1/info`, `/v1/health`, `/v1/ledger/pages`, `/v1/quote`, `/v1/witness`, `/v1/relay/vault` (which verifies the proof in WASM before its first upload), `/v1/relay/card`, and `/v1/operations/:id`.
- **Direct RPC Sync:** `GmaSyncEngine` reconstructs the commitment forest and 256-shard Depth-30 IMT purely via `getMultipleAccounts`. A refresh reads and hashes only what the pool appended since the last one, and is checked against the roots and history heads on chain.
- **Bounded Inputs & Upstreams:** `bounds.ts` (strict pubkey / base64 / length checks, `/64` rate-limit keys, LRU maps), `bounded-fetch.ts` (the one deadline- and size-capped HTTP path for Solana RPC and the price oracle), `settlement-accounts.ts` (pre-upload checks of PDAs, ledger pages, vaults and swap accounts), `tx-inspect.ts` (passthrough transaction inspection), and `counter-store.ts` (the injectable store behind the rate limiter, daily operator budget and upstream ceilings).
- **What a relay may cost the operator:** every instruction is parsed at the exact length the program accepts; the token accounts a relay creates are the ones the router found missing and priced, created only inside the settlement transaction; the gateway sets the compute-unit limit; one relay runs per note at a time; and a failure the operator paid for makes the note and the client wait, longer each time. The daily budget holds what a relay may front and keeps what its fee did not repay.
- **Shared configuration parsing:** `env-config.ts` reads operator settings for every runtime: an unrecognised value is a readiness blocker that names the variable (never the value) and falls back to the restrictive meaning.
- **Multi-Asset Policy & Quoting:** `GatewayPolicyEngine` inspects Classic SPL and Token-2022 mints on-chain, derives fee ATAs automatically, and supports `cost-recovery` or `subsidized` pricing with Jupiter Price v3 or static rates.

See the [repository README](../../README.md) and [OpenAPI 3.1 spec](../../spec/openapi.json) for full setup and deployment instructions.
