# `@audren-xyz/gateway-core` (`v1.10.1`)

Runtime-agnostic core engine for `audren-gateway/v1`, powering both Cloudflare Workers (`cloudflare/`) and Node 22+ (`node/`).

- **Fetch-API Router:** `createGatewayHandler()` serves `/v1/info`, `/v1/health`, `/v1/ledger/pages`, `/v1/quote`, `/v1/witness`, `/v1/relay/vault` (with optional pre-upload WASM proof verification), `/v1/relay/card`, and `/v1/operations/:id`.
- **Direct RPC Sync:** `GmaSyncEngine` reconstructs the commitment forest and 256-shard Depth-30 IMT purely via `getMultipleAccounts`.
- **Multi-Asset Policy & Quoting:** `GatewayPolicyEngine` inspects Classic SPL and Token-2022 mints on-chain, derives fee ATAs automatically, and supports `cost-recovery` or `subsidized` pricing with Jupiter Price v3 or static rates.

See the [repository README](../../README.md) and [OpenAPI 3.1 spec](../../spec/openapi.json) for full setup and deployment instructions.
