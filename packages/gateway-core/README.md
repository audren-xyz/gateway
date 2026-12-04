# `@audren-xyz/gateway-core`

Runtime-agnostic core library for **Audren Gateway v1 (`audren-gateway/v1`)** — zero `cloudflare:workers` dependencies (currently consumed from source in `audren-xyz/gateway/packages/gateway-core/`; npm publish pending).

Embed the exact same 15-invariant Audren Core Firewall, multi-model Fee Engine (`free`, `offchain`, `onchain`, `hybrid`), SQLite-backed `RelayGuardCore` (pre-broadcast WAL, zero IP-to-signature disk correlation, block-height-driven nullifier expiry, deterministic payload-matched idempotent retries), `maxValidBlockHeight` deadline enforcement (`408 DEADLINE_EXCEEDED`), `ALLOWED_ESCROW_SHARDS`, `SEND_RPC_HEADERS_JSON`, `STATS_TOKEN` isolation, and composable hook pipeline inside **Node.js, Bun, Deno, Hono, Fastify, Express, or custom Cloudflare Workers**.

## Quickstart (Node.js 22+)

```ts
// Until npm publish, resolve `@audren-xyz/gateway-core` via a local workspace/path dependency on `packages/gateway-core/`.
import {
  createNodeSqliteRelayGuard,
  handleGatewayRequest,
} from '@audren-xyz/gateway-core'

const { guard } = await createNodeSqliteRelayGuard('./gateway-guard.sqlite')

export async function fetch(request: Request): Promise<Response> {
  return handleGatewayRequest(
    request,
    {
      CLUSTER: 'mainnet',
      FEE_MODEL: 'hybrid',
      RPC_URL: process.env.RPC_URL!,
      SEND_RPC_URL: process.env.SEND_RPC_URL,
      SEND_RPC_HEADERS_JSON: process.env.SEND_RPC_HEADERS_JSON,
      RELAYER_SECRETS_JSON: process.env.RELAYER_SECRETS_JSON!,
      STATS_TOKEN: process.env.STATS_TOKEN,
      ADMIN_TOKEN: process.env.ADMIN_TOKEN,
    },
    { waitUntil: (p) => void p.catch(() => {}) },
    { guard },
  )
}
```

## License

Apache-2.0
