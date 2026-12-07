# `@audren-xyz/gateway-core`

Runtime-agnostic core library for **Audren Gateway v1 (`audren-gateway/v1`)** — zero `cloudflare:workers` dependencies (`npm install @audren-xyz/gateway-core`).

Embed the exact same 15-invariant Audren Core Firewall, multi-model Fee Engine (`free`, `offchain`, `onchain`, `hybrid`), SQLite-backed `RelayGuardCore` (pre-broadcast WAL, zero IP-to-signature disk correlation, block-height-driven nullifier expiry, deterministic payload-matched idempotent retries), `maxValidBlockHeight` deadline enforcement (`408 DEADLINE_EXCEEDED`), `ALLOWED_ESCROW_SHARDS`, `SEND_RPC_HEADERS_JSON`, `STATS_TOKEN` isolation, and composable hook pipeline inside **Node.js, Bun, Deno, Hono, Fastify, Express, or custom Cloudflare Workers**.

## Install

```bash
npm install @audren-xyz/gateway-core
```

## Quickstart (Node.js 22+)

```ts
import {
  createNodeSqliteRelayGuard,
  handleGatewayRequest,
  handleGatewayScheduled,
} from '@audren-xyz/gateway-core'

const { guard, close } = await createNodeSqliteRelayGuard('./gateway-guard.sqlite')
// File-backed databases enable WAL + busy_timeout=5000, atomic BEGIN IMMEDIATE transactions,
// and an unref()'d UTC-midnight salt-purge timer (cleared cleanly by close()).

const gatewayEnv = {
  CLUSTER: 'mainnet',
  FEE_MODEL: 'hybrid',
  RPC_URL: process.env.RPC_URL!,
  SEND_RPC_URL: process.env.SEND_RPC_URL,
  SEND_RPC_HEADERS_JSON: process.env.SEND_RPC_HEADERS_JSON,
  RELAYER_SECRETS_JSON: process.env.RELAYER_SECRETS_JSON!,
  STATS_TOKEN: process.env.STATS_TOKEN,
  ADMIN_TOKEN: process.env.ADMIN_TOKEN,
}

// Reconcile pending `202 sent_unconfirmed` WAL broadcasts (and optional lookahead/refill crons)
// every 2 minutes, matching the Cloudflare Workers scheduled trigger:
const reconcileTimer = setInterval(() => {
  void handleGatewayScheduled(gatewayEnv, { guard }).catch(() => {})
}, 120_000)
reconcileTimer.unref?.()

export async function fetch(request: Request): Promise<Response> {
  return handleGatewayRequest(
    request,
    gatewayEnv,
    { waitUntil: (p) => void p.catch(() => {}) },
    {
      guard,
      // Optional extractors for Node/Bun/Deno behind a trusted reverse proxy:
      getClientIp: (req) => req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'unknown',
      getGeo: (req) => ({
        country: req.headers.get('x-geo-country'),
        regionCode: req.headers.get('x-geo-region'),
      }),
    },
  )
}
```

## License

Apache-2.0
