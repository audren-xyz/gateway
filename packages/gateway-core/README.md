# `@audren-xyz/gateway-core`

Runtime-agnostic core library for **Audren Gateway v1 (`audren-gateway/v1`)** — zero `cloudflare:workers` dependencies (`npm install @audren-xyz/gateway-core`).

Embed the exact same 15-invariant Audren Core Firewall, multi-model Fee Engine (`free`, `offchain`, `onchain`, `hybrid` with read-only `checkSponsorEligibility` and flat-floor `self_paying` fallback `maxFeeBps: null` when sponsored quota is exhausted and a payable self-pay path exists — requiring `RELAYER_FVK_JSON` for private transfers and returning `429 RATE_LIMITED` + `Retry-After` otherwise), SQLite-backed `RelayGuardCore` (pre-broadcast WAL, zero raw IPs or IP-to-signature foreign keys / millisecond timestamp joins on disk with coarse 1-minute bucketed per-IP accounting windows, block-height-driven nullifier expiry, deterministic payload-matched idempotent retries), `maxValidBlockHeight` deadline enforcement (`408 DEADLINE_EXCEEDED`), `ALLOWED_ESCROW_SHARDS`, `DRAINING_RELAYER_PUBKEYS`, `SEND_RPC_HEADERS_JSON`, `STATS_TOKEN` isolation, and composable hook pipeline inside **Node.js, Bun, Deno, Hono, Fastify, Express, or custom Cloudflare Workers**.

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
      // Optional extractors for Node/Bun/Deno behind a trusted reverse proxy.
      // NEVER trust the leftmost X-Forwarded-For entry (client-spoofable) or
      // unauthenticated client-supplied `x-geo-*` headers; read only the peer
      // socket IP or the single proxy-overwritten header emitted by your edge:
      getClientIp: (req) => {
        const forwarded = req.headers.get('x-forwarded-for')
        const hops = forwarded ? forwarded.split(',').map((s) => s.trim()).filter(Boolean) : []
        return hops.length > 0 ? hops[hops.length - 1]! : 'unknown'
      },
      // Populate `getGeo` ONLY from a local GeoIP database lookup on the trusted client IP
      // or headers overwritten (stripped from untrusted clients) by your edge reverse proxy:
      getGeo: () => ({ country: null, regionCode: null }),
    },
  )
}
```

## License

Apache-2.0
