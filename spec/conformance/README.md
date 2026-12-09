# `@audren-xyz/gateway-conformance`

Language-agnostic 24-check conformance verification CLI for any **Audren Gateway v1** (`audren-gateway/v1`) implementation (Cloudflare Workers, Rust, Go, Node.js, or Bun).

## Usage

### Run directly from npm (`npx`)

```bash
npx --yes @audren-xyz/gateway-conformance \
  --url https://your-gateway.example.com \
  [--cluster devnet|mainnet] \
  [--api-key <key>] \
  [--bearer <jwt>] \
  [--holdings-proof <compact-mode3-header>] \
  [--test-blocked-address <solana-pubkey>] \
  [--json] \
  [--help]
```

- `--cluster` defaults to `devnet` (only `devnet` or `mainnet` accepted; unknown flags fail fast).
- Pass `--holdings-proof` when testing a Gateway with `policy.holdingsGate.mode === "require_proof"` (Check #23 verifies both missing-header `403 HOLDINGS_PROOF_REQUIRED` and malformed-header `403 INVALID_HOLDINGS_PROOF` + 64-hex `X-Audren-Holdings-Challenge` automatically).
- Note on Checks #19 & #20: against a live black-box Gateway URL, the CLI verifies submission acceptance (`200`/`202`/`402`/`422`); white-box wire inspection of inline Transaction v1 `computeUnitLimit` / `priorityFeeLamports` clamping runs in the mock-RPC integration harness (`inspectLastObservedTx`).
- **Exit codes:** `0` when all `24/24` checks pass (or on `--help`); `1` on missing `--url`, invalid CLI args, any failed check, or runtime error.
- **Programmatic TypeScript API:** `import { runConformanceSuite } from '@audren-xyz/gateway-conformance'`.

### Run from a local checkout

```bash
pnpm --dir spec/conformance install --frozen-lockfile
pnpm --dir spec/conformance build
node spec/conformance/dist/cli.js --url https://your-gateway.example.com --cluster devnet
```

See [`spec/gateway-v1.md`](https://github.com/audren-xyz/gateway/blob/main/spec/gateway-v1.md) for the normative HTTP & 15-invariant Core Firewall specification, and [`src/cli.ts`](https://github.com/audren-xyz/gateway/blob/main/spec/conformance/src/cli.ts) for the exact implementation of all 24 conformance checks.
