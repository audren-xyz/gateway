# `@audren-xyz/gateway-conformance`

Language-agnostic 24-check conformance verification CLI for any **Audren Gateway v1** (`audren-gateway/v1`) implementation (Cloudflare Workers, Rust, Go, Node.js, or Bun).

## Usage

### Run directly from npm (`npx`)

```bash
npx --yes @audren-xyz/gateway-conformance \
  --url https://your-gateway.example.com \
  --cluster devnet \
  [--api-key <key>] \
  [--bearer <jwt>] \
  [--test-blocked-address <solana-pubkey>] \
  [--json]
```

### Run from a local checkout

```bash
pnpm --dir spec/conformance install --frozen-lockfile
pnpm --dir spec/conformance build
node spec/conformance/dist/cli.js --url https://your-gateway.example.com --cluster devnet
```

See [`../gateway-v1.md`](../gateway-v1.md) for the normative specification and all 24 required checks.
