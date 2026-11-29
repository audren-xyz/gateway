# `@audren-xyz/gateway-screening-publisher`

Standalone CLI that fetches the official US Treasury OFAC SDN XML (`sdn.xml` with automatic fallback mirror), extracts canonical 32-byte Base58 Solana addresses (`Digital Currency Address - SOL`), merges optional supplementary feeds (`--extra-feed`), guards against truncated upstream responses (`--min-addresses`), and signs a canonical `audren-gateway-screen-v1` Ed25519 JSON snapshot.

## Usage

### Run directly from npm (`npx`)

```bash
# Generate a dedicated Ed25519 screening signing keypair
npx --yes @audren-xyz/gateway-screening-publisher --generate-key

# Fetch OFAC SDN XML, merge an optional exploit feed, and write a signed snapshot
SCREENING_SIGNING_KEY_HEX=<64-hex-seed> npx --yes @audren-xyz/gateway-screening-publisher \
  --out ./ofac-solana.json \
  --min-addresses 1 \
  --extra-feed https://example.com/solana-exploits.json
```

### Run from a local checkout

```bash
pnpm --dir tools/screening-publisher install --frozen-lockfile
pnpm --dir tools/screening-publisher publish:snapshot -- --generate-key
```

Upload the resulting JSON file to your Cloudflare R2 `SCREENING_BUCKET` (e.g., `npx --yes wrangler@4 r2 object put <bucket>/screening/ofac-solana.json --file ./ofac-solana.json --content-type application/json --remote`) and point your Gateway at `SCREENING_LIST_URL="r2://screening/ofac-solana.json"` with your pinned `SCREENING_SIGNING_PUBKEY_HEX`.
