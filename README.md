# Audren Gateway (`audren-gateway/v1`)

**Optional, zero-database, non-custodial relay & witness gateway for Audren private payments on Solana.**

Deploy to **Cloudflare Workers** (`868.09 KiB` raw / `281.32 KiB` gzipped, including the statically bundled `audren_prover.wasm` verifier) or self-host on **Node 22+**. Gateways are **100% optional** — users and developers can always submit directly to Solana without any gateway. Any operator can run an independent multi-asset gateway in three steps using only a funded Solana keypair (`~0.10 SOL` working gas) and an ordinary Solana HTTPS RPC endpoint — no database, no indexer, no manual fee ATAs, and no pre-funded proof buffers.

---

## Packages

| Directory | Package | Role |
|---|---|---|
| [`packages/gateway-core/`](packages/gateway-core/) | `@audren-xyz/gateway-core@1.10.2` | Core Fetch-API `/v1/*` router, pre-upload SmallWood+GKR WASM proof verification, direct Solana RPC sync (incl. `CheckpointRing` & `2s`-cached `GET /v1/ledger/pages` with `snapshotNextSeq` / `409`), dynamic SPL & Token-2022 inspection/quoting, Jupiter price oracle, automatic fee-ATA creation (incl. CardPay recipient + operator ATAs), adaptive `4/8/12 kB` chunking (capped at `10,192 B` per chunk), 1-click 2-stage resumable `SUITE_2IN_UNION` relay (`0x13`/`0x14`), fail-fast `validUntilSlot` expiry check, auto-closed proof buffer allocator, `SIMD-0759` TxV2 signer support, and idempotent operation tracking |
| [`cloudflare/`](cloudflare/) | `@audren-xyz/gateway-cloudflare@1.0.0` | Cloudflare Workers entrypoint (`wrangler.jsonc`, isolate warm cache, cron >= 85% page pre-open & permissionless `0x16 PinCheckpoint`, live Miniflare Rung-0 test suite) |
| [`node/`](node/) | `audren-gateway-node@1.0.0` | Self-hosted Node 22+ HTTP server |
| [`tools/conformance/`](tools/conformance/) | `@audren-xyz/gateway-conformance@1.4.2` | Black-box HTTP conformance suite for any `audren-gateway/v1` deployment (cost-recovery or subsidized, arbitrary SPL & Token-2022 mints, optional `--require-ready`) |
| [`spec/openapi.json`](spec/openapi.json) | OpenAPI 3.1 | Canonical `audren-gateway/v1` API contract |

## HTTP API (`audren-gateway/v1`)

- `GET /v1/info` — Advertises cluster, epoch, program ID, `MaspPool` & `PoolConfig` PDAs, `mintPolicy` (`"any"` / `"allowlist"`), `pricingMode` (`"cost-recovery"` / `"subsidized"`), auto-ATA flag, `maxTxSize` (`4096`/`8192`/`12288`), `txVersion` (`1`/`2`), `signerScheme` (`"ed25519"`/`"ml-dsa-44"`), concurrent proof slots, and active page cursors.
- `GET /v1/health` — Syncs directly from Solana RPC via `getMultipleAccounts`, verifies both `MaspPool` forest roots and every touched `ImtShard` root, and returns page fill percentages, operator SOL balance, and readiness checklist (`ready`, `blockers[]`).
- `GET /v1/ledger/pages` — Optional public read-only paginated raw on-chain ledger pages (`MaspPool`, `PoolConfig`, `CheckpointRing`, `LeafPage`s, `NullifierPage`s, `CompactMemoPage`s, `CiphertextPage`s) served from a `2s` TTL raw-page cache with `snapshotNextSeq` consistency pinning (`409 SNAPSHOT_CHANGED` if the ledger advances mid-pagination, strict `limit` `1..100`) and zero user keys or account filters sent to the gateway. Clients verify returned bytes against live Solana RPC `MaspPool`, `PoolConfig`, and active memo/ciphertext pages via `syncLedgerFromGateway(..., { rpc })` (or sync directly from Solana RPC with zero gateway).
  > **Privacy boundary for auditor verification:** Gateways intentionally do **not** expose an endpoint to verify Scoped Single-TX View Keys (`audtx1…`) or Multi-TX Audit Bundles — sending `audtx1…` to a relay would leak `(amount, mint, ownerPk, rho, globalPos)` to the gateway operator. Auditors verify `audtx1…` and Audit Bundles client-side directly against Solana `LeafPage` PDAs and mint metadata via standard Solana RPC (`verifyAudrenDisclosure`, with default `DEFAULT_PROGRAM_ID` pinning), while optional continuous `audivk1…`/`audfvk1…` watchers can use `GET /v1/ledger/pages` verified against RPC.
- `POST /v1/quote` — Inspects any Classic SPL or Token-2022 mint on-chain (for Vault AND Spending Cards), enforces Audren's safe 7-extension Token-2022 allowlist (`TransferFeeConfig`, `MetadataPointer`, `TokenMetadata`, `GroupPointer`, `TokenGroup`, `GroupMemberPointer`, `TokenGroupMember`) upfront, derives per-mint fee ATAs automatically, and returns transparent adaptive TX count, base fee, amortized rent, and one-time missing-ATA rent.
- `POST /v1/witness` — Returns fresh variable-length Depth-30 IMT non-membership witness(es) (`72 + activeDepth × 32` B each; supports both 1-in and 2-in spends, including same-shard pairs).
- `POST /v1/relay/vault` — Verifies SmallWood+GKR proofs locally in WASM before uploading chunk 0 (preventing junk-proof operator SOL drain), enforces fee policy, chunks zero-conjecture proofs (`SUITE_1IN_UNION` / `SUITE_2IN_UNION`) adaptively into auto-created & auto-closed `ProofBuf` PDAs, refreshes IMT witness(es) & `NullifierPage` PDAs live, auto-creates missing ATAs, and confirms settlement (`0x04`, `0x05`, `0x0D`, `0x0E`, and 2-stage resumable `0x13` -> `0x14` with automatic rent refund).
- `POST /v1/relay/card` — Relays a signed Spending Card transaction (`0x0F CardPay`, `0x11 CardReclaim`, `0x12 CardSwap`) across Native SOL, Classic SPL, and compatible Token-2022 mints.
- `GET /v1/operations/:operationId` — Recovers status & signatures for an idempotent relay request.

## Verify Locally (Unit + Node + Live Cloudflare Worker)

```bash
CI=1 npx --yes pnpm@10 install --frozen-lockfile
CI=1 npx --yes pnpm@10 -r build
CI=1 npx --yes pnpm@10 -r typecheck
CI=1 npx --yes pnpm@10 -r test
CI=1 npx --yes pnpm@10 --dir cloudflare deploy:dry-run
```

## Deploy to Cloudflare Workers in 3 Steps (Zero Manual ATAs or Buffers)

1. Generate (or reuse) a dedicated Solana operator keypair and fund it with **~0.10 SOL** working liquidity (transient `ProofBuf` PDA rent is auto-refunded inside every settlement transaction!).
2. Clone this repository, install dependencies, and attach your secrets (never commit them):
   ```bash
   git clone https://github.com/audren-xyz/gateway.git && cd gateway
   pnpm install && pnpm -r build
   cd cloudflare
   npx wrangler secret put RELAYER_SECRET_KEY
   npx wrangler secret put SOLANA_RPC_URL
   ```
   > **Mainnet Cloudflare RPC tip:** Solana's public `api.mainnet-beta.solana.com` may rate-limit Cloudflare Workers IP ranges. Use a dedicated Mainnet RPC (e.g., QuickNode, Helius, Triton, or Alchemy).
3. Deploy and run the live conformance check:
   ```bash
   npx wrangler deploy
   npx @audren-xyz/gateway-conformance https://<your-worker>.workers.dev --require-ready
   ```

## Self-Host on Node 22+ or Docker

```bash
pnpm install --frozen-lockfile && pnpm -r build
CLUSTER=mainnet-beta SOLANA_RPC_URL=https://... RELAYER_SECRET_KEY="[...]" pnpm --dir node start
```

Or build from the **repository root** with Docker (`node/Dockerfile` copies the monorepo workspace):

```bash
docker build -f node/Dockerfile -t audren-gateway .
docker run -p 8787:8787 -e CLUSTER=mainnet-beta -e SOLANA_RPC_URL=https://... -e RELAYER_SECRET_KEY="[...]" audren-gateway
```

### Common Environment Variables (Cloudflare Workers & Node 22+)

| Variable | Default | Purpose |
|---|---|---|
| `RELAYER_SECRET_KEY` | *(secret)* | Base58 or JSON byte-array operator signing key (`~0.10 SOL` working balance) |
| `SOLANA_RPC_URL` | Public cluster RPC | Dedicated HTTPS Solana RPC endpoint (recommended on Mainnet) |
| `CLUSTER` | `mainnet-beta` | `mainnet-beta`, `devnet`, or `localnet` |
| `PRICING_MODE` | `cost-recovery` | `cost-recovery` (user pays token fee) or `subsidized` (`0` user fee) |
| `MINT_POLICY` | `any` | `any` (all compatible SPL/Token-2022 mints) or `allowlist` |
| `SUPPORTED_MINTS` | *(empty)* | Comma-separated mint allowlist when `MINT_POLICY=allowlist` |
| `PRICE_ORACLE` | `jupiter` (Mainnet) / `static` (Devnet) | Live Jupiter Price v3 oracle or `static` operator rates |
| `SOL_PRICE_USD` | *(unset on Mainnet)* | Static SOL/USD rate when `PRICE_ORACLE=static` |
| `MARGIN_BPS` | `500` | Operator margin in basis points (`0..5000`) |
| `MAX_DAILY_SPONSORED_SOL` | `0.25` | Per-instance daily operator SOL sponsorship cap (in-memory per Worker isolate / Node process) |
| `MAX_CONCURRENT_PROOFS` | `4` | Concurrent transient `ProofBuf` slots (`1..32`) |
| `MAX_TX_SIZE` | `4096` | Adaptive tx byte cap (`4096`, `8192`, or `12288`) |
| `RELAYER_SIGNER_SCHEME` | `ed25519` | `ed25519` or `ml-dsa-44` (`SIMD-0759`, requires `MAX_TX_SIZE >= 8192`) |
| `CORS_ORIGINS` | `*` | Comma-separated allowed browser origins |

> **Per-instance operational state:** In the zero-database default configuration, idempotent `/v1/operations/:id` history (`OperationStore`) and `MAX_DAILY_SPONSORED_SOL` sponsorship counters (`GatewayPolicyEngine`) are two separate in-memory state holders per Worker isolate or Node process. Operators running multi-replica deployments who require shared cross-instance operation lookup should inject a shared `OperationStore`, and subsidized multi-replica deployments requiring a single deployment-wide daily SOL cap should enforce that cap in a shared KV/Durable Object or upstream rate limiter.

### Adaptive Transaction Count Estimates (Plain Spend, No First-Contact X-Wing)

`MaspPool`, `PoolConfig`, `CheckpointRing`, fee-payer address, per-mint Classic SPL & Token-2022 fee ATAs, and transient `ProofBuf`/`ProofState` PDAs are derived and managed automatically. Setting `MAX_TX_SIZE` and `RELAYER_SIGNER_SCHEME` adapts chunking automatically with zero program changes (deposits and Spending Card taps remain **`1 TX`** across every configuration below):

| `MAX_TX_SIZE` | `RELAYER_SIGNER_SCHEME` | `SUITE_1IN_UNION` (1-in) | `SUITE_2IN_UNION` (2-in resumable) |
|---|---|---:|---:|
| `4096` (today) | `ed25519` | `5 TX` | `7 TX` |
| `8192` (`SIMD-0742` planned) | `ed25519` | `2 TX` | `5 TX` |
| `8192` (`SIMD-0742` planned) | `ml-dsa-44` | `4 TX` | `7 TX` |
| `12288` (planned) | `ed25519` | `2 TX` | `4 TX` |
| `12288` (planned) | `ml-dsa-44` | `2 TX` | `5 TX` |

Generate custom policy configs at **https://audren.xyz/gateways/**.

Never commit `wrangler.prod.jsonc`, `.dev.vars`, private RPC URLs, Cloudflare `account_id`s, or hot fee-payer secrets.
