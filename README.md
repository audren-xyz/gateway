# Audren Gateway (`audren-gateway/v1`)

**Optional, zero-database, non-custodial relay & witness gateway for Audren private payments on Solana.**

Deploy to **Cloudflare Workers** (`929.11 KiB` raw / `300.61 KiB` gzipped, including the statically bundled `audren_prover.wasm` verifier) or self-host on **Node 22+**. Gateways are **100% optional** — users and developers can always submit directly to Solana without any gateway. Any operator can run an independent multi-asset gateway in three steps using only a funded Solana keypair (`~0.10 SOL` working gas) and an ordinary Solana HTTPS RPC endpoint — no database, no indexer, no manual fee ATAs, and no pre-funded proof buffers.

---

## Packages

| Directory | Package | Role |
|---|---|---|
| [`packages/gateway-core/`](packages/gateway-core/) | `@audren-xyz/gateway-core@1.11.0` | Core Fetch-API `/v1/*` router, pre-upload SmallWood+GKR WASM proof verification, direct Solana RPC sync (incl. `CheckpointRing` & `2s`-cached `GET /v1/ledger/pages` with `snapshotNextSeq` / `409`), dynamic SPL & Token-2022 inspection/quoting, Jupiter price oracle, automatic fee-ATA creation (incl. CardPay recipient + operator ATAs), adaptive `4/8/12 kB` chunking (capped at `10,192 B` per chunk), 1-click 2-stage resumable `SUITE_2IN_UNION` relay (`0x13`/`0x14`), fail-fast `validUntilSlot` expiry check, auto-closed proof buffer allocator, `SIMD-0759` TxV2 signer support, and idempotent operation tracking |
| [`cloudflare/`](cloudflare/) | `@audren-xyz/gateway-cloudflare@1.0.0` | Cloudflare Workers entrypoint (`wrangler.jsonc`, isolate warm cache, cron >= 85% page pre-open & permissionless `0x16 PinCheckpoint`, `wrangler dev` test suite against a mock RPC) |
| [`node/`](node/) | `audren-gateway-node@1.0.0` | Self-hosted Node 22+ HTTP server |
| [`tools/conformance/`](tools/conformance/) | `@audren-xyz/gateway-conformance@1.5.0` | Black-box HTTP conformance suite for any `audren-gateway/v1` deployment (cost-recovery or subsidized, arbitrary SPL & Token-2022 mints, optional `--require-ready`) |
| [`spec/openapi.json`](spec/openapi.json) | OpenAPI 3.1 | Canonical `audren-gateway/v1` API contract |

## HTTP API (`audren-gateway/v1`)

- `GET /v1/info` — Advertises cluster, epoch, program ID, `MaspPool` & `PoolConfig` PDAs, `mintPolicy` (`"any"` / `"allowlist"`), `pricingMode` (`"cost-recovery"` / `"subsidized"`), auto-ATA flag, `maxTxSize` (`4096`/`8192`/`12288`), `txVersion` (`1`/`2`), `signerScheme` (`"ed25519"`/`"ml-dsa-44"`), concurrent proof slots, and active page cursors. Answers from the last verified ledger: `ledgerAgeMs` says how old it is and `ledgerMaxAgeMs` (30,000) the most it may be when the RPC answers.
- `GET /v1/health` — Reports the verified `MaspPool` forest roots and `ImtShard` roots of the last ledger read, page fill percentages, operator SOL balance, and the readiness checklist (`ready`, `blockers[]`). It answers from the cached ledger (`ledgerAgeMs`, at most `ledgerMaxAgeMs` = 30,000 ms); polling it, `/v1/info` or `/v1/quote` causes at most one ledger read per 30 s, made at public priority, so it can never use the RPC calls reserved for relays. `503` with the same body when no ledger could be read.
- `GET /v1/ledger/pages` — Optional public read-only paginated raw on-chain ledger pages (`MaspPool`, `PoolConfig`, `CheckpointRing`, `LeafPage`s, `NullifierPage`s, `CompactMemoPage`s, `CiphertextPage`s) served from a `2s` TTL raw-page cache with `snapshotNextSeq` consistency pinning (`409 SNAPSHOT_CHANGED` if the ledger advances mid-pagination, strict `limit` `1..100`) and zero user keys or account filters sent to the gateway. Clients verify returned bytes against live Solana RPC `MaspPool`, `PoolConfig`, and active memo/ciphertext pages via `syncLedgerFromGateway(..., { rpc })` (or sync directly from Solana RPC with zero gateway).
  > **Privacy boundary for auditor verification:** Gateways intentionally do **not** expose an endpoint to verify Scoped Single-TX View Keys (`audtx1…`) or Multi-TX Audit Bundles — sending `audtx1…` to a relay would leak `(amount, mint, ownerPk, rho, globalPos)` to the gateway operator. Auditors verify `audtx1…` and Audit Bundles client-side directly against Solana `LeafPage` PDAs and mint metadata via standard Solana RPC (`verifyAudrenDisclosure`, with default `DEFAULT_PROGRAM_ID` pinning), while optional continuous `audivk1…`/`audfvk1…` watchers can use `GET /v1/ledger/pages` verified against RPC.
- `POST /v1/quote` — Inspects any Classic SPL or Token-2022 mint on-chain (for Vault AND Spending Cards), enforces Audren's safe 7-extension Token-2022 allowlist (`TransferFeeConfig`, `MetadataPointer`, `TokenMetadata`, `GroupPointer`, `TokenGroup`, `GroupMemberPointer`, `TokenGroupMember`) upfront, derives per-mint fee ATAs automatically, and returns transparent adaptive TX count, base fee, amortized rent, one-time missing-ATA rent, and (for `heavy_swap`) the `DefiTicket` rent. Relay fees are collected in SOL, verified USD stablecoins, mints the operator priced in `MINT_RATES_JSON`, and mints the operator opted into live pricing with `LIVE_PRICE_MINTS`; any other mint answers `422 UNPRICED_MINT`. A quote is a commitment that the gateway can relay what it priced: a request for token-account creation on a gateway that creates none (`AUTO_CREATE_ATAS=false`) is refused with `400`, and a spend whose settlement cannot fit the gateway's transaction size with the ledger as it is now is refused with `422 TX_TOO_LARGE`, before the client proves anything. A quote pays for one payment: its `quoteId` must be sent with the relay, an unknown or expired `quoteId` is `422 QUOTE_EXPIRED`, a second spend on the same quote is `409 QUOTE_ALREADY_USED` (a retry of the same spend may reuse it until it expires), and a relay sent without a `quoteId` must carry at least the fee of a quote computed at relay time. On a subsidized gateway every fee is 0 except a heavy swap's, which is exactly the rent its `DefiTicket` and escrow token accounts lock: the program refunds that rent to whoever settles the ticket, so the opener pays it. A nonexistent mint is remembered for 60 s.
- `POST /v1/witness` — Returns fresh variable-length Depth-30 IMT non-membership witness(es) (`72 + activeDepth × 32` B each; supports both 1-in and 2-in spends, including same-shard pairs).
- `POST /v1/relay/vault` — Operator-signed gateways only. Before chunk 0 is broadcast the gateway checks: that every instruction is exactly the length the program accepts (no trailing bytes); that every program-determined account is the PDA it derives itself; that the nullifier is unspent, not cooling down, and not already being relayed (`409 NULLIFIER_IN_FLIGHT`); that any `validUntilSlot` is at least 150 slots ahead; the mint allow-list; that a token payout goes to an existing token account or to the associated token account of an owner named in `ensureAtas`, and that a SOL payout below the rent-exempt minimum goes to an existing account (`422 RECIPIENT_ACCOUNT_MISSING`); the fee and its quote; the SmallWood+GKR proof (locally, in WASM); that the settlement fits one transaction together with every token account it has to create (`422 TX_TOO_LARGE` / `ATA_REQUIRES_PRECREATION`); and that the daily operator budget can hold everything the relay may front. The token accounts found missing in that check are the ones the fee is priced for and exactly the ones created, always inside the settlement transaction, never in one of their own. The gateway sets the compute-unit limit (`computeUnitLimit` can raise it, never lower it). It then chunks zero-conjecture proofs (`SUITE_1IN_UNION` / `SUITE_2IN_UNION`) adaptively into auto-created & auto-closed `ProofBuf` PDAs, refreshes IMT witness(es) & `NullifierPage` PDAs live, and reports what it observed (`0x04`, `0x05`, `0x0D`, `0x0E`, and 2-stage resumable `0x13` -> `0x14` with automatic rent refund). A relay that fails after the operator paid makes that note and that client address wait: 60 s, doubling with each further failure up to an hour (`429 NULLIFIER_COOLDOWN` / `CLIENT_COOLDOWN`, `details.retryAfterMs`).
- `POST /v1/relay/card` — On an operator-signed gateway, relays one Spending Card instruction (`instructionBase64` + `accounts`: `0x0F CardPay`, `0x11 CardReclaim`, `0x12 CardSwap`) across Native SOL, Classic SPL, and compatible Token-2022 mints, reading the card's asset from the on-chain `CardAccount`. Each instruction must be the exact length the program accepts (`0x0F`: 924 B; `0x11`: 2 B or 578 B; `0x12`: 926 B plus its router data), and the mint a `0x12` swaps into is held to the same mint policy as the card's own. It may create two token accounts, both for the card's own mint, and nothing else: the recipient's ATA named in the instruction's recipient slot and, in a relay whose fee pays for that account, the operator's own fee ATA for the mint when it does not exist yet. On a gateway without an operator key (`relayMode: "passthrough"`), forwards a client-signed transaction (`serializedTxBase64`) that invokes only the Audren program (plus Compute Budget and ATA-creation instructions).
- `GET /v1/operations/:operationId` — Returns the gateway's stored report for an idempotent relay request. An `operationId` is bound to the request that created it: repeating that request replays the stored outcome, and a different request under the same id gets `409 OPERATION_ID_CONFLICT`.

### What a gateway response means

A gateway is an untrusted convenience. `status`, `signatures[]`, `finalSignature` and `slot` are the gateway's own report: `confirmed` means its RPC reported the final transaction at `confirmed` commitment without error, and `submitted` means it broadcast the transaction and saw no confirmation. Signatures are computed by the gateway from the bytes it signed. **A client MUST confirm the settlement on Solana itself** — the final signature's status and the spent nullifier or output commitment, read from an RPC the client chooses — before treating a payment as settled, showing it as paid, or discarding local note state.

Error bodies are always `{ "error": "UPPER_SNAKE_CODE", "message", "details"? }`. Failures that are not the caller's fault return a generic message with `details.errorId`; the detail is written to the gateway's own log under that id. Upstream RPC text is never returned, except the number of a known Audren program error (`details.programErrorCode`).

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
| `RELAYER_SECRET_KEY` | *(secret)* | Operator signing key: a 32- or 64-byte key as base58, hex, or a JSON byte array (`~0.10 SOL` working balance) |
| `SOLANA_RPC_URL` | Public cluster RPC | Dedicated HTTPS Solana RPC endpoint (recommended on Mainnet) |
| `CLUSTER` | `mainnet-beta` | `mainnet-beta`, `devnet`, or `localnet` |
| `PRICING_MODE` | `cost-recovery` | `cost-recovery` (the user pays a fee) or `subsidized` (no fee, except a heavy swap's refundable rent). Any other value is a readiness blocker and is treated as `cost-recovery` |
| `MINT_POLICY` | `any` (or `allowlist` when `SUPPORTED_MINTS` is set) | `any` (all compatible SPL/Token-2022 mints) or `allowlist`. Any other value is a readiness blocker and is treated as `allowlist` |
| `SUPPORTED_MINTS` | *(empty)* | Comma-separated mint allowlist when `MINT_POLICY=allowlist` |
| `PRICE_ORACLE` | `jupiter` (Mainnet) / `static` (Devnet) | Live Jupiter Price v3 oracle or `static` operator rates |
| `SOL_PRICE_USD` | *(unset on Mainnet; `150` on Devnet and Localnet)* | The SOL/USD rate when `PRICE_ORACLE=static`; with `PRICE_ORACLE=jupiter`, the reference the live price is band-checked against. Devnet and Localnet gateways use 150 when it is unset, so they can quote stablecoin fees without an oracle |
| `MARGIN_BPS` | `500` | Operator margin in basis points (`0..5000`) |
| `MAX_DAILY_SPONSORED_SOL` | `0.25` | Daily operator budget (defined under [Limits, budgets, and shared state](#limits-budgets-and-shared-state)). Every relay, Vault or card, paid or sponsored, holds what it fronts here, so `0` stops all relays. In-memory per Worker isolate / Node process unless a shared store is injected |
| `AUTO_CREATE_ATAS` | `true` | Whether the operator creates missing token accounts inside a settlement (recipient, escrow and its own fee accounts). With `false` a quote that asks for creation is refused (`400`), a relay that needs a missing account is refused (`422 ATA_REQUIRES_PRECREATION`), and a mint whose fee account does not exist cannot be quoted (`503 FEE_ACCOUNT_MISSING`). Any value other than `true`/`false`/`1`/`0`/`yes`/`no` is a readiness blocker and is treated as `false` |
| `LIVE_PRICE_MINTS` | *(empty)* | Comma-separated mints whose relay fee may be priced by the live oracle. Without an entry a fee is only collected in SOL, verified USD stablecoins, or `MINT_RATES_JSON` mints |
| `MINT_RATES_JSON` | *(empty)* | Operator prices, as JSON `{ "<mint>": { "usdPrice": n } }`, `{ "tokensPerSol": n }` or `{ "flatFeeAtomic": "n" }` per mint. Each entry needs a positive finite `usdPrice` or `tokensPerSol`, or a non-negative integer `flatFeeAtomic`; an entry that fails is dropped and reported as a readiness blocker by mint and field name |
| `PROGRAM_ID` | Audren program | Program the gateway relays for |
| `EPOCH` | `0` | Pool epoch (`0..1000000`) the PDAs are derived for |
| `POOL_PDA` | *(derived)* | Overrides the derived `MaspPool` address |
| `FEE_PAYER` | *(operator key)* | Address advertised as fee payer by a gateway without an operator key; ignored when `RELAYER_SECRET_KEY` is set |
| `FEE_OWNER` | fee payer | Wallet that owns the fee token accounts and receives SOL fees |
| `FEE_ATAS_JSON`, `FEE_ATA_WSOL`, `FEE_ATA_USDC` | *(derived)* | Explicit fee token accounts (`{ "<mint>": "<account>" }`, or one each for WSOL and USDC) instead of the fee owner's associated token accounts |
| `PORT`, `HOST` | `8787`, `0.0.0.0` | **Node only.** Listen port and address |
| `SOL_PRICE_BAND_BPS` | `2500` | Largest accepted move of a live price. With `SOL_PRICE_USD` set, a live SOL/USD price further than this from it is refused (`503 SOL_PRICE_OUT_OF_BAND`), and `SOL_PRICE_USD` alone is used when the oracle has no answer. Without it, a live SOL price, and the live price of every `LIVE_PRICE_MINTS` mint (`503 TOKEN_PRICE_OUT_OF_BAND`), is compared with the last one this gateway accepted for that mint in the past hour; the first price, or one after an hour without an accepted price, is taken as it is (the oracle client only accepts 0 < price < 10,000,000 USD) |
| `MAX_RPC_CALLS_PER_MINUTE` | `600` | Ceiling on Solana RPC calls made for requests that have not committed operator funds (quotes, health, pre-relay checks). Calls of a relay already in flight are always sent, and counted |
| `MAX_CONCURRENT_PROOFS` | `4` | Concurrent transient `ProofBuf` slots (`1..32`) |
| `MAX_TX_SIZE` | `4096` | Largest transaction the operator signs, any integer from `4096` to `32768` (use what the cluster accepts: `4096` today). With `RELAYER_SIGNER_SCHEME=ml-dsa-44` the gateway signs at 8,192 bytes or more, and `/v1/info` reports the size it actually uses |
| `RELAYER_SIGNER_SCHEME` | `ed25519` | `ed25519` or `ml-dsa-44` (`SIMD-0759`, requires `MAX_TX_SIZE >= 8192`) |
| `CORS_ORIGINS` | `*` | Comma-separated allowed browser origins (a browser courtesy, not access control: non-browser clients send no `Origin`) |
| `CLIENT_IP_SOURCE` | `socket` | **Node only.** Where the rate limiter takes the client address from: `socket` (the TCP peer), `x-forwarded-for` (behind your own reverse proxies), or `cf-connecting-ip` (only when every request reaches the server through Cloudflare). The Cloudflare Worker always uses the address Cloudflare supplies |
| `TRUSTED_PROXY_HOPS` | `1` | **Node only**, with `CLIENT_IP_SOURCE=x-forwarded-for`: how many trusted proxies append to `X-Forwarded-For`. The client is the right-most entry they did not append; anything further left is client-supplied and ignored |

### Limits, budgets, and shared state

- **Rate limit.** Each client address has 120 units per minute; a relay costs 10, a quote 4, a witness 2, anything else 1; a `429` carries `retry-after` with the seconds left in the minute. An IPv6 client is charged twice, to its /64 and to its /48, and a /48 as a whole may use 8 times one client's units. Rate-limit buckets live in their own bounded table (50,000 keys), separate from the budget counter. When that table is full, clients that have no bucket yet are served out of one shared overflow bucket (10 times one client's units per minute) instead of being refused; a live bucket is never dropped to make room.
- **Upstream ceilings.** Every Solana RPC and price-oracle call goes through one bounded client: a deadline covering headers and body, a streamed byte cap, redirects refused, and a per-minute call ceiling (`MAX_RPC_CALLS_PER_MINUTE`; 30/min for the price oracle). Accounts named by a caller are read with a `dataSlice`, never whole.
- **Daily operator budget.** `MAX_DAILY_SPONSORED_SOL` caps the lamports the operator has fronted and not got back. A relay holds everything it may front before its first transaction: a fee for every upload its actual proof needs, for the settlement, and for the spare transactions a failed relay can send (cleanup and one retry); the rent of the token accounts it creates; a heavy swap's `DefiTicket` rent; the rent of an `ImtShard` the settlement would be the first to write (about 0.003 SOL, once per shard, 256 shards); and on a subsidized gateway its share of amortized page rent. When the settlement confirms the hold shrinks to what the fee did not repay: nothing for a `cost-recovery` relay whose fee covered its cost, the sponsored fees and rent for a `subsidized` one. A relay that failed after broadcast keeps its whole hold, and one whose send was never acknowledged by the RPC is treated as possibly broadcast. A relay reported as `submitted` is reconciled when `GET /v1/operations/:operationId` first observes its outcome (one sent without an `operationId` keeps its hold until the UTC day ends). Holds are released against the UTC day they were taken on.
- **Concurrency.** `MAX_CONCURRENT_PROOFS` Vault relays and four times as many card relays run at once; beyond that the gateway answers `503 SLOTS_BUSY`.
- **Operator costs outside the budget.** Pre-opening the next `LeafPage`, `CompactMemoPage` or `CiphertextPage` (triggered at 85% fill, at most one of each kind per page) and pinning `CheckpointRing` (`0x16`, at most once per the pool's minimum checkpoint interval) are paid by the operator on a timer (Workers cron every 2 minutes / Node every 15 s), not per request, so no client can trigger them faster than the ledger fills. Their rent (about 0.02 to 0.07 SOL per page) is what the amortized-rent part of every fee recovers. They are not counted in `MAX_DAILY_SPONSORED_SOL`.
- **Shared state.** The rate limiter, the daily budget and the upstream ceilings sit behind one `GatewayCounterStore` interface (`add` / `subtract` / `get`), and operation records behind `GatewayOperationStore`. The defaults are in-memory per Worker isolate or Node process and reset on restart, so a multi-replica deployment that needs deployment-wide limits passes `counterStore` (or `rateLimitStore` and `budgetStore` separately) to `GatewayPolicyEngine` (and `store` to `UpstreamBudget`, `operations` to `createGatewayHandler`) backed by shared state such as a Durable Object or Redis. Exactly-once budget reconciliation, the per-note relay lock and the failure cooldowns hold within one instance. A Cloudflare deployment should additionally put a zone rate-limiting rule in front of the Worker.
- **Rent recovery.** `ProofBuf` and `ProofState` accounts are closed inside the settlement that uses them, or right after a failed relay. Any that survive (a cancelled request, an RPC outage during cleanup) are closed by a sweep that runs every 10 minutes (Workers cron / Node interval) once they have been idle for 1,500 slots.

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
