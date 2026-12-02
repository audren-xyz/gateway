# Audren Gateway v1 Specification (`audren-gateway/v1`)

**Status:** Normative (`v1.0.0`) · **Target Protocol:** Audren `v1.5.1` (`PROTOCOL_VERSION = 1`) · **License:** Apache-2.0

---

## 1. Purpose & Optionality Invariant

On Solana, every transaction requires a fee payer (`accounts[0]`) to pay the base transaction fee, priority fee, and any account rent. When a user submits an Audren shielded spend (`Tag 5 Transact`) or shielded DeFi CPI (`Tag 6 ExecViaEscrow`), paying those fees from their own main public wallet links that wallet to the transaction on-chain — even though the Groth16 proof conceals the spent note, stealth recipient, asset, and amount on private `Tag 5` transfers, and conceals the funding note link and shielded change on `Tag 6 ExecViaEscrow` (where the external router program, route accounts, input/output mints, and routed amounts are public by design).

An **Audren Gateway** acts strictly as that optional third-party fee payer and sole on-chain transaction signer (`accounts[0]`). No user wallet signature is needed on-chain because spending authority is proven inside the BN254 Groth16 proof.

**Gateways are 100% optional.** Because Audren `v1.5.1` updates `GlobalRootHistory` (`AUD1RT01`) inline on every note-appending write and lets any caller prepend idempotent `Tag 2 OpenPage` instructions directly, users always have three permissionless submission modes:

1. **Mode A (Direct Self-Pay):** User signs and pays Solana transaction fees, priority fees, and rent directly from their connected public wallet.
2. **Mode B (One-Time Burner Wallet):** User funds a fresh disposable wallet or `DefiSessionKeypair` via `Tag 5 WITHDRAW_FLAG_UNWRAP_WSOL` (or an external SOL source; note the initial funding withdrawal itself requires a funded payer such as a one-time Direct Self-Pay or Gateway), then signs and pays all subsequent Solana fees and rent directly via RPC with zero gateway involvement.
3. **Mode C (Any Audren Gateway):** User selects any operator's Gateway (hosted reference, RPC provider, wallet, institution, or self-hosted) implementing this specification.

Any HTTP service (Cloudflare Workers, Rust, Go, Node.js, Bun) that implements this specification and passes all **24 checks** in `@audren-xyz/gateway-conformance` interoperates seamlessly with `@audren-xyz/sdk` (`AudrenGatewayClient`) and the Audren Web Vault — and accepts wire-compatible `Tag 5`/`Tag 6` payloads produced by the Rust, Swift, and Kotlin Audren SDKs over any HTTP client.

---

## 2. HTTP Surface (3 Required Endpoints + 1 Optional Extension)

Every Gateway instance MUST bind to a **single Solana cluster** (`"mainnet"` or `"devnet"`). Gateways ship **zero** DEX swap proxy endpoints (`/v1/swap/*`, `/v1/aggregators`) and **zero** root-checkpoint crank endpoints (`/v1/checkpoint`).

| Endpoint | Requirement | Auth | Purpose |
| :--- | :---: | :--- | :--- |
| `GET /health` | **Required** | None | Liveness probe returning `spec: "audren-gateway/v1"`, `cluster`, `programId`, `rootsPda`, `ok: true`. |
| `GET /v1/info` | **Required** | Optional (`REQUIRE_AUTH_ON_INFO`) | Advertises `spec`, `configured`, `protocolVersion`, `cluster`, `programId`, `allowedPoolIds`, `rootsPda`, `relayerPubkey`, `relayerPubkeys`, `feeOwner`, `relayerShieldedAddress`, `feeModel`, `acceptedFeeMints`, `auth`, `limits`, `policy`, `capabilities`, `rentSchedule`, `termsUrl`, `policyUrl`, and `balanceSol: null` (never exposing exact hot-wallet SOL balance publicly). |
| `POST /v1/relay/submit` | **Required** | Per operator (`AUTH_REQUIRED`) | Validates Audren `Tag 5` (single or `1..=4` private merge batch) or `Tag 6` instructions through the 15-invariant Core Firewall, runs operator hooks, auto-prepends idempotent `Tag 2 OpenPage` instructions, simulates slot-pinned, and broadcasts Solana Transaction v1 (`0x81`). |
| `GET /v1/fee-quote` | **Optional** | Per operator (`AUTH_REQUIRED`) | Prices fees for `op` (`transfer`, `withdraw`, `exec_escrow`; alias `action`), optional `cluster`, `targetProgramId`, `mint`, `amount` (MUST be ignored/omitted for `transfer`), `unwrapWsol`, `feeOnOutput`, `outputCount` (`0..=3`, or `0..=4` for `exec_escrow`), `omitNf1`, `missingAtaCount`, `extraAtaMints`, `relayerPubkey`. Advertised via `capabilities: ["fee-quote", ...]`. |
| `GET /v1/stats` | **Operator Private** | `ADMIN_TOKEN` Bearer | Returns `404` when `ADMIN_TOKEN` is unset; returns `401` if Bearer token is missing/invalid. |
| `POST /v1/admin/refill` | **Operator Private** | `ADMIN_TOKEN` Bearer | Returns `404` when `ADMIN_TOKEN` is unset; manually triggers WSOL-to-SOL unwrap refill. |

### 2.1 CORS & Headers

- `OPTIONS` preflight MUST return `204` allowing at minimum `content-type`, `authorization`, and `x-api-key` (plus any operator-configured `CORS_EXTRA_ALLOW_HEADERS`, e.g., `x-audren-holdings-proof`, `payment-signature`, `x-kyc-token`), and exposing `retry-after, www-authenticate, payment-required, x-audren-holdings-challenge` via `access-control-expose-headers`.
- Gateways enabling Mode 3 live ZK proof-of-holdings gates (`audren-balance-proof/v1`) accept the optional compact base64url JSON header `X-Audren-Holdings-Proof` (`<= 16 KiB`) on `GET /v1/fee-quote` and `POST /v1/relay/submit`, and return the active 64-hex stateless challenge in `X-Audren-Holdings-Challenge` (`SHA-256("audren/v1/gateway_holdings_challenge" || 0x00 || verifierDomain || 0x00 || base58(mint) || u64_le(bucketIndex))`) on `403 HOLDINGS_PROOF_REQUIRED` / `403 INVALID_HOLDINGS_PROOF`.
- `POST /v1/relay/submit` enforces a streaming body cap of **`32,768 B` (`32 KiB`)**, rejecting larger payloads with `413 PAYLOAD_TOO_LARGE` before JSON parsing.
- Responses MUST include `x-content-type-options: nosniff`, `cache-control: no-store`, and `referrer-policy: no-referrer`.

### 2.2 Submit Outcomes (`200` / `202` / `422`)

- **`200 OK` (`status: "confirmed"`):** Transaction confirmed on Solana within `CONFIRM_TIMEOUT_MS` (`25,000 ms`, polled every `500 ms`). Includes `signature`, `cluster`, `relayerPubkey`, `slot`, `openedPagesCount`, `feeMode`.
- **`202 Accepted` (`status: "sent_unconfirmed"`):** Transaction broadcast succeeded with confirmation timeout or failed ambiguously over RPC transport, returning deterministic `signature`. Gateway persists a durable `pending_broadcasts` entry for asynchronous reconciliation, extends in-flight nullifier locks (`90 s`), and transitions held `open_page_locks` to a `12,000 ms` grace TTL so clients do not re-prove and double-submit.
- **`422 Unprocessable Entity`:**
  - `SIMULATION_FAILED` — Pre-flight simulation rejected with zero payer SOL outflow.
  - `TRANSACTION_REVERTED` — Transaction landed on-chain with a runtime error; includes `signature` and debits the revert-burn circuit breaker.

---

## 3. Fifteen Non-Overridable Core Firewall Invariants

Every conforming Gateway MUST enforce these 15 invariants before signing any transaction. Custom operator hooks MUST NOT bypass or weaken any of them:

1. **Cluster lock & body cap:** Reject mismatched `body.cluster` with `400 CLUSTER_MISMATCH`; reject bodies `> 32,768 B` with `413 PAYLOAD_TOO_LARGE`.
2. **Tag restriction:** Permit ONLY Audren `Tag 5` (`Transact`) and `Tag 6` (`ExecViaEscrow`) targeting configured `PROGRAM_ID` and `ALLOWED_POOL_IDS`. Reject Tags `0..4`, `7`, `8` with `400 FIREWALL_REJECTED`.
3. **Single-signer isolation:** `accounts[0]` MUST equal an active configured hot fee-payer pubkey (`isSigner: true, isWritable: true`). Every other account across all Audren instructions and `preInstructions` MUST have `isSigner: false`.
4. **Canonical Pool, `GlobalRootHistory` & `vk_id` binding:** `accounts[1]` MUST equal `derivePoolPda(poolId, PROGRAM_ID)`; `accounts[2]` MUST equal `deriveRootsPda(poolId, PROGRAM_ID)`; `vk_id` MUST equal `0`; `root_ring_kind` MUST be `0` (`< 128`) or `1` (`< 89`).
5. **`GlobalRootHistory` writability & non-duplication:** On `Tag 5` full exits (`output_mask === 0`) AND on `Tag 6` zero-output actions that emit no notes (`EXEC_FLAG_ZERO_OUTPUT && change_mask === 0 && !EXEC_FLAG_REFUND_LEFTOVER`), `accounts[2]` MUST be `isWritable: false`; on all note-appending writes (`Tag 5 output_mask !== 0` and all other `Tag 6`), `accounts[2]` MUST be `isWritable: true`. `rootsPda` MUST NEVER appear anywhere outside `accounts[2]` (including `router_accounts`, `preInstructions`, or `setupAtas`).
6. **Nullifier, Lane, Rent Vault & Unwrap PDA binding:** `accounts[3]` (`nf0_pda`), `accounts[4]` (`nf1_pda` or `SystemProgram` when `nf1 == 0`), `accounts[5]` (`LaneTreeState`), `accounts[6]` (`LaneRentVault`), `accounts[11]`/`accounts[13]` (`SystemProgram`), `vault_auth`, canonical vault/escrow ATAs (including `EXEC_FLAG_NATIVE_SOL_IN`, `EXEC_FLAG_EXTENDED` + `EXEC_EXT_FLAG_NATIVE_SOL_OUT` / `EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS`), and `audren_unwrap` PDA (`WITHDRAW_FLAG_UNWRAP_WSOL` or `EXEC_FLAG_NATIVE_SOL_IN`) MUST match exact wire-derived PDAs.
7. **Batch constraints:** Multi-instruction `body.instructions` is mutually exclusive with top-level `instructionDataB64`/`accounts`, permits `1..=4` `Tag 5 ASSET_MODE_PRIVATE` instructions sharing a single `poolId`, zero `setupAtas`, zero `preInstructions`, at most `2` outputs per instruction when `length > 1`, and zero intra-instruction or intra-batch duplicate nullifiers (`400 DUPLICATE_NULLIFIER`).
8. **Strict `setupAtas` ceiling & scope:** At most `5` entries; forbidden on `Tag 5 PRIVATE`, `Tag 5 unwrapWsol`, and batches; each entry MUST be an active `Tag 6` vault/escrow ATA (escrow ATAs disallowed on native-SOL legs `nativeSolIn` / `nativeSolOut`, while `vault_auth` WSOL ATAs remain permitted; including up to `2` writable intermediate-hop `escrow` ATAs committed in `router_accounts` for multi-hop routes such as `USDC -> WSOL -> JLP`), an allowlisted `feeOwner` / relayer fee ATA, or a `Tag 5` SPL/Token-2022 withdraw recipient ATA. Creating `withdraw_recipient` ATAs unconditionally requires verified self-pay coverage (`402 FEE_REQUIRED`), and creating `intermediate_escrow` or `relayer_fee` ATAs requires verified self-pay or `feeExempt` status (`402 FEE_REQUIRED`).
9. **Discriminator-locked `preInstructions`:** At most `2` entries, permitted ONLY before `Tag 6`, default allowlist empty (`ALLOWED_PRE_IX_RULES_JSON="[]"`), enforcing `{ programId, discriminatorPrefixHex, maxDataLen }`, zero signers, and forbidding all hot fee payers, `feeOwner`, their ATAs, Audren PDAs, `rootsPda`, and `ELGAMAL_REGISTRY_PROGRAM_ID`.
10. **Confidential-transfer / ElGamal block & Target allowlist:** Unconditionally reject `ELGAMAL_REGISTRY_PROGRAM_ID` (`regVYJW7tcT8zipN5YiBvHsvR5jXW1uLFxaHSbugABg`) as `Tag 6` target, `router_accounts`, `trailingHookAccounts`, or `preInstruction`, as well as `PROGRAM_ID`, `SystemProgram`, `Tokenkeg`, `Token-2022`, and `AssociatedTokenProgram` as `Tag 6` targets; forbid Audren custody/PDAs/fee payers/`feeOwner`/ATAs inside `router_accounts` and fee payers/`feeOwner`/ATAs inside `trailingHookAccounts`; enforce optional `ALLOWED_TARGET_PROGRAMS` allowlist; clamp priority fee to `<= 5,000` lamports for untrusted CPI targets (routers outside `AUDITED_SWAP_ROUTER_PROGRAMS`, Token-2022 `TransferHook`, or non-allowlisted Token-2022 legs/`setupAtas`), recent-revert IPs, or concurrent self-pay activity.
11. **Calibrated tight CU clamping:** Clamp `computeUnitLimit` strictly per op (`280k` single private, `instructions.length * 280k` on `2..=4`-ix batches, `210k` full exit, `300k` withdraw, `450k` Token-2022/hook, `1,400,000` max on `Tag 6` with `+15k/+15k/+25k` floors for `nativeSolIn`/`nativeSolOut`/`refundLeftover`) plus exact bump-aware `OpenPage` and `setupAtas` allowances, capped overall at `1,400,000` CU, protecting `GlobalRootHistory`'s per-account CU ceiling.
12. **Canonical page verification & split exact/proactive `OpenPage`:** Reject unopened page PDAs that do not match `(poolId, outLaneId, nextLeaf, nfCount)` or premature rollover flags with `400 INVALID_PAGE_PDA`. Acquire mandatory `open_page_locks` (`60 s` TTL, renewed pre-broadcast) on exact rollover lanes; drop optional `>= 90%` proactive pages if busy, skewed, or deficit `> 0`.
13. **Slot-pinned simulation, `setupAtas` & `OpenPage` deficit convergence:** Pin `preCtx.slot === sim.slot` across a 5-pass sequential convergence loop (fail-closed `503 SLOT_SKEW`), stripping any `setupAtas` proven initialized and tightening exact `OpenPage` `max_payer_deficit` to simulated deficit before final sign.
14. **Mint safety, output-mint micro-subsidy parity & Token-2022 fee haircuts:** Only allowlisted mints passing `parseMintSafetyInfo` (rejecting untrusted `FreezeAuthority`, `Pausable`, `DefaultAccountState=Frozen`, `NonTransferable`, `PermanentDelegate`, `TransferHook`, `ScaledUiAmount`, `InterestBearingConfig` TLV 10, mutable `TransferFeeConfig`, or `> 500 bps`) earn self-pay credit. On zero-fee, non-`zeroOutput` `Tag 6 ExecViaEscrow` (where the on-chain program forbids setting `EXEC_FLAG_FEE_ON_OUTPUT` when `relayer_fee == 0`), if `mintIn` is not an accepted fee mint but `mintOut` is, evaluate pricing against `mintOut` using `max(simulatedVaultOutDelta, minAmountOut)` so hybrid `ALLOW_MICRO_SUBSIDY` matches `GET /v1/fee-quote?mint=<mintOut>&feeOnOutput=true` while rejecting whale zero-fee swaps (`402 FEE_REQUIRED`). Apply `2x` hop haircut on shielded `cm2` transfer fee notes and `1x` liquidation haircut on public withdraw and `ExecViaEscrow` post-sim ATA deltas.
15. **Per-tx outflow ceiling, revert-burn circuit breaker & anti-oracle privacy:** Enforce `MAX_TX_OUTFLOW_LAMPORTS = 50_000_000n` (`300_000_000n` strictly for self-pay exact `OpenPage` rollover), global revert-burn circuit breaker (`429 REVERT_BURN_CIRCUIT_BREAKER`) & per-IP revert-burn limits (`429 RATE_LIMITED`), zero IP-nullifier SQLite linkage, and opaque `403 POLICY_DENIED` normalization on `onBeforeBroadcast`.

---

## 4. Signed Screening Snapshot Format (`audren-gateway-screen-v1`)

Operators opting into address screening verify Ed25519-signed snapshots with canonical UTF-8 domain prefix `"audren-gateway-screen-v1\n"` followed by compact JSON with alphabetically sorted top-level keys (`addresses`, `schema`, `sources`, `updatedAt`, `verifiedAt`, `version`):

```json
{
  "schema": "audren-gateway-screen-v1",
  "version": 1,
  "updatedAt": 1764000000,
  "verifiedAt": 1764000005,
  "sources": ["ofac-sdn"],
  "addresses": ["...sorted unique canonical 32-byte Base58 Solana pubkeys..."],
  "signatureHex": "<128-char hex Ed25519 signature>"
}
```

When `SCREENING_ENABLED="true"`, Gateways MUST fail closed (`503 SCREENING_UNAVAILABLE`) on public-boundary transactions (`Tag 5` public withdrawals, `Tag 6 ExecViaEscrow`, and `TransferHook` CPIs) if the snapshot is unreachable, exceeds `4 MiB`, invalid, signature-corrupted, future-dated (`verifiedAt > nowSec + 300`), or older than `SCREENING_MAX_AGE_SEC` (purely shielded `Tag 5` private transfers carry zero public counterparty addresses to screen). Official publisher (`@audren-xyz/gateway-screening-publisher`) fetches `https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML` (primary) with automatic fallback to `https://www.treasury.gov/ofac/downloads/sdn.xml`.

---

## 5. Implementing in Rust, Go, Node.js, or Bun

Cloudflare Workers (`cloudflare/`) is the zero-ops reference implementation, not a platform requirement:

- **Rust:** Import `audren-core` (wire layouts, PDAs, `CU_LIMIT_*`, error codes) and `audren-client` (`FullViewingKey`, `try_decrypt_and_verify_memo_entry`, `plan_auto_open_pages`) directly from `audren-xyz/audren`. Back `RelayGuard` with Redis Lua atomic scripts or PostgreSQL enforcing the same 8 tables (keeping `inflight_nullifiers` and `open_page_locks` free of `ip_hash`) and RAM-only UTC-day IP salt.
- **Node.js / Bun:** Import `@audren-xyz/sdk` directly and run the exact same firewall, pricing, and hook pipeline over Fastify, Hono, or `Bun.serve`, backed by Redis/PostgreSQL.
- **Go:** Verify wire and PDA derivation against `audren-xyz/audren/spec/test-vectors.json` and `spec/openapi.yaml`, implement the 3 required endpoints + 15 invariants, and run `npx @audren-xyz/gateway-conformance` until 24/24 pass.

---

## 6. Canonical Error Codes

| HTTP | Code | Meaning |
| :-: | :--- | :--- |
| 400 | `INVALID_REQUEST` | Malformed JSON or missing required fields |
| 400 | `CLUSTER_MISMATCH` | Requested `cluster` (`?cluster=` on `/v1/info` or `/v1/fee-quote`, or `body.cluster` on `/v1/relay/submit`) does not match Gateway's `CLUSTER` |
| 400 | `FIREWALL_REJECTED` | Core 15-invariant firewall rejected instruction or accounts |
| 400 | `DUPLICATE_NULLIFIER` | Intra-instruction (`nf0 === nf1`) or intra-batch duplicate nullifier PDA |
| 400 | `INVALID_PAGE_PDA` | Spoofed or premature rollover page PDA |
| 400 | `AMOUNT_TOO_SMALL` | Fee exceeds `maxFeeBps` or amount |
| 400 | `COST_CEILING_EXCEEDED` | Simulated SOL outflow exceeds hard per-tx safety cap |
| 400 | `TX_TOO_LARGE` | Compiled Solana Transaction v1 exceeds `4,096 B` or `64` accounts |
| 401 | `AUTH_REQUIRED` | Missing/invalid API key or JWT (`WWW-Authenticate` header set) |
| 402 | `FEE_REQUIRED` | Self-pay fee required (in `onchain`/`hybrid`, or for `withdraw_recipient` `setupAtas` in any mode, or `intermediate_escrow`/`relayer_fee` `setupAtas` when not self-paying or `feeExempt`) |
| 402 | `INSUFFICIENT_FEE` | Attached fee below required floor (submit-time 10% jitter tolerance softens `costMultiplierBps` only, floored at `1.00x` break-even) |
| 402 | `PAYMENT_REQUIRED` | Custom hook (e.g. x402) requires payment proof |
| 403 | `GEO_BLOCKED` | Client country/state/Tor exit blocked by `geo.ts` |
| 403 | `HOLDINGS_PROOF_REQUIRED` | Mode 3 holdings gate requires `X-Audren-Holdings-Proof` header (`X-Audren-Holdings-Challenge` returned) |
| 403 | `INVALID_HOLDINGS_PROOF` | Mode 3 holdings proof failed format, challenge window, expiry, pairing, root, or unspentness check (`X-Audren-Holdings-Challenge` returned) |
| 403 | `POLICY_DENIED` | Opaque denial from `onBeforeBroadcast` (zero oracle details) |
| 404 | `NOT_FOUND` | Unknown route or disabled admin endpoint |
| 409 | `NULLIFIER_IN_FLIGHT` | Concurrent duplicate submission of active nullifier (`Retry-After`) |
| 410 | `ENDPOINT_RETIRED` | Optional transition response for legacy `/v1/swap/*`, `/v1/aggregators`, `/v1/checkpoint` |
| 413 | `PAYLOAD_TOO_LARGE` | Request body exceeded `32,768 B` |
| 422 | `SIMULATION_FAILED` | Pre-flight RPC simulation failed (zero payer SOL outflow) |
| 422 | `TRANSACTION_REVERTED` | Broadcast tx reverted on-chain (includes `signature`) |
| 429 | `RATE_LIMITED` | Per-IP / per-caller / sponsor / burst rate limit exceeded |
| 429 | `REVERT_BURN_CIRCUIT_BREAKER` | Global daily on-chain revert-burn safety ceiling reached |
| 500 | `INTERNAL_ERROR` | Unexpected internal gateway error |
| 503 | `LANE_ROLLOVER_BUSY` | Concurrent `OpenPage` rollover in progress on lane (dynamic `Retry-After` `1..15`s) |
| 503 | `RPC_UNAVAILABLE` | Upstream Solana RPC transport or timeout failure |
| 503 | `SLOT_SKEW` | Pre-simulation account state slot did not match simulation slot |
| 503 | `SCREENING_UNAVAILABLE` | Screening enabled but signed snapshot missing, stale, or invalid |
| 503 | `PRICE_FEED_UNAVAILABLE` | Non-WSOL self-pay fee cannot be priced without a live price feed or sufficient static floor |
| 503 | `HOLDINGS_VERIFICATION_UNAVAILABLE` | Mode 3 holdings gate unable to verify `GlobalRootHistory` / `NullifierPDA` state against Solana RPC |
| 503 | `POLICY_ERROR` | Fail-closed policy hook or invalid configuration error |
| 503 | `LOW_BALANCE` | `RPC_URL`/`SEND_RPC_URL` or `RELAYER_SECRETS_JSON` unconfigured, or selected hot fee payer below `LOW_BALANCE_LAMPORTS` (`0.02 SOL`) |
