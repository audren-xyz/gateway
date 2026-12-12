# Audren Gateway v1 Specification (`audren-gateway/v1`)

**Status:** Normative (`v2.0.0`) · **Target Protocol:** Audren `v2.0.0` (`PROTOCOL_VERSION = 2`) · **License:** Apache-2.0

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

---

## 1. Purpose, Optionality & Wire Framing

On Solana, every transaction requires a fee payer (`accounts[0]`) to pay the base transaction fee, priority fee, and any account rent. When a user submits an Audren shielded spend (`Tag 0x14 Transact`) or shielded DeFi CPI (`Tag 0x15 ExecViaEscrow`), paying those fees from their own main public wallet links that wallet to the transaction on-chain — even though the BLS12-381 Groth16 proof conceals the spent note, stealth recipient, asset, encrypted memo (`payment_id`), and amount on private `Tag 0x14` transfers, and conceals the funding note link and shielded change on `Tag 0x15 ExecViaEscrow` (where the external router program, route accounts, input/output mints, and routed amounts are public by design).

An **Audren Gateway** acts strictly as that optional third-party fee payer and sole on-chain transaction signer (`accounts[0]`). No user wallet signature is needed on-chain because spending authority is proven inside the BLS12-381 Groth16 proof (`192 B`).

**Gateways are 100% optional.** Because Audren `v2.0.0` updates `GlobalRootHistory` (`AUDQRT01`) inline on every note-appending write (zero root-checkpoint cranks) and lets any caller prepend idempotent `Tag 0x11 OpenPage` instructions directly across all 6 page kinds (`Bundle`, `Sibling`, `Subroot`, `Memo`, `Kem`, `Nullifier`), users always have three permissionless submission modes:

1. **Mode A (Direct Self-Pay):** User signs and pays Solana transaction fees, priority fees, and rent directly from their connected public wallet using Solana Transaction v1 (`0x81`, `<= 4,096 B`, zero ALTs).
2. **Mode B (One-Time Burner Wallet):** User funds a fresh disposable wallet or `DefiSessionKeypair` via `Tag 0x14 WITHDRAW_FLAG_UNWRAP_WSOL` (or an external SOL source; note the initial funding withdrawal itself requires a funded payer such as a one-time Direct Self-Pay or Gateway), then signs and pays all subsequent Solana fees and rent directly via RPC with zero gateway involvement.
3. **Mode C (Any Audren Gateway):** User selects any operator's Gateway (hosted reference, RPC provider, wallet, institution, or self-hosted) implementing this specification.

### 1.1 Outbound Solana Transaction v1 (`0x81`) Contract

Mode C Gateways accept unsigned JSON Audren instruction payloads (`Tag 0x14` single or `1..=2` private merge batch, or `Tag 0x15` + optional `setupAtas`/`preInstructions`) and compile, sign as sole signer (`accounts[0]`), simulate, and broadcast **Solana Transaction v1 (`0x81`)** transactions exclusively:

- Hard wire ceiling: **`<= 4,096 B`**, **`<= 64` unique static accounts**, **`1..=64` instructions**, **zero Address Lookup Tables (ALTs)**, and **zero `ComputeBudgetInstruction`s**.
- Compute budget parameters (`priorityFeeLamports` `u64` bits `0..=1` = mask `0x03`, `computeUnitLimit` `u32` bit `2` = mask `0x04`, optional `loadedAccountsDataSizeLimit` `u32` bit `3` = mask `0x08`, optional `heapSize` `u32` bit `4` = mask `0x10`) are encoded inline in the Transaction v1 `TransactionConfig` header.

### 1.2 Cryptographic Privacy & Encrypted-Memo Blindness Boundary

- **Encrypted `106 B` SoA note memos (`14 B` `payment_id`) & `1,120 B` X-Wing KEM capsules:** Every shielded note output carries a `106 B` memo entry (`34 B` header/AAD = `2 B` `view_tag` + `32 B` `kem_id` or `epk`; `72 B` payload = RFC 8439 ChaCha20-Poly1305 AEAD ciphertext over `56 B` plaintext `version[1] (=2) || amount[8] || mint[32] || payment_id[14] || reserved[1] (=0)` + `16 B` Poly1305 tag, or `72 B` XOR-masked `AUDQDYN1`/`AUDQRFD1` dynamic output/refund memo). Third-party recipient memos derive keys via **X-Wing** (`ML-KEM-768 + X25519` hybrid PQ KEM, `1,120 B` capsule written to `KemEnvelopePage`, `AUDQKM01`, `9` capsules/page), supporting 1-capsule or 2-capsule private transfers (`kem_mask`, e.g., recipient + shielded `cm2` gateway fee) and 1-capsule `ExecViaEscrow` (`EXEC_FLAG_OUT_KEM_CAPSULE`) inside a single Transaction v1. Static self-owned deposits and change use post-quantum symmetric `nk`-keyed ChaCha20-Poly1305 AEAD (`0 B` KEM overhead). Dynamic memos (`AUDQDYN1`/`AUDQRFD1`) derive their `72 B` XOR keystream mask from `nk` for self-owned outputs/refunds or from X-Wing for third-party dynamic outputs. Gateways are cryptographically blind to static `cm0`/`cm1` memos addressed to third parties — including recipient stealth addresses, private transfer/change amounts, `14 B` `payment_id` references, and asset mints (except the shared asset mint on self-paying `cm2` transfers, which matches the decrypted `cm2` fee note's mint per circuit uniform-asset conservation, and on public withdrawals with shielded change — whether sponsored or self-paying — where the public withdrawal mint account binds every active static output's asset ID per `program/src/lib.rs:1791` and `crates/audren-circuits/src/joinsplit.rs:641,877`, while the memo itself remains encrypted); an operator's own viewing key could of course decrypt any static memo addressed to that operator's key, while the reference fee verifier specifically inspects only `cm2`.
- **Read-only `RELAYER_FVK_JSON` (`cm2` fee verification):** Operators accepting private-transfer self-pay fees may configure a read-only Audren `FullViewingKey` (`{ spendPkHex, nkHex, xwingSeedHex }`; zero spend authority); the Gateway exposes its zero-RPC `audpq1...` full PQ address as `relayerShieldedAddress` and its fee verifier decapsulates only the `1,120 B` X-Wing capsule on `cm2` (never accepting `nk`/self-memo decryption and rejecting dynamic `AUDQDYN1`/`AUDQRFD1` memos) and verifies `computeNoteCommitment(stealthOwner, deriveAssetId(mint), amount, computeTransactEffBlinding(nf0, 2, blinding)) == cm2`.
- **Observable metadata:** Gateways observe client IP / TLS timing (rate-limit buckets and short-lived pending reservations store IP hashes keyed by a daily CSPRNG salt held strictly in RAM plus authenticated caller IDs when caller quotas apply, never raw IPs, while `inflight_nullifiers`, `open_page_locks`, and `pending_broadcasts` never store IP or reservation columns on disk), the public fee mint (when self-paying), public-boundary counterparties and dynamic `Tag 0x15` output legs on `Tag 0x14` public withdrawals and `Tag 0x15 ExecViaEscrow` (screened if enabled), and backing note nullifier(s) submitted in optional Mode 3 `X-Audren-Holdings-Proof` headers (Section 4).

Any HTTP service (Cloudflare Workers, Rust, Go, Node.js, Bun) that implements this specification and passes `@audren-xyz/gateway-conformance` interoperates seamlessly with `@audren-xyz/sdk` (`AudrenGatewayClient`) and the Audren Web Vault — and accepts wire-compatible `Tag 0x14`/`Tag 0x15` payloads produced by the Rust, Swift, and Kotlin Audren SDKs over any HTTP client.

---

## 2. HTTP Surface (3 Required Endpoints + 2 Optional Extensions + 2 Operator-Private Endpoints)

Every Gateway instance MUST bind to a **single Solana cluster** (`"mainnet"` or `"devnet"`). Gateways ship **zero** DEX swap proxy endpoints (`/v1/swap/*`, `/v1/aggregators`) and **zero** root-checkpoint crank endpoints (`/v1/checkpoint`).

| Endpoint | Requirement | Auth | Purpose |
| :--- | :---: | :--- | :--- |
| `GET /` | **Optional** | None | Human/browser-friendly root discovery returning `ok`, `spec`, `cluster`, `configured`, `programId`, `rootsPda`, `endpoints`, `docs` (and `relayerPubkey` only when `configured: true`, `!REQUIRE_AUTH_ON_INFO`, and `!GEO_BLOCK_INFO`). |
| `GET /health` | **Required** | None | Liveness probe returning `spec: "audren-gateway/v1"`, `cluster`, `programId`, `rootsPda`, `configured`, and `ok: true` (`200`) or `ok: false` (`503`) if operator config validation failed. |
| `GET /v1/info` | **Required** | Optional (`REQUIRE_AUTH_ON_INFO`) | Advertises `spec`, `configured`, `protocolVersion`, `cluster`, `programId`, `allowedPoolIds`, `rootsPda`, `rootHistory` (`{ poolId, pda, rootsPda, vkId }`), `relayerPubkey`, `relayerPubkeys`, `feeOwner`, `relayerShieldedAddress`, `escrowShards`, `feeModel`, `acceptedFeeMints`, `lowBalance`, `auth`, `limits`, `policy` (including optional `policy.holdingsGate`), `capabilities`, `rentSchedule`, `termsUrl`, `policyUrl`, and `balanceSol: null` (never exposing exact hot-wallet SOL balance publicly). |
| `POST /v1/relay/submit` | **Required** | Per operator (`AUTH_REQUIRED`) | Validates Audren `Tag 0x14` (single or `1..=2` private merge batch) or `Tag 0x15` instructions through the 15-invariant Core Firewall, runs operator hooks, auto-prepends idempotent `Tag 0x11 OpenPage` instructions, simulates slot-pinned, and broadcasts Solana Transaction v1 (`0x81`). |
| `GET /v1/fee-quote` | **Optional** | Per operator (`AUTH_REQUIRED`) | Prices fees for `op` (`transfer`, `withdraw`, `exec_escrow`; default `transfer`), optional `cluster`, `poolId` (allowlisted pool, defaults to first configured pool), `targetProgramId`, `mint`, `amount` (MUST be ignored/omitted for `transfer`), `unwrapWsol`, `feeOnOutput`, `outputCount` (`0..=3`, or `0..=4` for `exec_escrow`), `kemCount` (`0..=min(2, outputCount)` for `transfer`/`withdraw`, `0..=1` for `exec_escrow`), `omitNf1`, `missingAtaCount`, `extraAtaMints` (comma-separated, `<= 5`), `relayerPubkey`. In `hybrid` mode, when read-only `checkSponsorEligibility` reports exhausted sponsored quota, falls back automatically from `billingMode: "sponsored"` to `billingMode: "self_paying"` at the flat cost floor (`relayerFee = minFlatFeeUnits`, `feeBps: 0`, `maxFeeBps: null`). Advertised via `capabilities: ["fee-quote", ...]`; returns `404` when not supported. |
| `GET /v1/stats` | **Operator Private** | `STATS_TOKEN` or `ADMIN_TOKEN` Bearer | Returns `404` when both `STATS_TOKEN` and `ADMIN_TOKEN` are unset; returns `401` (`WWW-Authenticate`) if Bearer token is missing/invalid; returns daily spend (`sponsoredLamports`, `exemptLamports`), revert burns, in-flight nullifiers, and pending broadcasts. |
| `POST /v1/admin/refill` | **Operator Private** | `ADMIN_TOKEN` Bearer | Returns `404` when `ADMIN_TOKEN` is unset; returns `401` (`WWW-Authenticate`) if Bearer token is missing/invalid (`STATS_TOKEN` is rejected); manually triggers WSOL-to-SOL unwrap refill. |

### 2.1 Canonical `capabilities` Tokens (`/v1/info`)

| Token | Requirement | Meaning |
| :--- | :---: | :--- |
| `"auto-open-page"` | **Required** | Gateway verifies and auto-prepends idempotent `Tag 0x11 OpenPage` instructions across all 6 page kinds at rollover and exact on-chain lookahead thresholds (`286/318` bundle & subroot, `47/53` sibling, `72/80` memo, `540/600` nullifier, `6/9` KEM). |
| `"v1-tx"` | **Required** | Gateway compiles and broadcasts Solana Transaction v1 (`0x81`, `<= 4,096 B`, `<= 64` accounts). |
| `"idempotent-retry"` | Recommended | Gateway supports deterministic payload-matched post-broadcast idempotent retries (`idempotentReplay: true`, Section 6.1). |
| `"deadline-block-height"` | Recommended | Gateway enforces optional caller `maxValidBlockHeight` deadlines (`408 DEADLINE_EXCEEDED`, Section 6.1). |
| `"fee-quote"` | Conditional | Advertised if and only if `GET /v1/fee-quote` is enabled. |
| `"batch-private"` | Conditional | Advertised when `POST /v1/relay/submit` accepts `1..=2` batched `Tag 0x14 ASSET_MODE_PRIVATE` instructions via `body.instructions`. |
| `"shielded-cm2-fee"` | Conditional | Advertised when `RELAYER_FVK_JSON` is configured (`relayerShieldedAddress` non-null) to verify private-transfer `cm2` fee notes. |
| `"holdings-gate"` | Conditional | Advertised when an active Mode 3 holdings-gate hook exposes `policy.holdingsGate` (Section 4). |
| `"checkpoint"` | **Forbidden** | Root updates are inline with zero external cranks; MUST NOT appear in `capabilities`. |

### 2.2 CORS & Security Headers

- `OPTIONS` preflight MUST return `204` with `access-control-allow-methods: GET, POST, OPTIONS`, `access-control-allow-headers` containing at minimum `content-type`, `authorization`, and `x-api-key` (plus any RFC 7230-validated headers auto-registered by active hooks via `corsAllowHeaders` — such as `x-audren-holdings-proof` for Mode 3 holdings-gate hooks and `payment-signature` for x402 hooks — and any operator-configured `CORS_EXTRA_ALLOW_HEADERS`), and `access-control-expose-headers` containing `retry-after, www-authenticate, payment-required, payment-response, x-audren-holdings-challenge`.
- `POST /v1/relay/submit` enforces a streaming body cap of **`32,768 B` (`32 KiB`)**, rejecting larger payloads with `413 PAYLOAD_TOO_LARGE` before JSON parsing.
- All responses MUST include `x-content-type-options: nosniff`, `cache-control: no-store`, and `referrer-policy: no-referrer`.

### 2.3 Fee Models, Auth Modes, `innocenceProof` & Hook Pipeline

- **4 Commercial Fee Models (`FEE_MODEL`):**
  - `free` — Sponsors Solana transaction fees, priority fees, and rent under per-IP and daily SOL budgets (`feeMode: "sponsored"`).
  - `offchain` — Requires API key or JWT (`AUTH_REQUIRED` forced `true`) and bills off-chain (`feeMode: "exempt"`, bounded by `MAX_DAILY_EXEMPT_SOL`).
  - `onchain` — Collects self-paying flat tolls, percentage bps (including `EXEC_FLAG_FEE_ON_OUTPUT`), and dynamic `costMultiplierBps` floors on-chain (`feeMode: "self_paying"`, `feeSide: "in" | "out" | "shielded_cm2"`).
  - `hybrid` — Self-paying on-chain fees with optional bounded onboarding (`ALLOW_PUBLIC_ONBOARDING_SUBSIDY`) and micro-transaction (`ALLOW_MICRO_SUBSIDY`) sponsorship (`billingMode: "self_paying" | "sponsored"`). When read-only `checkSponsorEligibility` reports exhausted per-IP/daily sponsored quota, `/v1/fee-quote` falls back to `billingMode: "self_paying"` at the flat cost floor (`relayerFee = minFlatFeeUnits`, `feeBps: 0`, `maxFeeBps: null`) whenever the operation has a payable self-pay fallback (eligible safe fee mint, configured `RELAYER_FVK_JSON` for private transfers, and coverable basis amount for public exits/swaps), and submit-time pricing accepts any transaction whose `verifiedNetFeeUnits >= minFlatFeeUnits`. When no self-paying fallback is configured or coverable for that operation (for example, a private transfer without `RELAYER_FVK_JSON` or under withdrawal-only pricing), `/v1/fee-quote` returns `429 RATE_LIMITED` with `Retry-After`.
- **4 Auth Modes (`AUTH_MODE`):** `none`, `apikey` (`x-api-key` constant-time SHA-256 against `API_KEYS_JSON`), `jwt` (`Authorization: Bearer` verified via WebCrypto JWKS with `JWT_ALLOWED_ALGS`, rejecting `none`/`HS*` and requiring non-empty `sub` claim), or `either`. All `401 AUTH_REQUIRED` responses MUST include `WWW-Authenticate`.
- **Optional Layer 2 `innocenceProof`:** `POST /v1/relay/submit` accepts an optional forward-compatible `innocenceProof: { aspId, aspRootHex (64 hex), proofB64 }` object, normalizes it into a fresh object (trimmed `aspId` and `proofB64`, lowercased 64-hex `aspRootHex`), and passes that normalized object to `onBeforeBroadcast` hooks (such as Privacy Pools Proof-of-Innocence verifiers).
- **8-Stage Hook Lifecycle:**
  1. `onRequest(ctx)` — Runs on `info` (when enabled), `fee-quote`, and `submit` for GeoIP, Auth, Mode 3 holdings-gate, or x402 payment verification.
  2. `onQuoteFee(ctx, draft)` — Adjusts commercial fee drafts on `/v1/fee-quote` and submit-time pricing (preserving `minFlatFeeUnits` / `flatTollUnits` / `requiredNetUnits` consistency).
  3. `onSettleBeforeResponse(ctx, response)` — Runs strictly on non-submit GET routes (`/v1/info`, `/v1/fee-quote`) **after** the `200 OK` response is built and immediately before returning it to the caller, so payment rails (such as x402) settle only on successful responses and never charge callers for `4xx`/`5xx` errors (at most one irreversible settlement hook is permitted per GET route).
  4. `onAfterResponse(ctx, status)` — Cleanup callback invoked on every GET route exit (including earlier-hook cleanup on later `onRequest` denials and error responses) with the accumulated hook context and exact HTTP status, releasing per-request locks such as x402 in-flight payment signatures immediately.
  5. `onBeforeBroadcast(ctx, tx)` — Runs on `POST /v1/relay/submit` **after** firewall validation, slot-pinned simulation, budget authorization (`authorizeSpend`), rollover lock renewal (`renewOpenPageLock`), and prepared WAL persistence, and **before** payment settlement or broadcast. Core force-normalizes any non-503 denial into opaque `403 POLICY_DENIED` (zero oracle leakage) — except explicit `402 PAYMENT_REQUIRED` payment-rail denials (such as the shipped `x402` recipe) — and fails closed `503 SCREENING_UNAVAILABLE` / `503 POLICY_ERROR` on errors.
  6. `onSettleBeforeBroadcast(ctx, tx)` — Runs strictly **after** every veto-capable `onBeforeBroadcast` hook allowed the submission and the durable WAL entry is prepared (`status = 'prepared'`), immediately before WAL promotion (`'broadcast'`) and `sendTransaction`, preventing a payer from being charged when a later policy hook vetoes submission. May attach settlement response headers such as `PAYMENT-RESPONSE`.
  7. `onBroadcastAborted(ctx, tx)` — Compensation callback invoked for already-settled hooks whenever a later `onSettleBeforeBroadcast` hook fails, WAL promotion fails before broadcast, or `sendTransaction` returns a definite preflight rejection (`422`), enabling payment rails such as x402 to issue a one-shot retry credit or facilitator refund.
  8. `onAfterSubmit(ctx, outcome)` — Serializes the no-raw-IP audit/metering record and dispatches R2/webhook I/O asynchronously inside `ctx.waitUntil()` (never logging client IP, IP hash, or nullifiers; emitting explicit `callerId: null` and `country: null` on anonymous requests while recording them on authenticated requests; optional `onIdempotentReplay(ctx)` cleans up per-request hook state on cached idempotent replays).

### 2.4 Submit Outcomes (`200` / `202` / `408` / `422` / `502`)

- **`200 OK` (`status: "confirmed"`):** Transaction confirmed on Solana within `CONFIRM_TIMEOUT_MS` (`25,000 ms`, polled every `500 ms` with `{ searchTransactionHistory: true }`). Fresh confirmations include `signature`, `cluster`, `relayerPubkey`, `slot`, `openedPagesCount`, `feeMode`; deterministic payload-matched retries within the 60s post-confirmation grace window return `idempotentReplay: true` with `openedPagesCount: 0` and omit `slot` (Section 6.1).
- **`202 Accepted` (`status: "sent_unconfirmed"`):** Transaction broadcast succeeded with confirmation timeout or failed ambiguously over RPC transport, returning deterministic `signature` (plus `idempotentReplay: true` on a payload-matched retry). Gateway persists a durable non-PII pre-broadcast WAL `pending_broadcasts` entry BEFORE dispatching `sendTransaction` for asynchronous reconciliation (settling `failed` ONLY on confirmed/finalized errors and `expired` ONLY when status is `null` past `lastValidBlockHeight + 8`, or after the `600,000 ms` `PENDING_MAX_AGE_MS` age fallback ONLY when a valid block-height bound is unavailable), retains block-height-driven in-flight nullifier locks, and transitions held `open_page_locks` to a `12,000 ms` grace TTL so clients do not re-prove and double-submit.
- **`408 Request Timeout` (`DEADLINE_EXCEEDED`):** Fresh blockhash `lastValidBlockHeight` exceeded the caller's optional `maxValidBlockHeight`; Gateway aborts before broadcast and releases locks with zero abuse strike (Section 6.1).
- **`422 Unprocessable Entity`:**
  - `SIMULATION_FAILED` — Pre-flight simulation rejected with zero payer SOL outflow.
  - `TRANSACTION_REVERTED` — Transaction reached `confirmed` or `finalized` status on-chain with a runtime error; includes `signature` and debits the revert-burn circuit breaker.
- **`502 Bad Gateway` (`SIMULATION_INCOMPLETE`):** Simulation RPC omitted fee payer or watched fee-recipient post-simulation account state; Gateway fails closed without signing or broadcasting.

---

## 3. Fifteen Non-Overridable Core Firewall Invariants

Every conforming Gateway MUST enforce these 15 invariants before signing any transaction. Custom operator hooks MUST NOT bypass or weaken any of them:

1. **Cluster lock & body cap:** Reject mismatched `cluster` (`?cluster=` on `/v1/info` or `/v1/fee-quote`, or `body.cluster` on `/v1/relay/submit`) with `400 CLUSTER_MISMATCH`; reject `POST /v1/relay/submit` bodies `> 32,768 B` with `413 PAYLOAD_TOO_LARGE`.
2. **Tag restriction:** Permit ONLY `Tag 0x14` (`Transact`) and `Tag 0x15` (`ExecViaEscrow`) targeting configured `PROGRAM_ID` and `ALLOWED_POOL_IDS`. Reject any other tag (including `0x10..=0x13`, `0x16..=0x19` `SetPaused`/`UpdatePool`/`TripSoundnessCanary`/`ArchiveRoot`, and unrecognized tags) with `400 FIREWALL_REJECTED`.
3. **Single-signer isolation:** `accounts[0]` MUST equal an active configured hot fee-payer pubkey (`isSigner: true, isWritable: true`). Every other account across all Audren instructions and `preInstructions` MUST have `isSigner: false`.
4. **Canonical Pool, `GlobalRootHistory` & active `vk_id` binding:** `accounts[1]` MUST equal `derivePoolPda(poolId, PROGRAM_ID)`; `accounts[2]` MUST equal `deriveRootsPda(poolId, PROGRAM_ID)`; `vk_id` MUST match the active on-chain `PoolState.vk_id` (default `0`, supporting seamless in-place `RotateVk`); `root_ring_kind` MUST be `0` (`< 104`) or `1` (`< 44`).
5. **`GlobalRootHistory` writability & non-duplication:** On `Tag 0x14` full exits (`output_mask === 0`) AND on `Tag 0x15` zero-output actions that emit no notes (`EXEC_FLAG_ZERO_OUTPUT && change_mask === 0 && !EXEC_FLAG_REFUND_LEFTOVER`), `accounts[2]` MUST be `isWritable: false`; on all note-appending writes (`Tag 0x14 output_mask !== 0` and all other `Tag 0x15`), `accounts[2]` MUST be `isWritable: true`. `rootsPda` MUST NEVER appear anywhere outside `accounts[2]` (including `router_accounts`, `preInstructions`, or `setupAtas`).
6. **Nullifier, `TreeState`, `RentVault`, `VaultGuard`, Unwrap & Flag Binding:** `accounts[3]` (`nf0_pda`), `accounts[4]` (`nf1_pda` or `SystemProgram` when `nf1 == 0`), `accounts[5]` (`TreeState`, `AUDQTR01`), `accounts[6]` (`RentVault`, `AUDQRV01`), `accounts[7..=11]` (`BundlePage`, `SiblingPage`, `SubrootPage`, `MemoPage`, `NullifierPage`), `accounts[12]` (`SystemProgram` on `Transact`, `Escrow` `shard_id < 16` on `ExecViaEscrow` also checked against optional `ALLOWED_ESCROW_SHARDS`), `accounts[14]` (`SystemProgram` on `ExecViaEscrow`), `vault_auth`, canonical vault/escrow ATAs, mandatory writable `VaultGuard` PDA (`accounts[19]` on `Tag 0x14 ASSET_MODE_PUBLIC` and `accounts[20]` on `Tag 0x15 ExecViaEscrow` for `mint_in`), `audren_pq1_unwrap` PDA (`WITHDRAW_FLAG_UNWRAP_WSOL = 0x08` at `accounts[20]` or `EXEC_FLAG_NATIVE_SOL_IN = 0x40`), and optional `KemEnvelopePage` + rollover pages (`nextBundle`, `nextSibling`, `nextMemo`, `nextKem`, `nextNf`) MUST match exact wire-derived PDAs. `PoolGuardian` and `VaultGuard` PDAs MUST NEVER appear in `router_accounts`, `trailingHookAccounts`, `preInstructions`, or `setupAtas`. On `Tag 0x14 unwrapWsol`, `recipientAccount` MUST NOT equal the fee payer. On `Tag 0x15`, all mode flags MUST be parsed and enforced verbatim: `EXEC_FLAG_OUT_KEM_CAPSULE (0x02)`, `EXEC_FLAG_FEE_ON_OUTPUT (0x08)`, `EXEC_FLAG_REFUND_LEFTOVER (0x10`, lossless `AUDQRFD1` refund note, up to `4` outputs), `EXEC_FLAG_ZERO_OUTPUT (0x20`, requires `min_amount_out == 0`, `!fee_on_output`, `!native_sol_out`, `!has_out_kem`), `EXEC_FLAG_NATIVE_SOL_IN (0x40)`, `EXEC_FLAG_EXTENDED (0x80)` enabling `ext_flags` (`EXEC_EXT_FLAG_NATIVE_SOL_OUT = 0x01`, `EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS = 0x02`, `EXEC_EXT_FLAG_NEXT_BUNDLE = 0x04`, `EXEC_EXT_FLAG_NEXT_SIBLING = 0x08`, `EXEC_EXT_FLAG_NEXT_KEM = 0x10`).
7. **Batch constraints:** Multi-instruction `body.instructions` is mutually exclusive with top-level `instructionDataB64`/`accounts`, permits `1..=2` `Tag 0x14 ASSET_MODE_PRIVATE` instructions sharing a single `poolId` (fitting cleanly inside Solana's `1.4M` CU ceiling at `680k` CU each, and within the `4,096 B` Transaction v1 wire limit when 0-KEM / free / sponsored; paid 2-instruction batches carrying a `1,120 B` X-Wing `cm2` fee capsule per instruction exceed `4,096 B` and execute as single-instruction transactions), zero `setupAtas`, zero `preInstructions`, at most `2` outputs per instruction when `length > 1`, and zero intra-instruction (`nf0 === nf1`) or intra-batch duplicate nullifiers (`400 DUPLICATE_NULLIFIER`).
8. **Strict `setupAtas` ceiling & scope:** At most `5` entries; forbidden on `Tag 0x14 PRIVATE`, `Tag 0x14 unwrapWsol`, and batches; each entry MUST be an active `Tag 0x15` vault/escrow ATA (escrow ATAs disallowed on native-SOL legs `nativeSolIn` / `nativeSolOut`, while `vault_auth` WSOL ATAs remain permitted; including up to `2` writable intermediate-hop `escrow` ATAs committed in `router_accounts` for multi-hop routes such as `USDC -> WSOL -> JLP`), an allowlisted `feeOwner` / relayer fee ATA, or a `Tag 0x14` SPL/Token-2022 withdraw recipient ATA. Creating `withdraw_recipient` ATAs unconditionally requires verified self-pay coverage (`402 FEE_REQUIRED`), creating `intermediate_escrow` or `relayer_fee` ATAs requires verified self-pay or authenticated non-anonymous `feeExempt` status (`402 FEE_REQUIRED`), and the deterministic cost floor treats `existingLamports = 0` for **all** uninitialized `setupAtas` (blocking dust-prefunded ATA rent-siphons across both withdraw recipient and escrow ATAs).
9. **Discriminator-locked `preInstructions`:** At most `2` entries, permitted ONLY before `Tag 0x15`, default allowlist empty (`ALLOWED_PRE_IX_RULES_JSON="[]"`), enforcing `{ programId, discriminatorPrefixHex, maxDataLen }`, zero signers, and forbidding all hot fee payers, `feeOwner`, their ATAs, Audren PDAs, `rootsPda`, and `ELGAMAL_REGISTRY_PROGRAM_ID`. Active rules are advertised in `GET /v1/info` under `policy.allowedPreIxRules` so clients can preflight compatibility before proving.
10. **Confidential-transfer / ElGamal block & Target allowlist:** Unconditionally reject `ELGAMAL_REGISTRY_PROGRAM_ID` (`regVYJW7tcT8zipN5YiBvHsvR5jXW1uLFxaHSbugABg`) as `Tag 0x15` target, `router_accounts`, `trailingHookAccounts`, or `preInstruction`, as well as `PROGRAM_ID`, `SystemProgram`, `Tokenkeg`, `Token-2022`, and `AssociatedTokenProgram` as `Tag 0x15` targets; forbid Audren custody/PDAs/fee payers/`feeOwner`/ATAs inside both `router_accounts` and `trailingHookAccounts`; enforce optional `ALLOWED_TARGET_PROGRAMS` allowlist; clamp priority fee to `<= 5,000` lamports for untrusted CPI targets (programs outside `TRUSTED_TARGET_PROGRAMS` / backward-compatible alias `AUDITED_SWAP_ROUTER_PROGRAMS` — defaulting to `AUDREN_AUDITED_SWAP_ROUTERS`: Jupiter, DFlow, OKX v1/v2, Titan, Bedrock, bloXroute — Token-2022 `TransferHook`, or non-allowlisted Token-2022 legs/`setupAtas`), recent-revert IPs, or concurrent self-pay activity.
11. **Calibrated tight CU clamping, `priorityFeeLamports` & optional `heapSize`:** Enforce canonical `audren-core` CU floors (`680k` private, `200k` full exit, `720k` withdraw, `800k` withdraw hook, `720k` exec base + `+15k` `nativeSolIn` + `+15k` `nativeSolOut` + `+25k` `refundLeftover` + `+25k` Token-2022; default `+200k` router CPI headroom when `computeUnitLimit` is omitted on `Tag 0x15`) and upper caps (`850k` single private, `1,400,000` on 2-ix batches, `280k` full exit, `900k` withdraw, `1,000,000` Token-2022/hook, `1,400,000` max on `Tag 0x15`) plus exact bump-aware `OpenPage` (`35k + 1,500 * max(0, 240 - bump)`), `setupAtas` (`30k` Classic SPL / `45k` Token-2022), and `preInstructions` (`40k` each), capped overall at `1,400,000` CU — keeping scheduler reservation pressure lean on Pool #0's shared `TreeState` / `RentVault` writable locks (complementing Agave `v4.5` dynamic CU reconciliation). Validate optional `body.priorityFeeLamports` before acquiring any guard lock as a non-negative `u64` integer or unsigned decimal string (`400 INVALID_REQUEST` otherwise; defaults to `1000` and clamped to gateway cap). Validate optional `body.heapSize` strictly as an integer multiple of `1,024` in `32,768..=262,144` (`400 INVALID_REQUEST` otherwise) and encode it into Transaction v1 `TransactionConfig` when `> 32,768` (e.g., `262,144` for bloXroute split routes).
12. **Canonical page verification & split exact/proactive `OpenPage`:** Reject unopened page PDAs that do not match `(poolId, TreeState counters)` or premature rollover flags with `400 INVALID_PAGE_PDA`. Acquire mandatory `open_page_locks` (`60 s` TTL, renewed strictly pre-broadcast) on exact rollovers; drop optional proactive lookahead pages (`286/318` bundle, `47/53` sibling, `286/318` subroot, `72/80` memo, `6/9` KEM, `540/600` nullifier) if busy, skewed, or deficit `> 0`.
13. **Slot-pinned simulation, deterministic cost floor, `setupAtas` & `OpenPage` deficit convergence:** Pin `preCtx.slot === sim.slot` across a 5-pass convergence loop (fail-closed `503 SLOT_SKEW`), stripping only `setupAtas` proven initialized under their exact SPL/Token-2022 owner, failing closed `502 SIMULATION_INCOMPLETE` if payer or watched fee accounts are omitted, capping simulated fee credit strictly at parsed protocol `relayerFee`, taking `max(measuredOutflow, deterministicMinExpectedCostLamports)` (with `existingLamports = 0` for **all** uninitialized `setupAtas`), and tightening exact `OpenPage` `max_payer_deficit` to simulated deficit before final sign.
14. **Mint safety, output-mint micro-subsidy parity & Token-2022 fee haircuts:** Only allowlisted mints passing `parseMintSafetyInfo` (rejecting untrusted `FreezeAuthority`, `Pausable`, `DefaultAccountState=Frozen`, `NonTransferable`, `PermanentDelegate`, `TransferHook`, `ScaledUiAmount`, `InterestBearingConfig` TLV 10, mutable `TransferFeeConfig`, or `> 500 bps`) earn self-pay credit. On zero-fee, non-`zeroOutput` `Tag 0x15 ExecViaEscrow` (where the on-chain program forbids setting `EXEC_FLAG_FEE_ON_OUTPUT` when `relayer_fee == 0`), if `mintIn` is not an accepted fee mint but `mintOut` is, evaluate pricing against `mintOut` using `max(simulatedVaultOutDelta, minAmountOut)` so hybrid `ALLOW_MICRO_SUBSIDY` matches `GET /v1/fee-quote?mint=<mintOut>&feeOnOutput=true` while rejecting whale zero-fee swaps (`402 FEE_REQUIRED`). Apply worst-case (`max(active, newer)`) `2x` hop haircut on shielded `cm2` transfer fee notes and `1x` liquidation haircut on public withdraw and `ExecViaEscrow` post-sim ATA deltas.
15. **Per-tx outflow ceiling, revert-burn circuit breaker & anti-oracle privacy:** Enforce `MAX_TX_OUTFLOW_LAMPORTS = 50_000_000n` (`300_000_000n` strictly for self-pay exact `OpenPage` rollover), global revert-burn circuit breaker (`429 REVERT_BURN_CIRCUIT_BREAKER`) & per-IP revert-burn limits (`429 RATE_LIMITED`), zero IP-nullifier SQLite linkage, and opaque `403 POLICY_DENIED` normalization on `onBeforeBroadcast`.

---

## 4. Mode 3 Live ZK Holdings Gate (`policy.holdingsGate`)

Gateways may optionally gate access or grant VIP fee sponsorship to holders of a disclosed shielded token (`minThreshold = 1`, exact balance hidden) or balance threshold (`>= X` base units, e.g., `>= 20 SOL` or `>= 300 USDC`) using Audren Mode 3 **`audren-balance-proof/v2`** proofs (`1..=8` BLS12-381 Groth16 sub-proofs reusing frozen `vk_id = 0` off-chain, verified in pure JS via `@noble/curves/bls12-381` with zero WASM and zero proving key).

### 4.1 Discovery Schema (`/v1/info`)

When enabled, Gateways MUST include `"holdings-gate"` in `capabilities`, automatically allow `"x-audren-holdings-proof"` in CORS `access-control-allow-headers`, and expose `policy.holdingsGate`:

```json
{
  "mode": "sponsor_if_proven",
  "mint": "So11111111111111111111111111111111111111112",
  "minThreshold": "20000000000",
  "verifierDomain": "gateway.myapp.com",
  "poolId": 0,
  "requireExpiry": true,
  "challengeBucketSec": 3600,
  "grantFeeExempt": true,
  "tierLabel": "vip_sol",
  "maxSubProofs": 4,
  "maxProofAgeSec": null,
  "maxRootAgeSlots": null,
  "commitment": "finalized"
}
```

- `mode`: `"sponsor_if_proven"` (header optional; missing header falls through to standard fee pricing) or `"require_proof"` (missing header on `/v1/relay/submit` returns `403 HOLDINGS_PROOF_REQUIRED` + `X-Audren-Holdings-Challenge`; `/v1/fee-quote` stays discoverable unless explicitly gated).
- `challengeBucketSec`: rolling integer bucket window (`>= 60`, default `3600`), or `null` when the Gateway uses a custom non-bucketed challenge.
- **Scope:** `policy.holdingsGate` and `X-Audren-Holdings-Proof` carry a **single-asset** `audren-balance-proof/v2` proof (compact base64url JSON `<= 16,384 B`). Multi-asset portfolio proofs (`verifyPortfolioHoldingsEndToEnd`) are out-of-band / application-level and not advertised by `policy.holdingsGate` v1.

### 4.2 Stateless Challenge, Verification, Anti-DoS & Cross-Domain Defense

- **Deterministic rolling challenge:** `bucketIndex = floor(nowUnixSec / challengeBucketSec)`, `challenge = SHA-256("audren/pq1/gateway_holdings_challenge" || 0x00 || verifierDomain || 0x00 || base58(mint) || u64_le(bucketIndex))`. Gateways MUST accept **both `currentBucket` and `currentBucket - 1`** (when `bucket > 0`) to prevent clock-boundary races while returning `currentBucket` as a 64-hex string in `X-Audren-Holdings-Challenge` on `403 HOLDINGS_PROOF_REQUIRED` or `403 INVALID_HOLDINGS_PROOF`.
- **Verification order (fail-fast):** (1) decode compact base64url (`<= 16,384 B`), (2) O(1) challenge match, (3) sub-proof cap (`1..=maxSubProofs`, default `4`) & optional `maxProofAgeSec` check, (4) pre-pairing IP DoS throttle (`429 RATE_LIMITED`), (5) pure-JS `@noble/curves/bls12-381` Groth16 pairing verification (`vk_id = 0`, expiry check, sum `>= minThreshold`, distinct non-zero nullifiers), (6) single batched `getMultipleAccounts` RPC check verifying `GlobalRootHistory` (or optional `RootCheckpoint` `AUDQCP01` from `Tag 0x19 ArchiveRoot`) membership (optional `maxRootAgeSlots`) and 0-byte `PROGRAM_ID`-owned `NullifierPDA` non-existence (strictly filtering by `owner === PROGRAM_ID` to resist 1-lamport `SystemProgram` dust griefing).
- **Origin-bound `verifierDomain` (anti-harvesting):** `verifierDomain` MUST be a bare lowercase DNS hostname (`1..=128` ASCII, no protocol/path) matching the Gateway URL's exact hostname or a non-shared parent domain (rejecting multi-tenant public suffixes such as `workers.dev`, `pages.dev`, `vercel.app`, `github.io`). Wallet clients (`proveHoldingsForGateway`) MUST refuse auto-proving when `isGatewayVerifierDomainAllowed(gatewayUrl, verifierDomain)` returns `false`.
- **Rate-limit & anonymous audit isolation:** Gateways bind anonymous Mode 3 rate limiting deterministically to the proof's sorted non-zero nullifier set (`holdings:<tier>:<sha256_24hex>`) — zero IP PII, stable across isolates/PoPs, and preventing multi-IP quota multiplication from a single shared proof — while setting `anonymousIdentity: true` so `onAfterSubmit` audit records emit `callerId: null` and `country: null`. Anonymous holdings-exempt callers MUST NOT sponsor `withdraw_recipient`, `intermediate_escrow`, or `relayer_fee` `setupAtas`.
- **Privacy boundary:** Gateways never learn exact balances, `aud1...` addresses, deposit history, or other assets, but DO learn the backing note nullifier(s) required for live on-chain `NullifierPDA` unspentness verification (and can observe when that specific note is later spent). Users wishing to isolate future spends can rotate the note via a private `Transact` self-transfer.

---

## 5. Signed Screening Snapshot Format (`audren-gateway-screen-v1`)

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

When `SCREENING_ENABLED="true"`, Gateways MUST fail closed (`503 SCREENING_UNAVAILABLE`) on public-boundary transactions (`Tag 0x14` public withdrawals, `Tag 0x15 ExecViaEscrow`, and `TransferHook` CPIs) if the snapshot is unreachable, exceeds `4 MiB`, invalid, signature-corrupted, future-dated (`verifiedAt > nowSec + 300`), or older than `SCREENING_MAX_AGE_SEC` (purely shielded `Tag 0x14` private transfers carry zero public counterparty addresses to screen). Official publisher (`@audren-xyz/gateway-screening-publisher`) fetches `https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML` (primary) with automatic fallback to `https://www.treasury.gov/ofac/downloads/sdn.xml` and enforces the exact same `4 MiB` ceiling and strict untrimmed Base58 validation during post-sign self-verification.

---

## 6. Implementing in Rust, Go, Node.js, or Bun

Cloudflare Workers (`cloudflare/`) is the zero-ops reference implementation, not a platform requirement:

- **Node.js / Bun / Deno / Fastify / Hono / Express:** Install **`@audren-xyz/gateway-core`** from npm (`packages/gateway-core/`; zero `cloudflare:workers` dependencies) with `createNodeSqliteRelayGuard` or `createRelayGuardRpc` to run the exact reference 15-invariant firewall, pricing engine, pre-broadcast WAL, deterministic idempotent retries, `maxValidBlockHeight` deadline guard, and hook pipeline natively.
- **Rust:** Import `audren-core` (wire layouts, `audren_pq1_*` PDA seed prefixes, `CU_LIMIT_*`, error codes) and `audren-client` (PDA derivation, v2 `FullViewingKey`, `plan_auto_open_pages`) directly from `audren-xyz/audren`. For private-transfer `cm2` fee verification, decapsulate only the `1,120 B` X-Wing capsule on `cm2` using `fvk.xwing_seed` without touching `fvk.nk` self-memo decryption, reject dynamic (`AUDQDYN1`/`AUDQRFD1`) memos, verify decrypted `plain[0] == MEMO_VERSION_V2`, and verify `compute_note_commitment(..., compute_transact_eff_blinding(nf0, 2, blinding)) == cm2`. Back `RelayGuard` with Redis Lua atomic scripts or PostgreSQL enforcing the same 10 unjoined tables (keeping `inflight_nullifiers`, `open_page_locks`, `pending_broadcasts`, and `reconcile_state` free of `ip_hash` / `reservation_id` on disk, plus `settled_signatures` for atomic WAL-vs-inline settlement idempotency) and RAM-only UTC-day IP salt.
- **Go:** Verify wire and PDA derivation against `audren-xyz/audren/spec/test-vectors.json` and `spec/openapi.yaml`, implement the 3 required endpoints + 15 invariants, and run `npx @audren-xyz/gateway-conformance` (passing `--api-key`, `--bearer`, and/or `--holdings-proof` as required by your policy).

### 6.1 Operational Hardening & Idempotency

- **Pre-broadcast durable WAL (`pending_broadcasts`) & atomic settlement idempotency:** Gateways MUST write a durable non-PII WAL record (`signature`, `payer_pubkey`, `op_kind`, economic counters, `last_valid_block_height`, `created_at_ms` — ZERO `ip_hash` or `reservation_id` on disk) BEFORE dispatching `sendTransaction`. Rollback of a prepared WAL entry is permitted ONLY prior to `sendTransaction` network dispatch (e.g., an `onBeforeBroadcast` policy veto, `onSettleBeforeBroadcast` settlement failure, or pre-dispatch WAL promotion failure) OR after a definite `sendTransaction` preflight rejection (including `-32002 BlockhashNotFound`); once `sendTransaction` has been dispatched with an uncertain, timeout, or ambiguous transport outcome, the WAL entry MUST NOT be rolled back. Settlement (`commit` / `settlePendingBroadcast`) MUST be atomically idempotent per `signature` (e.g., via `settled_signatures` inside a single SQLite transaction) and background reconciliation MUST skip rows younger than `30 s` and run `pruneExpiredNullifiers` strictly after status settlement (never pruning nullifiers whose `tx_signature` is still unsettled in `pending_broadcasts`) so inline confirmation and cron reconciliation can never double-charge budgets.
- **Deterministic payload-matched idempotent retry (`idempotentReplay: true`):** Gateways compute `payloadHash = SHA-256("audren-gateway/v1/submit-idem" || canonical_client_inputs)` strictly over validated client-supplied inputs (excluding the server-selected `accounts[0]` fee payer key so retries across multi-payer pools match deterministically). Retrying an identical payload after broadcast (`202`) or within the 60s post-confirmation grace window (`200`) returns the exact original `{ signature, relayerPubkey, idempotentReplay: true }` without re-broadcasting, suppresses duplicate `onAfterSubmit` audit/webhook emissions, and applies a lightweight per-IP `replay_1m` throttle (`429 RATE_LIMITED`); any payload mismatch or pre-broadcast race MUST fail closed with `409 NULLIFIER_IN_FLIGHT` without revealing any signature.
- **Block-height-driven nullifier eviction & `maxValidBlockHeight` deadline:** Pre-broadcast locks expire via the `90 s` wall-clock TTL once cleared from `pending_broadcasts`, while unresolved broadcast journal rows with a valid positive `lastValidBlockHeight` remain protected in `pending_broadcasts` (exempt from wall-clock pruning) until settled on-chain or block-height expired during scheduled cron reconciliation once `currentBlockHeight > lastValidBlockHeight + 8`. Callers MAY pass optional positive integer `maxValidBlockHeight` (note that Solana `getLatestBlockhash` returns `lastValidBlockHeight ≈ currentBlockHeight + 150`, so callers should set `maxValidBlockHeight >= currentBlockHeight + 150 + slack`); if the fresh blockhash `lastValidBlockHeight > maxValidBlockHeight`, the Gateway MUST abort before broadcast and return **`408 DEADLINE_EXCEEDED`** (releasing locks without an abuse strike).
- **Operational isolation env vars:** `SEND_RPC_HEADERS_JSON` requires an explicit `SEND_RPC_URL` (failing closed otherwise) and forwards custom headers strictly to `SEND_RPC_URL` (`sendTransaction` and send-host `getGenesisHash`, never leaked to general read `RPC_URL`); `STATS_TOKEN` authorizes read-only `GET /v1/stats` without granting `POST /v1/admin/refill` (which strictly requires `ADMIN_TOKEN`); `ALLOWED_ESCROW_SHARDS` restricts `ExecViaEscrow` shard IDs (`0..=15`) and advertises `escrowShards` on `GET /v1/info`.

---

## 7. Canonical Error Codes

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
| 402 | `FEE_REQUIRED` | Self-pay fee required (in `onchain`/`hybrid`, or for `withdraw_recipient` `setupAtas` in any mode, or `intermediate_escrow`/`relayer_fee` `setupAtas` when not self-paying or authenticated non-anonymous `feeExempt`) |
| 402 | `INSUFFICIENT_FEE` | Attached fee below required floor (submit-time 10% jitter tolerance softens `costMultiplierBps` only, floored at `1.00x` break-even and deterministic cost floor) |
| 402 | `PAYMENT_REQUIRED` | Custom hook (e.g. x402) requires payment proof (`Payment-Required` header set) |
| 403 | `GEO_BLOCKED` | Client country/state/Tor exit blocked by `geo.ts` |
| 403 | `HOLDINGS_PROOF_REQUIRED` | Mode 3 holdings gate requires `X-Audren-Holdings-Proof` header (`X-Audren-Holdings-Challenge` returned) |
| 403 | `INVALID_HOLDINGS_PROOF` | Mode 3 holdings proof failed format, challenge window, sub-proof cap, expiry, pairing, root, or unspentness check (`X-Audren-Holdings-Challenge` returned) |
| 403 | `POLICY_DENIED` | Opaque denial from `onBeforeBroadcast` (zero oracle details) |
| 404 | `NOT_FOUND` | Unknown route, disabled optional `/v1/fee-quote`, or disabled admin endpoint |
| 408 | `DEADLINE_EXCEEDED` | Fresh blockhash `lastValidBlockHeight` exceeded caller `maxValidBlockHeight`; aborted before broadcast (zero abuse strike) |
| 409 | `NULLIFIER_IN_FLIGHT` | Concurrent duplicate submission of active nullifier (`Retry-After` header set; payload-matched post-broadcast retries return `200`/`202` with `idempotentReplay: true`) |
| 413 | `PAYLOAD_TOO_LARGE` | Request body exceeded `32,768 B` |
| 422 | `SIMULATION_FAILED` | Pre-flight RPC simulation failed (zero payer SOL outflow) |
| 422 | `TRANSACTION_REVERTED` | Broadcast tx reverted on-chain at confirmed/finalized status (includes `signature`) |
| 429 | `RATE_LIMITED` | Per-IP / per-caller / per-proof / sponsor / burst / `policy_throttle_1m` (repeated paused or outflow-cap denials) rate limit exceeded (`Retry-After` header set) |
| 429 | `OUTFLOW_CAP_EXCEEDED` | On-chain per-mint `VaultGuard` cap (`AudrenError::OutflowCapExceeded = 6033`) exceeded (`Retry-After` header set for temporary rolling-window exhaustion, omitted for static `maxSingleTx`/`maxOutflow` violations; zero `fail_1h` strike, bounded by `policy_throttle_1m`) |
| 429 | `REVERT_BURN_CIRCUIT_BREAKER` | Global daily on-chain revert-burn safety ceiling reached (`Retry-After` header set) |
| 500 | `INTERNAL_ERROR` | Unexpected internal gateway error |
| 500 | `FEE_OVERFLOW` | Calculated self-pay fee or flat toll exceeds protocol `u64::MAX` (`18,446,744,073,709,551,615` base units) |
| 502 | `SIMULATION_INCOMPLETE` | Pre-flight simulation RPC omitted payer or watched fee-recipient account state (fail-closed) |
| 503 | `POOL_PAUSED` | Pool is soft-paused (`PAUSE_SOFT = 1`); only whole-note full exits (`output_mask == 0`) remain enabled (zero abuse strike) |
| 503 | `POOL_HARD_FROZEN` | Pool is cryptographically hard-frozen (`PAUSE_HARD_FREEZE = 2`); all spends and withdrawals are halted (zero abuse strike) |
| 503 | `GUARD_UNAVAILABLE` | Sponsorship eligibility Durable Object / SQLite guard is temporarily unavailable and no self-pay fallback applies |
| 503 | `LANE_ROLLOVER_BUSY` | Concurrent `OpenPage` rollover in progress on the unified pool (dynamic `Retry-After` `1..15`s) |
| 503 | `RPC_UNAVAILABLE` | Upstream Solana RPC transport or timeout failure |
| 503 | `RPC_CLUSTER_MISMATCH` | Upstream Solana RPC genesis hash does not match the Gateway's configured `CLUSTER` (fail-closed safety guard) |
| 503 | `SLOT_SKEW` | Pre-simulation account state slot did not match simulation slot |
| 503 | `SCREENING_UNAVAILABLE` | Screening enabled but signed snapshot missing, stale, or invalid |
| 503 | `PRICE_FEED_UNAVAILABLE` | Non-WSOL self-pay fee cannot be priced without a live price feed or sufficient static floor |
| 503 | `HOLDINGS_VERIFICATION_UNAVAILABLE` | Mode 3 holdings gate unable to verify `GlobalRootHistory` / `NullifierPDA` state against Solana RPC |
| 503 | `POLICY_ERROR` | Fail-closed policy hook or invalid configuration error |
| 503 | `LOW_BALANCE` | `RPC_URL`/`SEND_RPC_URL` or `RELAYER_SECRETS_JSON` unconfigured, or selected hot fee payer below `LOW_BALANCE_LAMPORTS` (`0.02 SOL`) |

---

## 8. Post-Quantum Transport & Cryptographic Hardening Recommendations

- **Edge TLS:** Production deployments SHOULD enforce **Minimum TLS Version `1.3`** (disabling TLS 1.2 `kRSA`) with hybrid post-quantum **`X25519MLKEM768`** (RFC 10024) key exchange preferred for supporting clients (classical `X25519` TLS 1.3 fallback permitted for TLS 1.3 clients without PQ support).
- **Inbound Auth Policy (`T1` vs. `T3`):** Operators mitigating RSA-2048 (`T1`) SHOULD set `JWT_ALLOWED_ALGS="EdDSA,ES256"`. Operators responding to a 256-bit ECC / CNSA 2.0 advisory (`T3`) SHOULD use **`AUTH_MODE="apikey"`** (constant-time SHA-256, zero ECC) or RSA-3072+ `RS256` rather than pinning `EdDSA`/`ES256`.
- **Emergency Protocol States & Key Hygiene:** Gateways MUST distinguish `503 POOL_PAUSED` (`PAUSE_SOFT = 1`, keeping full exits open) from `503 POOL_HARD_FROZEN` (`PAUSE_HARD_FREEZE = 2`, halting all spends) and `429 OUTFLOW_CAP_EXCEEDED` (`VaultGuard`), keep long-term revenue off hot Worker signers via `FEE_OWNER_PUBKEY`, and follow zero-downtime dual-key `RELAYER_SECRETS_JSON` rotation and the `T1`–`T5` incident response playbooks in [`audren-xyz/audren/docs/CRYPTOGRAPHIC_RESPONSE.md`](https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md).
