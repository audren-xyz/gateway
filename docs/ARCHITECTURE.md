# Audren Gateway v1 — Architecture, Cryptographic Trust Boundary & Operator Guide

This document explains **why** Audren Gateway v1 (`audren-gateway/v1`) is designed the way it is, what a Gateway cryptographically can and cannot do, how on-chain contention and Agave `v4.5` Compute Unit reconciliation behave under load, and how to operate a Gateway for **any** custom Solana protocol (not just DEX swaps).

For the full on-chain contention matrix, Agave `v4.5.0` saturation measurements, rent economics, and post-quantum transition analysis, see [`audren-xyz/audren/docs/ENGINEERING_REVIEW.md`](https://github.com/audren-xyz/audren/blob/main/docs/ENGINEERING_REVIEW.md) and [`audren-xyz/audren/docs/CRYPTOGRAPHIC_RESPONSE.md`](https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md).

---

## 1. Request-to-Chain Lifecycle

```text
Client (Local BLS12-381 Groth16 Prover + X-Wing Memo Encryption)
   │  Computes ctx_hash committing to every economic & ExecViaEscrow CPI parameter
   │  (excluding accounts[0] fee payer, blockhash, priority fee, CU limit, OpenPage rollovers,
   │   and separate allowlisted preparatory instructions under ALLOWED_PRE_IX_RULES_JSON)
   ▼
POST /v1/relay/submit (<= 32,768 B streaming body cap)
   ├─ 1. Edge / Hook Pipeline: GeoIP -> Auth (API key / JWT / Mode 3 holdings proof) -> Rate Limits
   ├─ 2. 15-Invariant Core Firewall (non-overridable): wire decode, PDA/flag binding, CU clamp,
   │     ALLOWED_TARGET_PROGRAMS / TRUSTED_TARGET_PROGRAMS, ALLOWED_PRE_IX_RULES_JSON, setupAtas
   ├─ 3. Canonical Page Verification & Split OpenPage: exact rollover lock (open_page_locks 60s TTL)
   │     + best-effort proactive lookahead (dropped cleanly if busy or deficit > 0)
   ├─ 4. Slot-Pinned Simulation (<= 5 convergence passes, preCtx.slot === sim.slot):
   │     VaultGuard outflow check, PoolState pause/vk_id check, Token-2022 mint safety & fee haircuts,
   │     same-mint ExecViaEscrow settlement delta rebasing, deterministic cost floor, Layer-1 screening
   ├─ 5. Durable Pre-Broadcast WAL (`pending_broadcasts`, zero ip_hash/reservation_id on SQLite disk)
   ├─ 6. Sign Solana Transaction v1 (0x81, <= 4,096 B) with hot fee payer -> sendTransaction
   ├─ 7. Inline confirmSignature (200) OR ambiguous/slow transport (202 sent_unconfirmed)
   └─ 8. Cron `reconcile.ts` (>= 30s grace, atomic `settled_signatures` idempotency, block-height pruning)
```

---

## 2. Why Gateways Are Zero-Custody: The `ctx_hash` Proof Boundary

A Gateway is strictly a **stateless, replaceable transaction fee payer (`accounts[0]`)**. It cannot steal funds, alter recipients, redirect swap/DeFi outputs, inflate its own fee, or substitute a malicious CPI target because every user BLS12-381 Groth16 proof cryptographically binds `ctx_hash` (enforced on-chain in `program/src/lib.rs:1384-1396, 2238-2267`):

| Layer | Exact Fields | Can a Gateway Modify Without Invalidating the User's Groth16 Proof? |
|---|---|---|
| **Bound inside `ctx_hash` (immutable)** | `program_id`, `pool_id`, `vk_id`, `output_mask` / `change_mask`, `kem_mask`, `asset_mode`, `unwrap_wsol`, `recipient_key`, `relayer_fee_key`, `public_asset_id`, `public_amount_out`, `relayer_fee_amount`, `memos_bytes` (transitively binding 1,120 B `kem_ct` via `SHA-256`), and on `ExecViaEscrow (0x15)`: `escrow_shard`, `router_program`, `router_accounts` (tx-wide writability union), `router_ix_data`, `min_amount_out`, dynamic output parameters | **NO** — any single-bit tamper causes on-chain Groth16 verification to fail closed (`InvalidProof`). |
| **Intentionally unbound (mutable at submission)** | `payer` (`accounts[0]`), `recent_blockhash`, `priorityFeeLamports`, `computeUnitLimit`, `heapSize`, active/rollover page PDAs (`BundlePage`, `SiblingPage`, `SubrootPage`, `MemoPage`, `KemEnvelopePage`, `NullifierPage`), rollover flags (`NEXT_*`), and prepended idempotent `Tag 0x11 OpenPage` instructions | **YES — safely by design.** Allows multi-payer key rotation, priority fee adjustment, and **zero-reprove retries** after `KemPageFull (6037)` or `MemoPageFull (6018)` bursts. |

**Why a protocol-valid instruction can still be declined by a Gateway:** Every Gateway enforces operator policy (e.g., `ALLOWED_TARGET_PROGRAMS`, `ALLOWED_PRE_IX_RULES_JSON`, `FEE_MODEL`, `SCREENING_ENABLED`, `BLOCKED_COUNTRIES`, `holdingsGate`) on top of the 15-invariant Core Firewall. Clients should inspect `GET /v1/info` (including `policy.allowedTargetPrograms` and `policy.allowedPreIxRules`, via `@audren-xyz/sdk`'s `checkGatewayPreIxCompatibility`) **before** spending ~3.85 s proving in WASM, and can always fall back to another Gateway or Direct Self-Pay.

---

## 3. Contention, Agave `v4.5` CU Reconciliation & `open_page_locks`

Empirical benchmarks against frozen `v2.0.0` Mainnet ELF (`d16b022a...`) on local **Agave `v4.5.0-rc.1`** (`2026-12-10`, see `audren/docs/ENGINEERING_REVIEW.md` §§1–3) established four key operational truths:

1. **`TreeState` and `RentVault` are the universal writable locks (not just `GlobalRootHistory`):** Every `Deposit`, `Transact` (including Full Public Exits), and `ExecViaEscrow` write-locks `TreeState` and `RentVault`. Full Public Exits keep `GlobalRootHistory` read-only and consume only `~124k–147k CU`, while note-appending operations also write-lock `GlobalRootHistory` (`~372k–395k CU` steady-state 1-merge Private `Transact`; `~459k CU` steady-state `Deposit`).
2. **Horizontal Gateways scale availability, not parallel `TreeState` TPS:** Running 1, 4, 16, or 64 independent Gateways increases censorship resistance, geographic latency, and policy choice — it does **not** multiply single-pool on-chain throughput. 16 escrow shards (`0..=15`) isolate external DeFi CPI custody and reduce per-`(shard, mint)` `EscrowATA` collisions. Modeled Mainnet single-pool net capacity under 50% competing traffic is `~75–110 mixed TPS` (`~6.5M–9.5M` ops/day; `> 3.24 years` forest lifetime at `100k` ops/day).
3. **Agave `v4.5` dynamically reconciles CU reservations:** Local Agave `4.5.0-rc.1` packed `64/64` simultaneous Full Exits requesting `900k CU` each (`57.6M` requested CU — `144%` of the `40M` local writable-account limit!) into a **single slot** (`8.97M` consumed, `p95 = 189 ms`, `0` drops). Tight Gateway CU clamping (`firewall.ts:computeCalibratedAudrenCu`) remains important to bound pre-execution scheduler reservations and prevent priority-fee griefing, without starving slot packing.
4. **Why `open_page_locks` exists alongside permissionless `OpenPage`:** On-chain `Tag 0x11 OpenPage` is idempotent and rent-reimbursed from `RentVault`. Inside a single Gateway operator, `open_page_locks` (60 s TTL, renewed pre-broadcast) prevents two concurrent requests to the *same* Gateway from duplicating exact rollover rent-funding or colliding into `503 LANE_ROLLOVER_BUSY`. Across independent uncoordinated Gateways, `KemEnvelopePage` bursts (`9` capsules/page, `slot >= 6` lookahead) empirically settled `24/24` ops in local 16-gateway Agave runs (`9` `KemPageFull` retries, **zero client re-proves**).

---

## 4. Running a Gateway for Your Own Custom Solana Program

Audren Gateway v1 is **protocol-neutral**: it has no DEX quote endpoint and works with **any** compatible Solana program invoked via `ExecViaEscrow (0x15)` (custom AMMs, CLOBs, perp DEXs, lending markets, yield vaults, staking protocols, treasuries, or invoice contracts).

When deploying a dedicated Gateway for your own Solana program (`<YOUR_PROGRAM_ID>`), configure these four policy levers cleanly:

```jsonc
{
  "vars": {
    // 1. Restrict ExecViaEscrow targets to your program(s) (omit or "" to allow any non-denylisted program)
    "ALLOWED_TARGET_PROGRAMS": "<YOUR_PROGRAM_ID>",

    // 2. Mark your program(s) as trusted so callers get full priority-fee ceilings (50,000 lamports)
    //    and normal self-pay rate limits instead of untrusted-CPI 5,000-lamport clamping & sponsored IP cooldowns!
    //    (Note: setting TRUSTED_TARGET_PROGRAMS takes precedence and replaces both the default
    //    7 swap routers and any legacy AUDITED_SWAP_ROUTER_PROGRAMS variable; include every program
    //    you want trusted in the same CSV list. Legacy alias AUDITED_SWAP_ROUTER_PROGRAMS is used
    //    only when TRUSTED_TARGET_PROGRAMS is unset/empty.)
    "TRUSTED_TARGET_PROGRAMS": "<YOUR_PROGRAM_ID>",

    // 3. If your protocol needs zero-signer preparatory crank/oracle instructions before ExecViaEscrow
    //    (e.g., refreshReserve / refreshPrice), allowlist their exact 8-byte discriminator prefix & max length.
    //    These rules are advertised automatically on GET /v1/info (`policy.allowedPreIxRules`) so clients
    //    can preflight compatibility before proving.
    "ALLOWED_PRE_IX_RULES_JSON": "[{\"programId\":\"<YOUR_PROGRAM_ID>\",\"discriminatorPrefixHex\":\"<hex>\",\"maxDataLen\":64}]",

    // 4. Non-WSOL self-pay fee mints require TWO distinct settings:
    //    (a) Mint eligibility: list EVERY mint you want to accept in SELF_PAY_FEE_MINTS (or FEE_SCHEDULE_JSON).
    //        Setting PRICE_FEED_URL alone still defaults `acceptedFeeMints` to WSOL only, and setting
    //        SELF_PAY_FEE_MINTS="<USDC>" without WSOL replaces the WSOL fallback — include WSOL too if you
    //        want both WSOL and USDC accepted.
    //    (b) Price conversion: point PRICE_FEED_URL at a compatible HTTPS JSON feed (`GET <url>?ids=m1,m2`
    //        returning `{ [mint]: { usdPrice | price } }` or `{ data: ... }`) unless every non-WSOL mint has
    //        a positive static floor in FEE_SCHEDULE_JSON. Verify the final `acceptedFeeMints` list on GET /v1/info.
    "SELF_PAY_FEE_MINTS": "So11111111111111111111111111111111111111112,EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    "PRICE_FEED_URL": "https://prices.your-protocol.example.com/v1/price"
  }
}
```

---

## 5. Ambiguous Broadcasts (`202 sent_unconfirmed`) & Idempotent Recovery

When `sendTransaction` succeeds (or times out ambiguously after broadcast) without reaching `confirmed` within the inline confirmation window, the Gateway returns **`HTTP 202`** with `{ ok: true, status: "sent_unconfirmed", signature, relayerPubkey }` while retaining the non-PII WAL row in `pending_broadcasts`:

1. **Client recovery:** Poll Solana RPC `getSignatureStatuses([signature])` or retry the **exact identical** `POST /v1/relay/submit` payload. The Gateway hashes strictly client-supplied inputs (`payloadHash`, excluding the server-selected fee payer) and returns `{ signature, relayerPubkey, idempotentReplay: true }` without re-broadcasting.
2. **Background settlement:** `cron/reconcile.ts` checks `pending_broadcasts` rows older than `30 s`, settles confirmed/reverted outcomes atomically via `settled_signatures`, and prunes expired nullifier locks after `currentBlockHeight > lastValidBlockHeight + 8` (with a `10`-minute wall-clock fallback for any record without a positive `lastValidBlockHeight`).

---

## 6. Solana 2027 Post-Quantum Roadmap Touchpoints (`SIMD-0742` & `SIMD-0759`)

Audren's on-chain `v2.0.0` program relies on Solana's runtime `is_signer()` checks rather than hardcoding Ed25519 signature verification or transaction sizes. Current SDKs and Gateways submit Transaction v1 with Ed25519 signatures; both `SIMD-0742` and `SIMD-0759` remain proposals. Off-chain Gateway components have three clean, isolated upgrade touchpoints to track as Solana's 2027 SIMDs finalize:

- **`SIMD-0742` (`8,192 B` Tx v1, merged `2026-11-30`, Draft, activation unscheduled):** `cloudflare/src/solana/codec.ts` imports `SOLANA_TX_V1_MAX_SIZE` directly from `@audren-xyz/sdk` (single source of truth; currently `4_096 B` matching live Mainnet). When `SIMD-0742` activates, raising the SDK constant and `firewall.ts` payload byte ceiling enables 8 KB envelopes.
- **`SIMD-0759` (`Typed Transaction Signers`, open PR):** Proposes a v2 typed-signer envelope enabling `Ed25519` and `ML-DSA-44` initially (with `Falcon-512` / `SLH-DSA-128s` deferred to future proposals), with a separate unresolved Solana discussion on replacing 64-byte Ed25519 signature tx IDs with 32-byte message-hash tx IDs. Touchpoints to update together once finalized: `cloudflare/src/solana/codec.ts` (`RELAYER_SECRETS_JSON` signing & tx-ID derivation), `spec/openapi.yaml` (`signature` pattern), and `spec/conformance/src/cli.ts`.
- **Signed Screening Snapshots (`audren-gateway-screen-v1`):** Currently Ed25519-signed; `audren-gateway-screen-v2` will add dual Ed25519 + `ML-DSA-44` (`FIPS 204`) verification per [`CRYPTOGRAPHIC_RESPONSE.md`](https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md).
