# Security Policy

## Reporting a Vulnerability

Please report security issues privately to **security@audren.xyz**. Do not open public GitHub issues for unpatched security vulnerabilities.

Include:
- Affected component (`spec/`, `cloudflare/`, `tools/screening-publisher/`)
- Reproduction steps or proof-of-concept payload
- Impact assessment (e.g., fee-payer SOL drain, firewall bypass, TOCTOU race, anti-oracle leak, PII leakage)

## Security Architecture Boundary

An Audren Gateway is a **non-custodial, third-party Solana transaction fee payer (`accounts[0]`)**:

1. **Zero user custody:** Gateways never hold user spending keys, viewing keys, or pool vault custody.
2. **Non-overridable 15-invariant Core Firewall (`cloudflare/src/firewall.ts`):** Custom operator hooks (`onRequest`, `onQuoteFee`, `onBeforeBroadcast`, `onAfterSubmit`) cannot weaken or bypass wire validation, PDA binding, single-signer enforcement, calibrated Compute Unit caps, or slot-pinned simulation.
3. **Hot/cold separation:** Hot fee-payer keys (`RELAYER_SECRETS_JSON`) hold only the operational SOL float needed for Solana transaction fees, priority fees, and temporary account rent; operators can route fee income to a separate cold `FEE_OWNER_PUBKEY` and use a read-only `FullViewingKey` (`RELAYER_FVK_JSON`) with zero spend authority.
4. **Anti-oracle normalization:** Any denial returned by `onBeforeBroadcast` is normalized by core into an opaque `403 POLICY_DENIED` response without echoing blocked addresses, feed names, or rule metadata.
5. **Zero PII, encrypted-memo blindness & zero IP-nullifier linkage:** Gateways are cryptographically blind to `106 B` ChaCha20-Poly1305 note memos (including `14 B` `payment_id` invoice/payroll references) and to Mode 3 exact balances/addresses (learning only the backing note nullifier(s) required for live on-chain `NullifierPDA` unspentness checks; users can rotate notes via private self-transfer). `RelayGuard` hashes client IPs strictly in Durable Object RAM using a CSPRNG UTC-day salt (never persisted to SQLite), masks IPv6 to `/64`, never stores `ip_hash` on `inflight_nullifiers` or `open_page_locks` (storing daily-salted `ip_hash` on `pending_broadcasts` only temporarily until confirmation/reconciliation cleanup), and uses proof-bound nullifier hashing + `anonymousIdentity` redaction for anonymous Mode 3 requests so zero-PII audit logs emit `callerId: null` and `country: null`.
