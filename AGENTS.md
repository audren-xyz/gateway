# Audren Gateway — Agent & Operator Handbook

Standalone open-source reference implementation of **`audren-gateway/v1`** (`v1.0.0`) for **Audren** (`PROTOCOL_VERSION = 1`).

## Core Invariants

1. **Zero Database / Zero Indexer:** `GmaSyncEngine` delegates directly to `@audren-xyz/sdk` (`AudrenLedgerState.fromGmaVerified`) to reconstruct BOTH the `O(1)` Redundant 4-ary `16×16` Commitment Forest (`AUDRMSP1` + `AUDRLFP1`) AND all 256 Depth-30 SHA-256 `ImtShard` trees (`AUDRNFP1` + `AUDRIM30`) plus `CheckpointRing` (`AUDRCKP1`), `CompactMemoPage` (`AUDRMEM1`) & `CiphertextPage` (`AUDRCTP1`) purely via standard Solana `getMultipleAccounts`.
2. **Zero Capital Lockup:** `ProofBufSlotAllocator` hands out fresh transient `u64` nonces for `0x09 WriteProofChunk` PDAs that auto-close inside `0x04`/`0x05`/`0x0D`/`0x14` (with `0x15 CloseProofState` + `0x0A CloseProofBuf` on error) with 100% rent refund.
3. **Non-Custodial & Asset-Agnostic:** Never store or request user spending keys, viewing keys, or note plaintexts; accept any compatible Classic SPL or Token-2022 mint across both Vault and Spending Card flows.
4. **Nothing Is Paid For Before It Is Checked:** No request reaches an RPC call, a derivation, the proof verifier or the operator key before its inputs are bounded (`bounds.ts`), and no proof chunk is broadcast before the settlement's accounts (`settlement-accounts.ts`), fee, proof, deadline, transaction size and budget reservation have all passed; a spend shape the gateway cannot settle is refused when it is quoted. Token accounts are created only inside the settlement transaction and only when the router priced them; the executor looks nothing up and adds nothing. Every upstream call goes through `bounded-fetch.ts`; error text from an upstream never reaches a client.
5. **Open-Source Hygiene:** Never commit `wrangler.prod.jsonc`, `.dev.vars`, Cloudflare `account_id`s, operator keypairs, or private RPC endpoints.

## Verification Commands

```bash
CI=1 npx --yes pnpm@10 -r build
CI=1 npx --yes pnpm@10 -r typecheck
CI=1 npx --yes pnpm@10 -r test
CI=1 npx --yes pnpm@10 --dir cloudflare deploy:dry-run
```
