# Audren Gateway — Agent & Operator Handbook

Standalone open-source reference implementation of **`audren-gateway/v1`** (`@audren-xyz/gateway-core@1.17.0`, `@audren-xyz/gateway-conformance@1.7.0`, `@audren-xyz/sdk@1.25.0`) for **Audren** (`v1.3.0`, `PROTOCOL_VERSION = 1`).

## Core Invariants

1. **No Database or Indexer to Run:** `GmaSyncEngine` reconstructs BOTH the `O(1)` Redundant 4-ary `16×16` Commitment Forest (`AUDRMSP1` + `AUDRLFP1`) AND all 256 Depth-30 SHA-256 `ImtShard` trees (`AUDRNFP1` + `AUDRIM30`) plus `CheckpointRing` (`AUDRCKP1`), `CompactMemoPage` (`AUDRMEM1`) & `CiphertextPage` (`AUDRCTP1`, authenticated against `PoolConfig` rolling SHA-256 history heads) purely via standard Solana `getMultipleAccounts` (with owner-verified incremental reads that hash only what the pool appended, and `snapshotId` / `409 SNAPSHOT_CHANGED` pagination consistency on `GET /v1/ledger/pages`). What the gateway itself has to remember (budgets, locks, quote use, failure waits, operation records) goes through `GatewayCounterStore` and `GatewayOperationStore`: the `GatewayState` Durable Object on Cloudflare, process memory on Node.
2. **Zero Capital Lockup:** `ProofBufSlotAllocator` hands out fresh transient `u64` nonces for `0x09 WriteProofChunk` PDAs that auto-close inside `0x04`/`0x05`/`0x0D`/`0x14` (with `0x15 CloseProofState` + `0x0A CloseProofBuf` on error) with 100% rent refund.
3. **Non-Custodial & Asset-Agnostic:** Never store or request user spending keys, viewing keys, or note plaintexts; accept any compatible Classic SPL or Token-2022 mint across both Vault and Spending Card flows.
4. **Nothing Is Paid For Before It Is Checked:** No request reaches an RPC call, a derivation, the proof verifier or the operator key before its inputs are bounded (`bounds.ts`), and no proof chunk is broadcast before the settlement's accounts (`settlement-accounts.ts`), fee, proof, deadline, transaction size and budget reservation have all passed; a spend shape the gateway cannot settle is refused when it is quoted. Token accounts are created only inside the settlement transaction and only when the router priced them; the executor looks nothing up and adds nothing. A Card's signature and a swap ticket's terms are checked (`instruction-auth.ts`) before the Card or ticket is locked or anything is counted against it, so a request nobody signed cannot hold up someone else's. Every upstream call goes through `bounded-fetch.ts`; error text from an upstream never reaches a client.
5. **Every Lamport Has a Budget:** Relays, ledger rent and free card taps each draw on their own part of the daily budget (`pool-and-policy.ts`). What something can cost is one `BudgetHold`, taken and settled in one `apply` of the state store (`hold`, `extendHold`, `settleHold`), so that no order of events, repeat or lost answer can change the count. Rent of a shared ledger account is counted once, as long as any relay still needs the account and for the rest of the day once one has opened it. A relay's operation record is what others settle it by when it is cut off, so it is written first: the hold and each ledger account before they are counted, a settlement before it is sent (`onSettlementSigned`), and an outcome before its hold is settled. An outcome that cannot be stored is not acted on. A settlement Solana does not know is over only when the finalized block height is past its `lastValidBlockHeight`; slots and clocks do not decide that. A relay whose cost the operator's wallet cannot carry to the end is refused before its first transaction.
6. **Open-Source Hygiene:** Never commit `wrangler.prod.jsonc`, `.dev.vars`, Cloudflare `account_id`s, operator keypairs, or private RPC endpoints.

## Verification Commands

```bash
CI=1 npx --yes pnpm@10 -r build
CI=1 npx --yes pnpm@10 -r typecheck
CI=1 npx --yes pnpm@10 -r test
CI=1 npx --yes pnpm@10 --dir cloudflare deploy:dry-run
```
