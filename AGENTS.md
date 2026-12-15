# Audren Gateway — Agent & Operator Handbook

Standalone open-source reference implementation of **`audren-gateway/v1`** (`v1.0.0`) for **Audren** (`PROTOCOL_VERSION = 1`).

## Core Invariants

1. **Zero Database / Zero Indexer:** `GmaSyncEngine` reconstructs BOTH the Depth-31 `Poseidon2-KB` commitment root (`cm_root`) and Depth-30 SHA-256 IMT root (`nf_root`) purely from on-chain `AUDRPOOL`, `AUDRLEDG`, and `AUDRKEMP` accounts via ordinary Solana `getMultipleAccounts`.
2. **Exact Wire Parity with `audren-core`:** Seeds (`audren_pool`, `audren_ledger`, `audren_kem`), magics (`AUDRPOOL`, `AUDRLEDG`, `AUDRKEMP`), and IMT domains (`audren/pq/imt_leaf|`, `audren/pq/imt_node|`) MUST match `audren-xyz/audren` byte-for-byte.
3. **Non-Custodial Boundary:** Never store or request user spending keys, viewing keys, or note plaintexts.
4. **Open-Source Hygiene:** Never commit `wrangler.prod.jsonc`, `.dev.vars`, Cloudflare `account_id`s, operator keypairs, or private RPC endpoints.

## Verification Commands

```bash
CI=1 npx --yes pnpm@10 -r build
CI=1 npx --yes pnpm@10 -r typecheck
CI=1 npx --yes pnpm@10 -r test
CI=1 npx --yes pnpm@10 --dir cloudflare deploy:dry-run
```
