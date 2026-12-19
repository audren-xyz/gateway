# Security Policy — Audren Gateway

- **Non-custodial relay boundary:** An Audren Gateway never holds user spending keys, viewing keys, or note plaintexts. All shielded vault spends and DeFi escrow operations are verified on-chain by 100% Perfect-ZK `SmallWood+GKR` (`0x04 SpendMasp`, `0x05 ExecViaEscrowMasp`, `0x0D OpenDefiEscrow`), and all Spending Card transactions are authorized by tweaked-SHA-256 WOTS+ Merkle signatures (`0x0F CardPay`, `0x11 CardReclaim`, `0x12 CardSwap`).
- **Context binding:** Every proof binds `domain_ctx` to memos, fee destination, and recipient outputs; a malicious gateway cannot redirect funds or alter amounts.
- **Reporting:** Report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/audren-xyz/gateway/security/advisories/new) or `security@audren.xyz`. Never disclose operator private keys, RPC credentials, or live fee-payer secrets in issues or PRs.
