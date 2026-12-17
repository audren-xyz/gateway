# Security Policy — Audren Gateway

- **Non-custodial relay boundary:** An Audren Gateway never holds user spending keys, viewing keys, or note plaintexts. All private spends are verified on-chain by `SmallWood+GKR` (`0x08`/`0x0B`), and all Spending Card transactions are authorized by `RFC 8554 LMS_H10` signatures (`0x13`/`0x14`).
- **Context binding:** Every proof binds `ctx_hash` to memos, fee destination, and recipient outputs; a malicious gateway cannot redirect funds or alter amounts.
- **Reporting:** Report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/audren-xyz/gateway/security/advisories/new) or `security@audren.xyz`. Never disclose operator private keys, RPC credentials, or live fee-payer secrets in issues or PRs.
