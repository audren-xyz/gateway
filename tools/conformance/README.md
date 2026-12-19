# `@audren-xyz/gateway-conformance` (`v1.3.0`)

Black-box HTTP conformance runner for any live `audren-gateway/v1` deployment.

```bash
npx --yes @audren-xyz/gateway-conformance --require-ready https://gateway.audren.xyz
```

Validates `/v1/info`, `/v1/health` (including `--require-ready`), `/v1/quote` (`card_pay` zero ledger rent, `spend` amortized KEM rent, per-mint fee ATAs), `/v1/witness` (Depth-30 IMT witness sizing), `/v1/relay/vault` and `/v1/relay/card` input validation (`400`), CORS preflight (`204`), and `404` JSON handling on unknown routes and operation IDs.
