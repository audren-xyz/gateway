# `@audren-xyz/gateway-conformance` (`v2.1.0`)

Black-box HTTP conformance runner for any live `audren-gateway/v1` deployment.

```bash
npx --yes @audren-xyz/gateway-conformance --require-ready https://gateway.audren.xyz
```

Ten checks, about 97 rate-limit units against the default budget of 120 a minute (a `429` is waited out for its `retry-after`, at most twice per request):

1. `/v1/info`: `protocol: "audren-gateway/v1"`, `protocolVersion: 2`, mint policy, pricing mode.
2. `/v1/health`: 64-hex `forestRootHex`, `cmRootHex` and `nfRootHex`, a boolean `ready` and a `blockers` list; with `--require-ready`, `ready: true` and no blockers.
3. `/v1/quote`: the first two relayable mints in `supportedMints` each quote `card_pay` with zero ledger rent; every fee asset among them (any relayable mint on a subsidized gateway, and on a cost-recovery gateway the relayable mints it publishes a fee account for in `feeAtas`) quotes `spend` with amortized KEM rent and its own fee ATA; a relayable mint that is not a fee asset may answer `422 UNPRICED_MINT`.
4. `/v1/witness`: a two-input and a one-input request each return Depth-30 IMT witnesses of a valid length (76 bytes and 32 for each tree level).
5. `/v1/relay/vault` and `/v1/relay/card` reject an empty body with `400`.
6. CORS preflight answers `204`.
7. An unknown route and an unknown `operationId` answer `404` with the JSON error envelope.
8. Error bodies are `{ error: UPPER_SNAKE_CODE, message, details? }`, and the info and error responses probed carry `nosniff` and `no-store` (`/v1/ledger/pages` is public and cacheable for 2 s; it is not part of this check).
9. Relay routes bound their inputs (oversized pubkeys, relays without accounts, malformed `operationId` escapes) before doing any work. A gateway that reports `relayMode: "operator-signed"` must answer these with `400`; one without an operator key may answer `503`.
10. `/v1/ledger/pages`: returns valid `snapshotNextSeq`, 64-hex `snapshotId`, `programId`, `epoch`, and base64 `poolBase64`/`configBase64`; the `PoolConfig` in it holds the genesis hash of the cluster `/v1/info` names; and rejects a mismatched `snapshotId` with `409 SNAPSHOT_CHANGED`.

The gateway under test can be anybody's, so the runner talks to the address you give it and nowhere else: a redirect is a failed check and is not followed, an answer over 4 MB or slower than 30 seconds fails its check, and the report repeats at most 300 characters of what a gateway sent.

The runner does not send a valid proof, so it does not show that a gateway can settle: use the SDK's end-to-end script against a funded gateway for that.

The suite checks the HTTP contract only. A passing gateway is still an untrusted relay: clients confirm every settlement on Solana themselves.
