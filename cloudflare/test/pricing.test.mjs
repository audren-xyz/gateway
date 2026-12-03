import assert from 'node:assert/strict'
import test from 'node:test'
import { loadGatewayConfig } from '../src/config.ts'
import { createTieredTollHook } from '../src/hooks/examples/tiered-toll.ts'
import { computeFeeQuoteDraft, grossUpToken2022Amount } from '../src/pricing.ts'
import { WSOL_MINT_STR } from '../src/solana/codec.ts'

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'

test('Pricing models: free and offchain return 0 on-chain fees', () => {
  for (const feeModel of ['free', 'offchain']) {
    const cfg = loadGatewayConfig({ CLUSTER: 'devnet', FEE_MODEL: feeModel })
    const res = computeFeeQuoteDraft({
      cfg,
      op: 'withdraw',
      feeMint: WSOL_MINT_STR,
      feeDecimals: 9,
      basisAmount: 1_000_000_000n,
      estimatedCostLamports: 2_500_000n,
      missingAtaCount: 0,
      feeExempt: false,
      mintSafeForSelfPay: true,
      hasShieldedFvk: true,
      callerOverride: null,
      solPriceUsd: null,
      feeTokenPriceUsd: null,
    })
    assert.equal(res.ok, true)
    assert.equal(res.draft.billingMode, 'sponsored')
    assert.equal(res.draft.requiredNetUnits, 0n)
  }
})

test('Pricing onchain enforces costMultiplierBps, flatTollBaseUnits, bps, maxFeeBps, and transfer privacy', () => {
  const cfg = loadGatewayConfig({
    CLUSTER: 'mainnet',
    FEE_MODEL: 'onchain',
    FEE_SCHEDULE_JSON: JSON.stringify({
      [WSOL_MINT_STR]: {
        minFeeBaseUnits: '1000000',
        flatTollBaseUnits: '500000',
        bps: 25,
        maxFeeBps: 500,
        costMultiplierBps: 12000,
        ops: {
          exec_escrow: { bps: 30, flatTollBaseUnits: '200000' },
        },
      },
    }),
  })

  // Withdraw 10 SOL -> bps = 0.25% = 25_000_000 lamports > cost floor, + 500_000 flat toll
  const wRes = computeFeeQuoteDraft({
    cfg,
    op: 'withdraw',
    feeMint: WSOL_MINT_STR,
    feeDecimals: 9,
    basisAmount: 10_000_000_000n,
    estimatedCostLamports: 2_000_000n,
    missingAtaCount: 0,
    feeExempt: false,
    mintSafeForSelfPay: true,
    hasShieldedFvk: true,
    callerOverride: null,
    solPriceUsd: null,
    feeTokenPriceUsd: null,
  })
  assert.equal(wRes.ok, true)
  assert.equal(wRes.draft.billingMode, 'self_paying')
  assert.equal(wRes.draft.feeBps, 25)
  assert.equal(wRes.draft.requiredNetUnits, 25_500_000n)

  // Private transfer ignores amount and charges 0 bps (only cost floor * costMultiplierBps + flatToll)
  const tRes = computeFeeQuoteDraft({
    cfg,
    op: 'transfer',
    feeMint: WSOL_MINT_STR,
    feeDecimals: 9,
    basisAmount: 999_000_000_000n, // ignored for transfer!
    estimatedCostLamports: 2_000_000n,
    missingAtaCount: 0,
    feeExempt: false,
    mintSafeForSelfPay: true,
    hasShieldedFvk: true,
    callerOverride: null,
    solPriceUsd: null,
    feeTokenPriceUsd: null,
  })
  assert.equal(tRes.ok, true)
  assert.equal(tRes.draft.feeBps, 0)
  // ceil(2_000_000 * 12000 / 10000) = 2_400_000 + 500_000 = 2_900_000
  assert.equal(tRes.draft.requiredNetUnits, 2_900_000n)

  // Tiny withdraw fails maxFeeBps (500 bps = 5%) with AMOUNT_TOO_SMALL in onchain mode
  const tiny = computeFeeQuoteDraft({
    cfg,
    op: 'withdraw',
    feeMint: WSOL_MINT_STR,
    feeDecimals: 9,
    basisAmount: 10_000_000n, // 5% = 500_000 < required 2_900_000
    estimatedCostLamports: 2_000_000n,
    missingAtaCount: 0,
    feeExempt: false,
    mintSafeForSelfPay: true,
    hasShieldedFvk: true,
    callerOverride: null,
    solPriceUsd: null,
    feeTokenPriceUsd: null,
  })
  assert.equal(tiny.ok, false)
  assert.equal(tiny.code, 'AMOUNT_TOO_SMALL')

  // Hybrid + ALLOW_MICRO_SUBSIDY sponsors the same tiny withdraw instead of failing
  const hybridCfg = loadGatewayConfig({
    CLUSTER: 'mainnet',
    FEE_MODEL: 'hybrid',
    ALLOW_MICRO_SUBSIDY: 'true',
    FEE_SCHEDULE_JSON: JSON.stringify({
      [WSOL_MINT_STR]: { minFeeBaseUnits: '2000000', maxFeeBps: 500 },
    }),
  })
  const tinyHybrid = computeFeeQuoteDraft({
    cfg: hybridCfg,
    op: 'withdraw',
    feeMint: WSOL_MINT_STR,
    feeDecimals: 9,
    basisAmount: 10_000_000n,
    estimatedCostLamports: 2_000_000n,
    missingAtaCount: 0,
    feeExempt: false,
    mintSafeForSelfPay: true,
    hasShieldedFvk: true,
    callerOverride: null,
    solPriceUsd: null,
    feeTokenPriceUsd: null,
  })
  assert.equal(tinyHybrid.ok, true)
  assert.equal(tinyHybrid.draft.billingMode, 'sponsored')
})

test('Token-2022 2-hop gross-up and tiered-toll partner router discount work accurately', () => {
  // 200 bps (2%) transfer fee across 2 hops -> net after 2 hops >= 10_000
  const gross = grossUpToken2022Amount(10_000n, { bps: 200n, maxFee: 1_000_000n }, 2)
  const singleFee = (gross * 200n + 9_999n) / 10_000n
  assert.ok(gross - 2n * singleFee >= 10_000n)

  const partnerRouter = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4'
  const hook = createTieredTollHook({
    partnerRouterProgramIds: [partnerRouter],
    tierBpsOverrides: { pro: 5 },
  })
  const adjusted = hook.onQuoteFee(
    {
      op: 'exec_escrow',
      feeMint: USDC_MINT,
      amount: 1_000_000_000n,
      feeOnOutput: true,
      unwrapWsol: false,
      targetProgramId: partnerRouter,
      outputCount: 2,
      missingAtaCount: 0,
      metadata: {},
    },
    {
      billingMode: 'self_paying',
      requiredNetUnits: 2_500_000n,
      minFlatFeeUnits: 300_000n,
      feeBps: 25,
      flatTollUnits: 100_000n,
      maxFeeBps: 500,
      reason: 'base',
    },
  )
  assert.equal(adjusted.feeBps, 0)
  // Must preserve underlying base floor (200_000n) + flatToll (100_000n) = 300_000n (never drop to 0n)
  assert.equal(adjusted.requiredNetUnits, 300_000n)
})

test('FEE_MODEL=onchain rejects unaccepted mints and non-WSOL price-feed outage with zero floor', () => {
  const cfg = loadGatewayConfig({
    CLUSTER: 'mainnet',
    FEE_MODEL: 'onchain',
    PRICE_FEED_URL: 'https://api.jup.ag/price/v3',
    FEE_SCHEDULE_JSON: JSON.stringify({
      [WSOL_MINT_STR]: { minFeeBaseUnits: '2000000' },
      [USDC_MINT]: { minFeeBaseUnits: '0', bps: 25 },
    }),
  })
  const noFvk = computeFeeQuoteDraft({
    cfg,
    op: 'transfer',
    feeMint: WSOL_MINT_STR,
    feeDecimals: 9,
    basisAmount: null,
    estimatedCostLamports: 2_000_000n,
    missingAtaCount: 0,
    feeExempt: false,
    mintSafeForSelfPay: true,
    hasShieldedFvk: false,
    callerOverride: null,
    solPriceUsd: null,
    feeTokenPriceUsd: null,
  })
  assert.equal(noFvk.ok, false)
  assert.equal(noFvk.status, 402)

  // Non-WSOL mint with 0 static floor & no live price feed fails closed 503 PRICE_FEED_UNAVAILABLE
  const zeroFloor = computeFeeQuoteDraft({
    cfg,
    op: 'withdraw',
    feeMint: USDC_MINT,
    feeDecimals: 6,
    basisAmount: 100_000_000n,
    estimatedCostLamports: 2_000_000n,
    missingAtaCount: 0,
    feeExempt: false,
    mintSafeForSelfPay: true,
    hasShieldedFvk: true,
    callerOverride: null,
    solPriceUsd: null,
    feeTokenPriceUsd: null,
  })
  assert.equal(zeroFloor.ok, false)
  assert.equal(zeroFloor.status, 503)
  assert.equal(zeroFloor.code, 'PRICE_FEED_UNAVAILABLE')
})

test('Pricing safety: applySubmitJitterTolerance never drops below 1.00x break-even & tiered-toll ignores prototype keys', () => {
  const cfg = loadGatewayConfig({
    CLUSTER: 'mainnet',
    FEE_MODEL: 'onchain',
    SELF_PAY_MARGIN_BPS: '10000',
    FEE_SCHEDULE_JSON: JSON.stringify({
      [WSOL_MINT_STR]: { minFeeBaseUnits: '0', costMultiplierBps: 10_000 },
    }),
  })
  const cost = 50_000_000n
  const jittered = computeFeeQuoteDraft({
    cfg,
    op: 'withdraw',
    feeMint: WSOL_MINT_STR,
    feeDecimals: 9,
    basisAmount: 1_000_000_000n,
    estimatedCostLamports: cost,
    missingAtaCount: 0,
    feeExempt: false,
    mintSafeForSelfPay: true,
    hasShieldedFvk: true,
    callerOverride: null,
    solPriceUsd: null,
    feeTokenPriceUsd: null,
    applySubmitJitterTolerance: true,
  })
  assert.equal(jittered.ok, true)
  // Must NEVER settle below 1.00x actual outflow even when costMultiplierBps === 10_000
  assert.ok(jittered.draft.requiredNetUnits >= cost)

  // Default 11_000 bps with jitter tolerance also stays >= 1.00x
  const cfgDefault = loadGatewayConfig({
    CLUSTER: 'mainnet',
    FEE_MODEL: 'onchain',
    FEE_SCHEDULE_JSON: JSON.stringify({
      [WSOL_MINT_STR]: { minFeeBaseUnits: '0' },
    }),
  })
  const jitteredDefault = computeFeeQuoteDraft({
    cfg: cfgDefault,
    op: 'withdraw',
    feeMint: WSOL_MINT_STR,
    feeDecimals: 9,
    basisAmount: 1_000_000_000n,
    estimatedCostLamports: cost,
    missingAtaCount: 0,
    feeExempt: false,
    mintSafeForSelfPay: true,
    hasShieldedFvk: true,
    callerOverride: null,
    solPriceUsd: null,
    feeTokenPriceUsd: null,
    applySubmitJitterTolerance: true,
  })
  assert.equal(jitteredDefault.ok, true)
  assert.ok(jitteredDefault.draft.requiredNetUnits >= cost)

  // Prototype-key `tier: "toString"` must not corrupt tiered-toll fees
  const hook = createTieredTollHook({
    tierBpsOverrides: { pro: 5 },
    tierFlatTollOverrides: { pro: 0n },
  })
  const protoDraft = hook.onQuoteFee(
    {
      op: 'withdraw',
      feeMint: USDC_MINT,
      amount: 100_000_000n,
      feeOnOutput: false,
      unwrapWsol: false,
      targetProgramId: null,
      outputCount: 0,
      missingAtaCount: 0,
      metadata: { tier: 'toString' },
    },
    {
      billingMode: 'self_paying',
      requiredNetUnits: 250_000n,
      minFlatFeeUnits: 100_000n,
      feeBps: 25,
      flatTollUnits: 50_000n,
      maxFeeBps: 500,
      reason: 'base',
    },
  )
  assert.equal(protoDraft.feeBps, 25)
  assert.equal(protoDraft.flatTollUnits, 50_000n)
})

test('Pricing enforces requiredNetUnits >= basisAmount even when maxFeeBps is null', () => {
  const cfg = loadGatewayConfig({
    CLUSTER: 'mainnet',
    FEE_MODEL: 'onchain',
    ALLOW_MICRO_SUBSIDY: 'false',
    FEE_SCHEDULE_JSON: JSON.stringify({
      [WSOL_MINT_STR]: { minFeeBaseUnits: '500000', bps: 0, maxFeeBps: null },
    }),
  })
  const res = computeFeeQuoteDraft({
    cfg,
    op: 'withdraw',
    feeMint: WSOL_MINT_STR,
    feeDecimals: 9,
    basisAmount: 400_000n, // smaller than requiredNetUnits = 500_000n
    estimatedCostLamports: 10_000n,
    missingAtaCount: 0,
    feeExempt: false,
    mintSafeForSelfPay: true,
    hasShieldedFvk: true,
    callerOverride: null,
    solPriceUsd: null,
    feeTokenPriceUsd: null,
  })
  assert.equal(res.ok, false)
  assert.equal(res.status, 400)
  assert.equal(res.code, 'AMOUNT_TOO_SMALL')

  // Equal to basisAmount (100% fee, 0 user payout) is also rejected
  const eqRes = computeFeeQuoteDraft({
    cfg,
    op: 'withdraw',
    feeMint: WSOL_MINT_STR,
    feeDecimals: 9,
    basisAmount: 500_000n,
    estimatedCostLamports: 10_000n,
    missingAtaCount: 0,
    feeExempt: false,
    mintSafeForSelfPay: true,
    hasShieldedFvk: true,
    callerOverride: null,
    solPriceUsd: null,
    feeTokenPriceUsd: null,
  })
  assert.equal(eqRes.ok, false)
  assert.equal(eqRes.code, 'AMOUNT_TOO_SMALL')
})
