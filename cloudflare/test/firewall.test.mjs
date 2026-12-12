import assert from 'node:assert/strict'
import test from 'node:test'
import { ELGAMAL_REGISTRY_PROGRAM_ID, loadGatewayConfig } from '../src/config.ts'
import {
  FirewallError,
  MAX_CU_FULL_EXIT,
  MAX_CU_SINGLE_PRIVATE,
  computeCalibratedAudrenCu,
  validateGatewaySubmission,
} from '../src/firewall.ts'
import {
  ASSET_MODE_PUBLIC,
  DEFAULT_AUDREN_PROGRAM_ID_STR,
  TAG_ARCHIVE_ROOT,
  TAG_DEPOSIT,
  TAG_REGISTER_KEM_KEY,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  parseMintSafetyInfo,
} from '../src/solana/audren.ts'
import {
  CLASSIC_TOKEN_PROGRAM_ID_STR,
  TOKEN_2022_PROGRAM_ID_STR,
  WSOL_MINT_STR,
  base58Decode,
  base58Encode,
  deriveAta,
  toBase64,
} from '../src/solana/codec.ts'
import {
  makeClassicMintBytes,
  makePubkey,
  makeSigner,
  makeValidExecEscrowPayload,
  makeValidTransactPayload,
} from './helpers.mjs'

const signer = makeSigner(7)
const coldFeeOwner = makePubkey(99)

function baseCfg(extra = {}) {
  return loadGatewayConfig({
    CLUSTER: 'devnet',
    FEE_MODEL: 'onchain',
    SELF_PAY_FEE_MINTS: `${WSOL_MINT_STR},EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`,
    ...extra,
  })
}

test('Firewall accepts valid private Transact and clamps tight CU ceiling', () => {
  const cfg = baseCfg()
  const payload = makeValidTransactPayload({ payerB58: signer.pubkeyB58 })
  const verdict = validateGatewaySubmission(payload, signer.pubkey, cfg)
  assert.equal(verdict.opKind, 'transfer')
  assert.equal(verdict.nullifiers.length, 1)
  const cu = computeCalibratedAudrenCu(verdict, 1_400_000)
  assert.equal(cu.baseCu, MAX_CU_SINGLE_PRIVATE)
})

test('Firewall rejects Deposit (0x12), RegisterKemKey (0x13), ArchiveRoot (0x19), unrecognized tags, and extra signers', () => {
  const cfg = baseCfg()
  const base = makeValidTransactPayload({ payerB58: signer.pubkeyB58 })

  for (const tag of [TAG_DEPOSIT, TAG_REGISTER_KEM_KEY, TAG_ARCHIVE_ROOT, 0x05, 0x06]) {
    const data = new Uint8Array(420)
    data[0] = tag
    assert.throws(
      () => validateGatewaySubmission({ instructionDataB64: toBase64(data), accounts: base.accounts }, signer.pubkey, cfg),
      FirewallError,
    )
  }

  const extraSignerAccounts = base.accounts.map((a, i) => (i === 5 ? { ...a, isSigner: true } : a))
  assert.throws(
    () => validateGatewaySubmission({ ...base, accounts: extraSignerAccounts }, signer.pubkey, cfg),
    /Unexpected extra signer/,
  )
})

test('Firewall enforces GlobalRootHistory read-only on full exit and forbids duplicate appearance', () => {
  const cfg = baseCfg()
  const fullExit = makeValidTransactPayload({
    payerB58: signer.pubkeyB58,
    outputMask: 0,
    assetMode: ASSET_MODE_PUBLIC,
    flags: WITHDRAW_FLAG_UNWRAP_WSOL,
    publicAmountOut: 500_000n,
    relayerFee: 10_000n,
  })
  const ok = validateGatewaySubmission(fullExit, signer.pubkey, cfg)
  assert.equal(computeCalibratedAudrenCu(ok, 999_999).baseCu, MAX_CU_FULL_EXIT)

  const badWritable = {
    ...fullExit,
    accounts: fullExit.accounts.map((a, i) => (i === 2 ? { ...a, isWritable: true } : a)),
  }
  assert.throws(
    () => validateGatewaySubmission(badWritable, signer.pubkey, cfg),
    /read-only/,
  )

  const dupRoots = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    routerAccounts: [{ pubkey: fullExit.accounts[2].pubkey, isSigner: false, isWritable: false }],
  })
  assert.throws(
    () => validateGatewaySubmission(dupRoots, signer.pubkey, cfg),
    /GlobalRootHistory cannot appear outside accounts\[2\]/,
  )
})

test('Firewall rejects ElGamal Registry, enforces ALLOWED_TARGET_PROGRAMS, and flags unaudited routers', () => {
  const cfg = baseCfg()
  const elgamal = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    targetProgramId: ELGAMAL_REGISTRY_PROGRAM_ID,
  })
  assert.equal(ELGAMAL_REGISTRY_PROGRAM_ID, 'regVYJW7tcT8zipN5YiBvHsvR5jXW1uLFxaHSbugABg')
  assert.throws(() => validateGatewaySubmission(elgamal, signer.pubkey, cfg), /ElGamal/)

  // Indirect ElGamal CPI via router_accounts must ALSO be blocked
  const indirectElgamal = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    routerAccounts: [{ pubkey: ELGAMAL_REGISTRY_PROGRAM_ID, isSigner: false, isWritable: false }],
  })
  assert.throws(() => validateGatewaySubmission(indirectElgamal, signer.pubkey, cfg), /ElGamal/)

  const unaudited = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    targetProgramId: makePubkey(77).b58,
  })
  const verdict = validateGatewaySubmission(unaudited, signer.pubkey, cfg)
  assert.equal(verdict.hasUntrustedCpiTarget, true)

  const restrictedCfg = baseCfg({
    ALLOWED_TARGET_PROGRAMS: 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
  })
  assert.throws(() => validateGatewaySubmission(unaudited, signer.pubkey, restrictedCfg), /ALLOWED_TARGET_PROGRAMS/)
})

test('Firewall enforces cold FEE_OWNER_PUBKEY on unwrapWsol, SPL withdraw, and ExecViaEscrow', () => {
  const cfg = baseCfg({ FEE_OWNER_PUBKEY: coldFeeOwner.b58 })
  // Sending fee to hot signer instead of cold FEE_OWNER_PUBKEY must fail
  const wrongUnwrap = makeValidTransactPayload({
    payerB58: signer.pubkeyB58,
    outputMask: 0,
    assetMode: ASSET_MODE_PUBLIC,
    flags: WITHDRAW_FLAG_UNWRAP_WSOL,
    publicAmountOut: 500_000n,
    relayerFee: 10_000n,
    feeRecipientB58: signer.pubkeyB58,
  })
  assert.throws(() => validateGatewaySubmission(wrongUnwrap, signer.pubkey, cfg), /configured fee owner/)

  const rightUnwrap = makeValidTransactPayload({
    payerB58: signer.pubkeyB58,
    outputMask: 0,
    assetMode: ASSET_MODE_PUBLIC,
    flags: WITHDRAW_FLAG_UNWRAP_WSOL,
    publicAmountOut: 500_000n,
    relayerFee: 10_000n,
    feeRecipientB58: coldFeeOwner.b58,
  })
  const ok = validateGatewaySubmission(rightUnwrap, signer.pubkey, cfg)
  assert.equal(ok.nativeSolFeeRecipient, coldFeeOwner.b58)

  // ExecViaEscrow router_accounts cannot touch cold FEE_OWNER_PUBKEY either
  const touchCold = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    routerAccounts: [{ pubkey: coldFeeOwner.b58, isSigner: false, isWritable: true }],
  })
  assert.throws(() => validateGatewaySubmission(touchCold, signer.pubkey, cfg), /fee payer or fee owner/)
})

test('Firewall enforces batch limits and discriminator-locked preInstructions', () => {
  const cfg = baseCfg()
  const ix1 = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 1, outputMask: 0x03 })
  const ix2 = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 1, outputMask: 0x03 })
  assert.throws(
    () => validateGatewaySubmission({ instructions: [ix1, ix2] }, signer.pubkey, cfg),
    /Duplicate nullifier/,
  )

  const ix2Good = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 2, outputMask: 0x03 })
  const batchOk = validateGatewaySubmission({ instructions: [ix1, ix2Good] }, signer.pubkey, cfg)
  assert.equal(batchOk.isBatch, true)
  assert.equal(batchOk.nullifiers.length, 2)

  // preInstructions rejected when ALLOWED_PRE_IX_RULES_JSON is default empty
  const customProg = makePubkey(61).b58
  const exec = makeValidExecEscrowPayload({ payerB58: signer.pubkeyB58 })
  const preIx = {
    programId: customProg,
    accounts: [{ pubkey: makePubkey(62).b58, isSigner: false, isWritable: true }],
    data: toBase64(new Uint8Array([0xab, 0xcd, 0x01, 0x02])),
  }
  assert.throws(
    () => validateGatewaySubmission({ ...exec, preInstructions: [preIx] }, signer.pubkey, cfg),
    /ALLOWED_PRE_IX_RULES_JSON/,
  )

  const cfgWithRule = baseCfg({
    ALLOWED_PRE_IX_RULES_JSON: JSON.stringify([
      { programId: customProg, discriminatorPrefixHex: 'abcd', maxDataLen: 8 },
    ]),
  })
  const withPreOk = validateGatewaySubmission({ ...exec, preInstructions: [preIx] }, signer.pubkey, cfgWithRule)
  assert.equal(withPreOk.preInstructions.length, 1)
})

test('parseMintSafetyInfo rejects InterestBearingConfig (TLV 10), Pausable, and untrusted FreezeAuthority', () => {
  const randomMint = makePubkey(55).b58
  const untrustedFreeze = makeClassicMintBytes(6, makePubkey(56).b58)
  const freezeRes = parseMintSafetyInfo(randomMint, CLASSIC_TOKEN_PROGRAM_ID_STR, untrustedFreeze)
  assert.equal(freezeRes.safeForSelfPay, false)
  assert.equal(freezeRes.hasUntrustedFreezeAuthority, true)

  // USDC with FreezeAuthority is trusted
  const usdc = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
  const usdcRes = parseMintSafetyInfo(usdc, CLASSIC_TOKEN_PROGRAM_ID_STR, untrustedFreeze)
  assert.equal(usdcRes.safeForSelfPay, true)

  // Token-2022 with InterestBearingConfig (TLV type = 10) must be rejected
  const t22Interest = new Uint8Array(176)
  t22Interest[44] = 6
  t22Interest[45] = 1
  t22Interest[165] = 1 // AccountType::Mint
  const dv = new DataView(t22Interest.buffer)
  dv.setUint16(166, 10, true) // EXT_INTEREST_BEARING_CONFIG
  dv.setUint16(168, 4, true)
  const t22Res = parseMintSafetyInfo(randomMint, TOKEN_2022_PROGRAM_ID_STR, t22Interest)
  assert.equal(t22Res.safeForSelfPay, false)

  // Valid setupAta for allowlisted cold fee owner ATA on ExecViaEscrow
  const cfg = baseCfg({ FEE_OWNER_PUBKEY: coldFeeOwner.b58 })
  const coldWsolAta = base58Encode(deriveAta(coldFeeOwner.bytes, base58Decode(CLASSIC_TOKEN_PROGRAM_ID_STR), base58Decode(WSOL_MINT_STR)))
  const execWithSetup = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    relayerFee: 50_000n,
    feeRecipientB58: coldWsolAta,
  })
  const v = validateGatewaySubmission(
    {
      ...execWithSetup,
      setupAtas: [{ owner: coldFeeOwner.b58, mint: WSOL_MINT_STR, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID_STR }],
    },
    signer.pubkey,
    cfg,
  )
  assert.equal(v.setupAtas.length, 1)
  assert.equal(v.watchedRelayerFeeAta, coldWsolAta)
  assert.equal(cfg.programId, DEFAULT_AUDREN_PROGRAM_ID_STR)
})

test('Firewall permits writable intermediate-hop escrow setupAtas (<=2) and blocks unreferenced, readonly, vaultAuth, or >2 intermediate setupAtas', () => {
  const cfg = baseCfg()
  const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
  const jlpMint = '27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4'
  const extraMint2 = makePubkey(61).b58
  const extraMint3 = makePubkey(62).b58
  const unrefMint = makePubkey(63).b58
  const shardId = 11

  // Build payload first to learn exact escrowPda + vaultAuthPda
  const probe = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    shardId,
    mintInB58: usdcMint,
    mintOutB58: jlpMint,
  })
  const escrowPda = probe.accounts[12].pubkey
  const vaultAuthPda = probe.accounts[15].pubkey
  const escrowBytes = base58Decode(escrowPda)
  const classicTp = base58Decode(CLASSIC_TOKEN_PROGRAM_ID_STR)
  const escrowWsolAta = base58Encode(deriveAta(escrowBytes, classicTp, base58Decode(WSOL_MINT_STR)))
  const escrowMint2Ata = base58Encode(deriveAta(escrowBytes, classicTp, base58Decode(extraMint2)))
  const escrowMint3Ata = base58Encode(deriveAta(escrowBytes, classicTp, base58Decode(extraMint3)))

  // 1. Multi-hop USDC -> WSOL -> JLP with writable escrowWsolAta in router_accounts MUST pass
  const twoHop = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    shardId,
    mintInB58: usdcMint,
    mintOutB58: jlpMint,
    routerAccounts: [
      { pubkey: escrowWsolAta, isSigner: false, isWritable: true },
      { pubkey: escrowMint2Ata, isSigner: false, isWritable: true },
      { pubkey: escrowMint3Ata, isSigner: false, isWritable: true },
    ],
  })
  const okVerdict = validateGatewaySubmission(
    {
      ...twoHop,
      setupAtas: [
        { owner: escrowPda, mint: WSOL_MINT_STR, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID_STR },
      ],
    },
    signer.pubkey,
    cfg,
  )
  assert.equal(okVerdict.setupAtas.length, 1)

  // 2. Unreferenced mint owned by escrowPda MUST still be rejected
  assert.throws(
    () =>
      validateGatewaySubmission(
        {
          ...twoHop,
          setupAtas: [
            { owner: escrowPda, mint: unrefMint, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID_STR },
          ],
        },
        signer.pubkey,
        cfg,
      ),
    FirewallError,
  )

  // 3. Read-only intermediate escrow ATA MUST be rejected
  const readOnlyHop = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    shardId,
    mintInB58: usdcMint,
    mintOutB58: jlpMint,
    routerAccounts: [{ pubkey: escrowWsolAta, isSigner: false, isWritable: false }],
  })
  assert.throws(
    () =>
      validateGatewaySubmission(
        {
          ...readOnlyHop,
          setupAtas: [
            { owner: escrowPda, mint: WSOL_MINT_STR, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID_STR },
          ],
        },
        signer.pubkey,
        cfg,
      ),
    FirewallError,
  )

  // 4. Intermediate mint owned by vaultAuth (not escrowPda) MUST be rejected
  assert.throws(
    () =>
      validateGatewaySubmission(
        {
          ...twoHop,
          setupAtas: [
            { owner: vaultAuthPda, mint: WSOL_MINT_STR, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID_STR },
          ],
        },
        signer.pubkey,
        cfg,
      ),
    FirewallError,
  )

  // 5. > 2 intermediate escrow setupAtas MUST be rejected
  assert.throws(
    () =>
      validateGatewaySubmission(
        {
          ...twoHop,
          setupAtas: [
            { owner: escrowPda, mint: WSOL_MINT_STR, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID_STR },
            { owner: escrowPda, mint: extraMint2, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID_STR },
            { owner: escrowPda, mint: extraMint3, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID_STR },
          ],
        },
        signer.pubkey,
        cfg,
      ),
    /At most 2 intermediate-hop escrow setupAtas/,
  )
})

test('Gateway Hardening: protocol-neutral ExecViaEscrow flags, S-5 custody/target rejection, and E-1 decoupling', async () => {
  const {
    EXEC_EXT_FLAG_NATIVE_SOL_OUT,
    EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS,
    EXEC_FLAG_EXTENDED,
    EXEC_FLAG_NATIVE_SOL_IN,
    EXEC_FLAG_REFUND_LEFTOVER,
    EXEC_FLAG_ZERO_OUTPUT,
    deriveUnwrapPda,
  } = await import('../src/solana/audren.ts')
  const { RelayGuardCore } = await import('../src/guard-core.ts')
  const { DatabaseSync } = await import('node:sqlite')

  const signer = makeSigner(55)
  const cfg = loadGatewayConfig({})
  const base = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    shardId: 0,
    mintInB58: WSOL_MINT_STR,
    mintOutB58: WSOL_MINT_STR,
  })
  const raw = new Uint8Array(Buffer.from(base.instructionDataB64, 'base64'))
  const nf0 = raw.subarray(203, 235)
  const escrowPda = base.accounts[12].pubkey
  const unwrapPda = base58Encode(deriveUnwrapPda(0, nf0, cfg.programId).address)

  // 1. ZERO_OUTPUT with changeMask=0, zero outBlinding & read-only GlobalRootHistory passes
  const routerIxLen = new DataView(raw.buffer).getUint16(621, true)
  const zeroData = new Uint8Array(623 + routerIxLen)
  zeroData.set(raw.subarray(0, 623 + routerIxLen), 0)
  zeroData[7] = 0 // changeMask = 0
  zeroData[8] = EXEC_FLAG_ZERO_OUTPUT
  zeroData.fill(0, 483, 515)
  new DataView(zeroData.buffer).setBigUint64(435, 0n, true)
  const zeroAccs = base.accounts.map((a, i) => (i === 2 ? { ...a, isWritable: false } : a))
  const vZero = validateGatewaySubmission(
    { instructionDataB64: toBase64(zeroData), accounts: zeroAccs },
    signer.pubkey,
    cfg,
  )
  assert.equal(vZero.execMeta?.zeroOutput, true)
  assert.equal(vZero.execMeta?.needsRootWrite, false)
  assert.equal(vZero.execMeta?.outputCount, 0)

  // 1b. ZERO_OUTPUT + NATIVE_SOL_IN same-mint WSOL accepts escrowPda or unwrapPda in out_leg[3]
  const zeroNativeData = new Uint8Array(623 + routerIxLen)
  zeroNativeData.set(zeroData, 0)
  zeroNativeData[8] = EXEC_FLAG_ZERO_OUTPUT | EXEC_FLAG_NATIVE_SOL_IN
  for (const outSlot of [escrowPda, unwrapPda]) {
    const znAccs = zeroAccs.map((a, i) =>
      i === 18 ? { ...a, pubkey: unwrapPda } : i === 24 ? { ...a, pubkey: outSlot } : a,
    )
    const vZn = validateGatewaySubmission(
      { instructionDataB64: toBase64(zeroNativeData), accounts: znAccs },
      signer.pubkey,
      cfg,
    )
    assert.equal(vZn.execMeta?.zeroOutput, true)
    assert.equal(vZn.execMeta?.nativeSolIn, true)
  }

  // 2a. Distinct-mint WSOL -> USDC with NATIVE_SOL_IN + REFUND_LEFTOVER + SEPARATE_HOOK_ACCOUNTS
  const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
  const swapBase = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    shardId: 0,
    mintInB58: WSOL_MINT_STR,
    mintOutB58: usdcMint,
  })
  const swapRaw = new Uint8Array(Buffer.from(swapBase.instructionDataB64, 'base64'))
  const swapRouterIxLen = new DataView(swapRaw.buffer).getUint16(621, true)
  const swapUnwrapPda = base58Encode(deriveUnwrapPda(0, swapRaw.subarray(203, 235), cfg.programId).address)
  const extData = new Uint8Array(625 + swapRouterIxLen)
  extData.set(swapRaw.subarray(0, 623), 0)
  extData[7] = 0 // changeMask = 0
  extData[8] = EXEC_FLAG_REFUND_LEFTOVER | EXEC_FLAG_NATIVE_SOL_IN | EXEC_FLAG_EXTENDED
  extData[623] = EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS
  extData[624] = 1
  extData.set(swapRaw.subarray(623, 623 + swapRouterIxLen), 625)
  const extAccs = swapBase.accounts.map((a, i) =>
    i === 18 ? { ...a, pubkey: swapUnwrapPda } : a,
  )
  extAccs.push({ pubkey: makePubkey(88).b58, isSigner: false, isWritable: false })
  const vExt = validateGatewaySubmission(
    { instructionDataB64: toBase64(extData), accounts: extAccs },
    signer.pubkey,
    cfg,
  )
  assert.equal(vExt.execMeta?.nativeSolIn, true)
  assert.equal(vExt.execMeta?.refundLeftover, true)
  assert.equal(vExt.execMeta?.separateHookAccounts, true)
  assert.equal(vExt.execMeta?.hasTrailingHookAccounts, true)
  assert.equal(vExt.hasUntrustedCpiTarget, true)
  assert.equal(vExt.execMeta?.outputCount, 2)

  // 2b. Distinct-mint USDC -> WSOL with NATIVE_SOL_OUT
  const revBase = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    shardId: 0,
    mintInB58: usdcMint,
    mintOutB58: WSOL_MINT_STR,
  })
  const revRaw = new Uint8Array(Buffer.from(revBase.instructionDataB64, 'base64'))
  const revRouterIxLen = new DataView(revRaw.buffer).getUint16(621, true)
  const revData = new Uint8Array(624 + revRouterIxLen)
  revData.set(revRaw.subarray(0, 623), 0)
  revData[7] = 0
  revData[8] = EXEC_FLAG_EXTENDED
  revData[623] = EXEC_EXT_FLAG_NATIVE_SOL_OUT
  revData.set(revRaw.subarray(623, 623 + revRouterIxLen), 624)
  const revAccs = revBase.accounts.map((a, i) => (i === 24 ? { ...a, pubkey: escrowPda } : a))
  const vRev = validateGatewaySubmission(
    { instructionDataB64: toBase64(revData), accounts: revAccs },
    signer.pubkey,
    cfg,
  )
  assert.equal(vRev.execMeta?.nativeSolOut, true)

  // 2c. Reject escrowAliases && !zeroOutput && refundLeftover AND unwrapPda inside router_accounts
  const aliasedData = new Uint8Array(624 + routerIxLen)
  aliasedData.set(raw.subarray(0, 623), 0)
  aliasedData[7] = 0
  aliasedData[8] = EXEC_FLAG_REFUND_LEFTOVER | EXEC_FLAG_NATIVE_SOL_IN | EXEC_FLAG_EXTENDED
  aliasedData[623] = EXEC_EXT_FLAG_NATIVE_SOL_OUT
  aliasedData.set(raw.subarray(623, 623 + routerIxLen), 624)
  const aliasedAccs = base.accounts.map((a, i) =>
    i === 18 ? { ...a, pubkey: unwrapPda } : i === 24 ? { ...a, pubkey: escrowPda } : a,
  )
  assert.throws(
    () =>
      validateGatewaySubmission(
        { instructionDataB64: toBase64(aliasedData), accounts: aliasedAccs },
        signer.pubkey,
        cfg,
      ),
    FirewallError,
  )
  const unwrapInRouterData = new Uint8Array(623 + swapRouterIxLen)
  unwrapInRouterData.set(swapRaw.subarray(0, 623 + swapRouterIxLen), 0)
  unwrapInRouterData[7] = 0
  unwrapInRouterData[8] = EXEC_FLAG_NATIVE_SOL_IN
  const unwrapInRouterAccs = swapBase.accounts.map((a, i) =>
    i === 18 ? { ...a, pubkey: swapUnwrapPda } : a,
  )
  unwrapInRouterAccs.push({ pubkey: swapUnwrapPda, isSigner: false, isWritable: true })
  assert.throws(
    () =>
      validateGatewaySubmission(
        { instructionDataB64: toBase64(unwrapInRouterData), accounts: unwrapInRouterAccs },
        signer.pubkey,
        cfg,
      ),
    /cannot reference Audren custody/,
  )

  // 3. S-5: Audren vaultIn inside router_accounts rejected
  const badCustody = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    shardId: 0,
    mintInB58: WSOL_MINT_STR,
    mintOutB58: WSOL_MINT_STR,
    routerAccounts: [{ pubkey: base.accounts[17].pubkey, isSigner: false, isWritable: true }],
  })
  assert.throws(
    () => validateGatewaySubmission(badCustody, signer.pubkey, cfg),
    /cannot reference Audren custody/,
  )

  // 4. E-1: Self-paying untrusted CPI stays decoupled from daily_spend when sponsored budget is exhausted
  const db = new DatabaseSync(':memory:')
  const sql = {
    exec(q, ...binds) {
      const s = q.trim()
      if (s.includes(';') && binds.length === 0) {
        db.exec(s)
        return { toArray: () => [], one: () => ({}) }
      }
      const stmt = db.prepare(s)
      if (/^(SELECT|PRAGMA)/i.test(s)) {
        const rows = stmt.all(...binds)
        return { toArray: () => rows, one: () => rows[0] ?? {} }
      }
      stmt.run(...binds)
      return { toArray: () => [], one: () => ({}) }
    },
    transaction(fn) {
      db.exec('BEGIN IMMEDIATE')
      try {
        const res = fn()
        db.exec('COMMIT')
        return res
      } catch (err) {
        try { db.exec('ROLLBACK') } catch {}
        throw err
      }
    },
  }
  const core = new RelayGuardCore(sql)
  const day = new Date().toISOString().slice(0, 10)
  db.prepare("INSERT INTO daily_spend (utc_day, sponsored_lamports) VALUES (?, '100000')").run(day)
  const b = core.begin({ clientIp: '198.51.100.99', nullifiers: ['nf-gw-e1'] })
  assert.equal(b.allowed, true)
  const auth = core.authorizeSpend({
    ipHash: b.ipHash,
    lockOwner: b.lockOwner,
    opKind: 'exec_escrow',
    nullifiers: ['nf-gw-e1'],
    sponsoredLamports: 0,
    selfPaying: true,
    hasUntrustedCpiTarget: true,
    maxRevertBurnLamports: 10_000,
    limits: {
      maxDailySponsoredLamports: 100_000,
      maxDailyRevertBurnLamports: 50_000,
      ipMaxSponsoredPerHour: 5,
      ipMaxSponsoredPerDay: 10,
      ipCooldownSec: 0,
      selfPayPerIpPer10m: 30,
    },
  })
  assert.equal(auth.allowed, true)
})

test('v2.0.0 Blast-Radius & Hybrid X-Wing Firewall: VaultGuard, PoolGuardian, Tag 0x18, and 1/2-capsule X-Wing cm2', async () => {
  const {
    ASSET_MODE_PRIVATE,
    ASSET_MODE_PUBLIC,
    MEMO_ENTRY_WIRE_LEN,
    TAG_TRIP_SOUNDNESS_CANARY,
    WITHDRAW_FLAG_UNWRAP_WSOL,
    XWING_CT_LEN,
    deriveGuardianPda,
    deriveVaultGuardPda,
    verifyShieldedCm2RelayerFee,
    parseTransactMeta,
  } = await import('../src/solana/audren.ts')
  const {
    deriveKeysFromSeed,
    exportFullViewingKey,
    encryptNoteMemo,
    encryptSelfNoteMemo,
    computeNoteCommitment,
    computeTransactEffBlinding,
    deriveAssetId,
    deriveStealthOwner,
    frFromBeBytesStrict,
    frToBeBytes,
  } = await import('@audren-xyz/sdk')

  const signer = makeSigner(77)
  const cfg = loadGatewayConfig({})
  const guardianPdaB58 = base58Encode(deriveGuardianPda(0, cfg.programId).address)
  const wsolVaultGuardB58 = base58Encode(deriveVaultGuardPda(0, WSOL_MINT_STR, cfg.programId).address)

  // 1. Tag 0x18 (TripSoundnessCanary) is rejected explicitly
  const canaryData = new Uint8Array(420)
  canaryData[0] = TAG_TRIP_SOUNDNESS_CANARY
  const canaryAccounts = Array.from({ length: 13 }, (_, idx) => ({
    pubkey: idx === 0 ? signer.pubkeyB58 : makePubkey(idx + 1).b58,
    isSigner: idx === 0,
    isWritable: idx === 0,
  }))
  assert.throws(
    () =>
      validateGatewaySubmission(
        { instructionDataB64: toBase64(canaryData), accounts: canaryAccounts },
        signer.pubkey,
        cfg,
      ),
    /TripSoundnessCanary \(Tag 0x18\)/,
  )

  // 2. Transact(PUBLIC) requires canonical writable VaultGuard at accounts[19]
  const wd = makeValidTransactPayload({
    payerB58: signer.pubkeyB58,
    assetMode: ASSET_MODE_PUBLIC,
    outputMask: 0,
    flags: WITHDRAW_FLAG_UNWRAP_WSOL,
    publicAmountOut: 1_000_000n,
  })
  assert.equal(validateGatewaySubmission(wd, signer.pubkey, cfg).transactMeta?.vaultGuard, wsolVaultGuardB58)
  const wdRoVg = {
    ...wd,
    accounts: wd.accounts.map((a, i) => (i === 19 ? { ...a, isWritable: false } : a)),
  }
  assert.throws(() => validateGatewaySubmission(wdRoVg, signer.pubkey, cfg), FirewallError)
  const wdBadVg = {
    ...wd,
    accounts: wd.accounts.map((a, i) => (i === 19 ? { ...a, pubkey: makePubkey(99).b58 } : a)),
  }
  assert.throws(() => validateGatewaySubmission(wdBadVg, signer.pubkey, cfg), FirewallError)

  // 3. ExecViaEscrow requires canonical writable VaultGuard at accounts[20] and blocks PoolGuardian/VaultGuard in router_accounts
  const ex = makeValidExecEscrowPayload({ payerB58: signer.pubkeyB58 })
  assert.equal(validateGatewaySubmission(ex, signer.pubkey, cfg).execMeta?.vaultGuardIn, wsolVaultGuardB58)
  const exRoVg = {
    ...ex,
    accounts: ex.accounts.map((a, i) => (i === 20 ? { ...a, isWritable: false } : a)),
  }
  assert.throws(() => validateGatewaySubmission(exRoVg, signer.pubkey, cfg), FirewallError)
  for (const forbidden of [guardianPdaB58, wsolVaultGuardB58]) {
    const exBadRouter = makeValidExecEscrowPayload({
      payerB58: signer.pubkeyB58,
      routerAccounts: [{ pubkey: forbidden, isSigner: false, isWritable: true }],
    })
    assert.throws(
      () => validateGatewaySubmission(exBadRouter, signer.pubkey, cfg),
      /cannot reference Audren custody/,
    )
  }

  // 4. Shielded cm2 relayer fee verifies 1-capsule AND 2-capsule X-Wing memos and rejects PQ symmetric self-memos
  const relayerKeys = deriveKeysFromSeed(new Uint8Array(32).fill(42))
  const relayerFvk = exportFullViewingKey(relayerKeys)
  const bobKeys = deriveKeysFromSeed(new Uint8Array(32).fill(99))
  const wsolBytes = base58Decode(WSOL_MINT_STR)
  const assetId = deriveAssetId(wsolBytes)
  const recipientEnc = encryptNoteMemo(bobKeys.fullAddress, 2_000_000n, wsolBytes)
  const feeEnc = encryptNoteMemo(relayerKeys.fullAddress, 500_000n, wsolBytes)

  // 2-capsule transfer: cm0 -> bob (kem bit 0), cm1 -> change (self), cm2 -> relayer fee (kem bit 2)
  const privTwoCap = makeValidTransactPayload({
    payerB58: signer.pubkeyB58,
    assetMode: ASSET_MODE_PRIVATE,
    outputMask: 0x07,
    kemMask: 0x05,
    nf0Byte: 17,
  })
  const twoCapData = new Uint8Array(Buffer.from(privTwoCap.instructionDataB64, 'base64'))
  const nf0Fr = frFromBeBytesStrict(twoCapData.subarray(204, 236))
  const feeCm2 = frToBeBytes(
    computeNoteCommitment(
      deriveStealthOwner(relayerKeys.spendPk, frFromBeBytesStrict(feeEnc.tweak)),
      assetId,
      500_000n,
      computeTransactEffBlinding(nf0Fr, 2, frFromBeBytesStrict(feeEnc.blinding)),
    ),
  )
  twoCapData.set(feeCm2, 332)
  twoCapData.set(recipientEnc.memoEntry, 412)
  twoCapData.set(feeEnc.memoEntry, 412 + 2 * MEMO_ENTRY_WIRE_LEN)
  twoCapData.set(recipientEnc.kemCt, 412 + 3 * MEMO_ENTRY_WIRE_LEN)
  twoCapData.set(feeEnc.kemCt, 412 + 3 * MEMO_ENTRY_WIRE_LEN + XWING_CT_LEN)
  const twoCapMeta = parseTransactMeta(
    twoCapData,
    privTwoCap.accounts.map((a) => ({
      pubkey: base58Decode(a.pubkey),
      isSigner: a.isSigner,
      isWritable: a.isWritable,
    })),
    cfg.programId,
  )
  assert.ok(twoCapMeta)
  assert.equal(twoCapMeta.kemCount, 2)
  const verifiedXWing = verifyShieldedCm2RelayerFee(relayerFvk, twoCapMeta)
  assert.deepEqual(verifiedXWing, { mint: WSOL_MINT_STR, amount: 500_000n })

  // Even using the relayer's own nk, PQ symmetric self-memo MUST be rejected on cm2
  const pqSelfEnc = encryptSelfNoteMemo(relayerFvk, 500_000n, wsolBytes)
  const pqSelfCm = frToBeBytes(
    computeNoteCommitment(
      deriveStealthOwner(relayerKeys.spendPk, frFromBeBytesStrict(pqSelfEnc.tweak)),
      assetId,
      500_000n,
      computeTransactEffBlinding(nf0Fr, 2, frFromBeBytesStrict(pqSelfEnc.blinding)),
    ),
  )
  const privSelfBase = makeValidTransactPayload({
    payerB58: signer.pubkeyB58,
    assetMode: ASSET_MODE_PRIVATE,
    outputMask: 0x04,
    kemMask: 0x00,
    nf0Byte: 17,
  })
  const pqSelfData = new Uint8Array(Buffer.from(privSelfBase.instructionDataB64, 'base64'))
  pqSelfData.set(pqSelfCm, 332)
  pqSelfData.set(pqSelfEnc.memoEntry, 412)
  const pqSelfMeta = parseTransactMeta(
    pqSelfData,
    privSelfBase.accounts.map((a) => ({
      pubkey: base58Decode(a.pubkey),
      isSigner: a.isSigner,
      isWritable: a.isWritable,
    })),
    cfg.programId,
  )
  assert.ok(pqSelfMeta)
  assert.equal(
    verifyShieldedCm2RelayerFee(relayerFvk, pqSelfMeta),
    null,
    'PQ symmetric self-memo MUST NOT pass X-Wing cm2 fee verification',
  )

  // 5. Economy 1-input (nf1==0) Token-2022 TransferHook withdraw allows SYSTEM_PROGRAM_ID in trailingHookAccounts
  const {
    SYSTEM_PROGRAM_ID: SDK_SYSTEM_PROGRAM_ID,
    TOKEN_2022_PROGRAM_ID: SDK_TOKEN_2022_PROGRAM_ID,
    ELGAMAL_REGISTRY_PROGRAM_ID: SDK_ELGAMAL_ID,
  } = await import('@audren-xyz/sdk')
  const hookWithdraw = makeValidTransactPayload({
    payerB58: signer.pubkeyB58,
    assetMode: ASSET_MODE_PUBLIC,
    outputMask: 0,
    publicAmountOut: 1_000_000n,
    nf0Byte: 71,
    nf1Byte: 0,
    mintB58: makePubkey(88).b58,
    tokenProgramB58: SDK_TOKEN_2022_PROGRAM_ID,
    extraAccounts: [
      { pubkey: makePubkey(89).b58, isSigner: false, isWritable: false },
      { pubkey: SDK_SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
  })
  assert.doesNotThrow(() => validateGatewaySubmission(hookWithdraw, signer.pubkey, cfg))

  // 6. WITHDRAW_FLAG_UNWRAP_WSOL rejects read-only unwrap PDA at accounts[20]
  const unwrapRo = makeValidTransactPayload({
    payerB58: signer.pubkeyB58,
    assetMode: ASSET_MODE_PUBLIC,
    outputMask: 0,
    flags: WITHDRAW_FLAG_UNWRAP_WSOL,
    publicAmountOut: 1_000_000n,
    nf0Byte: 72,
  })
  unwrapRo.accounts[20] = { ...unwrapRo.accounts[20], isWritable: false }
  assert.throws(() => validateGatewaySubmission(unwrapRo, signer.pubkey, cfg))

  // 7. loadRelayerFvk loads v2 FVK ({ spendPkHex, nkHex, xwingSeedHex }) and rejects invalid nk/seed
  const { loadRelayerFvk } = await import('../src/config.ts')
  const toHex = (b) => Buffer.from(b).toString('hex')
  assert.equal(
    loadRelayerFvk({
      RELAYER_FVK_JSON: JSON.stringify({
        spendPkHex: toHex(relayerKeys.spendPkBytes),
        nkHex: '00'.repeat(32), // all-zero nk invalid
        xwingSeedHex: toHex(relayerKeys.xwingSeed),
      }),
    }),
    null,
  )
  const loaded = loadRelayerFvk({
    RELAYER_FVK_JSON: JSON.stringify({
      spendPkHex: toHex(relayerKeys.spendPkBytes),
      nkHex: toHex(relayerKeys.nkBytes),
      xwingSeedHex: toHex(relayerKeys.xwingSeed),
    }),
  })
  assert.ok(loaded)
  assert.ok(loaded.shieldedAddress.startsWith('audpq1'))
  assert.ok(loaded.shortShieldedAddress.startsWith('aud1'))

  // 8. preInstructions rejects ELGAMAL_REGISTRY_PROGRAM_ID, programId, and nf0 PDA inside pre.accounts
  const preProg = makePubkey(190).b58
  const cfgWithPre = loadGatewayConfig({
    ALLOWED_PRE_IX_RULES_JSON: JSON.stringify([
      { programId: preProg, discriminatorPrefixHex: 'aabbccdd', maxDataLen: 32 },
    ]),
  })
  const execForPre = makeValidExecEscrowPayload({ payerB58: signer.pubkeyB58 })
  for (const forbiddenPreAcc of [
    SDK_ELGAMAL_ID,
    cfgWithPre.programId,
    execForPre.accounts[3].pubkey, // nf0 PDA
  ]) {
    assert.throws(
      () =>
        validateGatewaySubmission(
          {
            ...execForPre,
            preInstructions: [
              {
                programId: preProg,
                accounts: [{ pubkey: forbiddenPreAcc, isSigner: false, isWritable: false }],
                data: Buffer.from([0xaa, 0xbb, 0xcc, 0xdd]).toString('base64'),
              },
            ],
          },
          signer.pubkey,
          cfgWithPre,
        ),
      /cannot reference gateway fee payer/,
    )
  }
})

test('OpenPage rollover lookahead thresholds match audren-core v2 (bundle, sibling, memo, kem, nullifier)', async () => {
  const { planMissingOpenPageIxs } = await import('../src/solana/open-page.ts')
  const {
    listReferencedPageSlots,
    deriveBundlePda,
    deriveSiblingPda,
    deriveSubrootPda,
    deriveMemoPda,
    deriveKemPda,
    deriveNfPagePda,
  } = await import('../src/solana/audren.ts')
  const {
    AUDREN_PROGRAM_ID,
    OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT,
    OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT,
    OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
    OPEN_PAGE_KEM_LOOKAHEAD_SLOT,
    OPEN_PAGE_NF_LOOKAHEAD_SLOT,
  } = await import('@audren-xyz/sdk')

  assert.equal(OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT, 286n)
  assert.equal(OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT, 47n)
  assert.equal(OPEN_PAGE_MEMO_LOOKAHEAD_SLOT, 72n)
  assert.equal(OPEN_PAGE_KEM_LOOKAHEAD_SLOT, 6n)
  assert.equal(OPEN_PAGE_NF_LOOKAHEAD_SLOT, 540n)

  const payerB58 = signer.pubkeyB58
  const bundlePage = base58Encode(deriveBundlePda(0, 0n, AUDREN_PROGRAM_ID).address)
  const siblingPage = base58Encode(deriveSiblingPda(0, 0n, AUDREN_PROGRAM_ID).address)
  const subrootPage = base58Encode(deriveSubrootPda(0, 0n, AUDREN_PROGRAM_ID).address)
  const memoPage = base58Encode(deriveMemoPda(0, 0n, AUDREN_PROGRAM_ID).address)
  const kemPage = base58Encode(deriveKemPda(0, 0n, AUDREN_PROGRAM_ID).address)
  const nfPage = base58Encode(deriveNfPagePda(0, 0n, AUDREN_PROGRAM_ID).address)
  const nextBundle = base58Encode(deriveBundlePda(0, 1n, AUDREN_PROGRAM_ID).address)
  const nextKem = base58Encode(deriveKemPda(0, 1n, AUDREN_PROGRAM_ID).address)
  const nextNf = base58Encode(deriveNfPagePda(0, 1n, AUDREN_PROGRAM_ID).address)
  const initAcc = { owner: AUDREN_PROGRAM_ID, bytes: new Uint8Array(64) }
  const zeroCounters = {
    nextBundleIndex: 0n,
    nextSiblingIndex: 0n,
    subrootCount: 0n,
    nextMemoIndex: 0n,
    nextKemIndex: 0n,
    nfCount: 0n,
  }

  // 1. Bundle page at 285 -> rejected; at 286 -> accepted
  const pagesBundle = { bundlePage, siblingPage, subrootPage, memoPage, nfPage, kemPage: null, nextBundle, nextSibling: null, nextMemo: null, nextKem: null, nextNf: null }
  const slotsBundle = listReferencedPageSlots(pagesBundle)
  const accsBundle = slotsBundle.map((s) => (s.pda === nextBundle ? null : initAcc))
  for (const [b, ok] of [[285n, false], [286n, true]]) {
    const plan = planMissingOpenPageIxs({
      payerB58,
      poolId: 0,
      treeAcc: null,
      treeCounters: { ...zeroCounters, nextBundleIndex: b },
      pages: pagesBundle,
      pageSlots: slotsBundle,
      pageAccs: accsBundle,
      programId: AUDREN_PROGRAM_ID,
      outputCount: 1,
    })
    assert.equal(plan.ok, ok, `nextBundle at ${b} expected ok=${ok}`)
  }

  // 2. KEM page at 5/9 -> rejected; at 6/9 -> accepted
  const pagesKem = { bundlePage, siblingPage, subrootPage, memoPage, nfPage, kemPage, nextBundle: null, nextSibling: null, nextMemo: null, nextKem, nextNf: null }
  const slotsKem = listReferencedPageSlots(pagesKem)
  const accsKem = slotsKem.map((s) => (s.pda === nextKem ? null : initAcc))
  for (const [k, ok] of [[5n, false], [6n, true]]) {
    const plan = planMissingOpenPageIxs({
      payerB58,
      poolId: 0,
      treeAcc: null,
      treeCounters: { ...zeroCounters, nextKemIndex: k },
      pages: pagesKem,
      pageSlots: slotsKem,
      pageAccs: accsKem,
      programId: AUDREN_PROGRAM_ID,
      outputCount: 1,
      kemCount: 1,
    })
    assert.equal(plan.ok, ok, `nextKem at ${k} expected ok=${ok}`)
  }

  // 3. Nullifier page at 539/600 -> rejected; at 540/600 -> accepted
  const pagesNf = { bundlePage, siblingPage, subrootPage, memoPage, nfPage, kemPage: null, nextBundle: null, nextSibling: null, nextMemo: null, nextKem: null, nextNf }
  const slotsNf = listReferencedPageSlots(pagesNf)
  const accsNf = slotsNf.map((s) => (s.pda === nextNf ? null : initAcc))
  for (const [nf, ok] of [[539n, false], [540n, true]]) {
    const plan = planMissingOpenPageIxs({
      payerB58,
      poolId: 0,
      treeAcc: null,
      treeCounters: { ...zeroCounters, nfCount: nf },
      pages: pagesNf,
      pageSlots: slotsNf,
      pageAccs: accsNf,
      programId: AUDREN_PROGRAM_ID,
      outputCount: 1,
    })
    assert.equal(plan.ok, ok, `nextNf at ${nf}/600 expected ok=${ok}`)
  }
})

test('TRUSTED_TARGET_PROGRAMS grants trusted-CPI status to custom Solana programs, takes precedence over legacy AUDITED_SWAP_ROUTER_PROGRAMS, and fails closed on typos', () => {
  const customProg = base58Encode(new Uint8Array(32).fill(0x7a))
  const legacyProg = base58Encode(new Uint8Array(32).fill(0x7b))
  const cfgTrusted = loadGatewayConfig({
    CLUSTER: 'mainnet',
    RPC_URL: 'https://rpc.example.com',
    ALLOWED_TARGET_PROGRAMS: customProg,
    TRUSTED_TARGET_PROGRAMS: customProg,
    AUDITED_SWAP_ROUTER_PROGRAMS: legacyProg,
  })
  assert.equal(cfgTrusted.configErrors.length, 0)
  assert.equal(cfgTrusted.auditedSwapRouters.has(customProg), true)
  assert.equal(
    cfgTrusted.auditedSwapRouters.has(legacyProg),
    false,
    'setting TRUSTED_TARGET_PROGRAMS must take precedence instead of silently retaining legacy AUDITED_SWAP_ROUTER_PROGRAMS',
  )

  const cfgLegacyOnly = loadGatewayConfig({
    CLUSTER: 'mainnet',
    RPC_URL: 'https://rpc.example.com',
    AUDITED_SWAP_ROUTER_PROGRAMS: legacyProg,
  })
  assert.equal(cfgLegacyOnly.configErrors.length, 0)
  assert.equal(cfgLegacyOnly.auditedSwapRouters.has(legacyProg), true)

  const cfgBad = loadGatewayConfig({
    CLUSTER: 'mainnet',
    RPC_URL: 'https://rpc.example.com',
    TRUSTED_TARGET_PROGRAMS: 'not-a-valid-pubkey!!!',
  })
  assert.ok(cfgBad.configErrors.some((e) => /TRUSTED_TARGET_PROGRAMS/.test(e)))
  assert.equal(cfgBad.auditedSwapRouters.size, 0, 'invalid TRUSTED_TARGET_PROGRAMS must fail closed to empty set')
})
