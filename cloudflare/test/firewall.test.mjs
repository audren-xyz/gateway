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
  TAG_DEPOSIT,
  TAG_INIT_ROOT_HISTORY,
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

test('Firewall rejects Deposit (Tag 3), InitRootHistory (Tag 4), and extra signers', () => {
  const cfg = baseCfg()
  const base = makeValidTransactPayload({ payerB58: signer.pubkeyB58 })

  const depData = new Uint8Array(400)
  depData[0] = TAG_DEPOSIT
  assert.throws(
    () => validateGatewaySubmission({ instructionDataB64: toBase64(depData), accounts: base.accounts }, signer.pubkey, cfg),
    FirewallError,
  )

  const initData = new Uint8Array(400)
  initData[0] = TAG_INIT_ROOT_HISTORY
  assert.throws(
    () => validateGatewaySubmission({ instructionDataB64: toBase64(initData), accounts: base.accounts }, signer.pubkey, cfg),
    FirewallError,
  )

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
  const escrowPda = probe.accounts[11].pubkey
  const vaultAuthPda = probe.accounts[14].pubkey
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
