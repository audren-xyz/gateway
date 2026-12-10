import { DatabaseSync } from 'node:sqlite'
import { ed25519 } from '@noble/curves/ed25519.js'
import { RelayGuardCore } from '../src/guard-core.ts'
import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  DEFAULT_AUDREN_PROGRAM_ID_STR,
  EXEC_FLAG_FEE_ON_OUTPUT,
  EXEC_FLAG_OUT_KEM_CAPSULE,
  MEMO_ENTRY_WIRE_LEN,
  TAG_EXEC_VIA_ESCROW,
  TAG_TRANSACT,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  XWING_CT_LEN,
  deriveBundlePda,
  deriveEscrowPda,
  deriveKemPda,
  deriveMemoPda,
  deriveNfPagePda,
  deriveNullifierPda,
  derivePoolPda,
  deriveRentVaultPda,
  deriveRootsPda,
  deriveSiblingPda,
  deriveSubrootPda,
  deriveTreePda,
  deriveUnwrapPda,
  deriveVaultAuthPda,
  deriveVaultGuardPda,
} from '../src/solana/audren.ts'
import {
  CLASSIC_TOKEN_PROGRAM_ID,
  CLASSIC_TOKEN_PROGRAM_ID_STR,
  SYSTEM_PROGRAM_ID_STR,
  WSOL_MINT,
  WSOL_MINT_STR,
  base58Decode,
  base58Encode,
  deriveAta,
  toBase64,
} from '../src/solana/codec.ts'

export function createSqliteGuard() {
  const db = new DatabaseSync(':memory:')
  let txDepth = 0
  const sql = {
    exec(query, ...bindings) {
      const trimmed = query.trim()
      if (/^(SELECT|PRAGMA)\b/i.test(trimmed)) {
        const stmt = db.prepare(query)
        const rows = stmt.all(...bindings)
        return {
          toArray: () => rows,
          one: () => rows[0] ?? {},
        }
      }
      if (bindings.length === 0) {
        db.exec(query)
        return { toArray: () => [], one: () => ({}) }
      }
      const stmt = db.prepare(query)
      stmt.run(...bindings)
      return { toArray: () => [], one: () => ({}) }
    },
    transaction(fn) {
      if (txDepth > 0) {
        txDepth += 1
        try {
          return fn()
        } finally {
          txDepth -= 1
        }
      }
      txDepth = 1
      db.exec('BEGIN IMMEDIATE')
      try {
        const result = fn()
        db.exec('COMMIT')
        return result
      } catch (err) {
        try {
          db.exec('ROLLBACK')
        } catch {
          // ignore secondary rollback error
        }
        throw err
      } finally {
        txDepth = 0
      }
    },
  }
  const core = new RelayGuardCore(sql)
  const rpc = {
    hashClientIp: async (ip) => core.hashClientIp(ip),
    checkSponsorEligibility: async (req) => core.checkSponsorEligibility(req),
    begin: async (req) => core.begin(req),
    authorizeSpend: async (req) => core.authorizeSpend(req),
    commit: async (req) => core.commit(req),
    release: async (req) => core.release(req),
    recordPendingBroadcast: async (req) => core.recordPendingBroadcast(req),
    markPendingBroadcastSent: async (req) => core.markPendingBroadcastSent(req),
    cancelPendingBroadcast: async (req) => core.cancelPendingBroadcast(req),
    listPendingBroadcasts: async (opts) => core.listPendingBroadcasts(opts),
    getReconcileCursor: async () => core.getReconcileCursor(),
    setReconcileCursor: async (cursor) => core.setReconcileCursor(cursor),
    settlePendingBroadcast: async (req) => core.settlePendingBroadcast(req),
    pruneExpiredNullifiers: async (h) => core.pruneExpiredNullifiers(h),
    acquireOpenPageLock: async (req) => core.acquireOpenPageLock(req),
    renewOpenPageLock: async (req) => core.renewOpenPageLock(req),
    releaseOpenPageLock: async (req) => core.releaseOpenPageLock(req),
    acquireRefillLock: async (req) => core.acquireRefillLock(req),
    releaseRefillLock: async (req) => core.releaseRefillLock(req),
    stats: async (cap) => core.stats(BigInt(cap)),
  }
  return { db, core, rpc }
}

export function makeSigner(seedByte = 1) {
  const secret32 = new Uint8Array(32).fill(seedByte)
  const pubkey = ed25519.getPublicKey(secret32)
  const pubkeyB58 = base58Encode(pubkey)
  return {
    secret32,
    pubkey,
    pubkeyB58,
    secretB64: toBase64(secret32),
  }
}

export function makePubkey(fillByte) {
  const bytes = new Uint8Array(32).fill(fillByte)
  return { bytes, b58: base58Encode(bytes) }
}

export function makeSplTokenAccountBytes({
  mintB58,
  ownerB58,
  amount = 0n,
  delegateB58 = null,
  closeAuthorityB58 = null,
  state = 1,
}) {
  const buf = new Uint8Array(165)
  buf.set(base58Decode(mintB58), 0)
  buf.set(base58Decode(ownerB58), 32)
  const dv = new DataView(buf.buffer)
  dv.setBigUint64(64, amount, true)
  if (delegateB58) {
    dv.setUint32(72, 1, true)
    buf.set(base58Decode(delegateB58), 76)
  }
  buf[108] = state
  if (closeAuthorityB58) {
    dv.setUint32(129, 1, true)
    buf.set(base58Decode(closeAuthorityB58), 133)
  }
  return buf
}

export function makeValidTransactPayload({
  payerB58,
  programId = DEFAULT_AUDREN_PROGRAM_ID_STR,
  poolId = 0,
  vkId = 0,
  outputMask = 0x03,
  kemMask = 0,
  assetMode = ASSET_MODE_PRIVATE,
  flags = 0,
  nf0Byte = 11,
  nf1Byte = 0,
  publicAmountOut = 0n,
  relayerFee = 0n,
  mintB58 = WSOL_MINT_STR,
  tokenProgramB58 = CLASSIC_TOKEN_PROGRAM_ID_STR,
  recipientAccountB58 = null,
  feeRecipientB58 = null,
  extraAccounts = [],
}) {
  const outputCount = (outputMask & 1) + ((outputMask >> 1) & 1) + ((outputMask >> 2) & 1)
  const kemCount = (kemMask & 1) + ((kemMask >> 1) & 1) + ((kemMask >> 2) & 1)
  const ixData = new Uint8Array(
    412 + outputCount * MEMO_ENTRY_WIRE_LEN + kemCount * XWING_CT_LEN,
  )
  const dv = new DataView(ixData.buffer)
  ixData[0] = TAG_TRANSACT
  dv.setUint32(1, poolId, true)
  ixData[5] = vkId
  ixData[6] = outputMask
  ixData[7] = assetMode
  ixData[8] = flags
  ixData[9] = kemMask
  ixData[10] = 0 // ROOT_RING_SLOT
  ixData[11] = 0 // rootRingIdx
  const nf0 = new Uint8Array(32).fill(nf0Byte)
  const nf1 = nf1Byte ? new Uint8Array(32).fill(nf1Byte) : new Uint8Array(32)
  ixData.set(nf0, 204)
  ixData.set(nf1, 236)
  dv.setBigUint64(396, publicAmountOut, true)
  dv.setBigUint64(404, relayerFee, true)

  const accounts = [
    { pubkey: payerB58, isSigner: true, isWritable: true },
    { pubkey: base58Encode(derivePoolPda(poolId, programId).address), isSigner: false, isWritable: false },
    {
      pubkey: base58Encode(deriveRootsPda(poolId, programId).address),
      isSigner: false,
      isWritable: outputMask !== 0,
    },
    {
      pubkey: base58Encode(deriveNullifierPda(poolId, nf0, programId).address),
      isSigner: false,
      isWritable: true,
    },
    {
      pubkey: nf1Byte
        ? base58Encode(deriveNullifierPda(poolId, nf1, programId).address)
        : SYSTEM_PROGRAM_ID_STR,
      isSigner: false,
      isWritable: nf1Byte !== 0,
    },
    { pubkey: base58Encode(deriveTreePda(poolId, programId).address), isSigner: false, isWritable: true },
    {
      pubkey: base58Encode(deriveRentVaultPda(poolId, programId).address),
      isSigner: false,
      isWritable: true,
    },
    { pubkey: base58Encode(deriveBundlePda(poolId, 0n, programId).address), isSigner: false, isWritable: true },
    { pubkey: base58Encode(deriveSiblingPda(poolId, 0n, programId).address), isSigner: false, isWritable: true },
    { pubkey: base58Encode(deriveSubrootPda(poolId, 0n, programId).address), isSigner: false, isWritable: true },
    { pubkey: base58Encode(deriveMemoPda(poolId, 0n, programId).address), isSigner: false, isWritable: true },
    { pubkey: base58Encode(deriveNfPagePda(poolId, 0n, programId).address), isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID_STR, isSigner: false, isWritable: false },
  ]

  if (assetMode === ASSET_MODE_PUBLIC) {
    const unwrapWsol = (flags & WITHDRAW_FLAG_UNWRAP_WSOL) !== 0
    const vaultAuth = deriveVaultAuthPda(poolId, programId).address
    const mintBytes = base58Decode(mintB58)
    const tpBytes = base58Decode(tokenProgramB58)
    const vaultAta = deriveAta(vaultAuth, tpBytes, mintBytes)
    accounts.push(
      { pubkey: base58Encode(vaultAuth), isSigner: false, isWritable: false },
      { pubkey: mintB58, isSigner: false, isWritable: false },
      { pubkey: base58Encode(vaultAta), isSigner: false, isWritable: true },
      { pubkey: tokenProgramB58, isSigner: false, isWritable: false },
      { pubkey: recipientAccountB58 ?? makePubkey(44).b58, isSigner: false, isWritable: true },
      {
        pubkey:
          feeRecipientB58 ??
          (unwrapWsol
            ? payerB58
            : base58Encode(deriveAta(base58Decode(payerB58), tpBytes, mintBytes))),
        isSigner: false,
        isWritable: true,
      },
      {
        pubkey: base58Encode(deriveVaultGuardPda(poolId, mintBytes, programId).address),
        isSigner: false,
        isWritable: true,
      },
    )
    if (unwrapWsol) {
      accounts.push({
        pubkey: base58Encode(deriveUnwrapPda(poolId, nf0, programId).address),
        isSigner: false,
        isWritable: true,
      })
    }
  }

  if (kemCount > 0) {
    accounts.push({
      pubkey: base58Encode(deriveKemPda(poolId, 0n, programId).address),
      isSigner: false,
      isWritable: true,
    })
  }

  for (const a of extraAccounts) accounts.push(a)

  return {
    instructionDataB64: toBase64(ixData),
    accounts,
  }
}

export function makeValidExecEscrowPayload({
  payerB58,
  programId = DEFAULT_AUDREN_PROGRAM_ID_STR,
  poolId = 0,
  vkId = 0,
  shardId = 0,
  changeMask = 0x01,
  feeOnOutput = false,
  hasOutKem = false,
  nf0Byte = 21,
  amountIn = 1_000_000n,
  minAmountOut = 900_000n,
  relayerFee = 0n,
  mintInB58 = WSOL_MINT_STR,
  mintOutB58 = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  tokenProgInB58 = CLASSIC_TOKEN_PROGRAM_ID_STR,
  tokenProgOutB58 = CLASSIC_TOKEN_PROGRAM_ID_STR,
  targetProgramId = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
  feeRecipientB58 = null,
  routerAccounts = [{ pubkey: makePubkey(88).b58, isSigner: false, isWritable: false }],
}) {
  const changeCount = (changeMask & 1) + ((changeMask >> 1) & 1)
  const routerIx = new Uint8Array([1, 2, 3, 4])
  const kemBytes = hasOutKem ? XWING_CT_LEN : 0
  const ixData = new Uint8Array(623 + routerIx.length + changeCount * MEMO_ENTRY_WIRE_LEN + kemBytes)
  const dv = new DataView(ixData.buffer)
  ixData[0] = TAG_EXEC_VIA_ESCROW
  dv.setUint32(1, poolId, true)
  ixData[5] = vkId
  ixData[6] = shardId
  ixData[7] = changeMask
  ixData[8] = (feeOnOutput ? EXEC_FLAG_FEE_ON_OUTPUT : 0) | (hasOutKem ? EXEC_FLAG_OUT_KEM_CAPSULE : 0)
  ixData[9] = 0 // ROOT_RING_SLOT
  ixData[10] = 0 // rootRingIdx
  const nf0 = new Uint8Array(32).fill(nf0Byte)
  ixData.set(nf0, 203)
  dv.setBigUint64(427, amountIn, true)
  dv.setBigUint64(435, minAmountOut, true)
  dv.setBigUint64(443, relayerFee, true)
  ixData.set(new Uint8Array(32).fill(9), 483) // non-zero outBlinding
  dv.setUint16(621, routerIx.length, true)
  ixData.set(routerIx, 623)

  const vaultAuth = deriveVaultAuthPda(poolId, programId).address
  const escrow = deriveEscrowPda(poolId, shardId, programId).address
  const mintInBytes = base58Decode(mintInB58)
  const mintOutBytes = base58Decode(mintOutB58)
  const tpInBytes = base58Decode(tokenProgInB58)
  const tpOutBytes = base58Decode(tokenProgOutB58)
  const vaultIn = deriveAta(vaultAuth, tpInBytes, mintInBytes)
  const escrowIn = deriveAta(escrow, tpInBytes, mintInBytes)
  const vaultOut = deriveAta(vaultAuth, tpOutBytes, mintOutBytes)
  const escrowOut = deriveAta(escrow, tpOutBytes, mintOutBytes)

  const accounts = [
    { pubkey: payerB58, isSigner: true, isWritable: true },
    { pubkey: base58Encode(derivePoolPda(poolId, programId).address), isSigner: false, isWritable: false },
    { pubkey: base58Encode(deriveRootsPda(poolId, programId).address), isSigner: false, isWritable: true },
    { pubkey: base58Encode(deriveNullifierPda(poolId, nf0, programId).address), isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID_STR, isSigner: false, isWritable: false },
    { pubkey: base58Encode(deriveTreePda(poolId, programId).address), isSigner: false, isWritable: true },
    { pubkey: base58Encode(deriveRentVaultPda(poolId, programId).address), isSigner: false, isWritable: true },
    { pubkey: base58Encode(deriveBundlePda(poolId, 0n, programId).address), isSigner: false, isWritable: true },
    { pubkey: base58Encode(deriveSiblingPda(poolId, 0n, programId).address), isSigner: false, isWritable: true },
    { pubkey: base58Encode(deriveSubrootPda(poolId, 0n, programId).address), isSigner: false, isWritable: true },
    { pubkey: base58Encode(deriveMemoPda(poolId, 0n, programId).address), isSigner: false, isWritable: true },
    { pubkey: base58Encode(deriveNfPagePda(poolId, 0n, programId).address), isSigner: false, isWritable: true },
    { pubkey: base58Encode(escrow), isSigner: false, isWritable: true },
    { pubkey: targetProgramId, isSigner: false, isWritable: false },
    { pubkey: SYSTEM_PROGRAM_ID_STR, isSigner: false, isWritable: false },
    { pubkey: base58Encode(vaultAuth), isSigner: false, isWritable: false },
    { pubkey: mintInB58, isSigner: false, isWritable: false },
    { pubkey: base58Encode(vaultIn), isSigner: false, isWritable: true },
    { pubkey: base58Encode(escrowIn), isSigner: false, isWritable: true },
    { pubkey: tokenProgInB58, isSigner: false, isWritable: false },
    {
      pubkey: base58Encode(deriveVaultGuardPda(poolId, mintInBytes, programId).address),
      isSigner: false,
      isWritable: true,
    },
  ]

  if (relayerFee > 0n && !feeOnOutput) {
    accounts.push({
      pubkey:
        feeRecipientB58 ?? base58Encode(deriveAta(base58Decode(payerB58), tpInBytes, mintInBytes)),
      isSigner: false,
      isWritable: true,
    })
  }

  accounts.push(
    { pubkey: base58Encode(vaultAuth), isSigner: false, isWritable: false },
    { pubkey: mintOutB58, isSigner: false, isWritable: false },
    { pubkey: base58Encode(vaultOut), isSigner: false, isWritable: true },
    { pubkey: base58Encode(escrowOut), isSigner: false, isWritable: true },
    { pubkey: tokenProgOutB58, isSigner: false, isWritable: false },
  )

  if (relayerFee > 0n && feeOnOutput) {
    accounts.push({
      pubkey:
        feeRecipientB58 ?? base58Encode(deriveAta(base58Decode(payerB58), tpOutBytes, mintOutBytes)),
      isSigner: false,
      isWritable: true,
    })
  }

  if (hasOutKem) {
    accounts.push({
      pubkey: base58Encode(deriveKemPda(poolId, 0n, programId).address),
      isSigner: false,
      isWritable: true,
    })
  }

  for (const a of routerAccounts) accounts.push(a)

  return {
    instructionDataB64: toBase64(ixData),
    accounts,
  }
}

export function makeClassicMintBytes(decimals = 6, freezeAuthorityB58 = null) {
  const b = new Uint8Array(82)
  b[44] = decimals
  b[45] = 1 // isInitialized
  if (freezeAuthorityB58) {
    new DataView(b.buffer).setUint32(46, 1, true)
    b.set(base58Decode(freezeAuthorityB58), 50)
  }
  return b
}

export function makeMockExecCtx() {
  const promises = []
  return {
    waitUntil(p) {
      promises.push(p)
    },
    async flush() {
      await Promise.allSettled(promises)
    },
  }
}

export function makeClassicWsolAtaB58(ownerB58) {
  return base58Encode(deriveAta(base58Decode(ownerB58), CLASSIC_TOKEN_PROGRAM_ID, WSOL_MINT))
}
