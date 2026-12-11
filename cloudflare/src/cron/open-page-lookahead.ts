import {
  LOW_BALANCE_LAMPORTS,
  OPEN_PAGE_GRACE_TTL_MS,
  type GatewayConfig,
  type RelayerSigner,
} from '../config'
import type { RelayGuardRpc } from '../guard-core'
import {
  PAUSE_HARD_FREEZE,
  PAUSE_SOFT,
  buildOpenPageSolanaIx,
  computeOpenPageIxCuLimit,
  decodePoolState,
  decodeTreeStateWithOptionalStable,
  derivePoolPda,
  deriveRentVaultPda,
  deriveTreePda,
  planAutoOpenPages,
} from '../solana/audren'
import {
  base58Encode,
  buildAndSignV1Transaction,
  buildUnsignedV1TransactionForSimulation,
} from '../solana/codec'
import { pageRentForKind, type RentFloors } from '../solana/open-page'
import {
  fetchLiveRentSchedule,
  fetchMultipleAccounts,
  isDefiniteSendPreflightRejection,
  rpcCall,
  sendSignedTransaction,
  simulateV1Transaction,
  verifyRpcGenesisHash,
} from '../solana/rpc'

const LOOKAHEAD_MAX_PAGES_PER_TX = 6
const LOOKAHEAD_PRIORITY_FEE_LAMPORTS = 1_000n
const LOOKAHEAD_MIN_SIGNER_LAMPORTS = 1_000_000n

export interface OpenPageLookaheadSummary {
  poolsChecked: number
  lanesChecked: number
  /** Count of `OpenPage` instructions submitted to RPC (best-effort; confirmation is asynchronous). */
  pagesSubmitted: number
  signatures: string[]
}

/**
 * Optional proactive `OpenPage` (`0x11`) lookahead cron (`ENABLE_OPEN_PAGE_LOOKAHEAD_CRON="true"`).
 *
 * Scans each unified H = 26 `TreeState` in `ALLOWED_POOL_IDS` and opens upcoming rollover pages
 * (exact on-chain lookahead thresholds: `286/318` bundle/subroot, `47/53` sibling, `72/80` memo,
 * `540/600` nullifier, `6/9` KEM) STRICTLY when `RentVault` covers 100% of remaining page deficit
 * (`max_payer_deficit = 0n`), so hot fee payers never subsidize page rent from their own SOL.
 */
export async function runOpenPageLookahead(params: {
  cfg: GatewayConfig
  signers: readonly RelayerSigner[]
  guard: RelayGuardRpc
}): Promise<OpenPageLookaheadSummary> {
  const { cfg, signers, guard } = params
  if (!cfg.rpcUrl || !cfg.sendRpcUrl || cfg.allowedPoolIdList.length === 0 || signers.length === 0) {
    return { poolsChecked: 0, lanesChecked: 0, pagesSubmitted: 0, signatures: [] }
  }

  // Codex R10 #11: Verify upstream RPC cluster genesis BEFORE reading PoolState / populating
  // `RENT_CACHE` so a misconfigured RPC can never poison the shared rent/VK cache used by `/v1/info`.
  await verifyRpcGenesisHash(cfg.rpcUrl, cfg.cluster)

  const poolPdas = cfg.allowedPoolIdList.map((id) =>
    base58Encode(derivePoolPda(id, cfg.programId).address),
  )
  const [poolAccs, signerAccs, rentSchedule] = await Promise.all([
    fetchMultipleAccounts(cfg.rpcUrl, poolPdas),
    fetchMultipleAccounts(
      cfg.rpcUrl,
      signers.map((s) => s.pubkeyB58),
      { dataSlice: { offset: 0, length: 0 } },
    ),
    fetchLiveRentSchedule(cfg.rpcUrl, cfg.programId, cfg.allowedPoolIdList[0] ?? 0),
  ])

  const healthySigners: Array<{ signer: RelayerSigner; lamports: bigint }> = []
  const fallbackSigners: Array<{ signer: RelayerSigner; lamports: bigint }> = []
  for (let i = 0; i < signers.length; i++) {
    const lamports = BigInt(signerAccs[i]?.lamports ?? 0)
    if (lamports >= LOW_BALANCE_LAMPORTS) {
      healthySigners.push({ signer: signers[i]!, lamports })
    } else if (lamports >= LOOKAHEAD_MIN_SIGNER_LAMPORTS) {
      fallbackSigners.push({ signer: signers[i]!, lamports })
    }
  }
  const fundedSigners = (healthySigners.length > 0 ? healthySigners : fallbackSigners)
    .sort((a, b) => (b.lamports > a.lamports ? 1 : b.lamports < a.lamports ? -1 : 0))
    .map((entry) => entry.signer)
  if (fundedSigners.length === 0) {
    return { poolsChecked: cfg.allowedPoolIdList.length, lanesChecked: 0, pagesSubmitted: 0, signatures: [] }
  }

  const floors: RentFloors = {
    rentVaultReserveFloor: rentSchedule.rentVaultReserveLamports,
    bundleRentFloor: rentSchedule.bundlePageRentLamports,
    siblingRentFloor: rentSchedule.siblingPageRentLamports,
    subrootRentFloor: rentSchedule.subrootPageRentLamports,
    memoRentFloor: rentSchedule.memoPageRentLamports,
    kemRentFloor: rentSchedule.kemPageRentLamports,
    nfPageRentFloor: rentSchedule.nfPageRentLamports,
  }

  let lanesChecked = 0
  let pagesSubmitted = 0
  let signerCursor = 0
  const signatures: string[] = []

  for (let pIdx = 0; pIdx < cfg.allowedPoolIdList.length; pIdx++) {
    const poolId = cfg.allowedPoolIdList[pIdx]!
    const poolAcc = poolAccs[pIdx]
    if (!poolAcc || poolAcc.owner !== cfg.programId || poolAcc.bytes.length === 0) continue

    let poolPaused = 0
    try {
      const pool = decodePoolState(poolAcc.bytes)
      if (pool.poolId !== poolId) continue
      if (pool.paused >= PAUSE_HARD_FREEZE) continue
      poolPaused = pool.paused
    } catch {
      continue
    }

    const treePda = base58Encode(deriveTreePda(poolId, cfg.programId).address)
    const vaultPda = base58Encode(deriveRentVaultPda(poolId, cfg.programId).address)
    const [treeAcc, vaultAcc] = await fetchMultipleAccounts(cfg.rpcUrl, [treePda, vaultPda])
    if (!treeAcc || treeAcc.owner !== cfg.programId || treeAcc.bytes.length === 0) continue
    lanesChecked++

    let tree
    try {
      tree = decodeTreeStateWithOptionalStable(treeAcc.bytes)
    } catch {
      continue
    }
    if (tree.poolId !== poolId) continue

    const softPaused = poolPaused === PAUSE_SOFT
    const targets = planAutoOpenPages({
      programId: cfg.programId,
      poolId,
      tree,
      numBundles: softPaused ? 0 : 1,
      numSiblings: softPaused ? 0 : 1,
      numMemos: softPaused ? 0 : 3,
      numKems: softPaused ? 0 : 2,
      numNfs: 2,
    })
    if (targets.length === 0) continue

    const targetAccs = await fetchMultipleAccounts(
      cfg.rpcUrl,
      targets.map((c) => c.pda),
      { dataSlice: { offset: 0, length: 0 } },
    )

    let avail = BigInt(vaultAcc?.lamports ?? 0)
    avail = avail > floors.rentVaultReserveFloor ? avail - floors.rentVaultReserveFloor : 0n

    const poolTargets: Array<{ pageKind: number; pageSeq: bigint }> = []
    for (let i = 0; i < targets.length; i++) {
      const c = targets[i]!
      const acc = targetAccs[i]
      if (acc && acc.owner === cfg.programId) continue
      const rent = pageRentForKind(c.pageKind, floors)
      // Codex R11 #15: Charge only the remaining deficit above any lamports already prefunded on the PDA.
      const existingLamports = BigInt(acc?.lamports ?? 0)
      const deficit = rent > existingLamports ? rent - existingLamports : 0n
      if (avail < deficit) continue
      if (poolTargets.length >= LOOKAHEAD_MAX_PAGES_PER_TX) break
      avail -= deficit
      poolTargets.push({ pageKind: c.pageKind, pageSeq: c.pageSeq })
    }
    if (poolTargets.length === 0) continue

    const leaseId = crypto.randomUUID()
    const lock = await guard.acquireOpenPageLock({
      poolId,
      laneIds: [0],
      leaseId,
      ttlMs: 30_000,
    })
    if (!lock.allowed) continue

    const signer = fundedSigners[signerCursor++ % fundedSigners.length]!
    const ixs = poolTargets.map((t) =>
      buildOpenPageSolanaIx({
        payer: signer.pubkeyB58,
        pageKind: t.pageKind,
        poolId,
        pageSeq: t.pageSeq,
        maxPayerDeficit: 0n,
        programId: cfg.programId,
      }),
    )

    let keepGrace = false
    try {
      const cuLimit = ixs.reduce((sum, ix) => sum + computeOpenPageIxCuLimit(ix, cfg.programId), 15_000)
      const { value: bh } = await rpcCall<{ value: { blockhash: string } }>(
        cfg.rpcUrl,
        'getLatestBlockhash',
        [{ commitment: 'confirmed' }],
      )
      const txConfig = {
        computeUnitLimit: Math.min(1_400_000, cuLimit),
        priorityFeeLamports: LOOKAHEAD_PRIORITY_FEE_LAMPORTS,
      }
      const unsignedTx = buildUnsignedV1TransactionForSimulation(
        signer.pubkey,
        bh.blockhash,
        ixs,
        txConfig,
      )
      const sim = await simulateV1Transaction(cfg.rpcUrl, unsignedTx.wireBytes, [])
      if (sim.err) continue
      await verifyRpcGenesisHash(cfg.rpcUrl, cfg.cluster)
      if (cfg.sendRpcUrl !== cfg.rpcUrl) {
        await verifyRpcGenesisHash(cfg.sendRpcUrl, cfg.cluster, {
          extraHeaders: cfg.sendRpcHeaders,
          allowMethodNotFound: true,
        })
      }
      const tx = buildAndSignV1Transaction(signer.secret32, bh.blockhash, ixs, txConfig)
      const localSig = tx.signature
      let rpcSig: string
      try {
        rpcSig = await sendSignedTransaction(cfg.sendRpcUrl, tx.wireBytes, cfg.sendRpcHeaders)
      } catch (sendErr) {
        if (!isDefiniteSendPreflightRejection(sendErr)) {
          keepGrace = true
          signatures.push(localSig)
        }
        throw sendErr
      }
      keepGrace = true
      signatures.push(localSig)
      if (rpcSig !== localSig) {
        continue
      }
      pagesSubmitted += ixs.length
    } catch {
      // Best-effort lookahead; never fail the entire cron tick
    } finally {
      await guard
        .releaseOpenPageLock({
          poolId,
          laneIds: [0],
          leaseId,
          ...(keepGrace ? { graceTtlMs: OPEN_PAGE_GRACE_TTL_MS } : {}),
        })
        .catch(() => {})
    }
  }

  return {
    poolsChecked: cfg.allowedPoolIdList.length,
    lanesChecked,
    pagesSubmitted,
    signatures,
  }
}
