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
  decodeLaneHeader,
  decodePoolState,
  deriveLanePda,
  deriveLaneRentVaultPda,
  derivePoolPda,
  planAutoOpenPages,
} from '../solana/audren'
import { base58Encode, buildAndSignV1Transaction } from '../solana/codec'
import { pageRentForKind, type RentFloors } from '../solana/open-page'
import {
  fetchLiveRentSchedule,
  fetchMultipleAccounts,
  isDefiniteSendPreflightRejection,
  rpcCall,
  sendSignedTransaction,
  simulateV1Transaction,
} from '../solana/rpc'

const LOOKAHEAD_MAX_PAGES_PER_TX = 4
const LOOKAHEAD_PRIORITY_FEE_LAMPORTS = 1_000n
const LOOKAHEAD_MIN_SIGNER_LAMPORTS = 1_000_000n

export interface OpenPageLookaheadSummary {
  poolsChecked: number
  lanesChecked: number
  pagesOpened: number
  signatures: string[]
}

/**
 * Optional proactive `OpenPage` lookahead cron (`ENABLE_OPEN_PAGE_LOOKAHEAD_CRON="true"`).
 *
 * Scans active lanes in `ALLOWED_POOL_IDS` and opens upcoming rollover pages (`>= 90%` occupancy)
 * STRICTLY when `LaneRentVault` covers 100% of page rent (`max_payer_deficit = 0n`), rotating
 * across funded configured signers so the hot fee payer never subsidizes page rent from its own SOL.
 */
export async function runOpenPageLookahead(params: {
  cfg: GatewayConfig
  signers: readonly RelayerSigner[]
  guard: RelayGuardRpc
}): Promise<OpenPageLookaheadSummary> {
  const { cfg, signers, guard } = params
  if (!cfg.rpcUrl || !cfg.sendRpcUrl || cfg.allowedPoolIdList.length === 0 || signers.length === 0) {
    return { poolsChecked: 0, lanesChecked: 0, pagesOpened: 0, signatures: [] }
  }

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
    return { poolsChecked: cfg.allowedPoolIdList.length, lanesChecked: 0, pagesOpened: 0, signatures: [] }
  }

  const floors: RentFloors = {
    laneRentVaultReserveFloor: rentSchedule.laneRentVaultReserveLamports,
    subRentFloor: rentSchedule.subtreePageRentLamports,
    srRentFloor: rentSchedule.subrootPageRentLamports,
    memoRentFloor: rentSchedule.memoPageRentLamports,
    nfPageRentFloor: rentSchedule.nfPageRentLamports,
  }

  let lanesChecked = 0
  let pagesOpened = 0
  let signerCursor = 0
  const signatures: string[] = []

  for (let pIdx = 0; pIdx < cfg.allowedPoolIdList.length; pIdx++) {
    const poolId = cfg.allowedPoolIdList[pIdx]!
    const poolAcc = poolAccs[pIdx]
    if (!poolAcc || poolAcc.owner !== cfg.programId || poolAcc.bytes.length === 0) continue

    let activeLanes = 0
    let poolPaused = 0
    try {
      const pool = decodePoolState(poolAcc.bytes)
      if (pool.poolId !== poolId) continue
      if (pool.paused >= PAUSE_HARD_FREEZE) continue
      poolPaused = pool.paused
      activeLanes = Math.min(16, Math.max(0, pool.activeLanes))
    } catch {
      continue
    }
    if (activeLanes === 0) continue

    const lanePdas: string[] = []
    const vaultPdas: string[] = []
    for (let laneId = 0; laneId < activeLanes; laneId++) {
      lanePdas.push(base58Encode(deriveLanePda(poolId, laneId, cfg.programId).address))
      vaultPdas.push(base58Encode(deriveLaneRentVaultPda(poolId, laneId, cfg.programId).address))
    }
    const laneAndVaultAccs = await fetchMultipleAccounts(cfg.rpcUrl, [...lanePdas, ...vaultPdas])

    const candidates: Array<{
      laneId: number
      pageKind: number
      pageSeq: bigint
      pda: string
      vaultPda: string
    }> = []

    for (let laneId = 0; laneId < activeLanes; laneId++) {
      lanesChecked++
      const laneAcc = laneAndVaultAccs[laneId]
      if (!laneAcc || laneAcc.owner !== cfg.programId || laneAcc.bytes.length === 0) continue
      let hdr
      try {
        hdr = decodeLaneHeader(laneAcc.bytes)
      } catch {
        continue
      }
      if (hdr.poolId !== poolId || hdr.laneId !== laneId) continue
      const targets = planAutoOpenPages({
        programId: cfg.programId,
        poolId,
        laneId,
        nextLeaf: hdr.nextLeaf,
        nfCount: hdr.nfCount,
        // Under PAUSE_SOFT, only whole-note full exits (0 new notes, up to 2 nullifiers) execute;
        // keep NullifierPage lookahead active so emergency exits avoid inline page rollover latency.
        numOutputs: poolPaused === PAUSE_SOFT ? 0 : 3,
        numNfs: 2,
      })
      for (const t of targets) {
        candidates.push({
          laneId,
          pageKind: t.pageKind,
          pageSeq: t.pageSeq,
          pda: t.pda,
          vaultPda: vaultPdas[laneId]!,
        })
      }
    }

    if (candidates.length === 0) continue

    const targetAccs = await fetchMultipleAccounts(
      cfg.rpcUrl,
      candidates.map((c) => c.pda),
      { dataSlice: { offset: 0, length: 0 } },
    )

    const vaultAvail = new Map<string, bigint>()
    for (let laneId = 0; laneId < activeLanes; laneId++) {
      const vAcc = laneAndVaultAccs[activeLanes + laneId]
      const raw = BigInt(vAcc?.lamports ?? 0)
      vaultAvail.set(
        vaultPdas[laneId]!,
        raw > floors.laneRentVaultReserveFloor ? raw - floors.laneRentVaultReserveFloor : 0n,
      )
    }

    const byLane = new Map<number, Array<{ pageKind: number; pageSeq: bigint }>>()
    for (let i = 0; i < candidates.length; i++) {
      const c = candidates[i]!
      const acc = targetAccs[i]
      if (acc && acc.owner === cfg.programId) continue
      const rent = pageRentForKind(c.pageKind, floors)
      const avail = vaultAvail.get(c.vaultPda) ?? 0n
      if (avail < rent) continue
      const list = byLane.get(c.laneId) ?? []
      if (list.length >= LOOKAHEAD_MAX_PAGES_PER_TX) continue
      vaultAvail.set(c.vaultPda, avail - rent)
      list.push({ pageKind: c.pageKind, pageSeq: c.pageSeq })
      byLane.set(c.laneId, list)
    }

    for (const [laneId, laneTargets] of byLane.entries()) {
      const leaseId = crypto.randomUUID()
      const lock = await guard.acquireOpenPageLock({
        poolId,
        laneIds: [laneId],
        leaseId,
        ttlMs: 30_000,
      })
      if (!lock.allowed) continue

      const signer = fundedSigners[signerCursor++ % fundedSigners.length]!
      const ixs = laneTargets.map((t) =>
        buildOpenPageSolanaIx({
          payer: signer.pubkeyB58,
          pageKind: t.pageKind,
          poolId,
          laneId,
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
        const tx = buildAndSignV1Transaction(signer.secret32, bh.blockhash, ixs, {
          computeUnitLimit: Math.min(1_400_000, cuLimit),
          priorityFeeLamports: LOOKAHEAD_PRIORITY_FEE_LAMPORTS,
        })
        const sim = await simulateV1Transaction(cfg.rpcUrl, tx.wireBytes, [])
        if (sim.err) continue
        let sig: string
        try {
          sig = await sendSignedTransaction(cfg.sendRpcUrl, tx.wireBytes, cfg.sendRpcHeaders)
        } catch (sendErr) {
          if (!isDefiniteSendPreflightRejection(sendErr)) keepGrace = true
          throw sendErr
        }
        keepGrace = true
        signatures.push(sig)
        pagesOpened += ixs.length
      } catch {
        // Best-effort lookahead; never fail the entire cron tick
      } finally {
        await guard
          .releaseOpenPageLock({
            poolId,
            laneIds: [laneId],
            leaseId,
            ...(keepGrace ? { graceTtlMs: OPEN_PAGE_GRACE_TTL_MS } : {}),
          })
          .catch(() => {})
      }
    }
  }

  return {
    poolsChecked: cfg.allowedPoolIdList.length,
    lanesChecked,
    pagesOpened,
    signatures,
  }
}
