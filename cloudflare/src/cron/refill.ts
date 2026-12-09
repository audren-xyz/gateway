import type { GatewayConfig, RelayerSigner } from '../config'
import type { RelayGuardRpc } from '../guard-core'
import {
  CLASSIC_TOKEN_PROGRAM_ID,
  CLASSIC_TOKEN_PROGRAM_ID_STR,
  WSOL_MINT,
  base58Encode,
  buildAndSignV1Transaction,
  buildCloseAccountIx,
  buildCreateAtaIdempotentIx,
  buildUnsignedV1TransactionForSimulation,
  deriveAta,
  readSplTokenAccountAmount,
} from '../solana/codec'
import {
  confirmSignature,
  fetchMultipleAccounts,
  fetchMultipleAccountsWithContext,
  isDefiniteSendPreflightRejection,
  rpcCall,
  sendSignedTransaction,
  simulateV1Transaction,
  verifyRpcGenesisHash,
} from '../solana/rpc'

export const MIN_WSOL_UNWRAP_LAMPORTS = 5_000_000n
const REFILL_LOCK_TTL_MS = 120_000
const REFILL_TIMEOUT_GRACE_MS = 30_000
const REFILL_CU_LIMIT = 45_000
const REFILL_PRIORITY_FEE_LAMPORTS = 1_000n

export interface RefillResult {
  payerPubkey: string
  action: 'unwrapped' | 'sent_unconfirmed' | 'skipped_healthy' | 'skipped_low_wsol' | 'skipped_locked' | 'failed'
  signature?: string
  netGainLamports?: string
  reason?: string
}

/**
 * Zero-DEX WSOL-to-SOL hot fee-payer top-up (`ENABLE_REFILL_CRON` or `POST /v1/admin/refill`).
 *
 * Unwraps each hot fee-payer's canonical WSOL ATA back into native SOL using pure SPL
 * `CloseAccount` + `CreateAssociatedTokenAccountIdempotent` (simulated first for net positive
 * native SOL gain). Does NOT depend on any external DEX or swap aggregator.
 */
export async function runWsolRefill(params: {
  cfg: GatewayConfig
  signers: readonly RelayerSigner[]
  guard: RelayGuardRpc
  force?: boolean
}): Promise<RefillResult[]> {
  const { cfg, signers, guard, force = false } = params
  if (!cfg.rpcUrl || !cfg.sendRpcUrl || signers.length === 0) return []

  await verifyRpcGenesisHash(cfg.rpcUrl, cfg.cluster)
  if (cfg.sendRpcUrl !== cfg.rpcUrl) {
    await verifyRpcGenesisHash(cfg.sendRpcUrl, cfg.cluster, {
      extraHeaders: cfg.sendRpcHeaders,
      allowMethodNotFound: true,
    })
  }

  const results: RefillResult[] = []
  const wsolAtas = signers.map((s) => deriveAta(s.pubkey, CLASSIC_TOKEN_PROGRAM_ID, WSOL_MINT))
  const wsolAtaB58s = wsolAtas.map((a) => base58Encode(a))
  const probeAddrs = [...signers.map((s) => s.pubkeyB58), ...wsolAtaB58s]
  const infos = await fetchMultipleAccounts(cfg.rpcUrl, probeAddrs)

  for (let i = 0; i < signers.length; i++) {
    const signer = signers[i]!
    const wsolAta = wsolAtas[i]!
    const payerInfo = infos[i]
    const wsolInfo = infos[signers.length + i]

    const prePayerLamports = BigInt(payerInfo?.lamports ?? 0)
    if (!force && prePayerLamports >= cfg.refillMinLamports) {
      results.push({ payerPubkey: signer.pubkeyB58, action: 'skipped_healthy' })
      continue
    }

    const wsolBalance =
      wsolInfo?.owner === CLASSIC_TOKEN_PROGRAM_ID_STR
        ? readSplTokenAccountAmount(wsolInfo.bytes)
        : 0n
    if (wsolBalance < MIN_WSOL_UNWRAP_LAMPORTS) {
      results.push({
        payerPubkey: signer.pubkeyB58,
        action: 'skipped_low_wsol',
        reason: `WSOL balance ${wsolBalance.toString()} below unwrap floor ${MIN_WSOL_UNWRAP_LAMPORTS.toString()}`,
      })
      continue
    }

    const leaseId = crypto.randomUUID()
    const lockKey = `refill:${signer.pubkeyB58}`
    const acquired = await guard.acquireRefillLock({
      lockKey,
      leaseId,
      ttlMs: REFILL_LOCK_TTL_MS,
    })
    if (!acquired) {
      results.push({ payerPubkey: signer.pubkeyB58, action: 'skipped_locked' })
      continue
    }

    let keepGrace = false
    try {
      const ixs = [
        buildCloseAccountIx({
          account: wsolAta,
          destination: signer.pubkey,
          authority: signer.pubkey,
          tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
        }),
        buildCreateAtaIdempotentIx({
          payer: signer.pubkey,
          ata: wsolAta,
          owner: signer.pubkey,
          mint: WSOL_MINT,
          tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
        }),
      ]

      const txConfig = {
        computeUnitLimit: REFILL_CU_LIMIT,
        priorityFeeLamports: REFILL_PRIORITY_FEE_LAMPORTS,
      }
      let approvedBlockhash: string | null = null
      let netGainLamports = 0n
      let simFailedReason: string | null = null

      for (let attempt = 0; attempt < 3; attempt++) {
        const { value: bh } = await rpcCall<{ value: { blockhash: string } }>(
          cfg.rpcUrl,
          'getLatestBlockhash',
          [{ commitment: 'confirmed' }],
        )
        const unsignedTx = buildUnsignedV1TransactionForSimulation(
          signer.pubkey,
          bh.blockhash,
          ixs,
          txConfig,
        )
        const [preCtx, sim] = await Promise.all([
          fetchMultipleAccountsWithContext(cfg.rpcUrl, [signer.pubkeyB58]),
          simulateV1Transaction(cfg.rpcUrl, unsignedTx.wireBytes, [signer.pubkeyB58]),
        ])
        if (sim.err) {
          simFailedReason = 'Refill simulation reverted'
          break
        }
        if (preCtx.slot === null || sim.slot === null || preCtx.slot !== sim.slot) {
          simFailedReason = 'Refill pre-sim/sim slot skew'
          continue
        }
        if (!preCtx.accounts[0] || !sim.accounts[0]) {
          simFailedReason = 'Refill simulation missing payer account state'
          break
        }
        const livePreLamports = BigInt(preCtx.accounts[0].lamports)
        const postPayerLamports = BigInt(sim.accounts[0].lamports)
        if (postPayerLamports <= livePreLamports) {
          simFailedReason = 'Refill simulation did not produce a net native SOL gain'
          break
        }
        approvedBlockhash = bh.blockhash
        netGainLamports = postPayerLamports - livePreLamports
        simFailedReason = null
        break
      }

      if (!approvedBlockhash) {
        results.push({
          payerPubkey: signer.pubkeyB58,
          action: 'failed',
          reason: simFailedReason ?? 'Refill simulation failed',
        })
        continue
      }

      const finalTx = buildAndSignV1Transaction(signer.secret32, approvedBlockhash, ixs, txConfig)
      const localSig = finalTx.signature

      let rpcSig: string
      try {
        rpcSig = await sendSignedTransaction(cfg.sendRpcUrl, finalTx.wireBytes, cfg.sendRpcHeaders)
      } catch (sendErr) {
        // Non-definite send errors (network timeout, HTTP 5xx, ambiguous JSON-RPC errors) may have
        // dispatched the tx: hold the refill lock grace TTL and return `sent_unconfirmed` with the
        // locally derived signature so operators/monitors can reconcile it.
        if (!isDefiniteSendPreflightRejection(sendErr)) {
          keepGrace = true
          results.push({
            payerPubkey: signer.pubkeyB58,
            action: 'sent_unconfirmed',
            signature: localSig,
            netGainLamports: netGainLamports.toString(),
            reason: sendErr instanceof Error ? sendErr.message : 'Ambiguous refill send error',
          })
          continue
        }
        throw sendErr
      }
      if (rpcSig !== localSig) {
        keepGrace = true
        results.push({
          payerPubkey: signer.pubkeyB58,
          action: 'sent_unconfirmed',
          signature: localSig,
          netGainLamports: netGainLamports.toString(),
          reason: 'RPC returned mismatched signature for locally signed refill transaction',
        })
        continue
      }
      // Transaction was accepted by RPC; keep grace TTL if confirmation throws or times out.
      keepGrace = true
      const outcome = await confirmSignature(cfg.rpcUrl, localSig, 15_000, 500)
      if (outcome.status === 'reverted') {
        keepGrace = false
        results.push({
          payerPubkey: signer.pubkeyB58,
          action: 'failed',
          signature: localSig,
          reason: 'Refill transaction reverted on-chain',
        })
      } else if (outcome.status === 'timeout') {
        results.push({
          payerPubkey: signer.pubkeyB58,
          action: 'sent_unconfirmed',
          signature: localSig,
          netGainLamports: netGainLamports.toString(),
        })
      } else {
        keepGrace = false
        results.push({
          payerPubkey: signer.pubkeyB58,
          action: 'unwrapped',
          signature: localSig,
          netGainLamports: netGainLamports.toString(),
        })
      }
    } catch (err) {
      results.push({
        payerPubkey: signer.pubkeyB58,
        action: 'failed',
        reason: err instanceof Error ? err.message : 'Refill error',
      })
    } finally {
      await guard
        .releaseRefillLock({
          lockKey,
          leaseId,
          ...(keepGrace ? { graceTtlMs: REFILL_TIMEOUT_GRACE_MS } : {}),
        })
        .catch(() => {})
    }
  }

  return results
}
