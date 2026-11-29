import type {
  GatewayHooks,
  GatewayRequestContext,
  HookDecision,
  InnocenceProofPayload,
  PreBroadcastTxSummary,
} from '../../types'

export interface PoiVerifierOptions {
  /** Trusted Association Set Provider (ASP) identifier(s). */
  acceptedAspIds: readonly string[]
  /** Function returning whether an ASP root hex is current/accepted for the given `aspId`. */
  isAcceptedAspRoot: (aspId: string, aspRootHex: string) => Promise<boolean> | boolean
  /**
   * Cryptographic verifier for the ZK Proof-of-Innocence bytes against the ASP root.
   *
   * Security note: Because `PreBroadcastTxSummary` intentionally omits nullifier hashes,
   * production `verifyProof` implementations MUST cryptographically bind the PoI proof to
   * transaction-specific public inputs (`tx.recipientAccount`, `tx.publicAmountOut`,
   * `tx.targetProgramId`) or a single-use server-issued challenge to prevent cross-tx replay.
   */
  verifyProof: (
    proof: InnocenceProofPayload,
    tx: PreBroadcastTxSummary,
  ) => Promise<boolean> | boolean
  /** Operations requiring Proof-of-Innocence (`['withdraw', 'exec_escrow']` by default). */
  requiredOps?: readonly PreBroadcastTxSummary['op'][]
}

/**
 * Example `onBeforeBroadcast` recipe: Layer 2 Privacy Pools Proof-of-Innocence (ASP) Gate.
 *
 * Consumes the optional `innocenceProof` field defined in Gateway v1 (`POST /v1/relay/submit`)
 * so compliant operators can require cryptographic proof that spent shielded notes descend from
 * a clean Association Set without breaking the zero-protocol-change Audren boundary.
 */
export function createPoiVerifierHook(options: PoiVerifierOptions): GatewayHooks {
  const aspIds = new Set(options.acceptedAspIds)
  const requiredOps = new Set<PreBroadcastTxSummary['op']>(
    options.requiredOps ?? ['withdraw', 'exec_escrow'],
  )

  return {
    async onBeforeBroadcast(
      _ctx: GatewayRequestContext,
      tx: PreBroadcastTxSummary,
    ): Promise<HookDecision> {
      if (!requiredOps.has(tx.op)) return { allow: true }

      const proof = tx.innocenceProof
      if (!proof || !aspIds.has(proof.aspId) || !/^[0-9a-f]{64}$/i.test(proof.aspRootHex)) {
        return {
          allow: false,
          status: 403,
          code: 'POLICY_DENIED',
          error: 'Request denied by operator policy.',
        }
      }

      try {
        const rootOk = await options.isAcceptedAspRoot(proof.aspId, proof.aspRootHex.toLowerCase())
        if (!rootOk) {
          return {
            allow: false,
            status: 403,
            code: 'POLICY_DENIED',
            error: 'Request denied by operator policy.',
          }
        }
        const proofOk = await options.verifyProof(proof, tx)
        if (!proofOk) {
          return {
            allow: false,
            status: 403,
            code: 'POLICY_DENIED',
            error: 'Request denied by operator policy.',
          }
        }
        return { allow: true }
      } catch {
        return {
          allow: false,
          status: 503,
          code: 'SCREENING_UNAVAILABLE',
          error: 'Screening service unavailable.',
        }
      }
    },
  }
}
