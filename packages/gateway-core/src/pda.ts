/**
 * Canonical Solana Base58 + PDA Derivation for Zero-Indexer `gMA` Gateways (`audren2_*`).
 * Delegates directly to `@audren-xyz/sdk` for 100% single-source-of-truth parity with the on-chain program.
 */

import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  associatedTokenAddress,
  base58Decode,
  base58Encode,
  cardAtaPda,
  cardPda,
  checkpointRingPda,
  ctPagePda,
  DEFAULT_PROGRAM_ID,
  defiTicketPda,
  escrowAuthPda,
  findProgramAddress,
  imtShardPda,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  nfPagePda,
  poolConfigPda,
  proofBufPda,
  proofStatePda,
  rootHistPda,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT,
  USDC_MINT_DEVNET,
  USDS_MINT_MAINNET,
  USDT_MINT_MAINNET,
  assetVaultPda,
  vaultAtaPda,
  vaultAuthPda,
  WSOL_MINT,
} from "@audren-xyz/sdk";
import type { GmaAddressDeriver } from "./gma-sync.js";

export {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  assetVaultPda,
  base58Decode,
  base58Encode,
  cardAtaPda,
  cardPda,
  checkpointRingPda,
  ctPagePda,
  DEFAULT_PROGRAM_ID,
  defiTicketPda,
  escrowAuthPda,
  findProgramAddress,
  imtShardPda,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  nfPagePda,
  poolConfigPda,
  proofBufPda,
  proofStatePda,
  rootHistPda,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT_DEVNET,
  USDS_MINT_MAINNET,
  USDT_MINT_MAINNET,
  vaultAtaPda,
  vaultAuthPda,
  WSOL_MINT,
};

export const USDC_MINT_MAINNET = USDC_MINT;

/** A random non-zero u64 for the seeds of a new `ProofBuf` or `ProofState` address. */
export function randomPdaNonce(): bigint {
  const nonce = new BigUint64Array(1);
  crypto.getRandomValues(nonce);
  return nonce[0] | 1n;
}

export const deriveAssociatedTokenAddress = (
  owner: string,
  mint: string,
  tokenProgramId = SPL_TOKEN_PROGRAM_ID,
): string => associatedTokenAddress(owner, mint, tokenProgramId).address;

/** Canonical `GmaAddressDeriver` deriving exact Solana base58 PDAs for any Audren program ID & epoch. */
export function createGmaAddressDeriver(
  programId: string,
  opts?: { epoch?: number; poolPdaOverride?: string },
): GmaAddressDeriver {
  const epoch = opts?.epoch ?? 0;
  const maspPoolAddr =
    opts?.poolPdaOverride && opts.poolPdaOverride.length >= 32
      ? opts.poolPdaOverride
      : maspPoolPda(programId, epoch).address;
  return {
    programId,
    epoch,
    maspPoolPda: maspPoolAddr,
    poolConfigPda: poolConfigPda(programId, epoch).address,
    checkpointRingPda: checkpointRingPda(programId, epoch).address,
    leafPagePda: (pageId) => leafPagePda(programId, epoch, pageId),
    nfPagePda: (pageId) => nfPagePda(programId, epoch, pageId),
    memoPagePda: (pageId) => memoPagePda(programId, epoch, pageId),
    ctPagePda: (pageId) => ctPagePda(programId, epoch, pageId),
    imtShardPda: (shard) => imtShardPda(programId, epoch, shard),
  };
}
