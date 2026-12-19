/**
 * Canonical Solana Base58 + PDA Derivation for Zero-Indexer `gMA` Gateways (`audren_*`).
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

export const deriveMaspPoolPda = (programId: string, epoch = 0): string => maspPoolPda(programId, epoch).address;
export const derivePoolConfigPda = (programId: string, epoch = 0): string => poolConfigPda(programId, epoch).address;
export const deriveRootHistPda = (programId: string, epoch = 0): string => rootHistPda(programId, epoch).address;
export const deriveCheckpointRingPda = (programId: string, epoch = 0): string =>
  checkpointRingPda(programId, epoch).address;
export const deriveImtShardPda = (programId: string, epoch: number, shard: number): string =>
  imtShardPda(programId, epoch, shard).address;
export const deriveLeafPagePda = (programId: string, epoch: number, pageId: number): string =>
  leafPagePda(programId, epoch, pageId).address;
export const deriveNfPagePda = (programId: string, epoch: number, pageId: number): string =>
  nfPagePda(programId, epoch, pageId).address;
export const deriveMemoPagePda = (programId: string, epoch: number, pageId: number): string =>
  memoPagePda(programId, epoch, pageId).address;
export const deriveCtPagePda = (programId: string, epoch: number, pageId: number): string =>
  ctPagePda(programId, epoch, pageId).address;
export const deriveProofBufPda = (programId: string, authority: string, nonce: bigint): { address: string; bump: number } =>
  proofBufPda(programId, authority, nonce);
export const deriveProofStatePda = (programId: string, authority: string, nonce: bigint): { address: string; bump: number } =>
  proofStatePda(programId, authority, nonce);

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
