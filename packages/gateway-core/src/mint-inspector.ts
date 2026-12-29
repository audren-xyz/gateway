/**
 * On-Chain Mint Inspector, Token-2022 Extension Parser, Exact Transfer-Fee Math & Price Oracle
 * for Arbitrary SPL & Token-2022 Support in `audren-gateway/v1`.
 */

import {
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT_DEVNET,
  USDC_MINT_MAINNET,
  USDS_MINT_MAINNET,
  USDT_MINT_MAINNET,
  WSOL_MINT,
} from "./pda.js";
import { fetchJsonBounded, JsonRpcClient, readAccountHeads, type RpcPriority } from "./bounded-fetch.js";
import { isPubkeyString, LruMap } from "./bounds.js";
import type { UpstreamBudget } from "./counter-store.js";
import { GatewayHttpError, UpstreamError } from "./errors.js";
import { TOKEN_ACCOUNT_READ_BYTES } from "./instruction-auth.js";

/**
 * Largest mint account the inspector reads. A mint whose data does not fit is reported unsupported:
 * its Token-2022 extension list cannot be walked to the end, so it is never treated as safe.
 */
export const MAX_INSPECTED_MINT_BYTES = 16_384;
const MINT_CACHE_ENTRIES = 1_024;
const PRICE_CACHE_ENTRIES = 256;

const T22_EXT_TRANSFER_FEE_CONFIG = 1;
const T22_EXT_DEFAULT_ACCOUNT_STATE = 6;
const T22_EXT_NON_TRANSFERABLE = 9;
const T22_EXT_PERMANENT_DELEGATE = 12;
const T22_EXT_TRANSFER_HOOK = 14;

export interface OnChainMintInfo {
  mint: string;
  tokenProgram: string;
  isToken2022: boolean;
  decimals: number;
  initialized: boolean;
  hasPermanentDelegate: boolean;
  isNonTransferable: boolean;
  defaultFrozen: boolean;
  hasTransferFee: boolean;
  transferFeeBps: number;
  transferFeeMax: bigint;
  /** Future scheduled fee rate when `TransferFeeConfig.newerTransferFee` differs and has not yet activated (or epoch is unknown). */
  scheduledTransferFeeBps?: number;
  scheduledTransferFeeMax?: bigint;
  /** Solana epoch at which `scheduledTransferFeeBps` activates (`newerTransferFee.epoch`), when scheduled. */
  transferFeeNewerEpoch?: bigint;
  /** Solana epoch used to resolve the active fee schedule, when known. */
  transferFeeCurrentEpoch?: bigint;
  /** Remaining slots in `transferFeeCurrentEpoch` (`slotsInEpoch - slotIndex`), when reported by `getEpochInfo`. */
  transferFeeSlotsRemainingInEpoch?: bigint;
  /** First slot of the epoch after `transferFeeCurrentEpoch`, when reported by `getEpochInfo`. */
  transferFeeNextEpochSlot?: bigint;
  /** True iff `TransferFeeConfig` has distinct older/newer fees at `newerEpoch > 0` and no Solana epoch was supplied. */
  transferFeeEpochUnknown?: boolean;
  hasTransferHook: boolean;
  /** Exact canonical ATA byte length (`165` SPL, `170`/`182`/`187` Token-2022 with extensions). */
  ataSpace: number;
  /** Non-empty when the on-chain Audren Vault rejects this mint (`7120 ForbiddenToken2022Ext` / `7132 FreezableMint` / non-transferable / frozen). */
  unsupportedReason?: string;
}

function isNonZero32(slice: Uint8Array): boolean {
  for (let i = 0; i < 32 && i < slice.length; i++) {
    if (slice[i] !== 0) return true;
  }
  return false;
}

/**
 * Pure parser for Classic SPL (`Tokenkeg...`) and Token-2022 (`TokenzQd...`) mint accounts.
 * Mirrors `program/src/helpers.rs::{validate_token_2022_mint,validate_classic_spl_mint}` + adds NonTransferable / TransferFeeConfig / ATA sizing.
 */
export function parseOnChainMintData(
  mint: string,
  owner: string,
  data: Uint8Array,
  currentEpoch?: number | bigint,
  slotsRemainingInEpoch?: number | bigint,
): OnChainMintInfo {
  const isToken2022 = owner === TOKEN_2022_PROGRAM_ID;
  if (owner !== SPL_TOKEN_PROGRAM_ID && !isToken2022) {
    return {
      mint,
      tokenProgram: owner,
      isToken2022: false,
      decimals: 0,
      initialized: false,
      hasPermanentDelegate: false,
      isNonTransferable: false,
      defaultFrozen: false,
      hasTransferFee: false,
      transferFeeBps: 0,
      transferFeeMax: 0n,
      transferFeeEpochUnknown: false,
      hasTransferHook: false,
      ataSpace: 165,
      unsupportedReason: `Account is owned by ${owner}, not Classic SPL Token or Token-2022.`,
    };
  }
  if (data.length < 82) {
    return {
      mint,
      tokenProgram: owner,
      isToken2022,
      decimals: 0,
      initialized: false,
      hasPermanentDelegate: false,
      isNonTransferable: false,
      defaultFrozen: false,
      hasTransferFee: false,
      transferFeeBps: 0,
      transferFeeMax: 0n,
      transferFeeEpochUnknown: false,
      hasTransferHook: false,
      ataSpace: isToken2022 ? 170 : 165,
      unsupportedReason: `Mint account data too short (${data.length} bytes).`,
    };
  }
  const decimals = data[44];
  const initialized = data[45] === 1;
  let hasPermanentDelegate = false;
  let isNonTransferable = false;
  let defaultFrozen = false;
  let hasTransferFee = false;
  let transferFeeBps = 0;
  let transferFeeMax = 0n;
  let scheduledTransferFeeBps: number | undefined;
  let scheduledTransferFeeMax: bigint | undefined;
  let transferFeeNewerEpoch: bigint | undefined;
  let transferFeeCurrentEpoch: bigint | undefined;
  let transferFeeEpochUnknown = false;
  let hasTransferHook = false;
  let unsupportedExtType: number | null = null;
  // Allowlisted safe Mint-only Token-2022 extensions (`program/src/helpers.rs`):
  // 1=TransferFeeConfig, 18=MetadataPointer, 19=TokenMetadata, 20=GroupPointer, 21=TokenGroup, 22=GroupMemberPointer, 23=TokenGroupMember.
  const ALLOWED_T22_EXTS = new Set([1, 18, 19, 20, 21, 22, 23]);

  if (isToken2022 && data.length > 166 && data[165] === 1) {
    const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
    let off = 166;
    while (off + 4 <= data.length) {
      const extType = dv.getUint16(off, true);
      const extLen = dv.getUint16(off + 2, true);
      const valStart = off + 4;
      const valEnd = valStart + extLen;
      if (extType === 0 && extLen === 0) break;
      if (valEnd > data.length) break;
      if (!ALLOWED_T22_EXTS.has(extType) && unsupportedExtType === null) {
        unsupportedExtType = extType;
      }

      if (extType === T22_EXT_PERMANENT_DELEGATE && extLen >= 32) {
        if (isNonZero32(data.subarray(valStart, valStart + 32))) {
          hasPermanentDelegate = true;
        }
      } else if (extType === T22_EXT_NON_TRANSFERABLE) {
        isNonTransferable = true;
      } else if (extType === T22_EXT_DEFAULT_ACCOUNT_STATE && extLen >= 1) {
        if (data[valStart] === 2) defaultFrozen = true;
      } else if (extType === T22_EXT_TRANSFER_HOOK && extLen >= 64) {
        if (isNonZero32(data.subarray(valStart + 32, valStart + 64))) {
          hasTransferHook = true;
        }
      } else if (extType === T22_EXT_TRANSFER_FEE_CONFIG && extLen >= 108) {
        // Layout: 32B feeConfigAuth, 32B withdrawAuth, 8B withheld,
        // olderTransferFee: [8B epoch, 8B maxFee, 2B bps],
        // newerTransferFee: [8B epoch, 8B maxFee, 2B bps]
        hasTransferFee = true;
        const olderMax = dv.getBigUint64(valStart + 72 + 8, true);
        const olderBps = dv.getUint16(valStart + 72 + 16, true);
        const newerEpoch = dv.getBigUint64(valStart + 90, true);
        const newerMax = dv.getBigUint64(valStart + 90 + 8, true);
        const newerBps = dv.getUint16(valStart + 90 + 16, true);
        const hasScheduledChange = (olderBps !== newerBps || olderMax !== newerMax) && newerEpoch > 0n;
        const validEpoch =
          typeof currentEpoch === "bigint"
            ? currentEpoch >= 0n
            : typeof currentEpoch === "number" && Number.isInteger(currentEpoch) && currentEpoch >= 0;
        if (validEpoch) {
          const ep = typeof currentEpoch === "bigint" ? currentEpoch : BigInt(currentEpoch!);
          transferFeeCurrentEpoch = ep;
          if (ep < newerEpoch) {
            transferFeeBps = olderBps;
            transferFeeMax = olderMax;
            if (hasScheduledChange) {
              scheduledTransferFeeBps = newerBps;
              scheduledTransferFeeMax = newerMax;
              transferFeeNewerEpoch = newerEpoch;
            }
          } else {
            transferFeeBps = newerBps;
            transferFeeMax = newerMax;
          }
          transferFeeEpochUnknown = false;
        } else if (!hasScheduledChange) {
          transferFeeBps = newerBps;
          transferFeeMax = newerMax;
          transferFeeEpochUnknown = false;
        } else {
          transferFeeBps = olderBps;
          transferFeeMax = olderMax;
          scheduledTransferFeeBps = newerBps;
          scheduledTransferFeeMax = newerMax;
          transferFeeNewerEpoch = newerEpoch;
          transferFeeEpochUnknown = true;
        }
      }
      off = valEnd;
    }
  }

  let ataSpace = 165;
  if (isToken2022) {
    // ImmutableOwner (170 B) + TransferFeeAmount (+12 B = 182 B) + TransferHookAccount (+5 B = 187 B)
    ataSpace = 170 + (hasTransferFee ? 12 : 0) + (hasTransferHook ? 5 : 0);
  }

  let unsupportedReason: string | undefined;
  if (!initialized) {
    unsupportedReason = "Mint account is not initialized.";
  } else if (hasPermanentDelegate) {
    unsupportedReason =
      "This Token-2022 mint has an active PermanentDelegate (its issuer can debit accounts), so the Audren Vault blocks it for custody safety.";
  } else if (isNonTransferable) {
    unsupportedReason = "This Token-2022 mint is NonTransferable (soulbound) and cannot be moved into or out of the Vault.";
  } else if (defaultFrozen) {
    unsupportedReason = "New token accounts for this mint initialize as Frozen by default and cannot settle automatically.";
  } else if (hasTransferHook) {
    unsupportedReason = "This Token-2022 mint enforces an external TransferHook extension outside the on-chain allowlist.";
  } else if (unsupportedExtType !== null) {
    unsupportedReason = `Token-2022 extension type ${unsupportedExtType} is outside the on-chain allowlist (TransferFeeConfig, MetadataPointer, TokenMetadata, GroupPointer, TokenGroup, GroupMemberPointer, TokenGroupMember).`;
  }

  const transferFeeSlotsRemainingInEpoch =
    typeof slotsRemainingInEpoch === "bigint" && slotsRemainingInEpoch >= 0n
      ? slotsRemainingInEpoch
      : typeof slotsRemainingInEpoch === "number" && Number.isInteger(slotsRemainingInEpoch) && slotsRemainingInEpoch >= 0
        ? BigInt(slotsRemainingInEpoch)
        : undefined;

  return {
    mint,
    tokenProgram: owner,
    isToken2022,
    decimals,
    initialized,
    hasPermanentDelegate,
    isNonTransferable,
    defaultFrozen,
    hasTransferFee,
    transferFeeBps,
    transferFeeMax,
    ...(scheduledTransferFeeBps !== undefined ? { scheduledTransferFeeBps, scheduledTransferFeeMax, transferFeeNewerEpoch } : {}),
    ...(transferFeeCurrentEpoch !== undefined ? { transferFeeCurrentEpoch } : {}),
    ...(transferFeeSlotsRemainingInEpoch !== undefined ? { transferFeeSlotsRemainingInEpoch } : {}),
    transferFeeEpochUnknown,
    hasTransferHook,
    ataSpace,
    unsupportedReason,
  };
}

/** Exact SPL Token-2022 transfer fee ceiling calculation (`ceil(gross * bps / 10_000)` capped at `maxFee`; `maxFee === 0n` caps fee at `0n`). */
export function computeToken2022TransferFee(gross: bigint, feeBps: number, maxFee?: bigint): bigint {
  if (gross <= 0n || feeBps <= 0) return 0n;
  if (maxFee !== undefined && maxFee <= 0n) return 0n;
  const bps = BigInt(Math.min(10_000, Math.max(0, feeBps)));
  if (bps === 10_000n) return maxFee !== undefined && gross > maxFee ? maxFee : gross;
  const raw = (gross * bps + 9_999n) / 10_000n;
  return maxFee !== undefined && raw > maxFee ? maxFee : raw;
}

/** What reaches the recipient of a transfer of `gross` after its Token-2022 transfer fee. */
export function netOfToken2022Fee(gross: bigint, feeBps: number, maxFee?: bigint): bigint {
  return gross - computeToken2022TransferFee(gross, feeBps, maxFee);
}

/** Slots before the end of an epoch in which a transaction that is prepared now may land in the next one. */
const EPOCH_BOUNDARY_SLOTS = 1_000n;

/** Whether a scheduled transfer fee can be in force by the time a transaction that is prepared now lands. */
export function scheduledTransferFeeMayApply(info: OnChainMintInfo): boolean {
  const { transferFeeCurrentEpoch: current, transferFeeNewerEpoch: newer, transferFeeSlotsRemainingInEpoch: slotsLeft } = info;
  if (info.scheduledTransferFeeBps === undefined) return false;
  if (info.transferFeeEpochUnknown || current === undefined || newer === undefined || newer <= current) return true;
  return newer === current + 1n && (slotsLeft === undefined || slotsLeft <= EPOCH_BOUNDARY_SLOTS);
}

/**
 * What reaches the recipient of a transfer of `gross` that is prepared now: `least`, also if a scheduled fee
 * takes over before it lands, and, when it is known at which slot one does, what it is `before` and `after`.
 */
export function netAtLanding(gross: bigint, info: OnChainMintInfo): { least: bigint; change?: { slot: number; before: bigint; after: bigint } } {
  const before = netOfToken2022Fee(gross, info.transferFeeBps, info.transferFeeMax);
  if (!scheduledTransferFeeMayApply(info)) return { least: before };
  const after = netOfToken2022Fee(gross, info.scheduledTransferFeeBps ?? 0, info.scheduledTransferFeeMax);
  const { transferFeeNextEpochSlot: slot } = info;
  return { least: after < before ? after : before, ...(slot === undefined ? {} : { change: { slot: Number(slot), before, after } }) };
}

/**
 * The smallest amount to send so that the recipient gets at least `desiredNet` after the Token-2022
 * transfer fee: whichever is less of paying the rate and paying the capped fee. A rate of 100% can only
 * be covered by its cap, so a `maxFee` is required for it. The result can be above what a token amount holds
 * (`u64`), which callers check.
 */
export function grossUpForToken2022Fee(desiredNet: bigint, feeBps: number, maxFee?: bigint): bigint {
  if (desiredNet <= 0n || feeBps <= 0) return desiredNet;
  if (maxFee !== undefined && maxFee <= 0n) return desiredNet;
  const capped = maxFee === undefined ? undefined : desiredNet + maxFee;
  const kept = 10_000n - BigInt(Math.min(10_000, feeBps));
  if (kept === 0n) {
    if (capped === undefined) throw new RangeError("A 100% transfer fee without a maximum leaves nothing for the recipient");
    return capped;
  }
  const byRate = (desiredNet * 10_000n + kept - 1n) / kept;
  return capped !== undefined && capped < byRate ? capped : byRate;
}

/** Verified USD-pegged stablecoins WITHOUT PermanentDelegate on each cluster. */
export function verifiedUsdStablecoinsForCluster(cluster: "mainnet-beta" | "devnet" | "localnet"): Set<string> {
  if (cluster === "mainnet-beta") {
    return new Set([USDC_MINT_MAINNET, USDT_MINT_MAINNET, USDS_MINT_MAINNET]);
  }
  return new Set([USDC_MINT_DEVNET]);
}

/** Well-known fallback mint info for offline unit tests (never overrides live RPC when an inspector is attached). */
export function offlineFallbackMintInfo(mint: string): OnChainMintInfo {
  if (mint === SYSTEM_PROGRAM_ID) {
    return {
      mint,
      tokenProgram: SYSTEM_PROGRAM_ID,
      isToken2022: false,
      decimals: 9,
      initialized: true,
      hasPermanentDelegate: false,
      isNonTransferable: false,
      defaultFrozen: false,
      hasTransferFee: false,
      transferFeeBps: 0,
      transferFeeMax: 0n,
      hasTransferHook: false,
      ataSpace: 0,
    };
  }
  if (mint === WSOL_MINT) {
    return {
      mint,
      tokenProgram: SPL_TOKEN_PROGRAM_ID,
      isToken2022: false,
      decimals: 9,
      initialized: true,
      hasPermanentDelegate: false,
      isNonTransferable: false,
      defaultFrozen: false,
      hasTransferFee: false,
      transferFeeBps: 0,
      transferFeeMax: 0n,
      hasTransferHook: false,
      ataSpace: 165,
    };
  }
  if (
    mint === USDC_MINT_MAINNET ||
    mint === USDT_MINT_MAINNET ||
    mint === USDS_MINT_MAINNET ||
    mint === USDC_MINT_DEVNET
  ) {
    return {
      mint,
      tokenProgram: SPL_TOKEN_PROGRAM_ID,
      isToken2022: false,
      decimals: 6,
      initialized: true,
      hasPermanentDelegate: false,
      isNonTransferable: false,
      defaultFrozen: false,
      hasTransferFee: false,
      transferFeeBps: 0,
      transferFeeMax: 0n,
      hasTransferHook: false,
      ataSpace: 165,
    };
  }
  return {
    mint,
    tokenProgram: SPL_TOKEN_PROGRAM_ID,
    isToken2022: false,
    decimals: 6,
    initialized: true,
    hasPermanentDelegate: false,
    isNonTransferable: false,
    defaultFrozen: false,
    hasTransferFee: false,
    transferFeeBps: 0,
    transferFeeMax: 0n,
    hasTransferHook: false,
    ataSpace: 165,
  };
}

/** Every lookup takes the priority of the request it is for (`"public"` unless stated): see `UpstreamBudget`. */
export interface MintAndAccountInspector {
  inspectMint(mint: string, priority?: RpcPriority): Promise<OnChainMintInfo>;
  /** Whether an account exists at `address` (lamports > 0) on the cluster. */
  accountExists(address: string, priority?: RpcPriority): Promise<boolean>;
  /**
   * The token account at `address`, extensions included, or `null` when nothing is there. Without it the
   * gateway knows of its fee accounts only whether they exist, not whether they can be paid.
   */
  readTokenAccount?(address: string, priority?: RpcPriority): Promise<{ owner: string; data: Uint8Array } | null>;
  getMinimumBalanceForRentExemption(space: number, priority?: RpcPriority): Promise<bigint>;
}

function unsupportedMint(mint: string, reason: string): OnChainMintInfo {
  return {
    mint,
    tokenProgram: SPL_TOKEN_PROGRAM_ID,
    isToken2022: false,
    decimals: 0,
    initialized: false,
    hasPermanentDelegate: false,
    isNonTransferable: false,
    defaultFrozen: false,
    hasTransferFee: false,
    transferFeeBps: 0,
    transferFeeMax: 0n,
    transferFeeEpochUnknown: false,
    hasTransferHook: false,
    ataSpace: 165,
    unsupportedReason: reason,
  };
}

const MINT_TTL_MS = 5 * 60_000;
const ABSENT_MINT_TTL_MS = 60_000;
/** How long a quote may use what was just read about a mint with a transfer fee, or about an account that did not exist. */
const RECENT_READ_TTL_MS = 5_000;
/** Rent is a parameter of the cluster that Solana changes from time to time, so it is read again this often. */
const RENT_CACHE_TTL_MS = 10 * 60_000;

/** The epoch Solana is in, and when it ends. */
interface LiveEpoch {
  epoch: number;
  slotsRemainingInEpoch?: bigint;
  nextEpochSlot?: bigint;
}

export class SolanaRpcMintInspector implements MintAndAccountInspector {
  private readonly rpc: JsonRpcClient;
  private readonly mintCache = new LruMap<string, { info: OnChainMintInfo; fetchedAtMs: number }>(MINT_CACHE_ENTRIES);
  private readonly rentCache = new LruMap<number, { lamports: bigint; fetchedAtMs: number; request: number }>(64);
  private rentRequests = 0;
  /** Addresses recently found not to exist, with when they were looked up. */
  private readonly absentMints = new LruMap<string, number>(MINT_CACHE_ENTRIES);
  /** Whether an account existed when it was last looked up. */
  private readonly accounts = new LruMap<string, { exists: boolean; fetchedAtMs: number }>(MINT_CACHE_ENTRIES);
  private lastEpoch: (LiveEpoch & { fetchedAtMs: number }) | null = null;
  private readonly knownMints: ReadonlySet<string>;

  /** `knownMints` are the mints the operator configured. Reads about any other mint can only use part of the RPC ceiling. */
  constructor(rpcUrl: string, fetchImpl?: typeof fetch, opts?: { budget?: UpstreamBudget; knownMints?: Iterable<string> }) {
    this.rpc = new JsonRpcClient({ url: rpcUrl, fetch: fetchImpl, budget: opts?.budget });
    this.knownMints = new Set([WSOL_MINT, USDC_MINT_MAINNET, USDT_MINT_MAINNET, USDS_MINT_MAINNET, USDC_MINT_DEVNET, ...(opts?.knownMints ?? [])]);
  }

  private async requireCurrentEpoch(priority: RpcPriority): Promise<LiveEpoch> {
    const now = Date.now();
    if (priority !== "relay" && this.lastEpoch && now - this.lastEpoch.fetchedAtMs < RECENT_READ_TTL_MS) return this.lastEpoch;
    const r = await this.rpc.call<{ epoch?: unknown; slotIndex?: unknown; slotsInEpoch?: unknown; absoluteSlot?: unknown }>(
      "getEpochInfo",
      [{ commitment: "confirmed" }],
      { priority },
    );
    if (typeof r?.epoch === "number" && Number.isInteger(r.epoch) && r.epoch >= 0) {
      let slotsRemainingInEpoch: bigint | undefined;
      let nextEpochSlot: bigint | undefined;
      if (
        typeof r.slotIndex === "number" &&
        Number.isInteger(r.slotIndex) &&
        r.slotIndex >= 0 &&
        typeof r.slotsInEpoch === "number" &&
        Number.isInteger(r.slotsInEpoch) &&
        r.slotsInEpoch >= r.slotIndex
      ) {
        slotsRemainingInEpoch = BigInt(r.slotsInEpoch - r.slotIndex);
        if (typeof r.absoluteSlot === "number" && Number.isSafeInteger(r.absoluteSlot) && r.absoluteSlot >= 0) {
          nextEpochSlot = BigInt(r.absoluteSlot) + slotsRemainingInEpoch;
        }
      }
      this.lastEpoch = { epoch: r.epoch, slotsRemainingInEpoch, nextEpochSlot, fetchedAtMs: now };
      return this.lastEpoch;
    }
    throw new UpstreamError({ upstream: "rpc", method: "getEpochInfo", kind: "malformed" });
  }

  async accountExists(address: string, priority: RpcPriority = "public"): Promise<boolean> {
    const now = Date.now();
    const known = priority === "relay" ? undefined : this.accounts.get(address);
    if (known && !known.exists && now - known.fetchedAtMs < RECENT_READ_TTL_MS) return false;
    try {
      const [head] = await readAccountHeads(this.rpc, [address], 0, { priority });
      this.accounts.set(address, { exists: head !== null, fetchedAtMs: now });
      return head !== null;
    } catch (err) {
      // An account that existed is taken to exist still when Solana cannot be asked. A relay always asks.
      if (known?.exists) return true;
      throw err;
    }
  }

  async readTokenAccount(address: string, priority: RpcPriority = "public"): Promise<{ owner: string; data: Uint8Array } | null> {
    const [head] = await readAccountHeads(this.rpc, [address], TOKEN_ACCOUNT_READ_BYTES, { priority });
    return head;
  }

  async inspectMint(mint: string, priority: RpcPriority = "public"): Promise<OnChainMintInfo> {
    if (mint === SYSTEM_PROGRAM_ID) {
      return offlineFallbackMintInfo(SYSTEM_PROGRAM_ID);
    }
    if (!isPubkeyString(mint)) {
      throw new GatewayHttpError(400, "INVALID_PUBKEY", "mint must be a base58 Solana address (32 bytes).");
    }
    const now = Date.now();
    const hit = this.mintCache.get(mint);
    // Mints without Token-2022 TransferFeeConfig have immutable decimals and extensions and are cached
    // for 5 minutes. A transfer fee can change at any time and with the epoch, so a relay always reads
    // such a mint live; quotes share one read for a few seconds.
    const ttlMs = !hit?.info.hasTransferFee ? MINT_TTL_MS : priority === "relay" ? 0 : RECENT_READ_TTL_MS;
    if (hit && now - hit.fetchedAtMs < ttlMs) return hit.info;

    // An address that is not a mint is remembered as such for a minute, so asking about nonexistent
    // mints costs one RPC call per address per minute, not one per request.
    const absentAt = this.absentMints.get(mint);
    if (absentAt !== undefined && now - absentAt < ABSENT_MINT_TTL_MS) {
      return unsupportedMint(mint, `Mint ${mint} does not exist on this cluster.`);
    }
    try {
      return await this.readMint(mint, priority === "public" && !this.knownMints.has(mint) ? "lookup" : priority, now);
    } catch (err) {
      // What cannot change is still true when Solana cannot be asked.
      if (hit && !hit.info.hasTransferFee) return hit.info;
      throw err;
    }
  }

  private async readMint(mint: string, priority: RpcPriority, now: number): Promise<OnChainMintInfo> {
    const [raw] = await readAccountHeads(this.rpc, [mint], MAX_INSPECTED_MINT_BYTES + 1, { priority });
    if (!raw) {
      this.absentMints.set(mint, now);
      return unsupportedMint(mint, `Mint ${mint} does not exist on this cluster.`);
    }
    this.absentMints.delete(mint);
    let info: OnChainMintInfo;
    if (raw.data.length > MAX_INSPECTED_MINT_BYTES) {
      info = unsupportedMint(mint, `Account ${mint} is larger than any mint this gateway inspects (${MAX_INSPECTED_MINT_BYTES} bytes).`);
    } else {
      info = parseOnChainMintData(mint, raw.owner, raw.data, undefined);
      if (info.transferFeeEpochUnknown) {
        let liveEpochInfo: LiveEpoch;
        try {
          liveEpochInfo = await this.requireCurrentEpoch(priority);
        } catch (err) {
          if (!(err instanceof UpstreamError)) throw err;
          liveEpochInfo = await this.requireCurrentEpoch(priority);
        }
        info = parseOnChainMintData(mint, raw.owner, raw.data, liveEpochInfo.epoch, liveEpochInfo.slotsRemainingInEpoch);
        if (liveEpochInfo.nextEpochSlot !== undefined) info = { ...info, transferFeeNextEpochSlot: liveEpochInfo.nextEpochSlot };
      }
    }
    this.mintCache.set(mint, { info, fetchedAtMs: now });
    return info;
  }

  async getMinimumBalanceForRentExemption(space: number, priority: RpcPriority = "public"): Promise<bigint> {
    if (!Number.isInteger(space) || space < 0 || space > 10 * 1024 * 1024) {
      throw new RangeError(`Invalid account space ${space}`);
    }
    const now = Date.now();
    const hit = this.rentCache.get(space);
    if (hit && now - hit.fetchedAtMs < RENT_CACHE_TTL_MS) return hit.lamports;
    const request = ++this.rentRequests;
    try {
      const r = await this.rpc.call<unknown>("getMinimumBalanceForRentExemption", [space], { priority });
      if (typeof r !== "number" || !Number.isSafeInteger(r) || r <= 0) {
        throw new UpstreamError({ upstream: "rpc", method: "getMinimumBalanceForRentExemption", kind: "malformed" });
      }
      // An answer that was overtaken by one to a later request is the older rent.
      const latest = this.rentCache.get(space);
      if (latest && latest.request > request) return latest.lamports;
      const lamports = BigInt(r);
      this.rentCache.set(space, { lamports, fetchedAtMs: now, request });
      return lamports;
    } catch (err) {
      // Rent changes only with an upgrade of Solana: the last value read is a better answer than none.
      const known = this.rentCache.get(space);
      if (known) return known.lamports;
      throw err;
    }
  }
}

export interface PriceOracle {
  /** Returns USD price per 1 whole token (or `null` if unavailable / unpriced / stale). */
  getUsdPrices(mints: string[]): Promise<Record<string, { priceUsd: number; timestampMs: number }>>;
}

/**
 * Live Jupiter Price API v3 oracle (`lite-api.jup.ag/price/v3` with `api.jup.ag/price/v3` fallback)
 * with a 60-second cache and strict sanity bounds.
 * A mint the oracle does not price is remembered for the same 60 seconds, so repeated quotes for it
 * cost no further upstream calls.
 */
export class JupiterPriceOracle implements PriceOracle {
  private readonly fetchImpl: typeof fetch;
  private readonly endpoints: string[];
  private readonly ttlMs: number;
  private readonly budget?: UpstreamBudget;
  private readonly cache = new LruMap<string, { priceUsd: number | null; timestampMs: number }>(PRICE_CACHE_ENTRIES);

  constructor(opts?: { fetch?: typeof fetch; endpoints?: string[]; ttlMs?: number; budget?: UpstreamBudget }) {
    this.fetchImpl = opts?.fetch ?? globalThis.fetch.bind(globalThis);
    this.endpoints = opts?.endpoints?.length ? [...opts.endpoints] : ["https://lite-api.jup.ag/price/v3", "https://api.jup.ag/price/v3"];
    this.ttlMs = opts?.ttlMs ?? 60_000;
    this.budget = opts?.budget;
  }

  async getUsdPrices(mints: string[]): Promise<Record<string, { priceUsd: number; timestampMs: number }>> {
    const now = Date.now();
    const out: Record<string, { priceUsd: number; timestampMs: number }> = {};
    const missing: string[] = [];
    for (const m of new Set(mints)) {
      if (!isPubkeyString(m)) continue;
      const hit = this.cache.get(m);
      if (hit && now - hit.timestampMs < this.ttlMs) {
        if (hit.priceUsd !== null) out[m] = { priceUsd: hit.priceUsd, timestampMs: hit.timestampMs };
      } else {
        missing.push(m);
      }
    }
    if (missing.length === 0) return out;
    let remaining = [...missing];
    let answered = false;
    for (const endpoint of this.endpoints) {
      if (remaining.length === 0) break;
      if (this.budget && !(await this.budget.tryConsume())) break;
      let body: unknown;
      try {
        body = await fetchJsonBounded(
          this.fetchImpl,
          `${endpoint}?ids=${encodeURIComponent(remaining.join(","))}`,
          { headers: { accept: "application/json" } },
          { upstream: "price-oracle", timeoutMs: 5_000, maxBytes: 64 * 1024 },
        );
      } catch (err) {
        if (!(err instanceof UpstreamError)) throw err;
        continue;
      }
      if (!body || typeof body !== "object" || Array.isArray(body)) continue;
      answered = true;
      const prices = body as Record<string, { usdPrice?: unknown } | null>;
      for (const m of remaining) {
        const rawPrice = Object.hasOwn(prices, m) ? prices[m]?.usdPrice : undefined;
        const p = typeof rawPrice === "number" || typeof rawPrice === "string" ? Number(rawPrice) : Number.NaN;
        if (Number.isFinite(p) && p > 0 && p < 10_000_000) {
          this.cache.set(m, { priceUsd: p, timestampMs: now });
          out[m] = { priceUsd: p, timestampMs: now };
        }
      }
      remaining = remaining.filter((m) => !(m in out));
    }
    if (answered) {
      for (const m of remaining) this.cache.set(m, { priceUsd: null, timestampMs: now });
    }
    return out;
  }
}
