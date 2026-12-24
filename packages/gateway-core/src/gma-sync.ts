/**
 * Zero-Indexer `getMultipleAccounts` (`gMA`) Sync Engine.
 *
 * Reconstructs BOTH the `O(1)` `889,192,448`-note/epoch Redundant 4-ary `16×16` Commitment Forest
 * AND ALL `256` Depth-30 `SHA-256` Indexed Nullifier Merkle Tree shards (`ImtShard`) purely via
 * standard Solana `getMultipleAccounts` (`MaspPool`, `PoolConfig`, `LeafPage`, `NullifierPage`,
 * `CompactMemoPage`, `CiphertextPage`, and touched `ImtShard`s) — cryptographically verifying EVERY
 * consensus root on-chain with ZERO external indexer!
 */

import {
  AudrenLedgerState,
  bytesEqual,
  bytesToHex,
  COMPACT_MEMO_CAP,
  COMPACT_MEMO_PAGE_SIZE,
  computeLedgerSnapshotId,
  CT_PAGE_CAP,
  CT_PAGE_SIZE,
  ImtClient,
  imtActiveDepth,
  ImtShardClient,
  LEAF_PAGE_CAP,
  LEAF_PAGE_SIZE,
  NF_PAGE_CAP,
  parseCheckpointRing,
  parseImtShard,
  parseMaspPool,
  parsePoolConfig,
  POOL_CFG_AUTH_VERSION_V1,
  RedundantForestClient,
  sha256Slices,
  VerifiedLedgerPageCache,
  type DigestKb,
  type PdaResult,
} from "@audren-xyz/sdk";
import { base64ToBytes, JsonRpcClient, LEDGER_BATCH_MAX_BYTES } from "./bounded-fetch.js";
import { LruMap } from "./bounds.js";
import type { UpstreamBudget } from "./counter-store.js";
import { GatewayHttpError, UpstreamError } from "./errors.js";
import type { LedgerPageRef, LedgerPageState } from "./ledger-rent.js";

/** Fill of a page, in percent, from which the page after it is worth opening ahead of need. */
export const PREOPEN_FILL_PCT = 85;
/** Forest snapshots memoised per verified ledger state (each one costs a full replay of the leaf log). */
const FOREST_SNAPSHOT_CACHE_SIZE = 8;
const SYNC_FAILURE_BACKOFF_MS = 1_000;
const HIST_OPS_CAP = 256;
const HIST_MERGES_CAP = 64;
const MERKLE_DEPTH_4ARY = 11;

/**
 * Computes exact cumulative `RootHistory` merge counts (`cumMerges[k]` = total carry merges executed
 * across appends `0..k-1`), mirroring `program/src/helpers.rs::append_note_to_masp` 1-to-1.
 */
function computeCumulativeForestMerges(nextSeq: number): Uint32Array {
  const cum = new Uint32Array(nextSeq + 1);
  const digits = new Uint8Array(MERKLE_DEPTH_4ARY);
  let totalMerges = 0;
  for (let i = 0; i < nextSeq; i++) {
    let merged = false;
    for (let k = 0; k < MERKLE_DEPTH_4ARY; k++) {
      if (digits[k] === 4) {
        digits[k] = 0;
        if (k + 1 < MERKLE_DEPTH_4ARY) digits[k + 1] += 1;
        merged = true;
        break;
      }
    }
    if (merged) totalMerges += 1;
    digits[0] += 1;
    cum[i + 1] = totalMerges;
  }
  return cum;
}
/** X-Wing mails one `CiphertextPage` holds (8). */
export const CT_PAGE_MAILS = CT_PAGE_CAP;

/** Who a ledger read is for: a relay the operator will pay for, or a public read route. */
export type LedgerReadPriority = "public" | "relay";

export interface GmaAccountProvider {
  getMultipleAccounts(addresses: string[], opts?: { priority?: LedgerReadPriority }): Promise<Array<Uint8Array | null>>;
  /**
   * Optional program-owner-verified batch read: returns account data only when `acc.owner === expectedOwner`
   * (or `null` when absent; throws if a populated account is owned by another program).
   * Required before `GmaSyncEngine` looks up or promotes completed pages in its session page cache.
   */
  getMultipleAccountsOwned?(
    addresses: string[],
    expectedOwner: string,
    opts?: { priority?: LedgerReadPriority },
  ): Promise<Array<Uint8Array | null>>;
}

/**
 * Most ledger pages (leaf + nullifier + memo + ciphertext) one sync reads. The page counts come from
 * accounts an RPC supplies, so they are bounded before any key array is built from them.
 */
export const MAX_SYNCED_LEDGER_PAGES = 8_192;

export interface GmaAddressDeriver {
  programId: string;
  epoch: number;
  maspPoolPda: string;
  poolConfigPda: string;
  checkpointRingPda?: string;
  leafPagePda(pageId: number): PdaResult;
  nfPagePda(pageId: number): PdaResult;
  memoPagePda(pageId: number): PdaResult;
  ctPagePda(pageId: number): PdaResult;
  imtShardPda(shard: number): PdaResult;
}

export interface GmaSyncSnapshot {
  epoch: number;
  forestRootHex: string;
  /** Alias of `forestRootHex` for clean `audren-gateway/v1` API compatibility. */
  cmRootHex: string;
  /** SHA-256 commitment across all 256 `ImtShard` roots (`64` hex chars). */
  nfRootHex: string;
  nextSeq: number;
  nfCount: number;
  leafPageSeq: number;
  nfPageSeq: number;
  memoPageSeq: number;
  ctPageSeq: number;
  leafPageFillPct: number;
  memoPageFillPct: number;
  ctPageFillPct: number;
  paused: number;
  checkpointSeqs: number[];
  lastCheckpointSlot: string;
  minCkptIntervalSlots: string;
  /** Which ledger pages exist around the cursor. */
  pages: LedgerPageState;
  /** Pages the next settlements need that do not exist: a missing active page, or the page after one that is almost full. */
  pagesToOpen: LedgerPageRef[];
  /** Versioned snapshot digest binding program, epoch, nextSeq, nfCount, active page cursors, authVersion, auth counts, and rolling chain heads. */
  snapshotId: string;
}

function hashAllImtRoots(imt: ImtClient): Uint8Array {
  const roots = imt.shards.map((s) => s.root());
  return sha256Slices(...roots);
}

export interface RawLedgerPagesCache {
  epoch: number;
  snapshotId: string;
  poolData: Uint8Array;
  cfgData: Uint8Array;
  ckptData: Uint8Array | null;
  leafPages: Uint8Array[];
  nfPages: Uint8Array[];
  memoPages: Array<Uint8Array | null>;
  ctPages: Array<Uint8Array | null>;
}

export class GmaSyncEngine {
  private readonly provider: GmaAccountProvider;
  readonly addrs: GmaAddressDeriver;
  private ledger: AudrenLedgerState | null = null;
  private rawPages: RawLedgerPagesCache | null = null;
  private forest = new RedundantForestClient();
  private imt = new ImtClient();
  private forestRootHex = bytesToHex(this.forest.snapshotHash());
  private nfRootHex = bytesToHex(hashAllImtRoots(this.imt));
  private nextSeq = 0;
  private cumMerges: Uint32Array = new Uint32Array(1);
  private nfCount = 0;
  private leafPageSeq = 0;
  private nfPageSeq = 0;
  private memoPageSeq = 0;
  private ctPageSeq = 0;
  private leafFillPct = 0;
  private memoFillPct = 0;
  private ctFillPct = 0;
  private pages: LedgerPageState = {
    leafPages: 0,
    nextLeafPageExists: false,
    activeMemoPageExists: false,
    nextMemoPageExists: false,
    activeMemoCount: 0,
    activeCtPageExists: false,
    nextCtPageExists: false,
  };
  private paused = 0;
  private checkpointSeqs: number[] = [];
  private lastCheckpointSlot = 0n;
  private minCkptIntervalSlots = 0n;
  private lastSyncedAtMs = 0;
  /** When the read behind the current snapshot was started, and the last time this gateway changed the ledger itself. */
  private readStartedAtMs = 0;
  private changedAtMs = 0;
  private lastFailure: { atMs: number; error: unknown; priority: LedgerReadPriority } | null = null;
  private inflightPriority: LedgerReadPriority = "relay";
  private spentNullifierHex = new Set<string>();
  private readonly forestSnapshots = new LruMap<number, { forestRoots: DigestKb[]; forestBasePos: Uint32Array }>(
    FOREST_SNAPSHOT_CACHE_SIZE,
  );
  private inflightSync: Promise<GmaSyncSnapshot> | null = null;
  private inflightStartedAtMs = 0;
  private snapshotId = "";
  private readonly pageCache = new VerifiedLedgerPageCache();

  constructor(provider: GmaAccountProvider, addrs: GmaAddressDeriver) {
    this.provider = provider;
    this.addrs = addrs;
  }

  /** Clears the session-only verified completed-page cache (e.g. on operator reset or tests). */
  clearPageCache(): void {
    this.pageCache.clear();
  }

  getImt(): ImtClient {
    return this.imt;
  }

  getForest(): RedundantForestClient {
    return this.forest;
  }

  getLedger(): AudrenLedgerState | null {
    return this.ledger;
  }

  getRawPages(): RawLedgerPagesCache | null {
    return this.rawPages;
  }

  /**
   * Reconstruct the exact 256-slot Redundant Forest snapshot `(forestRoots, forestBasePos)`
   * at `targetSeq` (or the current live snapshot when `targetSeq === 0xffffffff` or `=== nextSeq`).
   * Used by pre-upload WASM proof verification so historical `RootHistory` / `CheckpointRing` proofs verify locally!
   *
   * When `opts.useCheckpoint` is supplied, mirrors on-chain `load_forest_from_checkpoint` vs
   * `load_forest_at_target_seq` (`program/src/helpers.rs`) strictly:
   * - `useCheckpoint === true`: requires an explicit `targetSeq !== 0xffffffff` present in `CheckpointRing`.
   * - `useCheckpoint === false`: requires `targetSeq === 0xffffffff` or `nextSeq - targetSeq <= 256` (`RootHistory`).
   */
  getForestSnapshotAt(
    targetSeq: number,
    opts?: { useCheckpoint?: boolean },
  ): { forestRoots: DigestKb[]; forestBasePos: Uint32Array } | null {
    if (!this.ledger) return null;
    const useCheckpoint = opts?.useCheckpoint;
    if (useCheckpoint === true) {
      if (targetSeq === 0xffff_ffff) return null;
      if (!Number.isInteger(targetSeq) || targetSeq < 0 || targetSeq > this.ledger.leaves.length || targetSeq > this.nextSeq) {
        return null;
      }
      if (!this.checkpointSeqs.includes(targetSeq)) return null;
      if (targetSeq === this.nextSeq) {
        return {
          forestRoots: this.forest.forestRoots(),
          forestBasePos: this.forest.forestBasePos(),
        };
      }
    } else {
      if (targetSeq === 0xffff_ffff || targetSeq === this.nextSeq) {
        return {
          forestRoots: this.forest.forestRoots(),
          forestBasePos: this.forest.forestBasePos(),
        };
      }
      if (!Number.isInteger(targetSeq) || targetSeq < 0 || targetSeq > this.ledger.leaves.length || targetSeq > this.nextSeq) {
        return null;
      }
      // Mirror on-chain `load_forest_at_target_seq` (`program/src/helpers.rs`):
      // Dual-Ring `RootHistory` retains BOTH `HIST_OPS_CAP = 256` op entries AND `HIST_MERGES_CAP = 64` merge deltas
      // (yielding 168 guaranteed minimum, 168–200 saturated appends depending on carry density).
      const mergesNeeded =
        (this.cumMerges[this.nextSeq] ?? 0) - (this.cumMerges[targetSeq] ?? 0);
      const withinHistoryWindow =
        this.nextSeq - targetSeq <= HIST_OPS_CAP && mergesNeeded <= HIST_MERGES_CAP;
      const isPinnedCheckpoint = useCheckpoint === undefined && this.checkpointSeqs.includes(targetSeq);
      if (!withinHistoryWindow && !isPinnedCheckpoint) {
        return null;
      }
    }
    const cached = this.forestSnapshots.get(targetSeq);
    if (cached) return cached;
    const f = new RedundantForestClient();
    for (let i = 0; i < targetSeq; i++) {
      f.append(this.ledger.leaves[i]);
    }
    const snap = {
      forestRoots: f.forestRoots(),
      forestBasePos: f.forestBasePos(),
    };
    this.forestSnapshots.set(targetSeq, snap);
    return snap;
  }

  /** O(1) check whether a 32-byte nullifier is recorded in the last verified ledger snapshot. */
  isNullifierSpent(nf: Uint8Array): boolean {
    return this.spentNullifierHex.has(bytesToHex(nf));
  }

  /**
   * Length in bytes of the longest IMT non-membership witness any shard of the last verified ledger
   * produces (`72 + 32 x` the deepest shard's active depth).
   */
  maxImtWitnessBytes(): number {
    let depth = 0;
    for (const shard of this.imt.shards) depth = Math.max(depth, imtActiveDepth(shard.nextIdx()));
    return 72 + depth * 32;
  }

  /** Milliseconds since the last verified sync, or `Infinity` before the first one. */
  ledgerAgeMs(nowMs = Date.now()): number {
    return this.ledger && this.lastSyncedAtMs > 0 ? nowMs - this.lastSyncedAtMs : Number.POSITIVE_INFINITY;
  }

  /**
   * Reads the ledger afresh and returns the non-membership witness(es) a settlement of `nf1` (and
   * `nf2`) needs now. A nullifier that turns out to be spent, because another spend of the same note
   * landed since the request was checked, is `409 NULLIFIER_ALREADY_SPENT`: no witness exists for it.
   */
  async freshWitnesses(nf1: Uint8Array, nf2?: Uint8Array): Promise<{ wit1: Uint8Array; wit2?: Uint8Array; nfCount: number }> {
    const snap = await this.sync({ priority: "relay" });
    if (this.isNullifierSpent(nf1) || (nf2 !== undefined && this.isNullifierSpent(nf2))) {
      throw new GatewayHttpError(
        409,
        "NULLIFIER_ALREADY_SPENT",
        "One or more input nullifiers were spent on-chain while this relay was being prepared.",
      );
    }
    if (nf2) {
      const [wit1, wit2] = this.prepareWitnessPair(nf1, nf2);
      return { wit1, wit2, nfCount: snap.nfCount };
    }
    return { wit1: this.imt.buildWitness(nf1), nfCount: snap.nfCount };
  }

  /** Non-mutating Depth-30 IMT witness pair builder (handles both distinct-shard AND same-shard 2-in spends cleanly!). */
  prepareWitnessPair(nf0: Uint8Array, nf1: Uint8Array): [Uint8Array, Uint8Array] {
    const w0 = this.imt.buildWitness(nf0);
    if (nf0[0] !== nf1[0]) {
      return [w0, this.imt.buildWitness(nf1)];
    }
    const shard = new ImtShardClient();
    const spent = this.ledger?.spentNullifiers ?? [];
    for (const prev of spent) {
      if (prev[0] === nf0[0]) shard.insert(prev);
    }
    shard.insert(nf0);
    return [w0, shard.buildWitness(nf1)];
  }

  private pagesToOpen(): LedgerPageRef[] {
    const { pages } = this;
    const out: LedgerPageRef[] = [];
    if (this.leafFillPct >= PREOPEN_FILL_PCT && !pages.nextLeafPageExists) {
      out.push({ kind: "leaf", pageId: pages.leafPages, ...this.addrs.leafPagePda(pages.leafPages) });
    }
    if (!pages.activeMemoPageExists) {
      out.push({ kind: "memo", pageId: this.memoPageSeq, ...this.addrs.memoPagePda(this.memoPageSeq) });
    } else if (this.memoFillPct >= PREOPEN_FILL_PCT && !pages.nextMemoPageExists) {
      out.push({ kind: "memo", pageId: this.memoPageSeq + 1, ...this.addrs.memoPagePda(this.memoPageSeq + 1) });
    }
    if (!pages.activeCtPageExists) {
      out.push({ kind: "ct", pageId: this.ctPageSeq, ...this.addrs.ctPagePda(this.ctPageSeq) });
    } else if (this.ctFillPct >= PREOPEN_FILL_PCT && !pages.nextCtPageExists) {
      out.push({ kind: "ct", pageId: this.ctPageSeq + 1, ...this.addrs.ctPagePda(this.ctPageSeq + 1) });
    }
    return out;
  }

  snapshot(): GmaSyncSnapshot {
    return {
      epoch: this.addrs.epoch,
      forestRootHex: this.forestRootHex,
      cmRootHex: this.forestRootHex,
      nfRootHex: this.nfRootHex,
      nextSeq: this.nextSeq,
      nfCount: this.nfCount,
      leafPageSeq: this.leafPageSeq,
      nfPageSeq: this.nfPageSeq,
      memoPageSeq: this.memoPageSeq,
      ctPageSeq: this.ctPageSeq,
      leafPageFillPct: this.leafFillPct,
      memoPageFillPct: this.memoFillPct,
      ctPageFillPct: this.ctFillPct,
      paused: this.paused,
      checkpointSeqs: [...this.checkpointSeqs],
      lastCheckpointSlot: this.lastCheckpointSlot.toString(),
      minCkptIntervalSlots: this.minCkptIntervalSlots.toString(),
      pages: { ...this.pages },
      pagesToOpen: this.pagesToOpen(),
      snapshotId: this.snapshotId,
    };
  }

  private async fetchBatched(
    keys: string[],
    priority: LedgerReadPriority,
    expectedOwner?: string,
  ): Promise<Array<Uint8Array | null>> {
    if (keys.length === 0) return [];
    const out: Array<Uint8Array | null> = [];
    for (let i = 0; i < keys.length; i += 100) {
      const batch = keys.slice(i, i + 100);
      const res =
        expectedOwner && typeof this.provider.getMultipleAccountsOwned === "function"
          ? await this.provider.getMultipleAccountsOwned(batch, expectedOwner, { priority })
          : await this.provider.getMultipleAccounts(batch, { priority });
      if (res.length !== batch.length) {
        throw new Error(`Truncated RPC getMultipleAccounts response (expected ${batch.length}, got ${res.length})`);
      }
      out.push(...res);
    }
    return out;
  }

  /**
   * Full verified `gMA` sync, verifying `MaspPool` and every touched `ImtShard` root. Concurrent
   * callers share one read. A read started for a public route goes through the RPC ceiling and can be
   * refused by it; a relay that finds such a read failed starts its own, which is always sent.
   */
  async sync(opts?: { priority?: LedgerReadPriority }): Promise<GmaSyncSnapshot> {
    const priority = opts?.priority ?? "relay";
    // A read that began before this gateway's last transaction may not show it, so nobody joins it.
    while (this.inflightSync && this.inflightStartedAtMs <= this.changedAtMs) {
      await this.inflightSync.catch(() => undefined);
    }
    if (this.inflightSync) {
      if (priority !== "relay" || this.inflightPriority === "relay") return this.inflightSync;
      try {
        return await this.inflightSync;
      } catch {
        if (this.inflightSync) return this.inflightSync;
      }
    }
    const p = this.runSync(priority).finally(() => {
      if (this.inflightSync === p) this.inflightSync = null;
    });
    this.inflightSync = p;
    this.inflightPriority = priority;
    this.inflightStartedAtMs = Date.now();
    return p;
  }

  /**
   * Serves the cached verified snapshot and raw pages while they are younger than `maxAgeMs` and no
   * transaction of this gateway has changed the ledger since (`ledgerChanged`), so a route costs at
   * most one full ledger read per `maxAgeMs` and per relay. A sync that just failed is not retried
   * for `SYNC_FAILURE_BACKOFF_MS`: requests in that window get the same failure without another round
   * of RPC calls (a relay does not inherit the failure of a read made for a public route).
   */
  async syncWithTtl(maxAgeMs = 2_000, opts?: { priority?: LedgerReadPriority }): Promise<GmaSyncSnapshot> {
    const priority = opts?.priority ?? "relay";
    const now = Date.now();
    if (this.rawPages && this.lastSyncedAtMs > 0 && now - this.lastSyncedAtMs < maxAgeMs && this.readStartedAtMs > this.changedAtMs) {
      return this.snapshot();
    }
    const failed = this.lastFailure;
    if (failed && now - failed.atMs < SYNC_FAILURE_BACKOFF_MS && !(priority === "relay" && failed.priority === "public")) {
      throw failed.error;
    }
    try {
      const snap = await this.sync({ priority });
      this.lastFailure = null;
      return snap;
    } catch (error) {
      this.lastFailure = { atMs: Date.now(), error, priority };
      throw error;
    }
  }

  /** Tells the cache that a transaction this gateway sent has changed the ledger, so the next request reads it again. */
  ledgerChanged(): void {
    this.changedAtMs = Date.now();
  }

  private async runSync(priority: LedgerReadPriority): Promise<GmaSyncSnapshot> {
    const ownerVerified = typeof this.provider.getMultipleAccountsOwned === "function";
    const expectedOwner = ownerVerified ? this.addrs.programId : undefined;
    const cacheScope = this.addrs.maspPoolPda;
    const u16At = (raw: Uint8Array, at: number): number =>
      new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getUint16(at, true);

    // Retry up to 4 attempts total inside the shared in-flight sync:
    //  - if a cache-backed attempt fails verification, evict the epoch cache and retry cold;
    //  - if a cold attempt fails verification, re-read `MaspPool` and `PoolConfig` and retry
    //    when either header moved mid-sync (mirroring `AudrenLedgerState.syncFromRpc`).
    let allowCache = ownerVerified;
    for (let attempt = 0; attempt < 4; attempt++) {
      let usedCachedPages = false;
      let seenPoolRaw: Uint8Array | null = null;
      let seenCfgRaw: Uint8Array | null = null;

      const startedAtMs = Date.now();
      const headerKeys = this.addrs.checkpointRingPda
        ? [this.addrs.maspPoolPda, this.addrs.poolConfigPda, this.addrs.checkpointRingPda]
        : [this.addrs.maspPoolPda, this.addrs.poolConfigPda];
      const [poolRaw, cfgRaw, ckptRaw] = await this.fetchBatched(headerKeys, priority, expectedOwner);
      if (!poolRaw) throw new Error(`MaspPool (${this.addrs.maspPoolPda}) missing on RPC`);
      if (!cfgRaw) throw new Error(`PoolConfig (${this.addrs.poolConfigPda}) missing on RPC`);
      seenPoolRaw = poolRaw;
      seenCfgRaw = cfgRaw;

        const pool = parseMaspPool(poolRaw);
        const config = parsePoolConfig(cfgRaw);
        if (pool.epoch !== this.addrs.epoch || config.epoch !== this.addrs.epoch) {
          throw new Error(`Epoch mismatch on RPC: pool=${pool.epoch}, cfg=${config.epoch}, expected=${this.addrs.epoch}`);
        }

        const pageCounts = [pool.leafPageCount, pool.nfPageCount, config.activeMemoPage + 1, config.activeCtPage + 1];
        if (pageCounts.some((n) => !Number.isSafeInteger(n) || n < 0) || pageCounts.reduce((a, n) => a + n, 0) > MAX_SYNCED_LEDGER_PAGES) {
          throw new Error(`Ledger page counts reported on RPC exceed this gateway's sync limit of ${MAX_SYNCED_LEDGER_PAGES} pages`);
        }

        const leafPagesRaw: Array<Uint8Array | null> = new Array(pool.leafPageCount).fill(null);
        const nfPagesRaw: Array<Uint8Array | null> = new Array(pool.nfPageCount).fill(null);
        const memoPages: Array<Uint8Array | null> = new Array(config.activeMemoPage + 1).fill(null);
        const ctPages: Array<Uint8Array | null> = new Array(config.activeCtPage + 1).fill(null);

        const verifiedMemoHeads = new Map<number, { startHead: Uint8Array; endHead: Uint8Array }>();
        const verifiedCtHeads = new Map<number, { startHead: Uint8Array; endHead: Uint8Array }>();

        const keysToFetch: string[] = [];
        const fetchTargets: Array<{ kind: "leaf" | "nf" | "memo" | "ct" | "next"; idx: number }> = [];

        // Phase 1: LeafPage reuse (completed pages < leafPageCount - 1 only)
        for (let i = 0; i < pool.leafPageCount; i++) {
          const hit =
          allowCache && i + 1 < pool.leafPageCount
            ? this.pageCache.get(cacheScope, this.addrs.programId, this.addrs.epoch, "leaf", i)
            : null;
        if (hit) {
          leafPagesRaw[i] = hit.data;
          usedCachedPages = true;
        } else {
          keysToFetch.push(this.addrs.leafPagePda(i).address);
          fetchTargets.push({ kind: "leaf", idx: i });
        }
      }

      // Phase 1: NullifierPage reuse (completed pages < nfPageCount - 1 only; shards are always verified below!)
      for (let i = 0; i < pool.nfPageCount; i++) {
        const hit =
          allowCache && i + 1 < pool.nfPageCount
            ? this.pageCache.get(cacheScope, this.addrs.programId, this.addrs.epoch, "nf", i)
            : null;
        if (hit) {
          nfPagesRaw[i] = hit.data;
          usedCachedPages = true;
        } else {
          keysToFetch.push(this.addrs.nfPagePda(i).address);
          fetchTargets.push({ kind: "nf", idx: i });
        }
      }

      // Phase 2: Chain-authenticated CompactMemoPage reuse (completed pages covered by authMemoCount with contiguous boundary heads)
      let memoExpectedHead: Uint8Array = new Uint8Array(32);
      let memoContiguous = allowCache && config.authVersion === POOL_CFG_AUTH_VERSION_V1 && config.authMemoCount > 0;
      for (let i = 0; i <= config.activeMemoPage; i++) {
        const eligible =
          memoContiguous && i < config.activeMemoPage && (i + 1) * COMPACT_MEMO_CAP <= config.authMemoCount;
        const hit = eligible
          ? this.pageCache.get(cacheScope, this.addrs.programId, this.addrs.epoch, "memo", i)
          : null;
        if (hit && hit.startHead && hit.endHead && bytesEqual(hit.startHead, memoExpectedHead)) {
          memoPages[i] = hit.data;
          verifiedMemoHeads.set(i, { startHead: hit.startHead, endHead: hit.endHead });
          memoExpectedHead = hit.endHead;
          usedCachedPages = true;
        } else {
          memoContiguous = false;
          keysToFetch.push(this.addrs.memoPagePda(i).address);
          fetchTargets.push({ kind: "memo", idx: i });
        }
      }

      // Phase 2: Chain-authenticated CiphertextPage reuse (completed pages covered by authCtCount with contiguous boundary heads)
      let ctExpectedHead: Uint8Array = new Uint8Array(32);
      let ctContiguous = allowCache && config.authVersion === POOL_CFG_AUTH_VERSION_V1 && config.authCtCount > 0;
      for (let i = 0; i <= config.activeCtPage; i++) {
        const eligible = ctContiguous && i < config.activeCtPage && (i + 1) * CT_PAGE_MAILS <= config.authCtCount;
        const hit = eligible
          ? this.pageCache.get(cacheScope, this.addrs.programId, this.addrs.epoch, "ct", i)
          : null;
        if (hit && hit.startHead && hit.endHead && bytesEqual(hit.startHead, ctExpectedHead)) {
          ctPages[i] = hit.data;
          verifiedCtHeads.set(i, { startHead: hit.startHead, endHead: hit.endHead });
          ctExpectedHead = hit.endHead;
          usedCachedPages = true;
        } else {
          ctContiguous = false;
          keysToFetch.push(this.addrs.ctPagePda(i).address);
          fetchTargets.push({ kind: "ct", idx: i });
        }
      }

      // The pages just past the cursor are always fetched fresh: whether they exist decides who has to open them.
      const nextKeys = [
        this.addrs.leafPagePda(pool.leafPageCount).address,
        this.addrs.memoPagePda(config.activeMemoPage + 1).address,
        this.addrs.ctPagePda(config.activeCtPage + 1).address,
      ];
      for (let i = 0; i < nextKeys.length; i++) {
        keysToFetch.push(nextKeys[i]);
        fetchTargets.push({ kind: "next", idx: i });
      }

      const fetched = await this.fetchBatched(keysToFetch, priority, expectedOwner);
      const nextRaw: Array<Uint8Array | null> = [null, null, null];
      for (let i = 0; i < fetchTargets.length; i++) {
        const t = fetchTargets[i];
        const data = fetched[i];
        if (t.kind === "leaf") leafPagesRaw[t.idx] = data;
        else if (t.kind === "nf") nfPagesRaw[t.idx] = data;
        else if (t.kind === "memo") memoPages[t.idx] = data;
        else if (t.kind === "ct") ctPages[t.idx] = data;
        else nextRaw[t.idx] = data;
      }
      const [nextLeafRaw, nextMemoRaw, nextCtRaw] = nextRaw;

      try {
        for (let i = 0; i < leafPagesRaw.length; i++) {
          if (!leafPagesRaw[i]) throw new Error(`Missing LeafPage #${i} from RPC response`);
        }
        for (let i = 0; i < nfPagesRaw.length; i++) {
          if (!nfPagesRaw[i]) throw new Error(`Missing NullifierPage #${i} from RPC response`);
        }

        const outBoundaryHeads = {
          memo: new Map<number, { startHead: Uint8Array; endHead: Uint8Array }>(),
          ct: new Map<number, { startHead: Uint8Array; endHead: Uint8Array }>(),
        };
        const ledger = AudrenLedgerState.fromGmaVerified({
          poolData: poolRaw,
          cfgData: cfgRaw,
          leafPages: leafPagesRaw as Uint8Array[],
          nfPages: nfPagesRaw as Uint8Array[],
          memoPages,
          ctPages,
          programId: this.addrs.programId,
          verifiedBoundaryHeads:
            verifiedMemoHeads.size > 0 || verifiedCtHeads.size > 0
              ? { memo: verifiedMemoHeads, ct: verifiedCtHeads }
              : undefined,
          outBoundaryHeads,
        });

        // Verify EVERY touched `ImtShard` root directly against on-chain `ImtShard` accounts via `gMA`!
        if (ledger.spentNullifiers.length > 0) {
          const touched = Array.from(new Set(ledger.spentNullifiers.map((nf) => nf[0])));
          const shardAccs = await this.fetchBatched(
            touched.map((s) => this.addrs.imtShardPda(s).address),
            priority,
            expectedOwner,
          );
          for (let i = 0; i < touched.length; i++) {
            const s = touched[i];
            const raw = shardAccs[i];
            if (!raw) throw new Error(`Missing on-chain ImtShard #${s} referenced by NullifierPage`);
            const onchain = parseImtShard(raw);
            const local = ledger.imt.shards[s];
            if (onchain.epoch !== this.addrs.epoch || onchain.shard !== s) {
              throw new Error(`ImtShard #${s} epoch/shard mismatch`);
            }
            if (onchain.nextIdx !== local.nextIdx() || !bytesEqual(onchain.root, local.root())) {
              throw new Error(
                `ImtShard #${s} root mismatch: local=${bytesToHex(local.root())} != onchain=${bytesToHex(onchain.root)}`,
              );
            }
            ledger.imtShards.set(s, onchain);
          }
        }

        // Verification succeeded across MaspPool, PoolConfig rolling chains, AND every touched ImtShard:
        // promote completed owner-verified pages into the session page cache!
        if (ownerVerified) {
          for (let i = 0; i + 1 < pool.leafPageCount; i++) {
            const raw = leafPagesRaw[i]!;
            if (u16At(raw, 16) === LEAF_PAGE_CAP) {
              this.pageCache.set(cacheScope, this.addrs.programId, this.addrs.epoch, "leaf", i, raw);
            }
          }
          for (let i = 0; i + 1 < pool.nfPageCount; i++) {
            const raw = nfPagesRaw[i]!;
            if (u16At(raw, 16) === NF_PAGE_CAP) {
              this.pageCache.set(cacheScope, this.addrs.programId, this.addrs.epoch, "nf", i, raw);
            }
          }
          if (config.authVersion === POOL_CFG_AUTH_VERSION_V1 && config.authMemoCount > 0) {
            for (let i = 0; i < config.activeMemoPage; i++) {
              const raw = memoPages[i];
              const heads = outBoundaryHeads.memo.get(i);
              if (raw && heads && u16At(raw, 16) === COMPACT_MEMO_CAP && (i + 1) * COMPACT_MEMO_CAP <= config.authMemoCount) {
                this.pageCache.set(cacheScope, this.addrs.programId, this.addrs.epoch, "memo", i, raw, heads);
              }
            }
          }
          if (config.authVersion === POOL_CFG_AUTH_VERSION_V1 && config.authCtCount > 0) {
            for (let i = 0; i < config.activeCtPage; i++) {
              const raw = ctPages[i];
              const heads = outBoundaryHeads.ct.get(i);
              if (raw && heads && u16At(raw, 18) === CT_PAGE_MAILS && (i + 1) * CT_PAGE_MAILS <= config.authCtCount) {
                this.pageCache.set(cacheScope, this.addrs.programId, this.addrs.epoch, "ct", i, raw, heads);
              }
            }
          }
        }

        const snapshotId = computeLedgerSnapshotId(this.addrs.programId, pool, config);
        const nextForestRootHex = bytesToHex(ledger.forestSnapshotHash());
        if (nextForestRootHex !== this.forestRootHex) this.forestSnapshots.clear();
        this.spentNullifierHex = new Set(ledger.spentNullifiers.map((nf) => bytesToHex(nf)));
        this.ledger = ledger;
        this.snapshotId = snapshotId;
        this.rawPages = {
          epoch: this.addrs.epoch,
          snapshotId,
          poolData: poolRaw,
          cfgData: cfgRaw,
          ckptData: ckptRaw ?? null,
          leafPages: leafPagesRaw as Uint8Array[],
          nfPages: nfPagesRaw as Uint8Array[],
          memoPages,
          ctPages,
        };
        this.forest = ledger.forest;
        this.imt = ledger.imt;
        this.forestRootHex = nextForestRootHex;
        this.nfRootHex = bytesToHex(hashAllImtRoots(ledger.imt));
        this.nextSeq = pool.nextSeq;
        this.cumMerges = computeCumulativeForestMerges(pool.nextSeq);
        this.nfCount = pool.nfCount;
        this.leafPageSeq = pool.leafPageCount > 0 ? pool.leafPageCount - 1 : 0;
        this.nfPageSeq = pool.nfPageCount > 0 ? pool.nfPageCount - 1 : 0;
        this.memoPageSeq = config.activeMemoPage;
        this.ctPageSeq = config.activeCtPage;
        this.paused = config.paused;
        this.minCkptIntervalSlots = config.minCkptIntervalSlots;
        if (ckptRaw) {
          try {
            const ring = parseCheckpointRing(ckptRaw);
            this.checkpointSeqs = ring.entries.map((e) => e.seq).sort((a, b) => a - b);
            this.lastCheckpointSlot = ring.lastPinSlot;
          } catch {
            this.checkpointSeqs = [];
            this.lastCheckpointSlot = 0n;
          }
        } else {
          this.checkpointSeqs = [];
          this.lastCheckpointSlot = 0n;
        }

        const pct = (used: number, cap: number): number => Math.round((used / cap) * 1000) / 10;
        const lastLeafRaw = leafPagesRaw.at(-1);
        const activeMemoRaw = memoPages.at(-1);
        const activeCtRaw = ctPages.at(-1);
        const memoPageExists = activeMemoRaw?.length === COMPACT_MEMO_PAGE_SIZE;
        const ctPageExists = activeCtRaw?.length === CT_PAGE_SIZE;
        const memoCount = memoPageExists ? u16At(activeMemoRaw, 16) : 0;
        this.leafFillPct = lastLeafRaw ? pct(u16At(lastLeafRaw, 16), LEAF_PAGE_CAP) : 0;
        this.memoFillPct = pct(memoCount, COMPACT_MEMO_CAP);
        this.ctFillPct = ctPageExists ? pct(u16At(activeCtRaw, 18), CT_PAGE_MAILS) : 0;
        this.pages = {
          leafPages: pool.leafPageCount,
          nextLeafPageExists: nextLeafRaw?.length === LEAF_PAGE_SIZE,
          activeMemoPageExists: memoPageExists,
          nextMemoPageExists: nextMemoRaw?.length === COMPACT_MEMO_PAGE_SIZE,
          activeMemoCount: memoCount,
          activeCtPageExists: ctPageExists,
          nextCtPageExists: nextCtRaw?.length === CT_PAGE_SIZE,
        };

        this.lastSyncedAtMs = Date.now();
        this.readStartedAtMs = startedAtMs;
        return this.snapshot();
      } catch (err) {
        if (usedCachedPages) {
          this.pageCache.evictEpoch(cacheScope, this.addrs.programId, this.addrs.epoch);
          allowCache = false;
          if (attempt < 3) continue;
          throw err;
        }
        if (attempt >= 3 || !seenPoolRaw || !seenCfgRaw) throw err;
        let nowPool: Uint8Array | null = null;
        let nowCfg: Uint8Array | null = null;
        try {
          [nowPool, nowCfg] = await this.fetchBatched(
            [this.addrs.maspPoolPda, this.addrs.poolConfigPda],
            priority,
            expectedOwner,
          );
        } catch {
          throw err;
        }
        if (!nowPool || !nowCfg) throw err;
        if (bytesEqual(nowPool, seenPoolRaw) && bytesEqual(nowCfg, seenCfgRaw)) throw err;
      }
    }
    throw new Error("Unreachable: sync retry loop exhausted");
  }
}

/**
 * Standard Solana JSON-RPC `getMultipleAccounts` provider. Every address it is asked for is a PDA
 * the gateway derived itself, and each batch is read through the bounded RPC client.
 */
export class SolanaRpcGmaProvider implements GmaAccountProvider {
  private readonly rpc: JsonRpcClient;
  private readonly expectedOwner?: string;

  constructor(rpcUrl: string, fetchImpl?: typeof fetch, opts?: { budget?: UpstreamBudget; expectedOwner?: string }) {
    this.rpc = new JsonRpcClient({ url: rpcUrl, fetch: fetchImpl, budget: opts?.budget });
    this.expectedOwner = opts?.expectedOwner;
  }

  private async fetchAccountsInternal(
    addresses: string[],
    expectedOwner: string | undefined,
    opts?: { priority?: LedgerReadPriority },
  ): Promise<Array<Uint8Array | null>> {
    if (addresses.length === 0) return [];
    const r = await this.rpc.call<{ value?: unknown }>(
      "getMultipleAccounts",
      [addresses, { encoding: "base64", commitment: "confirmed" }],
      { maxBytes: LEDGER_BATCH_MAX_BYTES, timeoutMs: 20_000, priority: opts?.priority ?? "relay" },
    );
    const vals = r?.value;
    if (!Array.isArray(vals)) {
      throw new UpstreamError({ upstream: "rpc", method: "getMultipleAccounts", kind: "malformed" });
    }
    return vals.map((acc, idx) => {
      if (!acc) return null;
      const entry = acc as { data?: unknown; owner?: unknown };
      const b64 = entry.data;
      const first = Array.isArray(b64) ? b64[0] : undefined;
      if (typeof first !== "string" || first.length === 0) return null;
      if (expectedOwner !== undefined) {
        if (typeof entry.owner !== "string" || entry.owner !== expectedOwner) {
          throw new Error(
            `Account ${addresses[idx]} owner mismatch (got ${String(entry.owner ?? "missing")}, expected ${expectedOwner})`,
          );
        }
      }
      return base64ToBytes(first);
    });
  }

  async getMultipleAccounts(addresses: string[], opts?: { priority?: LedgerReadPriority }): Promise<Array<Uint8Array | null>> {
    return this.fetchAccountsInternal(addresses, this.expectedOwner, opts);
  }

  async getMultipleAccountsOwned(
    addresses: string[],
    expectedOwner: string,
    opts?: { priority?: LedgerReadPriority },
  ): Promise<Array<Uint8Array | null>> {
    return this.fetchAccountsInternal(addresses, expectedOwner, opts);
  }
}
