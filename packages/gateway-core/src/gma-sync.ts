/**
 * Zero-Indexer `getMultipleAccounts` (`gMA`) Sync Engine.
 *
 * Reads BOTH the `O(1)` `889,192,448`-note/epoch Redundant 4-ary `16×16` Commitment Forest AND ALL
 * `256` Depth-30 `SHA-256` Indexed Nullifier Merkle Trees (`ImtShard`) purely via standard Solana
 * `getMultipleAccounts` (`MaspPool`, `PoolConfig`, `LeafPage`, `NullifierPage`, `CompactMemoPage`,
 * `CiphertextPage`, and touched `ImtShard`s), and checks EVERY consensus root against the chain
 * with ZERO external indexer.
 *
 * A full page never changes again, so each is read and checked once. After that a sync is one read of
 * the pool header together with the pages that can still change, plus the `ImtShard`s that new
 * nullifiers touched: what it costs depends on what was added since, not on the size of the pool.
 */

import {
  AudrenLedgerState,
  buildFullBasePos,
  bytesEqual,
  bytesToHex,
  computeForestSnapshotHash,
  computeLedgerSnapshotId,
  CT_PAGE_CAP,
  digestFromBytes,
  imtActiveDepth,
  parseCheckpointRing,
  parseImtShard,
  parseMaspPool,
  parsePoolConfig,
  POOL_CFG_AUTH_VERSION_V1,
  pubkeyBytes,
  RedundantForestClient,
  type ParsedMaspPool,
  type ParsedPoolConfig,
  type PdaResult,
} from "@audren-xyz/sdk";
import { base64ToBytes, JsonRpcClient, LEDGER_BATCH_MAX_BYTES, type RpcPriority } from "./bounded-fetch.js";
import { LruMap } from "./bounds.js";
import type { UpstreamBudget } from "./counter-store.js";
import { GatewayHttpError, UpstreamError } from "./errors.js";
import {
  countBefore,
  countRecords,
  EMPTY_LOG,
  extendLog,
  LedgerReadError,
  PAGE_FORMATS,
  PAGE_KINDS,
  PageStore,
  recordAt,
  rewindPage,
  type PageKind,
  type RecordLog,
} from "./ledger-pages.js";
import type { LedgerPageRef, LedgerPageState } from "./ledger-rent.js";
import { ForestPeaks, NullifierTree, pinnedForest, type ForestSnapshot, type NullifierShard } from "./ledger-state.js";

/** Fill of a page, in percent, from which the page after it is worth opening ahead of need. */
export const PREOPEN_FILL_PCT = 85;
const FOREST_SNAPSHOT_CACHE_SIZE = 8;
const SYNC_FAILURE_BACKOFF_MS = 1_000;
/** Accounts Solana returns in one `getMultipleAccounts` call. */
const ACCOUNTS_PER_READ = 100;
/** Longest one ledger read may take. A sync that shows no progress for this long has died with the request that started it. */
const LEDGER_READ_TIMEOUT_MS = 20_000;
/** Longest one sync runs before it stops. What it has read is kept, and the next sync goes on from there. */
const SYNC_BUDGET_MS = 25_000;
/**
 * Pages of each kind read together with the pool header, from the first that is not full: one call
 * returns them as of one slot, so appends during a sync cannot make them disagree.
 */
const TIP_PAGES = 3;
/** Full pages, or nullifiers, taken in between two pauses in which other requests are served: about 20 ms of work. */
const PAGES_PER_SLICE = 4;
const NULLIFIERS_PER_SLICE = 4_000;
/** Nullifiers read before they are put into the trees, which frees their pages. */
const MAX_PENDING_NULLIFIERS = 65_536;
/** Times one sync reads again when an answer from Solana RPC is incomplete, as from a node that lags. */
const MAX_READ_ATTEMPTS = 4;
/** Syncs in a row that only get answers from before what is already read, after which the ledger is read from the start (a reset test cluster). */
const MAX_OLDER_SYNCS = 3;
/** Raw pages kept for `GET /v1/ledger/pages`, unless the host says otherwise: a quarter of a 128 MB Worker isolate. */
export const DEFAULT_LEDGER_PAGE_BYTES = 32 * 1024 * 1024;

/** X-Wing mails one `CiphertextPage` holds (8). */
export const CT_PAGE_MAILS = CT_PAGE_CAP;

/** Who a ledger read is for: a relay the operator will pay for, a public read route, or old pages a caller picked (`"lookup"`). */
export type LedgerReadPriority = RpcPriority;

export interface GmaAccountProvider {
  getMultipleAccounts(addresses: string[], opts?: { priority?: LedgerReadPriority }): Promise<Array<Uint8Array | null>>;
  /**
   * Optional program-owner-verified batch read: returns account data only when `acc.owner === expectedOwner`
   * (or `null` when absent; throws if a populated account is owned by another program).
   * Without it `GmaSyncEngine` keeps nothing between syncs and reads the whole ledger every time.
   */
  getMultipleAccountsOwned?(
    addresses: string[],
    expectedOwner: string,
    opts?: { priority?: LedgerReadPriority },
  ): Promise<Array<Uint8Array | null>>;
}

/** @deprecated A sync has no page ceiling any more: pages are read in batches, each checked before the next. */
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

/** The pages `GET /v1/ledger/pages` was asked for: up to `limit` of each kind. */
export interface LedgerPageRange {
  fromLeafPage: number;
  fromNfPage: number;
  fromMemoPage: number;
  fromCtPage: number;
  limit: number;
}

/** The three accounts every sync starts from. */
interface LedgerHeader {
  poolRaw: Uint8Array;
  cfgRaw: Uint8Array;
  ckptRaw: Uint8Array | null;
  pool: ParsedMaspPool;
  config: ParsedPoolConfig;
}

/** What has been read and checked so far. A sync works on a copy, so one that fails changes nothing here. */
interface LedgerProgress {
  forest: ForestPeaks;
  tree: NullifierTree;
  nfSeen: number;
  /** Nullifiers read but not in `tree` yet, as stretches of the pages they are on. */
  pending: ReadonlyArray<{ page: Uint8Array; from: number; to: number }>;
  /** Trees that changed since they were last compared with their `ImtShard` account. */
  unchecked: ReadonlySet<number>;
  /** The `ImtShard` accounts the trees were compared with, 1 KB for each shard in use. */
  shardAccounts: ReadonlyMap<number, Uint8Array>;
  memo: RecordLog;
  ct: RecordLog;
  /** The last page of each kind while it is not full. */
  partial: Partial<Record<PageKind, Uint8Array>>;
}

/** One verified state of the ledger. It never changes once it is published. */
interface VerifiedLedger extends LedgerHeader {
  progress: LedgerProgress;
  store: PageStore;
  snapshot: GmaSyncSnapshot;
  /** Earlier forests somebody asked for, so that a repeated question gets the same object. */
  forests: LruMap<string, ForestSnapshot>;
  /** The whole ledger, once somebody asked for it. */
  whole?: AudrenLedgerState;
}

/** The answer to one read of the header and the pages that can still change. */
interface LedgerTip {
  header: LedgerHeader;
  /** The first page of each kind that was read, and the pages from there on. */
  first: Record<PageKind, number>;
  pages: Record<PageKind, Array<Uint8Array | null>>;
  readAtMs: number;
}

/** A sync under way, shared by everybody who needs one. */
interface LedgerRead {
  promise: Promise<GmaSyncSnapshot>;
  priority: LedgerReadPriority;
  startedAtMs: number;
  /** When its next step must be done. Every step moves it forward. */
  dueAtMs: number;
  /** Set when nobody waits for it any more, after which it must not change anything. */
  abandoned: boolean;
}

/** The sync somebody waited for made no progress in time, so nobody waits for it any more. */
class LedgerReadStalled extends UpstreamError {
  constructor() {
    super({ upstream: "rpc", method: "getMultipleAccounts", kind: "timeout" });
  }
}

const EMPTY_PROGRESS: LedgerProgress = {
  forest: new ForestPeaks(),
  tree: new NullifierTree(),
  nfSeen: 0,
  pending: [],
  unchecked: new Set(),
  shardAccounts: new Map(),
  memo: EMPTY_LOG,
  ct: EMPTY_LOG,
  partial: {},
};

/** What there is to report before the first sync. */
const NO_LEDGER: {
  pool: Pick<ParsedMaspPool, "nextSeq" | "nfCount" | "leafPageCount" | "nfPageCount">;
  config: Pick<ParsedPoolConfig, "activeMemoPage" | "activeCtPage" | "paused" | "minCkptIntervalSlots">;
  ckptRaw: Uint8Array | null;
} = {
  pool: { nextSeq: 0, nfCount: 0, leafPageCount: 0, nfPageCount: 0 },
  config: { activeMemoPage: 0, activeCtPage: 0, paused: 0, minCkptIntervalSlots: 0n },
  ckptRaw: null,
};

/** Records `PoolConfig` vouches for with a hash chain. */
const authenticated = (config: ParsedPoolConfig, kind: "memo" | "ct"): number =>
  config.authVersion !== POOL_CFG_AUTH_VERSION_V1 ? 0 : kind === "memo" ? config.authMemoCount : config.authCtCount;

const seenOf = (p: LedgerProgress, kind: PageKind): number =>
  kind === "leaf" ? p.forest.nextSeq : kind === "nf" ? p.nfSeen : p[kind].seen;

const fullPagesSeen = (p: LedgerProgress, kind: PageKind): number => Math.floor(seenOf(p, kind) / PAGE_FORMATS[kind].capacity);

/** Pages of a kind that are full, and stay as they are, at this header. */
const fullPages = ({ pool, config }: typeof NO_LEDGER, kind: PageKind): number =>
  kind === "leaf"
    ? Math.floor(pool.nextSeq / PAGE_FORMATS.leaf.capacity)
    : kind === "nf"
      ? Math.floor(pool.nfCount / PAGE_FORMATS.nf.capacity)
      : kind === "memo"
        ? config.activeMemoPage
        : config.activeCtPage;

/** Pages of a kind at this header. The last memo or mail page counts even before its account exists. */
const pageCount = (h: typeof NO_LEDGER, kind: PageKind): number =>
  kind === "leaf" ? h.pool.leafPageCount : kind === "nf" ? h.pool.nfPageCount : fullPages(h, kind) + 1;

/** The first page this header needs read. A hash chain can start to cover memo and mail pages that were read before it did. */
function firstPageNeeded(p: LedgerProgress, h: LedgerHeader, kind: PageKind): number {
  const next = fullPagesSeen(p, kind);
  if (kind === "leaf" || kind === "nf" || authenticated(h.config, kind) <= p[kind].hashed) return next;
  return Math.min(next, Math.floor(p[kind].hashed / PAGE_FORMATS[kind].capacity));
}

/** Whether the header is from before what has already been read. */
function isOlder(p: LedgerProgress, h: LedgerHeader): boolean {
  if (h.pool.nextSeq < p.forest.nextSeq || h.pool.nfCount < p.nfSeen) return true;
  return (["memo", "ct"] as const).some((kind) => {
    const covered = authenticated(h.config, kind);
    return fullPages(h, kind) < fullPagesSeen(p, kind) || (covered > 0 && covered < p[kind].hashed);
  });
}

function parseCheckpoints(raw: Uint8Array | null): { seqs: number[]; lastPinSlot: bigint } {
  if (raw) {
    try {
      const ring = parseCheckpointRing(raw);
      return { seqs: ring.entries.map((e) => e.seq).sort((a, b) => a - b), lastPinSlot: ring.lastPinSlot };
    } catch {
      // A ring this gateway cannot read pins nothing.
    }
  }
  return { seqs: [], lastPinSlot: 0n };
}

export class GmaSyncEngine {
  private readonly provider: GmaAccountProvider;
  readonly addrs: GmaAddressDeriver;
  private readonly pageBytes: number;
  private verified: VerifiedLedger | null = null;
  private progress: LedgerProgress = EMPTY_PROGRESS;
  private store: PageStore;
  private read: LedgerRead | null = null;
  private olderSyncs = 0;
  /** When the current snapshot was verified, and when Solana RPC last had nothing newer to say. */
  private verifiedAtMs = 0;
  private checkedAtMs = 0;
  /** When the read behind that last answer was started, and the last time this gateway changed the ledger itself. */
  private readStartedAtMs = 0;
  private changedAtMs = 0;
  private lastFailure: { atMs: number; error: unknown; priority: LedgerReadPriority } | null = null;

  /** `pageBytes` bounds the raw pages kept in memory (`DEFAULT_LEDGER_PAGE_BYTES`). */
  constructor(provider: GmaAccountProvider, addrs: GmaAddressDeriver, opts?: { pageBytes?: number }) {
    this.provider = provider;
    this.addrs = addrs;
    this.pageBytes = opts?.pageBytes ?? DEFAULT_LEDGER_PAGE_BYTES;
    this.store = new PageStore(this.pageBytes);
  }

  /** Makes the next sync read the whole ledger again. Until it is done the last verified snapshot stays in use. */
  clearPageCache(): void {
    if (this.read) this.read.abandoned = true;
    this.read = null;
    this.startOver();
  }

  private startOver(): void {
    this.progress = EMPTY_PROGRESS;
    this.store = new PageStore(this.pageBytes);
  }

  /** The 256 nullifier trees of the last verified ledger. */
  getImt(): NullifierTree {
    return (this.verified?.progress ?? EMPTY_PROGRESS).tree;
  }

  /**
   * The forest of the last verified ledger, with every leaf, so that it gives paths to single notes, while
   * the whole ledger is in memory (see `getLedger`, which this costs as much as). Of a larger ledger only
   * the current peaks. Nothing that answers a request uses it.
   */
  getForest(): RedundantForestClient {
    const whole = this.getLedger();
    if (whole) return whole.forest;
    const { roots, activeBasePos, digits, sealedCount, nextSeq } = (this.verified?.progress ?? EMPTY_PROGRESS).forest.fields();
    const forest = new RedundantForestClient();
    roots.forEach((root, i) => (forest.roots[i] = root.slice()));
    forest.activeBasePos.set(activeBasePos);
    forest.digits.set(digits);
    forest.sealedCount = sealedCount;
    forest.nextSeq = nextSeq;
    return forest;
  }

  /**
   * The whole ledger with every leaf, memo and mail, or `null` while `getRawPages` is. It is built from the
   * first note when it is first asked for after a sync, so nothing that answers a request uses it.
   */
  getLedger(): AudrenLedgerState | null {
    const v = this.verified;
    if (!v) return null;
    if (!v.whole) {
      const raw = this.getRawPages();
      if (!raw) return null;
      const { poolData, cfgData, leafPages, nfPages, memoPages, ctPages } = raw;
      v.whole = AudrenLedgerState.fromGmaVerified({ poolData, cfgData, leafPages, nfPages, memoPages, ctPages, programId: this.addrs.programId });
      for (const [id, account] of v.progress.shardAccounts) v.whole.imtShards.set(id, parseImtShard(account));
    }
    return v.whole;
  }

  /** Every raw page of the last verified ledger, or `null` when it is larger than what is kept in memory: see `readLedgerPages`. */
  getRawPages(): RawLedgerPagesCache | null {
    const v = this.verified;
    if (!v) return null;
    const pages = this.pagesOf(v, () => 0, Number.MAX_SAFE_INTEGER);
    return pages.missing.length === 0 ? pages.raw : null;
  }

  /**
   * The raw pages `range` names, of the last verified ledger. Each list is as long as the ledger has
   * pages of that kind; entries outside the range are empty. A page that is no longer in memory is read
   * again, and is only returned if it is byte for byte the page that was verified.
   */
  async readLedgerPages(range: LedgerPageRange): Promise<RawLedgerPagesCache | null> {
    const v = this.verified;
    if (!v) return null;
    const from: Record<PageKind, number> = { leaf: range.fromLeafPage, nf: range.fromNfPage, memo: range.fromMemoPage, ct: range.fromCtPage };
    const { raw, lists, missing } = this.pagesOf(v, (kind) => from[kind], range.limit);
    const fetched = await this.fetchAccounts(missing.map(({ kind, pageId }) => this.pageAddress(kind, pageId)), "lookup");
    missing.forEach(({ kind, pageId }, i) => {
      const page = fetched[i];
      if (!page || !v.store.matches(kind, pageId, page)) {
        throw new LedgerReadError(`${PAGE_FORMATS[kind].name} #${pageId} from RPC is not the page that was verified`, false);
      }
      lists[kind][pageId] = page;
    });
    return raw;
  }

  private pagesOf(v: VerifiedLedger, from: (kind: PageKind) => number, limit: number) {
    const lists = {} as Record<PageKind, Array<Uint8Array | null>>;
    const missing: Array<{ kind: PageKind; pageId: number }> = [];
    for (const kind of PAGE_KINDS) {
      const count = pageCount(v, kind);
      const full = fullPages(v, kind);
      lists[kind] = new Array<Uint8Array | null>(count);
      for (let pageId = from(kind); pageId < Math.min(count, from(kind) + limit); pageId++) {
        const page = pageId < full ? v.store.get(kind, pageId) : (v.progress.partial[kind] ?? null);
        if (page === undefined) missing.push({ kind, pageId });
        else lists[kind][pageId] = page;
      }
    }
    const raw: RawLedgerPagesCache = {
      epoch: this.addrs.epoch,
      snapshotId: v.snapshot.snapshotId,
      poolData: v.poolRaw,
      cfgData: v.cfgRaw,
      ckptData: v.ckptRaw,
      leafPages: lists.leaf as Uint8Array[],
      nfPages: lists.nf as Uint8Array[],
      memoPages: lists.memo,
      ctPages: lists.ct,
    };
    return { raw, lists, missing };
  }

  /**
   * Reconstruct the exact 256-slot Redundant Forest snapshot `(forestRoots, forestBasePos)`
   * at `targetSeq` (or the current live snapshot when `targetSeq === 0xffffffff` or `=== nextSeq`).
   * Used by pre-upload WASM proof verification so historical `RootHistory` / `CheckpointRing` proofs verify locally!
   * It hashes nothing and reads no leaf, whatever `targetSeq` a caller names.
   *
   * When `opts.useCheckpoint` is supplied, mirrors on-chain `load_forest_from_checkpoint` vs
   * `load_forest_at_target_seq` (`program/src/helpers.rs`) strictly:
   * - `useCheckpoint === true`: requires an explicit `targetSeq !== 0xffffffff` present in `CheckpointRing`.
   * - `useCheckpoint === false`: requires `targetSeq === 0xffffffff`, or one that `RootHistory` still
   *   reaches: at most 256 appends and 64 merges back.
   */
  getForestSnapshotAt(targetSeq: number, opts?: { useCheckpoint?: boolean }): ForestSnapshot | null {
    const v = this.verified;
    if (!v) return null;
    const { forest } = v.progress;
    const pinned = opts?.useCheckpoint !== false && v.snapshot.checkpointSeqs.includes(targetSeq);
    if (opts?.useCheckpoint === true && !pinned) return null;
    if (targetSeq === 0xffff_ffff || targetSeq === forest.nextSeq) return forest.snapshot();
    const question = `${targetSeq}:${opts?.useCheckpoint}`;
    const known = v.forests.get(question);
    if (known) return known;
    const snap = (pinned && opts?.useCheckpoint ? null : forest.at(targetSeq)) ?? (pinned && v.ckptRaw ? pinnedForest(v.ckptRaw, v.pool, targetSeq) : null);
    if (snap) v.forests.set(question, snap);
    return snap;
  }

  /** Whether a 32-byte nullifier is recorded in the last verified ledger snapshot. */
  isNullifierSpent(nf: Uint8Array): boolean {
    return this.getImt().contains(nf);
  }

  /**
   * Length in bytes of the longest IMT non-membership witness any shard of the last verified ledger
   * produces (`72 + 32 x` the deepest shard's active depth).
   */
  maxImtWitnessBytes(): number {
    return 72 + 32 * Math.max(...this.getImt().shards.map((shard) => imtActiveDepth(shard.nextIdx())));
  }

  /**
   * Milliseconds since the current snapshot was verified, or `Infinity` before the first one. An answer
   * from before that snapshot, as of a node that lags, does not make it any younger.
   */
  ledgerAgeMs(nowMs = Date.now()): number {
    return this.verified ? nowMs - this.verifiedAtMs : Number.POSITIVE_INFINITY;
  }

  /** Milliseconds since Solana RPC last answered a sync, which `syncWithTtl` goes by; also when it had nothing newer to say. */
  lastReadAgeMs(nowMs = Date.now()): number {
    return nowMs - this.checkedAtMs;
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
    return { wit1: this.getImt().buildWitness(nf1), nfCount: snap.nfCount };
  }

  /** Non-mutating Depth-30 IMT witness pair builder (handles both distinct-shard AND same-shard 2-in spends cleanly!). */
  prepareWitnessPair(nf0: Uint8Array, nf1: Uint8Array): [Uint8Array, Uint8Array] {
    const tree = this.getImt();
    const w0 = tree.buildWitness(nf0);
    const shard = tree.shards[nf1[0]];
    return [w0, (nf0[0] === nf1[0] ? shard.plus([nf0]) : shard).buildWitness(nf1)];
  }

  snapshot(): GmaSyncSnapshot {
    const snap = this.verified?.snapshot ?? this.describe(NO_LEDGER, EMPTY_PROGRESS, () => false, "");
    return { ...snap, checkpointSeqs: [...snap.checkpointSeqs], pages: { ...snap.pages }, pagesToOpen: snap.pagesToOpen.map((p) => ({ ...p })) };
  }

  /**
   * Full verified `gMA` sync, verifying `MaspPool` and every `ImtShard` that changed. Concurrent
   * callers share one read. A read started for a public route goes through the RPC ceiling and can be
   * refused by it; a relay that finds such a read failed starts its own, which is always sent. A read
   * that stopped making progress, because the request that started it was cancelled, is replaced.
   */
  async sync(opts?: { priority?: LedgerReadPriority }): Promise<GmaSyncSnapshot> {
    const priority = opts?.priority ?? "relay";
    for (;;) {
      const read = this.read;
      if (!read) return this.outcome(this.startRead(priority));
      // A read that began before this gateway's last transaction may not show it, so nobody uses its answer.
      const outdated = read.startedAtMs <= this.changedAtMs;
      try {
        const snap = await this.outcome(read);
        if (!outdated) return snap;
      } catch (error) {
        const refusedPublic = priority === "relay" && read.priority !== "relay";
        if (!outdated && !refusedPublic && !(error instanceof LedgerReadStalled)) throw error;
      }
    }
  }

  /**
   * Serves the cached verified snapshot and raw pages while Solana RPC was asked less than `maxAgeMs` ago and no
   * transaction of this gateway has changed the ledger since (`ledgerChanged`), so a route costs at
   * most one ledger read per `maxAgeMs` and per relay. A sync that just failed is not retried
   * for `SYNC_FAILURE_BACKOFF_MS`: requests in that window get the same failure without another round
   * of RPC calls (a relay does not inherit the failure of a read made for a public route).
   */
  async syncWithTtl(maxAgeMs = 2_000, opts?: { priority?: LedgerReadPriority }): Promise<GmaSyncSnapshot> {
    const priority = opts?.priority ?? "relay";
    const now = Date.now();
    if (this.verified && now - this.checkedAtMs < maxAgeMs && this.readStartedAtMs > this.changedAtMs) {
      return this.snapshot();
    }
    const failed = this.lastFailure;
    if (failed && now - failed.atMs < SYNC_FAILURE_BACKOFF_MS && !(priority === "relay" && failed.priority !== "relay")) {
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

  private startRead(priority: LedgerReadPriority): LedgerRead {
    const now = Date.now();
    const read = { priority, startedAtMs: now, dueAtMs: now, abandoned: false } as LedgerRead;
    read.promise = this.runSync(read).finally(() => {
      if (this.read === read) this.read = null;
    });
    this.read = read;
    return read;
  }

  /**
   * Waits for a shared read for as long as it makes progress. On Cloudflare Workers a read dies with the
   * request that started it, its timeouts included, and its promise never settles: so everybody who waits
   * keeps a timer of their own, and the first to find the read overdue makes room for the next one.
   */
  private async outcome(read: LedgerRead): Promise<GmaSyncSnapshot> {
    for (;;) {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const overdue = new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), Math.max(1, read.dueAtMs - Date.now()));
      });
      const snap = await Promise.race([read.promise, overdue]).finally(() => clearTimeout(timer));
      if (snap) return snap;
      if (Date.now() < read.dueAtMs) continue;
      read.abandoned = true;
      if (this.read === read) this.read = null;
      throw new LedgerReadStalled();
    }
  }

  /** Marks a step of a read. Called on both sides of every wait, so that an abandoned read never changes anything. */
  private step(read: LedgerRead): void {
    if (read.abandoned) throw new LedgerReadStalled();
    read.dueAtMs = Date.now() + LEDGER_READ_TIMEOUT_MS + 1_000;
  }

  private async pause(read: LedgerRead): Promise<void> {
    this.step(read);
    await new Promise((resolve) => setTimeout(resolve, 0));
    this.step(read);
  }

  private async fetchAccounts(keys: string[], priority: LedgerReadPriority, onBatch?: () => void): Promise<Array<Uint8Array | null>> {
    const out: Array<Uint8Array | null> = [];
    for (let i = 0; i < keys.length; i += ACCOUNTS_PER_READ) {
      const batch = keys.slice(i, i + ACCOUNTS_PER_READ);
      onBatch?.();
      const res = this.provider.getMultipleAccountsOwned
        ? await this.provider.getMultipleAccountsOwned(batch, this.addrs.programId, { priority })
        : await this.provider.getMultipleAccounts(batch, { priority });
      onBatch?.();
      if (res.length !== batch.length) {
        throw new Error(`Truncated RPC getMultipleAccounts response (expected ${batch.length}, got ${res.length})`);
      }
      out.push(...res);
    }
    return out;
  }

  private readAccounts(read: LedgerRead, keys: string[]): Promise<Array<Uint8Array | null>> {
    return this.fetchAccounts(keys, read.priority, () => this.step(read));
  }

  private pageAddress(kind: PageKind, pageId: number): string {
    const { addrs } = this;
    const pda = kind === "leaf" ? addrs.leafPagePda : kind === "nf" ? addrs.nfPagePda : kind === "memo" ? addrs.memoPagePda : addrs.ctPagePda;
    return pda.call(addrs, pageId).address;
  }

  /**
   * One sync. What was read and checked stays, whatever ends it, unless an answer contradicts it: only
   * then is the ledger read again from the first page.
   */
  private async runSync(read: LedgerRead): Promise<GmaSyncSnapshot> {
    if (!this.provider.getMultipleAccountsOwned) this.startOver();
    const stopAtMs = Date.now() + SYNC_BUDGET_MS;
    for (let attempt = 1; ; attempt++) {
      const fromStart = this.progress === EMPTY_PROGRESS;
      try {
        for (;;) {
          const tip = await this.readTip(read);
          if (isOlder(this.progress, tip.header)) return this.keepNewer(tip, attempt);
          const behind = PAGE_KINDS.filter(
            (kind) =>
              firstPageNeeded(this.progress, tip.header, kind) < tip.first[kind] ||
              pageCount(tip.header, kind) - tip.first[kind] >= TIP_PAGES,
          );
          if (behind.length === 0) return await this.finish(read, tip);
          await this.catchUp(read, tip.header, behind, stopAtMs);
        }
      } catch (error) {
        if (read.abandoned || !(error instanceof LedgerReadError)) throw error;
        if (error.contradicts) {
          this.startOver();
          if (fromStart) throw error;
        }
        if (attempt >= MAX_READ_ATTEMPTS) throw error;
      }
    }
  }

  /** Reads the header and, as of the same slot, the pages from the first that is not full yet. */
  private async readTip(read: LedgerRead): Promise<LedgerTip> {
    const { addrs, progress } = this;
    const readAtMs = Date.now();
    const headerKeys = [addrs.maspPoolPda, addrs.poolConfigPda, ...(addrs.checkpointRingPda ? [addrs.checkpointRingPda] : [])];
    const first = {} as Record<PageKind, number>;
    const pageKeys: string[] = [];
    for (const kind of PAGE_KINDS) {
      first[kind] = fullPagesSeen(progress, kind);
      for (let i = 0; i < TIP_PAGES; i++) pageKeys.push(this.pageAddress(kind, first[kind] + i));
    }
    const raw = await this.readAccounts(read, [...headerKeys, ...pageKeys]);
    const [poolRaw, cfgRaw] = raw;
    if (!poolRaw) throw new Error(`MaspPool (${addrs.maspPoolPda}) missing on RPC`);
    if (!cfgRaw) throw new Error(`PoolConfig (${addrs.poolConfigPda}) missing on RPC`);
    const pool = parseMaspPool(poolRaw);
    const config = parsePoolConfig(cfgRaw);
    if (pool.epoch !== addrs.epoch || config.epoch !== addrs.epoch) {
      throw new Error(`Epoch mismatch on RPC: pool=${pool.epoch}, cfg=${config.epoch}, expected=${addrs.epoch}`);
    }
    const pages = {} as Record<PageKind, Array<Uint8Array | null>>;
    PAGE_KINDS.forEach((kind, k) => (pages[kind] = raw.slice(headerKeys.length + k * TIP_PAGES, headerKeys.length + (k + 1) * TIP_PAGES)));
    return { header: { poolRaw, cfgRaw, ckptRaw: addrs.checkpointRingPda ? raw[2] : null, pool, config }, first, pages, readAtMs };
  }

  /**
   * Solana RPC answered from before what is already read, as a node that lags does. The ledger that was
   * verified stays in use when that answer is an earlier state of it.
   */
  private keepNewer(tip: LedgerTip, attempt: number): GmaSyncSnapshot {
    const { pool } = tip.header;
    const v = this.verified;
    const then = v && isOlder(v.progress, tip.header) ? v.progress.forest.at(pool.nextSeq) : null;
    const same = then && bytesEqual(computeForestSnapshotHash(then.forestRoots, then.forestBasePos), computeForestSnapshotHash(pool.roots, buildFullBasePos(pool.activeBasePos, pool.sealedCount)));
    if (same) {
      this.checkedAtMs = Date.now();
      this.readStartedAtMs = tip.readAtMs;
      return this.snapshot();
    }
    if (attempt === 1) this.olderSyncs += 1;
    const contradicts = then !== null || this.olderSyncs >= MAX_OLDER_SYNCS;
    throw new LedgerReadError(`Solana RPC returned a ledger of ${pool.nextSeq} notes, older than the one already read`, contradicts);
  }

  /** Takes in the full pages up to `header`, a batch at a time. Each batch counts even if a later one fails. */
  private async catchUp(read: LedgerRead, header: LedgerHeader, kinds: PageKind[], stopAtMs: number): Promise<void> {
    const ranges = kinds.map((kind) => ({ kind, next: firstPageNeeded(this.progress, header, kind), end: fullPages(header, kind) }));
    for (;;) {
      const batch: Array<{ kind: PageKind; pageId: number }> = [];
      for (const range of ranges) {
        while (range.next < range.end && batch.length < ACCOUNTS_PER_READ) batch.push({ kind: range.kind, pageId: range.next++ });
      }
      if (batch.length === 0) return;
      if (Date.now() >= stopAtMs) {
        throw new GatewayHttpError(
          503,
          "RPC_UNAVAILABLE",
          "This gateway is still reading the ledger from Solana, and goes on where it stopped. Nothing was sent and your funds are safe. Retry in a few seconds, or submit directly on Solana.",
        );
      }
      const raw = await this.readAccounts(read, batch.map(({ kind, pageId }) => this.pageAddress(kind, pageId)));
      const next = this.copyProgress();
      for (const [i, { kind, pageId }] of batch.entries()) {
        this.takePage(next, header, kind, pageId, raw[i]);
        if (i % PAGES_PER_SLICE === PAGES_PER_SLICE - 1) await this.pause(read);
      }
      if (next.pending.reduce((n, p) => n + p.to - p.from, 0) >= MAX_PENDING_NULLIFIERS) await this.settleNullifiers(read, next);
      this.progress = next;
    }
  }

  /** Takes in the pages that came with the header, checks everything against it, and publishes the result. */
  private async finish(read: LedgerRead, { header, first, pages, readAtMs }: LedgerTip): Promise<GmaSyncSnapshot> {
    const { pool, config } = header;
    const next = this.copyProgress();
    for (const kind of PAGE_KINDS) {
      for (let pageId = first[kind]; pageId < pageCount(header, kind); pageId++) {
        const raw = pages[kind][pageId - first[kind]];
        const optional = (kind === "memo" || kind === "ct") && pageId === fullPages(header, kind);
        if (raw?.length || !optional) this.takePage(next, header, kind, pageId, raw);
      }
    }
    if (!next.forest.matches(pool)) throw new LedgerReadError("Reconstructed forest root mismatch against MaspPool", true);
    for (const kind of ["memo", "ct"] as const) {
      const covered = authenticated(config, kind);
      const head = kind === "memo" ? config.memoChainHead : config.ctChainHead;
      if (covered > next[kind].seen) throw new LedgerReadError(`PoolConfig vouches for ${covered} ${PAGE_FORMATS[kind].name} records, RPC returned ${next[kind].seen}`, false);
      if (covered > 0 && (covered !== next[kind].hashed || !bytesEqual(head, next[kind].head))) {
        throw new LedgerReadError(`${PAGE_FORMATS[kind].name} rolling SHA-256 history mismatch against PoolConfig`, true);
      }
    }
    await this.settleNullifiers(read, next);
    await this.checkShards(read, header, next);

    const exists = (kind: PageKind, pageId: number): boolean => pages[kind][pageId - first[kind]]?.length === PAGE_FORMATS[kind].size;
    this.progress = next;
    this.verified = {
      ...header,
      progress: next,
      store: this.store,
      snapshot: this.describe(header, next, exists, computeLedgerSnapshotId(this.addrs.programId, pool, config)),
      forests: new LruMap(FOREST_SNAPSHOT_CACHE_SIZE),
    };
    this.olderSyncs = 0;
    this.verifiedAtMs = this.checkedAtMs = Date.now();
    this.readStartedAtMs = readAtMs;
    return this.snapshot();
  }

  private copyProgress(): LedgerProgress {
    const { progress } = this;
    return { ...progress, forest: new ForestPeaks(progress.forest), partial: { ...progress.partial } };
  }

  /**
   * Takes in what is new on one page as of `header`. A page that has grown since the header was read is
   * cut back to what the header counts, so appends never hold up a sync.
   */
  private takePage(next: LedgerProgress, header: LedgerHeader, kind: PageKind, pageId: number, raw: Uint8Array | null): void {
    const { name, capacity } = PAGE_FORMATS[kind];
    const { pool, config } = header;
    const found = countRecords(kind, pageId, this.addrs.epoch, raw);
    const page = raw as Uint8Array;
    const full = pageId < fullPages(header, kind);
    const count =
      kind === "leaf" || kind === "nf"
        ? Math.min(capacity, (kind === "leaf" ? pool.nextSeq : pool.nfCount) - pageId * capacity)
        : full
          ? capacity
          : countBefore(kind, page, found, pool.nextSeq);
    const taken = Math.min(count, Math.max(0, seenOf(next, kind) - pageId * capacity));
    if (found < count || (!full && count === capacity) || seenOf(next, kind) < pageId * capacity) {
      throw new LedgerReadError(`${name} #${pageId} holds ${found} records, which does not fit the pool header`, false);
    }
    const isOpen = pageId === fullPagesSeen(next, kind);
    const before = isOpen ? next.partial[kind] : undefined;
    const { header: at, record } = PAGE_FORMATS[kind];
    if (before && !bytesEqual(before.subarray(at, at + taken * record), page.subarray(at, at + taken * record))) {
      throw new LedgerReadError(`${name} #${pageId} no longer starts with the records it held`, true);
    }

    if (kind === "leaf") {
      for (let slot = taken; slot < count; slot++) {
        const cm = digestFromBytes(recordAt(kind, page, slot));
        if (!cm) throw new LedgerReadError(`Non-canonical commitment at LeafPage #${pageId} slot ${slot}`, true);
        next.forest.append(cm);
      }
    } else if (kind === "nf") {
      if (count > taken) next.pending = [...next.pending, { page, from: taken, to: count }];
      next.nfSeen += count - taken;
    } else {
      next[kind] = extendLog(next[kind], kind, pageId, page, count, {
        programId: pubkeyBytes(this.addrs.programId),
        epoch: this.addrs.epoch,
        nextSeq: pool.nextSeq,
        authenticated: authenticated(config, kind),
      });
    }
    if (full) {
      this.store.add(kind, pageId, page);
      if (isOpen) delete next.partial[kind];
    } else {
      next.partial[kind] = count === found ? page : rewindPage(kind, page, count);
    }
  }

  /** Puts the nullifiers that were read into their trees. */
  private async settleNullifiers(read: LedgerRead, next: LedgerProgress): Promise<void> {
    const byShard = new Map<number, Uint8Array[]>();
    for (const { page, from, to } of next.pending) {
      for (let slot = from; slot < to; slot++) {
        const nf = recordAt("nf", page, slot);
        const list = byShard.get(nf[0]);
        if (list) list.push(nf);
        else byShard.set(nf[0], [nf]);
      }
    }
    const changed = new Map<number, NullifierShard>();
    let work = 0;
    for (const [id, nullifiers] of byShard) {
      try {
        changed.set(id, next.tree.shards[id].plus(nullifiers));
      } catch {
        throw new LedgerReadError(`NullifierPage lists a nullifier of ImtShard #${id} that cannot be spent into it`, true);
      }
      work += nullifiers.length;
      if (work >= NULLIFIERS_PER_SLICE) {
        work = 0;
        await this.pause(read);
      }
    }
    next.tree = next.tree.with(changed);
    next.pending = [];
    next.unchecked = new Set([...next.unchecked, ...changed.keys()]);
  }

  /**
   * Compares every tree that changed with its `ImtShard` account. The nullifier pages come with the
   * accounts, because a spend that landed after the header is on both: a shard may be ahead by exactly those.
   */
  private async checkShards(read: LedgerRead, { pool }: LedgerHeader, next: LedgerProgress): Promise<void> {
    const ids = [...next.unchecked];
    const { capacity } = PAGE_FORMATS.nf;
    const nfPage = Math.floor(pool.nfCount / capacity);
    const perRead = ACCOUNTS_PER_READ - TIP_PAGES;
    const accounts = new Map(next.shardAccounts);
    for (let i = 0; i < ids.length; i += perRead) {
      const batch = ids.slice(i, i + perRead);
      const raw = await this.readAccounts(read, [
        ...batch.map((id) => this.addrs.imtShardPda(id).address),
        ...Array.from({ length: TIP_PAGES }, (_, j) => this.pageAddress("nf", nfPage + j)),
      ]);
      const later: Uint8Array[] = [];
      raw.slice(batch.length).forEach((page, j) => {
        if (!page) return;
        const count = countRecords("nf", nfPage + j, this.addrs.epoch, page);
        for (let slot = j === 0 ? pool.nfCount - nfPage * capacity : 0; slot < count; slot++) later.push(recordAt("nf", page, slot));
      });
      batch.forEach((id, j) => {
        const account = raw[j];
        if (!account) throw new LedgerReadError(`Missing on-chain ImtShard #${id} referenced by NullifierPage`, false);
        const onchain = parseImtShard(account);
        if (onchain.epoch !== this.addrs.epoch || onchain.shard !== id) throw new LedgerReadError(`ImtShard #${id} epoch/shard mismatch`, true);
        const ours = next.tree.shards[id];
        const ahead = onchain.nextIdx - ours.nextIdx();
        const since = later.filter((nf) => nf[0] === id).slice(0, Math.max(0, ahead));
        if (ahead !== since.length) {
          throw new LedgerReadError(`ImtShard #${id} holds ${onchain.nextIdx} leaves, the NullifierPages ${ours.nextIdx() + since.length}`, false);
        }
        const root = ours.plus(since).root();
        if (!bytesEqual(onchain.root, root)) {
          throw new LedgerReadError(`ImtShard #${id} root mismatch: local=${bytesToHex(root)} != onchain=${bytesToHex(onchain.root)}`, true);
        }
        accounts.set(id, account);
      });
    }
    next.unchecked = new Set();
    next.shardAccounts = accounts;
  }

  private describe(
    header: typeof NO_LEDGER,
    progress: LedgerProgress,
    exists: (kind: PageKind, pageId: number) => boolean,
    snapshotId: string,
  ): GmaSyncSnapshot {
    const { pool, config } = header;
    const memoPage = config.activeMemoPage;
    const ctPage = config.activeCtPage;
    const fillPct = (kind: PageKind): number => {
      const { capacity } = PAGE_FORMATS[kind];
      const used = seenOf(progress, kind) - Math.max(0, pageCount(header, kind) - 1) * capacity;
      return Math.round((used / capacity) * 1000) / 10;
    };
    const fill = { leaf: fillPct("leaf"), memo: fillPct("memo"), ct: fillPct("ct") };
    const pages: LedgerPageState = {
      leafPages: pool.leafPageCount,
      nextLeafPageExists: exists("leaf", pool.leafPageCount),
      activeMemoPageExists: exists("memo", memoPage),
      nextMemoPageExists: exists("memo", memoPage + 1),
      activeMemoCount: progress.memo.seen - memoPage * PAGE_FORMATS.memo.capacity,
      activeCtPageExists: exists("ct", ctPage),
      nextCtPageExists: exists("ct", ctPage + 1),
    };
    const { addrs } = this;
    const pagesToOpen: LedgerPageRef[] = [];
    if (fill.leaf >= PREOPEN_FILL_PCT && !pages.nextLeafPageExists) {
      pagesToOpen.push({ kind: "leaf", pageId: pages.leafPages, ...addrs.leafPagePda(pages.leafPages) });
    }
    if (!pages.activeMemoPageExists) {
      pagesToOpen.push({ kind: "memo", pageId: memoPage, ...addrs.memoPagePda(memoPage) });
    } else if (fill.memo >= PREOPEN_FILL_PCT && !pages.nextMemoPageExists) {
      pagesToOpen.push({ kind: "memo", pageId: memoPage + 1, ...addrs.memoPagePda(memoPage + 1) });
    }
    if (!pages.activeCtPageExists) {
      pagesToOpen.push({ kind: "ct", pageId: ctPage, ...addrs.ctPagePda(ctPage) });
    } else if (fill.ct >= PREOPEN_FILL_PCT && !pages.nextCtPageExists) {
      pagesToOpen.push({ kind: "ct", pageId: ctPage + 1, ...addrs.ctPagePda(ctPage + 1) });
    }
    const checkpoints = parseCheckpoints(header.ckptRaw);
    const forestRootHex = bytesToHex(progress.forest.hash());
    return {
      epoch: addrs.epoch,
      forestRootHex,
      cmRootHex: forestRootHex,
      nfRootHex: bytesToHex(progress.tree.hash()),
      nextSeq: pool.nextSeq,
      nfCount: pool.nfCount,
      leafPageSeq: Math.max(0, pool.leafPageCount - 1),
      nfPageSeq: Math.max(0, pool.nfPageCount - 1),
      memoPageSeq: memoPage,
      ctPageSeq: ctPage,
      leafPageFillPct: fill.leaf,
      memoPageFillPct: fill.memo,
      ctPageFillPct: fill.ct,
      paused: config.paused,
      checkpointSeqs: checkpoints.seqs,
      lastCheckpointSlot: checkpoints.lastPinSlot.toString(),
      minCkptIntervalSlots: config.minCkptIntervalSlots.toString(),
      pages,
      pagesToOpen,
      snapshotId,
    };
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
