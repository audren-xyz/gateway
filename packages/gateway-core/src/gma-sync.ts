/**
 * Zero-Indexer `getMultipleAccounts` (`gMA`) Sync Engine & 85%-Threshold Page Pre-Opener.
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
  CT_PAGE_HDR,
  CT_PAGE_SIZE,
  CT_REC_HDR,
  ImtClient,
  ImtShardClient,
  IX_TAG,
  LEAF_PAGE_CAP,
  LEAF_PAGE_SIZE,
  parseCheckpointRing,
  parseImtShard,
  parseMaspPool,
  parsePoolConfig,
  RedundantForestClient,
  sha256Slices,
  STEALTH_XWING_MAIL_LEN,
  type DigestKb,
  type PdaResult,
} from "@audren-xyz/sdk";

export const PREOPEN_PROACTIVE_THRESHOLD_PCT = 85;
const CT_REC_TOTAL = CT_REC_HDR + STEALTH_XWING_MAIL_LEN;
const CT_PAGE_CAP_EST = Math.floor((CT_PAGE_SIZE - CT_PAGE_HDR) / CT_REC_TOTAL); // 8 X-Wing mails/page

export interface GmaAccountProvider {
  getMultipleAccounts(addresses: string[]): Promise<Array<Uint8Array | null>>;
}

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

export type PreopenPageKind = "leaf" | "memo" | "ct";

export interface PagePreopenAction {
  kind: PreopenPageKind;
  epoch: number;
  currentPageId: number;
  targetPageId: number;
  targetPagePda: string;
  targetPageBump: number;
  fillPct: number;
  ixData: Uint8Array;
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
  totalLeaves: number;
  totalNullifiers: number;
  totalMemos: number;
  totalKems: number;
  paused: number;
  checkpointSeqs: number[];
  lastCheckpointSlot: string;
  minCkptIntervalSlots: string;
  preopenActions: PagePreopenAction[];
}

export type PreopenSubmitter = (action: PagePreopenAction) => Promise<string>;

function u32le(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, true);
  return b;
}

function hashAllImtRoots(imt: ImtClient): Uint8Array {
  const roots = imt.shards.map((s) => s.root());
  return sha256Slices(...roots);
}

export interface RawLedgerPagesCache {
  epoch: number;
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
  private nfCount = 0;
  private leafPageSeq = 0;
  private nfPageSeq = 0;
  private memoPageSeq = 0;
  private ctPageSeq = 0;
  private leafFillPct = 0;
  private memoFillPct = 0;
  private ctFillPct = 0;
  private totalMemos = 0;
  private totalKems = 0;
  private paused = 0;
  private checkpointSeqs: number[] = [];
  private lastCheckpointSlot = 0n;
  private minCkptIntervalSlots = 0n;
  private lastSyncedAtMs = 0;
  private inflightSync: Promise<GmaSyncSnapshot> | null = null;

  constructor(provider: GmaAccountProvider, addrs: GmaAddressDeriver) {
    this.provider = provider;
    this.addrs = addrs;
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
   */
  getForestSnapshotAt(targetSeq: number): { forestRoots: DigestKb[]; forestBasePos: Uint32Array } | null {
    if (!this.ledger) return null;
    if (targetSeq === 0xffff_ffff || targetSeq === this.nextSeq) {
      return {
        forestRoots: this.forest.forestRoots(),
        forestBasePos: this.forest.forestBasePos(),
      };
    }
    if (!Number.isInteger(targetSeq) || targetSeq < 0 || targetSeq > this.ledger.leaves.length || targetSeq > this.nextSeq) {
      return null;
    }
    // Mirror on-chain `load_forest_at_target_seq` (`program/src/helpers.rs:753`):
    // only accept roots within `HIST_OPS_CAP = 256` steps of `nextSeq` OR pinned in `CheckpointRing` (prevents arbitrary-seq rebuild DoS).
    const HIST_OPS_CAP = 256;
    const withinHistoryWindow = this.nextSeq - targetSeq <= HIST_OPS_CAP;
    const isPinnedCheckpoint = this.checkpointSeqs.includes(targetSeq);
    if (!withinHistoryWindow && !isPinnedCheckpoint) {
      return null;
    }
    const f = new RedundantForestClient();
    for (let i = 0; i < targetSeq; i++) {
      f.append(this.ledger.leaves[i]);
    }
    return {
      forestRoots: f.forestRoots(),
      forestBasePos: f.forestBasePos(),
    };
  }

  /** Fast O(N_spent) check whether a 32-byte nullifier is already recorded on-chain (prevents wasting operator SOL on spent nullifiers). */
  isNullifierSpent(nf: Uint8Array): boolean {
    const spent = this.ledger?.spentNullifiers;
    if (!spent || spent.length === 0) return false;
    for (let i = 0; i < spent.length; i++) {
      if (bytesEqual(spent[i], nf)) return true;
    }
    return false;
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

  snapshot(): GmaSyncSnapshot {
    const preopenActions: PagePreopenAction[] = [];
    if (this.leafFillPct >= PREOPEN_PROACTIVE_THRESHOLD_PCT) {
      const target = this.leafPageSeq + 1;
      const pda = this.addrs.leafPagePda(target);
      preopenActions.push(this.buildOpenPageAction("leaf", this.leafPageSeq, target, pda, this.leafFillPct));
    }
    if (this.memoFillPct >= PREOPEN_PROACTIVE_THRESHOLD_PCT) {
      const target = this.memoPageSeq + 1;
      const pda = this.addrs.memoPagePda(target);
      preopenActions.push(this.buildOpenPageAction("memo", this.memoPageSeq, target, pda, this.memoFillPct));
    }
    if (this.ctFillPct >= PREOPEN_PROACTIVE_THRESHOLD_PCT) {
      const target = this.ctPageSeq + 1;
      const pda = this.addrs.ctPagePda(target);
      preopenActions.push(this.buildOpenPageAction("ct", this.ctPageSeq, target, pda, this.ctFillPct));
    }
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
      totalLeaves: this.nextSeq,
      totalNullifiers: this.nfCount,
      totalMemos: this.totalMemos,
      totalKems: this.totalKems,
      paused: this.paused,
      checkpointSeqs: [...this.checkpointSeqs],
      lastCheckpointSlot: this.lastCheckpointSlot.toString(),
      minCkptIntervalSlots: this.minCkptIntervalSlots.toString(),
      preopenActions,
    };
  }

  private buildOpenPageAction(
    kind: PreopenPageKind,
    currentPageId: number,
    targetPageId: number,
    pda: PdaResult,
    fillPct: number,
  ): PagePreopenAction {
    const disc =
      kind === "leaf"
        ? IX_TAG.InitLeafPage
        : kind === "memo"
          ? IX_TAG.InitCompactMemoPage
          : IX_TAG.InitCiphertextPage;
    const ixData = new Uint8Array(10);
    ixData[0] = disc;
    ixData.set(u32le(this.addrs.epoch), 1);
    ixData.set(u32le(targetPageId), 5);
    ixData[9] = pda.bump;
    return {
      kind,
      epoch: this.addrs.epoch,
      currentPageId,
      targetPageId,
      targetPagePda: pda.address,
      targetPageBump: pda.bump,
      fillPct,
      ixData,
    };
  }

  /** Execute any pending `>= 85%` sequential page pre-open actions (`0x0B` / `0x08` / `0x07`), idempotently skipping already-opened pages. */
  async executePreopenActions(submitter: PreopenSubmitter): Promise<string[]> {
    const actions = this.snapshot().preopenActions;
    if (actions.length === 0) return [];
    const existing = await this.provider.getMultipleAccounts(actions.map((a) => a.targetPagePda));
    const sigs: string[] = [];
    for (let i = 0; i < actions.length; i++) {
      const expectedLen =
        actions[i].kind === "leaf"
          ? LEAF_PAGE_SIZE
          : actions[i].kind === "memo"
            ? COMPACT_MEMO_PAGE_SIZE
            : CT_PAGE_SIZE;
      if (existing[i] && existing[i]!.length === expectedLen) continue;
      sigs.push(await submitter(actions[i]));
    }
    return sigs;
  }

  private async fetchBatched(keys: string[]): Promise<Array<Uint8Array | null>> {
    if (keys.length === 0) return [];
    const out: Array<Uint8Array | null> = [];
    for (let i = 0; i < keys.length; i += 100) {
      const batch = keys.slice(i, i + 100);
      const res = await this.provider.getMultipleAccounts(batch);
      if (res.length !== batch.length) {
        throw new Error(`Truncated RPC getMultipleAccounts response (expected ${batch.length}, got ${res.length})`);
      }
      out.push(...res);
    }
    return out;
  }

  /** Full verified `gMA` sync (single-flight coalesced) verifying `MaspPool` + every touched `ImtShard` root! */
  async sync(): Promise<GmaSyncSnapshot> {
    if (this.inflightSync) return this.inflightSync;
    const p = this.runSync().finally(() => {
      if (this.inflightSync === p) this.inflightSync = null;
    });
    this.inflightSync = p;
    return p;
  }

  /** Serve cached verified snapshot & raw pages when younger than `maxAgeMs` (prevents O(P^2) RPC resync storms during paginated `/v1/ledger/pages` downloads). */
  async syncWithTtl(maxAgeMs = 2_000): Promise<GmaSyncSnapshot> {
    if (this.rawPages && this.lastSyncedAtMs > 0 && Date.now() - this.lastSyncedAtMs < maxAgeMs) {
      return this.snapshot();
    }
    return this.sync();
  }

  private async runSync(): Promise<GmaSyncSnapshot> {
    const headerKeys = this.addrs.checkpointRingPda
      ? [this.addrs.maspPoolPda, this.addrs.poolConfigPda, this.addrs.checkpointRingPda]
      : [this.addrs.maspPoolPda, this.addrs.poolConfigPda];
    const [poolRaw, cfgRaw, ckptRaw] = await this.fetchBatched(headerKeys);
    if (!poolRaw) throw new Error(`MaspPool (${this.addrs.maspPoolPda}) missing on RPC`);
    if (!cfgRaw) throw new Error(`PoolConfig (${this.addrs.poolConfigPda}) missing on RPC`);

    const pool = parseMaspPool(poolRaw);
    const config = parsePoolConfig(cfgRaw);
    if (pool.epoch !== this.addrs.epoch || config.epoch !== this.addrs.epoch) {
      throw new Error(`Epoch mismatch on RPC: pool=${pool.epoch}, cfg=${config.epoch}, expected=${this.addrs.epoch}`);
    }

    const leafKeys = Array.from({ length: pool.leafPageCount }, (_, i) => this.addrs.leafPagePda(i).address);
    const nfKeys = Array.from({ length: pool.nfPageCount }, (_, i) => this.addrs.nfPagePda(i).address);
    const memoKeys = Array.from({ length: config.activeMemoPage + 1 }, (_, i) => this.addrs.memoPagePda(i).address);
    const ctKeys = Array.from({ length: config.activeCtPage + 1 }, (_, i) => this.addrs.ctPagePda(i).address);

    const allData = await this.fetchBatched([...leafKeys, ...nfKeys, ...memoKeys, ...ctKeys]);
    let off = 0;
    const leafPagesRaw = allData.slice(off, off + leafKeys.length);
    off += leafKeys.length;
    for (let i = 0; i < leafPagesRaw.length; i++) {
      if (!leafPagesRaw[i]) throw new Error(`Missing LeafPage #${i} from RPC response`);
    }
    const nfPagesRaw = allData.slice(off, off + nfKeys.length);
    off += nfKeys.length;
    for (let i = 0; i < nfPagesRaw.length; i++) {
      if (!nfPagesRaw[i]) throw new Error(`Missing NullifierPage #${i} from RPC response`);
    }
    const memoPages = allData.slice(off, off + memoKeys.length);
    off += memoKeys.length;
    const ctPages = allData.slice(off);

    const ledger = AudrenLedgerState.fromGmaVerified({
      poolData: poolRaw,
      cfgData: cfgRaw,
      leafPages: leafPagesRaw as Uint8Array[],
      nfPages: nfPagesRaw as Uint8Array[],
      memoPages,
      ctPages,
    });

    // Verify EVERY touched `ImtShard` root directly against on-chain `ImtShard` accounts via `gMA`!
    if (ledger.spentNullifiers.length > 0) {
      const touched = Array.from(new Set(ledger.spentNullifiers.map((nf) => nf[0])));
      const shardAccs = await this.fetchBatched(touched.map((s) => this.addrs.imtShardPda(s).address));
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

    this.ledger = ledger;
    this.rawPages = {
      epoch: this.addrs.epoch,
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
    this.forestRootHex = bytesToHex(ledger.forestSnapshotHash());
    this.nfRootHex = bytesToHex(hashAllImtRoots(ledger.imt));
    this.nextSeq = pool.nextSeq;
    this.nfCount = pool.nfCount;
    this.leafPageSeq = pool.leafPageCount > 0 ? pool.leafPageCount - 1 : 0;
    this.nfPageSeq = pool.nfPageCount > 0 ? pool.nfPageCount - 1 : 0;
    this.memoPageSeq = config.activeMemoPage;
    this.ctPageSeq = config.activeCtPage;
    this.totalMemos = ledger.memos.length;
    this.totalKems = ledger.mails.length;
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

    // Exact active-page fill percentages for >= 85% proactive pre-opening!
    if (leafPagesRaw.length > 0) {
      const last = leafPagesRaw[leafPagesRaw.length - 1]!;
      const cnt = new DataView(last.buffer, last.byteOffset, last.byteLength).getUint16(16, true);
      this.leafFillPct = Math.round((cnt / LEAF_PAGE_CAP) * 1000) / 10;
    } else {
      this.leafFillPct = 0;
    }
    const activeMemoRaw = memoPages[memoPages.length - 1];
    if (activeMemoRaw && activeMemoRaw.length === COMPACT_MEMO_PAGE_SIZE) {
      const cnt = new DataView(activeMemoRaw.buffer, activeMemoRaw.byteOffset, activeMemoRaw.byteLength).getUint16(16, true);
      this.memoFillPct = Math.round((cnt / COMPACT_MEMO_CAP) * 1000) / 10;
    } else {
      this.memoFillPct = 0;
    }
    const activeCtRaw = ctPages[ctPages.length - 1];
    if (activeCtRaw && activeCtRaw.length === CT_PAGE_SIZE) {
      const cnt = new DataView(activeCtRaw.buffer, activeCtRaw.byteOffset, activeCtRaw.byteLength).getUint16(18, true);
      this.ctFillPct = Math.round((cnt / Math.max(1, CT_PAGE_CAP_EST)) * 1000) / 10;
    } else {
      this.ctFillPct = 0;
    }

    this.lastSyncedAtMs = Date.now();
    return this.snapshot();
  }
}

/** Standard Solana JSON-RPC `getMultipleAccounts` provider (zero indexer required!). */
export class SolanaRpcGmaProvider implements GmaAccountProvider {
  private readonly rpcUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(rpcUrl: string, fetchImpl?: typeof fetch) {
    this.rpcUrl = rpcUrl;
    this.fetchImpl = fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  async getMultipleAccounts(addresses: string[]): Promise<Array<Uint8Array | null>> {
    if (addresses.length === 0) return [];
    const resp = await this.fetchImpl(this.rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "getMultipleAccounts",
        params: [addresses, { encoding: "base64", commitment: "confirmed" }],
      }),
    });
    if (!resp.ok) throw new Error(`RPC getMultipleAccounts HTTP ${resp.status}`);
    const j = (await resp.json()) as {
      result?: { value: Array<{ data: [string, string] } | null> };
      error?: { message: string };
    };
    if (j.error || !j.result) throw new Error(j.error?.message ?? "RPC error");
    return j.result.value.map((acc) => {
      if (!acc?.data?.[0]) return null;
      return Uint8Array.from(atob(acc.data[0]), (c) => c.charCodeAt(0));
    });
  }
}
