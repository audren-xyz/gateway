/**
 * Zero-Indexer `getMultipleAccounts` (`gMA`) Sync Engine & 85%-Threshold `0x03 OpenPage` Pre-Opener.
 *
 * Reconstructs BOTH the Depth-31 `Poseidon2-KB` Commitment Tree AND Depth-30 `SHA-256` IMT AND
 * syncs ALL `CompactLedgerPage #0..ledgerSeq` and `KemPage #0..kemSeq` pages purely via ordinary
 * Solana `getMultipleAccounts` RPC calls, verifying BOTH consensus roots against `PoolState`!
 */

import { GatewayCommitmentTree } from "./cm-tree.js";
import { bytesEqual, bytesToHex, GatewayImtSequencer } from "./imt.js";

export const POOL_LEN = 8384;
export const PAGE_LEN = 10240;
export const PAGE_HDR_LEN = 16;
export const PREOPEN_ONCHAIN_THRESHOLD_PCT = 75;
export const PREOPEN_PROACTIVE_THRESHOLD_PCT = 85;

const TE = new TextEncoder();
const MAGIC_POOL = TE.encode("AUDRPOOL");
const MAGIC_LEDGER = TE.encode("AUDRLEDG");
const MAGIC_KEM = TE.encode("AUDRKEMP");
const ZERO_32 = new Uint8Array(32);

export interface GmaAccountProvider {
  getMultipleAccounts(addresses: string[]): Promise<Array<Uint8Array | null>>;
}

export interface GmaAddressDeriver {
  poolPda: string;
  ledgerPagePda(seq: number): string;
  kemPagePda(seq: number): string;
}

export interface PagePreopenAction {
  kind: 0 | 1; // 0 = CompactLedgerPage, 1 = KemPage
  currentSeq: number;
  targetSeq: number;
  currentPagePda: string;
  targetPagePda: string;
  fillPct: number;
  ixData: Uint8Array;
}

export interface GmaSyncSnapshot {
  cmRootHex: string;
  nfRootHex: string;
  nextBundleIdx: bigint;
  ledgerPageSeq: number;
  kemPageSeq: number;
  ledgerPageFillPct: number;
  kemPageFillPct: number;
  totalRecords: number;
  totalKems: number;
  totalNullifiers: number;
  preopenActions: PagePreopenAction[];
}

export type PreopenSubmitter = (action: PagePreopenAction) => Promise<string>;

export class GmaSyncEngine {
  private readonly provider: GmaAccountProvider;
  private readonly addrs: GmaAddressDeriver;
  private cmTree = new GatewayCommitmentTree();
  private imt = new GatewayImtSequencer();
  private syncedLedgerSeq = -1;
  private syncedLedgerCursors = new Map<number, number>();
  private syncedKemSeq = -1;
  private syncedKemCursors = new Map<number, number>();
  private cmRootHex = bytesToHex(this.cmTree.rootBytes());
  private nfRootHex = bytesToHex(this.imt.root());
  private nextBundleIdx = 0n;
  private ledgerPageSeq = 0;
  private kemPageSeq = 0;
  private ledgerFillPct = 0;
  private kemFillPct = 0;
  private ledgerUsedBytes = 0;
  private kemUsedBytes = 0;
  private totalRecords = 0;
  private totalKems = 0;
  private minExpectedKems = 0;
  private inflightSync: Promise<GmaSyncSnapshot> | null = null;

  constructor(provider: GmaAccountProvider, addrs: GmaAddressDeriver) {
    this.provider = provider;
    this.addrs = addrs;
  }

  getImt(): GatewayImtSequencer {
    return this.imt;
  }

  getCmTree(): GatewayCommitmentTree {
    return this.cmTree;
  }

  snapshot(): GmaSyncSnapshot {
    const payloadCap = PAGE_LEN - PAGE_HDR_LEN;
    const preopenActions: PagePreopenAction[] = [];
    if (this.ledgerUsedBytes * 100 >= payloadCap * PREOPEN_PROACTIVE_THRESHOLD_PCT) {
      preopenActions.push(this.buildOpenPageAction(0, this.ledgerPageSeq, this.ledgerFillPct));
    }
    if (this.kemUsedBytes * 100 >= payloadCap * PREOPEN_PROACTIVE_THRESHOLD_PCT) {
      preopenActions.push(this.buildOpenPageAction(1, this.kemPageSeq, this.kemFillPct));
    }
    return {
      cmRootHex: this.cmRootHex,
      nfRootHex: this.nfRootHex,
      nextBundleIdx: this.nextBundleIdx,
      ledgerPageSeq: this.ledgerPageSeq,
      kemPageSeq: this.kemPageSeq,
      ledgerPageFillPct: this.ledgerFillPct,
      kemPageFillPct: this.kemFillPct,
      totalRecords: this.totalRecords,
      totalKems: this.totalKems,
      totalNullifiers: this.imt.size - 1,
      preopenActions,
    };
  }

  private buildOpenPageAction(kind: 0 | 1, curSeq: number, fillPct: number): PagePreopenAction {
    const targetSeq = curSeq + 1;
    const ixData = new Uint8Array(6);
    ixData[0] = 0x03; // IxTag::OpenPage
    ixData[1] = kind;
    new DataView(ixData.buffer).setUint32(2, targetSeq, true);
    return {
      kind,
      currentSeq: curSeq,
      targetSeq,
      currentPagePda: kind === 0 ? this.addrs.ledgerPagePda(curSeq) : this.addrs.kemPagePda(curSeq),
      targetPagePda: kind === 0 ? this.addrs.ledgerPagePda(targetSeq) : this.addrs.kemPagePda(targetSeq),
      fillPct,
      ixData,
    };
  }

  /** Execute any pending `>= 85%` `0x03 OpenPage` pre-open actions via the supplied operator submitter (idempotently skipping already-opened target pages). */
  async executePreopenActions(submitter: PreopenSubmitter): Promise<string[]> {
    const actions = this.snapshot().preopenActions;
    if (actions.length === 0) return [];
    const existing = await this.provider.getMultipleAccounts(actions.map((a) => a.targetPagePda));
    const sigs: string[] = [];
    for (let i = 0; i < actions.length; i++) {
      if (existing[i] && existing[i]!.length === PAGE_LEN) continue; // Already opened on-chain!
      sigs.push(await submitter(actions[i]));
    }
    return sigs;
  }

  private resetState(): void {
    this.cmTree = new GatewayCommitmentTree();
    this.imt = new GatewayImtSequencer();
    this.syncedLedgerSeq = -1;
    this.syncedKemSeq = -1;
    this.syncedLedgerCursors.clear();
    this.syncedKemCursors.clear();
    this.totalRecords = 0;
    this.totalKems = 0;
    this.minExpectedKems = 0;
    this.ledgerFillPct = 0;
    this.kemFillPct = 0;
    this.ledgerUsedBytes = 0;
    this.kemUsedBytes = 0;
  }

  /** Incremental `gMA` catch-up sync (100-account batches) verifying BOTH `cm_root` and `nf_root`, with single-flight coalescing and automatic cold re-sync on reorg! */
  async sync(allowReset = true): Promise<GmaSyncSnapshot> {
    if (this.inflightSync) {
      return this.inflightSync;
    }
    const p = this.runSync(allowReset).finally(() => {
      if (this.inflightSync === p) this.inflightSync = null;
    });
    this.inflightSync = p;
    return p;
  }

  private async runSync(allowReset: boolean): Promise<GmaSyncSnapshot> {
    const [poolRaw] = await this.provider.getMultipleAccounts([this.addrs.poolPda]);
    if (!poolRaw || poolRaw.length < POOL_LEN || !bytesEqual(poolRaw.subarray(0, 8), MAGIC_POOL)) {
      throw new Error("PoolState account missing or invalid");
    }
    const pdv = new DataView(poolRaw.buffer, poolRaw.byteOffset, POOL_LEN);
    const nextBundles = pdv.getBigUint64(16, true);
    const onchainCmRoot = poolRaw.subarray(24, 56);
    const onchainNfRoot = poolRaw.subarray(72, 104);
    const nextLedgerSeq = pdv.getUint32(112, true);
    const nextKemSeq = pdv.getUint32(116, true);
    if (nextBundles < this.nextBundleIdx || nextLedgerSeq < this.syncedLedgerSeq || nextKemSeq < this.syncedKemSeq) {
      this.resetState();
    }
    this.nextBundleIdx = nextBundles;
    this.ledgerPageSeq = nextLedgerSeq;
    this.kemPageSeq = nextKemSeq;

    // 1. Sync ALL CompactLedgerPages `#start..ledgerPageSeq` (fail closed on missing pages!)
    const startLedger = Math.max(0, this.syncedLedgerSeq);
    const ledgerTargets: { seq: number; addr: string }[] = [];
    for (let s = startLedger; s <= this.ledgerPageSeq; s++) {
      ledgerTargets.push({ seq: s, addr: this.addrs.ledgerPagePda(s) });
    }
    for (let i = 0; i < ledgerTargets.length; i += 100) {
      const batch = ledgerTargets.slice(i, i + 100);
      const accs = await this.provider.getMultipleAccounts(batch.map((b) => b.addr));
      for (let j = 0; j < batch.length; j++) {
        const raw = accs[j];
        if (!raw) {
          if (this.nextBundleIdx > 0n || batch[j].seq > 0) {
            throw new Error(`Missing CompactLedgerPage #${batch[j].seq} from RPC response`);
          }
          continue;
        }
        this.applyLedgerPageDelta(batch[j].seq, raw);
      }
    }

    // 2. Sync ALL KemPages `#start..kemPageSeq`.
    // When `kemPageSeq === 0 && minExpectedKems === 0` and RPC explicitly returns `null` for `KemPage #0`
    // (a fresh self-deposit pool that has never emitted an X-Wing capsule yet), allow absent page #0 while
    // failing closed whenever `kemPageSeq > 0`, `minExpectedKems > 0`, `seq > 0`, or the RPC batch is truncated.
    const startKem = Math.max(0, this.syncedKemSeq);
    const kemTargets: { seq: number; addr: string }[] = [];
    for (let s = startKem; s <= this.kemPageSeq; s++) {
      kemTargets.push({ seq: s, addr: this.addrs.kemPagePda(s) });
    }
    for (let i = 0; i < kemTargets.length; i += 100) {
      const batch = kemTargets.slice(i, i + 100);
      const accs = await this.provider.getMultipleAccounts(batch.map((b) => b.addr));
      if (accs.length !== batch.length) {
        throw new Error(`Truncated RPC response for KemPage batch (expected ${batch.length}, got ${accs.length})`);
      }
      for (let j = 0; j < batch.length; j++) {
        const raw = accs[j];
        if (!raw) {
          if (this.kemPageSeq > 0 || this.minExpectedKems > 0 || batch[j].seq > 0) {
            throw new Error(`Missing KemPage #${batch[j].seq} from RPC response`);
          }
          continue;
        }
        this.applyKemPageDelta(batch[j].seq, raw);
      }
    }
    if (this.totalKems < this.minExpectedKems) {
      throw new Error(
        `Incomplete KEM recovery: verified ledger references at least ${this.minExpectedKems} X-Wing capsules, synced only ${this.totalKems}`,
      );
    }

    if (!bytesEqual(this.cmTree.rootBytes(), onchainCmRoot) || !bytesEqual(this.imt.root(), onchainNfRoot)) {
      if (allowReset && this.syncedLedgerSeq >= 0) {
        this.resetState();
        return this.runSync(false);
      }
      if (!bytesEqual(this.cmTree.rootBytes(), onchainCmRoot)) {
        throw new Error(
          `CM cm_root mismatch: local=${bytesToHex(this.cmTree.rootBytes())} != onchain=${bytesToHex(onchainCmRoot)}`,
        );
      }
      throw new Error(
        `IMT nf_root mismatch: local=${bytesToHex(this.imt.root())} != onchain=${bytesToHex(onchainNfRoot)}`,
      );
    }
    this.cmRootHex = bytesToHex(onchainCmRoot);
    this.nfRootHex = bytesToHex(onchainNfRoot);
    return this.snapshot();
  }

  private applyLedgerPageDelta(seq: number, raw: Uint8Array): void {
    if (raw.length !== PAGE_LEN || !bytesEqual(raw.subarray(0, 8), MAGIC_LEDGER)) {
      throw new Error(`Invalid CompactLedgerPage #${seq}`);
    }
    const dv = new DataView(raw.buffer, raw.byteOffset, PAGE_LEN);
    const cur = dv.getUint32(12, true);
    let p = this.syncedLedgerCursors.get(seq) ?? PAGE_HDR_LEN;
    while (p + 2 <= cur) {
      const rlen = dv.getUint16(p, true);
      p += 2;
      const rec = raw.subarray(p, p + rlen);
      p += rlen;
      const kind = rec[0];
      if (kind === 1) {
        this.cmTree.appendBundleBytes(rec.subarray(1, 33), ZERO_32, ZERO_32);
      } else if (kind === 2) {
        const nOut = rec[1] & 0x03;
        this.minExpectedKems += (rec[1] >> 2) & 0x03;
        this.imt.insert(rec.slice(2, 34));
        this.imt.insert(rec.slice(34, 66));
        const c0 = nOut >= 1 ? rec.subarray(66, 98) : ZERO_32;
        const c1 = nOut >= 2 ? rec.subarray(98, 130) : ZERO_32;
        const c2 = nOut >= 3 ? rec.subarray(130, 162) : ZERO_32;
        this.cmTree.appendBundleBytes(c0, c1, c2);
      } else if (kind === 3) {
        this.imt.insert(rec.slice(1, 33));
        this.imt.insert(rec.slice(33, 65));
      } else {
        throw new Error(`Unknown ledger record kind ${kind}`);
      }
      this.totalRecords++;
    }
    this.syncedLedgerCursors.set(seq, p);
    this.syncedLedgerSeq = Math.max(this.syncedLedgerSeq, seq);
    if (seq === this.ledgerPageSeq) {
      this.ledgerUsedBytes = Math.max(0, cur - PAGE_HDR_LEN);
      this.ledgerFillPct = Math.round((this.ledgerUsedBytes / (PAGE_LEN - PAGE_HDR_LEN)) * 1000) / 10;
    }
  }

  private applyKemPageDelta(seq: number, raw: Uint8Array): void {
    if (raw.length !== PAGE_LEN || !bytesEqual(raw.subarray(0, 8), MAGIC_KEM)) {
      throw new Error(`Invalid KemPage #${seq}`);
    }
    const dv = new DataView(raw.buffer, raw.byteOffset, PAGE_LEN);
    const cur = dv.getUint32(12, true);
    let p = this.syncedKemCursors.get(seq) ?? PAGE_HDR_LEN;
    while (p + 2 <= cur) {
      const rlen = dv.getUint16(p, true);
      p += 2 + rlen;
      this.totalKems++;
    }
    this.syncedKemCursors.set(seq, p);
    this.syncedKemSeq = Math.max(this.syncedKemSeq, seq);
    if (seq === this.kemPageSeq) {
      this.kemUsedBytes = Math.max(0, cur - PAGE_HDR_LEN);
      this.kemFillPct = Math.round((this.kemUsedBytes / (PAGE_LEN - PAGE_HDR_LEN)) * 1000) / 10;
    }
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
