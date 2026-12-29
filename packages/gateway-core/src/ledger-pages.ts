/**
 * The four kinds of append-only ledger page (`LeafPage`, `NullifierPage`, `CompactMemoPage`,
 * `CiphertextPage`): their layout, the checks every page passes, and a bounded store of full ones.
 */

import {
  bytesEqual,
  COMPACT_MEMO_CAP,
  COMPACT_MEMO_ENTRY,
  COMPACT_MEMO_HDR,
  COMPACT_MEMO_PAGE_SIZE,
  computeHistoryChainStep,
  CT_PAGE_CAP,
  CT_PAGE_HDR,
  CT_PAGE_SIZE,
  CT_REC_HDR,
  CT_REC_TOTAL,
  DOM_MAIL_CHAIN,
  DOM_MEMO_CHAIN,
  KEM_MODE_XWING,
  LEAF_PAGE_CAP,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  MEMO_FLAG,
  NF_PAGE_CAP,
  NF_PAGE_HDR,
  NF_PAGE_SIZE,
  sha256Slices,
  STEALTH_XWING_MAIL_LEN,
  VIEW_TAG_LEN,
  XWING_CT_LEN,
} from "@audren-xyz/sdk";

export type PageKind = "leaf" | "nf" | "memo" | "ct";
export const PAGE_KINDS: readonly PageKind[] = ["leaf", "nf", "memo", "ct"];

interface PageFormat {
  name: string;
  magic: string;
  size: number;
  header: number;
  record: number;
  capacity: number;
  /** Where the header keeps the number of records (`u16`). */
  countAt: number;
}

export const PAGE_FORMATS: Record<PageKind, PageFormat> = {
  leaf: { name: "LeafPage", magic: MAGIC.LEAF, size: LEAF_PAGE_SIZE, header: LEAF_PAGE_HDR, record: 32, capacity: LEAF_PAGE_CAP, countAt: 16 },
  nf: { name: "NullifierPage", magic: MAGIC.NF_PAGE, size: NF_PAGE_SIZE, header: NF_PAGE_HDR, record: 32, capacity: NF_PAGE_CAP, countAt: 16 },
  memo: { name: "CompactMemoPage", magic: MAGIC.CMP, size: COMPACT_MEMO_PAGE_SIZE, header: COMPACT_MEMO_HDR, record: COMPACT_MEMO_ENTRY, capacity: COMPACT_MEMO_CAP, countAt: 16 },
  ct: { name: "CiphertextPage", magic: MAGIC.CTP, size: CT_PAGE_SIZE, header: CT_PAGE_HDR, record: CT_REC_TOTAL, capacity: CT_PAGE_CAP, countAt: 18 },
};

/**
 * What Solana RPC returned does not fit together. With `contradicts`, it does not fit what this
 * gateway verified before either; without it, the read was only incomplete and can be repeated.
 */
export class LedgerReadError extends Error {
  readonly contradicts: boolean;

  constructor(message: string, contradicts: boolean) {
    super(message);
    this.name = "LedgerReadError";
    this.contradicts = contradicts;
  }
}

const viewOf = (raw: Uint8Array): DataView => new DataView(raw.buffer, raw.byteOffset, raw.byteLength);

export function recordAt(kind: PageKind, raw: Uint8Array, slot: number): Uint8Array {
  const { header, record } = PAGE_FORMATS[kind];
  return raw.subarray(header + slot * record, header + (slot + 1) * record);
}

/** Checks a page's header and returns how many records it holds. */
export function countRecords(kind: PageKind, pageId: number, epoch: number, raw: Uint8Array | null): number {
  const { name, magic, size, header, record, capacity, countAt } = PAGE_FORMATS[kind];
  if (!raw) throw new LedgerReadError(`Missing ${name} #${pageId} from RPC response`, false);
  if (raw.length !== size || [...magic].some((c, i) => raw[i] !== c.charCodeAt(0))) throw new LedgerReadError(`Invalid ${name} #${pageId}`, false);
  const dv = viewOf(raw);
  if (dv.getUint32(8, true) !== epoch || dv.getUint32(12, true) !== pageId) throw new LedgerReadError(`${name} #${pageId} epoch/id mismatch`, false);
  const count = dv.getUint16(countAt, true);
  if (count > capacity || (kind === "ct" && dv.getUint16(16, true) !== header + count * record)) {
    throw new LedgerReadError(`Invalid ${name} #${pageId} count ${count}`, false);
  }
  return count;
}

/** The page as it was when it held `count` records. Pages only ever grow, and unused space is zero. */
export function rewindPage(kind: PageKind, raw: Uint8Array, count: number): Uint8Array {
  const { header, record, capacity, countAt } = PAGE_FORMATS[kind];
  const out = raw.slice();
  out.fill(0, header + count * record, header + capacity * record);
  viewOf(out).setUint16(countAt, count, true);
  if (kind === "ct") viewOf(out).setUint16(16, header + count * record, true);
  return out;
}

/** Position of the note a memo or mail belongs to. */
function notePosition(kind: "memo" | "ct", record: Uint8Array): number {
  return viewOf(record).getUint32(kind === "memo" ? 1 : 4, true);
}

/** How many of a memo or mail page's first `count` records belong to notes before `nextSeq`: the rest came later. */
export function countBefore(kind: "memo" | "ct", raw: Uint8Array, count: number, nextSeq: number): number {
  let n = 0;
  while (n < count && notePosition(kind, recordAt(kind, raw, n)) < nextSeq) n += 1;
  return n;
}

function checkRecord(kind: "memo" | "ct", record: Uint8Array, nextSeq: number): void {
  const wellFormed =
    kind === "memo"
      ? record[0] === 0 && record[5] <= MEMO_FLAG.CONTACT_CH
      : viewOf(record).getUint16(0, true) === STEALTH_XWING_MAIL_LEN &&
        record[2] === 0 &&
        record[3] === KEM_MODE_XWING &&
        record[11] === 0 &&
        bytesEqual(record.subarray(8, 8 + VIEW_TAG_LEN), record.subarray(CT_REC_HDR + XWING_CT_LEN, CT_REC_HDR + XWING_CT_LEN + VIEW_TAG_LEN));
  if (!wellFormed || notePosition(kind, record) >= nextSeq) throw new LedgerReadError(`Invalid ${PAGE_FORMATS[kind].name} record`, false);
}

/** How far the memo or mail stream has been read, and the head of its hash chain in `PoolConfig` up to `hashed`. */
export interface RecordLog {
  seen: number;
  hashed: number;
  head: Uint8Array;
}

export const EMPTY_LOG: RecordLog = { seen: 0, hashed: 0, head: new Uint8Array(32) };

/** Reads the first `count` records of a page into `log`: checks the new ones and hashes those `PoolConfig` vouches for. */
export function extendLog(
  log: RecordLog,
  kind: "memo" | "ct",
  pageId: number,
  raw: Uint8Array,
  count: number,
  ledger: { programId: Uint8Array; epoch: number; nextSeq: number; authenticated: number },
): RecordLog {
  const tag = kind === "memo" ? DOM_MEMO_CHAIN : DOM_MAIL_CHAIN;
  let { seen, hashed, head } = log;
  for (let slot = 0; slot < count; slot++) {
    const ordinal = pageId * PAGE_FORMATS[kind].capacity + slot;
    const record = recordAt(kind, raw, slot);
    if (ordinal === seen) {
      checkRecord(kind, record, ledger.nextSeq);
      seen += 1;
    }
    if (ordinal === hashed && ordinal < ledger.authenticated) {
      head = computeHistoryChainStep(tag, ledger.programId, ledger.epoch, ordinal, head, record);
      hashed += 1;
    }
  }
  return { seen, hashed, head };
}

/** SHA-256 digests in one growing buffer, 32 bytes each. */
class DigestList {
  private bytes = new Uint8Array(1_024);

  set(index: number, digest: Uint8Array): void {
    const end = (index + 1) * 32;
    if (end > this.bytes.length) {
      const grown = new Uint8Array(Math.max(end, this.bytes.length * 2));
      grown.set(this.bytes);
      this.bytes = grown;
    }
    this.bytes.set(digest, index * 32);
  }

  matches(index: number, digest: Uint8Array): boolean {
    return bytesEqual(this.bytes.subarray(index * 32, index * 32 + 32), digest);
  }
}

/**
 * Full pages, which never change again. It remembers the digest of every page and keeps the bytes of
 * the newest ones, up to `maxBytes` in all: a page it no longer holds can be read again and checked.
 */
export class PageStore {
  private readonly maxBytes: number;
  private readonly held: Record<PageKind, Map<number, Uint8Array>> = { leaf: new Map(), nf: new Map(), memo: new Map(), ct: new Map() };
  private readonly digests: Record<PageKind, DigestList> = { leaf: new DigestList(), nf: new DigestList(), memo: new DigestList(), ct: new DigestList() };
  private heldBytes = 0;

  constructor(maxBytes: number) {
    this.maxBytes = maxBytes;
  }

  get bytes(): number {
    return this.heldBytes;
  }

  /** Adds a full page. Pages of a kind arrive in order, so the first one held is the oldest. */
  add(kind: PageKind, pageId: number, raw: Uint8Array): void {
    this.digests[kind].set(pageId, sha256Slices(raw));
    this.drop(kind, pageId);
    this.held[kind].set(pageId, raw);
    this.heldBytes += raw.length;
    while (this.heldBytes > this.maxBytes) {
      const fullest = PAGE_KINDS.reduce((a, b) => (this.held[b].size > this.held[a].size ? b : a));
      this.drop(fullest, this.held[fullest].keys().next().value as number);
    }
  }

  get(kind: PageKind, pageId: number): Uint8Array | undefined {
    return this.held[kind].get(pageId);
  }

  /** Whether `raw` is the page that was added under this id. */
  matches(kind: PageKind, pageId: number, raw: Uint8Array): boolean {
    return this.digests[kind].matches(pageId, sha256Slices(raw));
  }

  private drop(kind: PageKind, pageId: number): void {
    const raw = this.held[kind].get(pageId);
    if (!raw) return;
    this.held[kind].delete(pageId);
    this.heldBytes -= raw.length;
  }
}
