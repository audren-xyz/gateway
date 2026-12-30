// An Audren epoch in memory: the accounts the on-chain program would hold after each append, built
// with the SDK's own forest and nullifier trees, and a `GmaAccountProvider` that reads them.
import {
  ACTIVE_CKPT_HDR,
  ACTIVE_CKPT_SIZE,
  bytesToHex,
  CHECKPOINT_RING_SIZE,
  CKPT_RING_CAP,
  CKPT_RING_HDR,
  COMPACT_MEMO_CAP,
  COMPACT_MEMO_ENTRY,
  COMPACT_MEMO_HDR,
  COMPACT_MEMO_PAGE_SIZE,
  computeHistoryChainStep,
  CT_PAGE_CAP,
  CT_PAGE_HDR,
  CT_PAGE_SIZE,
  CT_REC_TOTAL,
  digestToBytes,
  DOM_MAIL_CHAIN,
  DOM_MEMO_CHAIN,
  IMT_SHARDS,
  imtShardOf,
  ixFoldNullifiers,
  KEM_MODE_XWING,
  LEAF_PAGE_CAP,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  MASP_ACT_BP_OFF,
  MASP_POOL_SIZE,
  MASP_ROOTS_OFF,
  NF_PAGE_CAP,
  NF_PAGE_HDR,
  NF_PAGE_SIZE,
  STEALTH_XWING_MAIL_LEN,
} from "@audren-xyz/sdk";
import { createHash } from "node:crypto";
import { createGmaAddressDeriver, DEFAULT_PROGRAM_ID, ImtClient, RedundantForestClient } from "../dist/index.js";
import { poolConfigData } from "./fixtures.mjs";
import { OnchainShard, runFold } from "./onchain-shard.mjs";

const TE = new TextEncoder();
const sha = (text) => new Uint8Array(createHash("sha256").update(text).digest());

const KINDS = {
  leaf: { magic: MAGIC.LEAF, size: LEAF_PAGE_SIZE, header: LEAF_PAGE_HDR, record: 32, capacity: LEAF_PAGE_CAP },
  nf: { magic: MAGIC.NF_PAGE, size: NF_PAGE_SIZE, header: NF_PAGE_HDR, record: 32, capacity: NF_PAGE_CAP },
  memo: { magic: MAGIC.CMP, size: COMPACT_MEMO_PAGE_SIZE, header: COMPACT_MEMO_HDR, record: COMPACT_MEMO_ENTRY, capacity: COMPACT_MEMO_CAP },
  ct: { magic: MAGIC.CTP, size: CT_PAGE_SIZE, header: CT_PAGE_HDR, record: CT_REC_TOTAL, capacity: CT_PAGE_CAP },
};

/** A nullifier of its own for each `n`, in `shard` when that is given. */
export const nullifier = (n, shard) => {
  const nf = sha(`nf-${n}`);
  if (shard !== undefined) nf[0] = (nf[0] & ~(IMT_SHARDS - 1)) | shard;
  return nf;
};
export const commitment = (n) => Uint32Array.from([n + 1, n % 97, 3, 4, 5, 6, 7, 8]);

export class SimulatedLedger {
  constructor({ cluster = "mainnet-beta" } = {}) {
    this.cluster = cluster;
    this.addrs = createGmaAddressDeriver(DEFAULT_PROGRAM_ID, { epoch: 0 });
    this.forest = new RedundantForestClient();
    /** The SDK's mirror of what is spent, which makes the witnesses. */
    this.imt = new ImtClient();
    /** The shard accounts, as the program writes them. A shard has none before its first spend. */
    this.shards = new Map();
    this.counts = { leaf: 0, nf: 0, memo: 0, ct: 0 };
    this.pages = { leaf: [], nf: [], memo: [], ct: [] };
    this.heads = { memo: new Uint8Array(32), ct: new Uint8Array(32) };
    this.pins = [];
    this.accountOf = new Map([
      [this.addrs.maspPoolPda, () => this.pool()],
      [this.addrs.poolConfigPda, () => this.config()],
      [this.addrs.checkpointRingPda, () => this.ring()],
      ...Array.from({ length: IMT_SHARDS }, (_, id) => [this.addrs.imtShardPda(id).address, () => this.shards.get(id)?.data.slice() ?? null]),
    ]);
    this.openPage("memo");
    this.openPage("ct");
  }

  openPage(kind) {
    const { magic, size, header } = KINDS[kind];
    const pageId = this.pages[kind].length;
    const page = new Uint8Array(size);
    const dv = new DataView(page.buffer);
    page.set(TE.encode(magic), 0);
    dv.setUint32(12, pageId, true);
    if (kind === "ct") dv.setUint16(16, header, true);
    this.pages[kind].push(page);
    this.accountOf.set(this.addrs[`${kind}PagePda`](pageId).address, () => page.slice());
  }

  append(kind, record) {
    const { header, record: size, capacity } = KINDS[kind];
    const ordinal = this.counts[kind];
    const pageId = Math.floor(ordinal / capacity);
    const slot = ordinal % capacity;
    if (!this.pages[kind][pageId]) this.openPage(kind);
    const page = this.pages[kind][pageId];
    page.set(record, header + slot * size);
    const dv = new DataView(page.buffer);
    if (kind === "ct") {
      dv.setUint16(16, header + (slot + 1) * size, true);
      dv.setUint16(18, slot + 1, true);
    } else {
      dv.setUint16(16, slot + 1, true);
    }
    this.counts[kind] += 1;
    if (kind in this.heads) {
      this.heads[kind] = computeHistoryChainStep(kind === "memo" ? DOM_MEMO_CHAIN : DOM_MAIL_CHAIN, DEFAULT_PROGRAM_ID, 0, ordinal, this.heads[kind], record);
    }
    // The program moves its cursor to the next memo or mail page when one fills up.
    if (kind in this.heads && slot + 1 === capacity) this.openPage(kind);
    return this;
  }

  addNotes(count) {
    for (let i = 0; i < count; i++) {
      const cm = commitment(this.counts.leaf);
      this.forest.append(cm);
      this.append("leaf", digestToBytes(cm));
    }
    return this;
  }

  /** Spends each nullifier with a witness made just before. */
  spend(...nullifiers) {
    for (const nf of nullifiers) this.claim(nf, this.imt.buildWitness(nf));
    return this;
  }

  /** Spends nullifiers whose witnesses were all made from the same trees: of those in one shard, the program queues all but the first. */
  race(...nullifiers) {
    const witnesses = nullifiers.map((nf) => this.imt.buildWitness(nf));
    nullifiers.forEach((nf, i) => this.claim(nf, witnesses[i]));
    return this;
  }

  /** One spend, as the program runs it: it throws the program's error, or changes the shard and the nullifier page. */
  claim(nf, witness) {
    const id = imtShardOf(nf);
    const shard = this.shards.get(id) ?? new OnchainShard(id);
    const { folded } = shard;
    shard.claim(nf, witness);
    this.shards.set(id, shard);
    if (shard.folded > folded) this.imt.claim(nf);
    else this.imt.shards[id].pending.push(nf.slice());
    this.append("nf", nf);
  }

  /** The spends `[nullifier, witness]` of one settlement: all of them, or the program's error and none. */
  settle(spends) {
    const copies = new Map();
    for (const [nf, witness] of spends) {
      const id = imtShardOf(nf);
      if (!copies.has(id)) copies.set(id, OnchainShard.copyOf(id, this.shards.get(id)));
      copies.get(id).claim(nf, witness);
    }
    for (const [nf, witness] of spends) this.claim(nf, witness);
  }

  /** `0x17 FoldNullifiers` with these witnesses. Returns how many nullifiers it moved into the tree. */
  fold(id, witnesses) {
    return this.runFold(ixFoldNullifiers({ programId: DEFAULT_PROGRAM_ID, epoch: 0, shard: id, witnesses }));
  }

  runFold({ data, keys }) {
    const id = data[5];
    const count = runFold(data, keys, (address) => (address === this.addrs.imtShardPda(id).address ? this.shards.get(id) : undefined));
    this.imt.shards[id].fold(count);
    return count;
  }

  spendMany(count) {
    for (let i = 0; i < count; i++) this.spend(nullifier(this.counts.nf));
    return this;
  }

  /** Memos of the newest note. */
  addMemos(count) {
    for (let i = 0; i < count; i++) {
      const record = new Uint8Array(COMPACT_MEMO_ENTRY);
      new DataView(record.buffer).setUint32(1, this.counts.leaf - 1, true);
      record.set(sha(`memo-${this.counts.memo}`), 9);
      this.append("memo", record);
    }
    return this;
  }

  /** Mails of the newest note. */
  addMails(count) {
    for (let i = 0; i < count; i++) {
      const record = new Uint8Array(CT_REC_TOTAL);
      const dv = new DataView(record.buffer);
      dv.setUint16(0, STEALTH_XWING_MAIL_LEN, true);
      record[3] = KEM_MODE_XWING;
      dv.setUint32(4, this.counts.leaf - 1, true);
      record.set(sha(`mail-${this.counts.ct}`), 20);
      this.append("ct", record);
    }
    return this;
  }

  /** What `PinCheckpoint` writes. */
  pinCheckpoint() {
    this.pins.push({ seq: this.forest.nextSeq, sealedCount: this.forest.sealedCount, digits: this.forest.digits.slice(), basePos: this.forest.activeBasePos.slice(), roots: this.forest.roots.slice(212).map((r) => r.slice()) });
    if (this.pins.length > CKPT_RING_CAP) this.pins.shift();
    return this;
  }

  pool() {
    const out = new Uint8Array(MASP_POOL_SIZE);
    out.set(TE.encode(MAGIC.POOL), 0);
    const dv = new DataView(out.buffer);
    out[14] = this.forest.sealedCount;
    dv.setUint32(16, this.forest.nextSeq, true);
    out.set(this.forest.digits, 20);
    dv.setUint32(32, this.counts.nf, true);
    this.forest.activeBasePos.forEach((p, i) => dv.setUint32(MASP_ACT_BP_OFF + i * 4, p, true));
    this.forest.roots.forEach((root, i) => out.set(digestToBytes(root), MASP_ROOTS_OFF + i * 32));
    return out;
  }

  config() {
    return poolConfigData({ cluster: this.cluster, memos: this.counts.memo, mails: this.counts.ct, memoHead: this.heads.memo, mailHead: this.heads.ct });
  }

  ring() {
    const out = new Uint8Array(CHECKPOINT_RING_SIZE);
    out.set(TE.encode(MAGIC.CKPT), 0);
    out[14] = this.pins.length;
    const dv = new DataView(out.buffer);
    this.pins.forEach((pin, i) => {
      const at = CKPT_RING_HDR + i * ACTIVE_CKPT_SIZE;
      dv.setUint32(at, pin.seq, true);
      out[at + 12] = pin.sealedCount;
      out.set(pin.digits, at + 13);
      pin.basePos.forEach((p, s) => dv.setUint32(at + ACTIVE_CKPT_HDR + s * 4, p, true));
      pin.roots.forEach((root, s) => out.set(digestToBytes(root), at + ACTIVE_CKPT_HDR + 176 + s * 32));
    });
    return out;
  }

  read(addresses) {
    return addresses.map((address) => this.accountOf.get(address)?.() ?? null);
  }

  /**
   * Reads this ledger the way an RPC node does: all accounts of one call as of the same moment.
   * `calls` records the addresses of every call; `onCall(n, addresses)` runs before call `n` is answered.
   */
  provider({ onCall, owned = true } = {}) {
    const calls = [];
    const answer = async (addresses, priority) => {
      calls.push(Object.assign([...addresses], { priority }));
      const replaced = await onCall?.(calls.length, addresses);
      return replaced ?? this.read(addresses);
    };
    return {
      calls,
      getMultipleAccounts: (addresses, opts) => answer(addresses, opts?.priority),
      ...(owned ? { getMultipleAccountsOwned: (addresses, _owner, opts) => answer(addresses, opts?.priority) } : {}),
    };
  }
}

/** What identifies a verified ledger: everything a client or a proof depends on. */
export const stateOf = (sync) => {
  const { forestRootHex, nfRootHex, nextSeq, nfCount, snapshotId } = sync.snapshot();
  return { forestRootHex, nfRootHex, nextSeq, nfCount, snapshotId };
};

export const hexOf = (forest) => ({ roots: forest.forestRoots.map((r) => bytesToHex(digestToBytes(r))), basePos: [...forest.forestBasePos] });
