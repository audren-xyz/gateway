// What the Audren program does with an `ImtShard` account (`ImtShardMut` in audren-stark-core), step by step on
// the account's bytes and with nothing of the gateway's in it: `claim` is a spend, `fold` one witness of `0x17`.
import { IMT_DEPTH, IMT_FRONTIER_OFF, IMT_LOG_OFF, IMT_RING, IMT_ROOTS_OFF, IMT_SHARD_SIZE, IMT_WITNESS_HDR, MAGIC } from "@audren-xyz/sdk";
import { createHash } from "node:crypto";

const sha = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};
const u32 = (v) => new Uint8Array(Uint32Array.of(v).buffer);
const same = (a, b) => Buffer.compare(a, b) === 0;
const below = (a, b) => Buffer.compare(a, b) < 0;
const leafHash = (val, nextVal, nextIdx) => sha("AUDR-IMTL|", val, nextVal, u32(nextIdx));
const nodeHash = (level, left, right) => sha("AUDR-IMTN|", Uint8Array.of(level), left, right);
const EMPTY = [sha("AUDR-IMTE|")];
for (let k = 1; k <= IMT_DEPTH; k++) EMPTY.push(nodeHash(k - 1, EMPTY[k - 1], EMPTY[k - 1]));
const SENTINEL = leafHash(new Uint8Array(32), new Uint8Array(32).fill(0xff), 0);
const INIT_ROOT = Array.from({ length: IMT_DEPTH }, (_, k) => k).reduce((h, k) => nodeHash(k, h, EMPTY[k]), SENTINEL);
const activeDepth = (leaves) => (leaves <= 1 ? 0 : 32 - Math.clz32(leaves - 1));

export class ProgramError extends Error {
  constructor(code) {
    super(`custom program error: ${code}`);
    this.code = code;
  }
}
const fail = (code) => { throw new ProgramError(code); };

/** The witness at the start of `bytes`, as long as its own `base` says. */
function parseWitness(bytes) {
  if (bytes.length < IMT_WITNESS_HDR) fail(7_141);
  const at = (off) => new DataView(bytes.buffer, bytes.byteOffset).getUint32(off, true);
  const base = at(72);
  const depth = activeDepth(base + 1);
  const length = IMT_WITNESS_HDR + depth * 32;
  if (bytes.length < length) fail(7_141);
  const w = {
    lowVal: bytes.slice(0, 32), nextVal: bytes.slice(32, 64), nextIdx: at(64), lowIdx: at(68), base, depth, length,
    parent: (k, h) => {
      const sibling = k < depth ? bytes.subarray(IMT_WITNESS_HDR + k * 32, IMT_WITNESS_HDR + (k + 1) * 32) : EMPTY[k];
      return (w.lowIdx >>> k) & 1 ? nodeHash(k, sibling, h) : nodeHash(k, h, sibling);
    },
    root: () => Array.from({ length: IMT_DEPTH }, (_, k) => k).reduce((h, k) => w.parent(k, h), leafHash(w.lowVal, w.nextVal, w.nextIdx)),
    leavesRoomFor: (nf) => w.lowIdx < base + 1 && below(w.lowVal, nf) && below(nf, w.nextVal),
  };
  return w;
}

export class OnchainShard {
  constructor(shard, epoch = 0) {
    const d = (this.data = new Uint8Array(IMT_SHARD_SIZE));
    this.view = new DataView(d.buffer);
    d.set(new TextEncoder().encode(MAGIC.IMT), 0);
    this.view.setUint32(8, epoch, true);
    d[12] = shard;
    this.view.setUint32(16, 1, true);
    d.set(INIT_ROOT, 32);
    d.set(SENTINEL, IMT_FRONTIER_OFF);
    d.set(INIT_ROOT, IMT_ROOTS_OFF);
  }

  /** A shard with the state of `other`, or a new one. */
  static copyOf(shard, other) {
    const copy = new OnchainShard(shard);
    if (other) copy.data.set(other.data);
    return copy;
  }

  get folded() { return this.view.getUint32(16, true) - 1; }
  get claimed() { return this.view.getUint32(20, true); }
  slot(offset, i) { return this.data.subarray(offset + (i % IMT_RING) * 32, offset + (i % IMT_RING) * 32 + 32); }

  /** Spends `nf`, or throws the program's error and changes nothing. */
  claim(nf, witness) {
    const { folded, claimed } = this;
    if (claimed - folded === IMT_RING) fail(7_151);
    const w = parseWitness(witness);
    if (w.length !== witness.length || w.base > folded || folded - w.base >= IMT_RING || claimed - w.base > IMT_RING) fail(7_141);
    for (let i = w.base; i < claimed; i++) if (same(this.slot(IMT_LOG_OFF, i), nf)) fail(7_109);
    if (!w.leavesRoomFor(nf)) fail(7_109);
    if (w.base === claimed) this.insert(nf, w);
    else if (!same(w.root(), this.slot(IMT_ROOTS_OFF, w.base))) fail(7_141);
    this.slot(IMT_LOG_OFF, claimed).set(nf);
    this.view.setUint32(20, claimed + 1, true);
  }

  /** Moves the oldest waiting nullifier into the tree; a witness that somebody else's fold made obsolete changes nothing. */
  fold(witness) {
    const w = parseWitness(witness);
    const { folded, claimed } = this;
    if (folded === claimed || w.base !== folded) return false;
    const nf = this.slot(IMT_LOG_OFF, folded).slice();
    if (!w.leavesRoomFor(nf)) fail(7_141);
    this.insert(nf, w);
    return true;
  }

  insert(nf, w) {
    const n = this.folded + 1;
    const frontier = (k) => this.data.subarray(IMT_FRONTIER_OFF + k * 32, IMT_FRONTIER_OFF + k * 32 + 32);
    let before = leafHash(w.lowVal, w.nextVal, w.nextIdx);
    let after = leafHash(w.lowVal, nf, n);
    const changed = [];
    for (let k = 0; k < IMT_DEPTH; k++) {
      if ((n >>> k) & 1 && w.lowIdx >>> k === (n >>> k) - 1) {
        if (!same(before, frontier(k))) fail(7_141);
        changed.push([k, after]);
      }
      before = w.parent(k, before);
      after = w.parent(k, after);
    }
    if (!same(before, this.data.subarray(32, 64))) fail(7_141);
    for (const [k, value] of changed) frontier(k).set(value);
    let cur = leafHash(nf, w.nextVal, w.nextIdx);
    const firstLeft = 31 - Math.clz32(~n & (n + 1));
    for (let k = 0; k < IMT_DEPTH; k++) {
      if (k === firstLeft) frontier(k).set(cur);
      cur = (n >>> k) & 1 ? nodeHash(k, frontier(k), cur) : nodeHash(k, cur, EMPTY[k]);
    }
    this.view.setUint32(16, n + 1, true);
    this.data.set(cur, 32);
    this.slot(IMT_ROOTS_OFF, n).set(cur);
  }
}

/** `0x17 FoldNullifiers`, as `ix_fold_nullifiers` runs it. `shardAt(address)` gives the account's `OnchainShard`. */
export function runFold(data, accounts, shardAt) {
  const bytes = Uint8Array.from(data);
  const shard = accounts.length === 1 && accounts[0].isWritable ? shardAt(accounts[0].pubkey) : undefined;
  if (bytes[0] !== 0x17 || bytes.length < 7 || bytes[6] === 0 || !shard || shard.data[12] !== bytes[5]) fail(7_101);
  let at = 7;
  let folded = 0;
  for (let i = 0; i < bytes[6]; i++) {
    const { length } = parseWitness(bytes.slice(at));
    folded += Number(shard.fold(bytes.slice(at, at + length)));
    at += length;
  }
  if (at !== bytes.length) fail(7_101);
  return folded;
}
