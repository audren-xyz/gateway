/**
 * Depth-30 SHA-256 Indexed Nullifier Merkle Tree (`IMT_DEPTH = 30`) witness sequencer.
 * Matches `crates/audren-stark-core/src/imt.rs` and `program/src/state.rs` bit-for-bit.
 */

import { sha256 } from "@noble/hashes/sha2.js";

export const IMT_DEPTH = 30;
export const IMT_WITNESS_LEN = 1040;
const TE = new TextEncoder();
const DOM_IMT_LEAF = TE.encode("audren/pq/imt_leaf|");
const DOM_IMT_NODE = TE.encode("audren/pq/imt_node|");
const ZERO_32 = new Uint8Array(32);

function concat(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0");
  return s;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error("Odd hex string");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

function cmp32(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < 32; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

export function imtLeafHash(val: Uint8Array, nextVal: Uint8Array, nextIdx: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, nextIdx, true);
  return sha256(concat(DOM_IMT_LEAF, val, nextVal, b));
}

export function imtNodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(concat(DOM_IMT_NODE, left, right));
}

const IMT_ZEROS: Uint8Array[] = (() => {
  const arr: Uint8Array[] = [ZERO_32.slice()];
  for (let i = 1; i <= IMT_DEPTH; i++) arr.push(imtNodeHash(arr[i - 1], arr[i - 1]));
  return arr;
})();

interface Leaf {
  val: Uint8Array;
  nextVal: Uint8Array;
  nextIdx: bigint;
}

export class GatewayImtSequencer {
  private nodes: Map<bigint, Uint8Array>[] = Array.from({ length: IMT_DEPTH + 1 }, () => new Map());
  private leaves: Leaf[] = [{ val: ZERO_32.slice(), nextVal: ZERO_32.slice(), nextIdx: 0n }];
  private sorted: { val: Uint8Array; idx: bigint }[] = [{ val: ZERO_32.slice(), idx: 0n }];

  constructor(initSentinel = true) {
    if (initSentinel) this.setLeaf(0n, imtLeafHash(ZERO_32, ZERO_32, 0n));
  }

  get size(): number {
    return this.leaves.length;
  }

  private getNode(lvl: number, idx: bigint): Uint8Array {
    return this.nodes[lvl].get(idx) ?? IMT_ZEROS[lvl];
  }

  root(): Uint8Array {
    return this.getNode(IMT_DEPTH, 0n);
  }

  private setLeaf(idx: bigint, hash: Uint8Array): void {
    this.nodes[0].set(idx, hash);
    let cur = hash;
    let p = idx;
    for (let lvl = 0; lvl < IMT_DEPTH; lvl++) {
      const sib = this.getNode(lvl, p ^ 1n);
      cur = (p & 1n) === 0n ? imtNodeHash(cur, sib) : imtNodeHash(sib, cur);
      p >>= 1n;
      this.nodes[lvl + 1].set(p, cur);
    }
  }

  private proof(idx: bigint): Uint8Array[] {
    const out: Uint8Array[] = [];
    let p = idx;
    for (let lvl = 0; lvl < IMT_DEPTH; lvl++) {
      out.push(this.getNode(lvl, p ^ 1n));
      p >>= 1n;
    }
    return out;
  }

  private findLowPos(val: Uint8Array): number {
    let lo = 0;
    let hi = this.sorted.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (cmp32(this.sorted[mid].val, val) < 0) lo = mid + 1;
      else hi = mid;
    }
    return lo - 1;
  }

  insert(nf: Uint8Array): Uint8Array {
    if (nf.length !== 32 || bytesEqual(nf, ZERO_32)) throw new Error("Invalid nullifier");
    const pos = this.findLowPos(nf);
    if (pos < 0) throw new Error("Nullifier ordering violation");
    if (pos + 1 < this.sorted.length && bytesEqual(this.sorted[pos + 1].val, nf)) {
      throw new Error("Nullifier already spent");
    }
    const lowIdx = this.sorted[pos].idx;
    const oldLow = { ...this.leaves[Number(lowIdx)] };
    const sibs = this.proof(lowIdx);

    const witness = new Uint8Array(IMT_WITNESS_LEN);
    const dv = new DataView(witness.buffer);
    dv.setBigUint64(0, lowIdx, true);
    witness.set(oldLow.val, 8);
    witness.set(oldLow.nextVal, 40);
    dv.setBigUint64(72, oldLow.nextIdx, true);
    for (let i = 0; i < IMT_DEPTH; i++) witness.set(sibs[i], 80 + i * 32);

    const newIdx = BigInt(this.leaves.length);
    const updLow: Leaf = { val: oldLow.val, nextVal: nf.slice(), nextIdx: newIdx };
    const newLeaf: Leaf = { val: nf.slice(), nextVal: oldLow.nextVal, nextIdx: oldLow.nextIdx };
    this.leaves[Number(lowIdx)] = updLow;
    this.leaves.push(newLeaf);
    this.sorted.splice(pos + 1, 0, { val: nf.slice(), idx: newIdx });
    this.setLeaf(lowIdx, imtLeafHash(updLow.val, updLow.nextVal, updLow.nextIdx));
    this.setLeaf(newIdx, imtLeafHash(newLeaf.val, newLeaf.nextVal, newLeaf.nextIdx));
    return witness;
  }

  nonMembershipWitness(nf: Uint8Array): Uint8Array {
    if (nf.length !== 32 || bytesEqual(nf, ZERO_32)) throw new Error("Invalid nullifier");
    const pos = this.findLowPos(nf);
    if (pos < 0) throw new Error("Nullifier ordering violation");
    if (pos + 1 < this.sorted.length && bytesEqual(this.sorted[pos + 1].val, nf)) {
      throw new Error("Nullifier already spent");
    }
    const lowIdx = this.sorted[pos].idx;
    const oldLow = this.leaves[Number(lowIdx)];
    const sibs = this.proof(lowIdx);
    const witness = new Uint8Array(IMT_WITNESS_LEN);
    const dv = new DataView(witness.buffer);
    dv.setBigUint64(0, lowIdx, true);
    witness.set(oldLow.val, 8);
    witness.set(oldLow.nextVal, 40);
    dv.setBigUint64(72, oldLow.nextIdx, true);
    for (let i = 0; i < IMT_DEPTH; i++) witness.set(sibs[i], 80 + i * 32);
    return witness;
  }

  /**
   * Generate sequential witnesses `(w0, w1)` for a 2-nullifier transaction in O(IMT_DEPTH)
   * time and memory via sparse node overlay (zero full-tree cloning).
   */
  preparePair(nf0: Uint8Array, nf1: Uint8Array): [Uint8Array, Uint8Array] {
    if (nf0.length !== 32 || nf1.length !== 32 || bytesEqual(nf0, ZERO_32) || bytesEqual(nf1, ZERO_32) || bytesEqual(nf0, nf1)) {
      throw new Error("Invalid or duplicate nullifier pair");
    }
    const w0 = this.nonMembershipWitness(nf0);
    const low0Idx = new DataView(w0.buffer).getBigUint64(0, true);
    const oldLow0 = this.leaves[Number(low0Idx)];
    const new0Idx = BigInt(this.leaves.length);
    const updLow0: Leaf = { val: oldLow0.val, nextVal: nf0, nextIdx: new0Idx };
    const newLeaf0: Leaf = { val: nf0, nextVal: oldLow0.nextVal, nextIdx: oldLow0.nextIdx };

    const overlay: Map<bigint, Uint8Array>[] = Array.from({ length: IMT_DEPTH + 1 }, () => new Map());
    const getOv = (lvl: number, idx: bigint): Uint8Array => overlay[lvl].get(idx) ?? this.getNode(lvl, idx);
    const setOv = (idx: bigint, hash: Uint8Array) => {
      overlay[0].set(idx, hash);
      let cur = hash;
      let p = idx;
      for (let lvl = 0; lvl < IMT_DEPTH; lvl++) {
        const sib = getOv(lvl, p ^ 1n);
        cur = (p & 1n) === 0n ? imtNodeHash(cur, sib) : imtNodeHash(sib, cur);
        p >>= 1n;
        overlay[lvl + 1].set(p, cur);
      }
    };
    setOv(low0Idx, imtLeafHash(updLow0.val, updLow0.nextVal, updLow0.nextIdx));
    setOv(new0Idx, imtLeafHash(newLeaf0.val, newLeaf0.nextVal, newLeaf0.nextIdx));

    const pos1 = this.findLowPos(nf1);
    if (pos1 < 0) throw new Error("Nullifier ordering violation");
    if (pos1 + 1 < this.sorted.length && bytesEqual(this.sorted[pos1 + 1].val, nf1)) {
      throw new Error("Nullifier already spent");
    }
    const baseLow1 = this.sorted[pos1];
    let low1Idx = baseLow1.idx;
    let low1Leaf: Leaf = low1Idx === low0Idx ? updLow0 : this.leaves[Number(low1Idx)];
    if (cmp32(nf0, nf1) < 0 && cmp32(baseLow1.val, nf0) < 0) {
      low1Idx = new0Idx;
      low1Leaf = newLeaf0;
    }

    const w1 = new Uint8Array(IMT_WITNESS_LEN);
    const dv1 = new DataView(w1.buffer);
    dv1.setBigUint64(0, low1Idx, true);
    w1.set(low1Leaf.val, 8);
    w1.set(low1Leaf.nextVal, 40);
    dv1.setBigUint64(72, low1Leaf.nextIdx, true);
    let p1 = low1Idx;
    for (let lvl = 0; lvl < IMT_DEPTH; lvl++) {
      w1.set(getOv(lvl, p1 ^ 1n), 80 + lvl * 32);
      p1 >>= 1n;
    }
    return [w0, w1];
  }
}
