/**
 * The parts of the ledger a gateway keeps between syncs, in a form that is extended by what is new
 * and never rebuilt from the first note.
 *
 * `ForestPeaks` holds the 256 forest roots and what is needed to undo the last 256 appends, as the
 * on-chain `RootHistory` does. `NullifierShard` holds the spent notes of one shard: an indexed tree in
 * flat arrays, about 72 bytes per spent note, and the short queue of those not folded into it yet. Both
 * are changed by making the next version, so a request that is reading one version is never shown half
 * of the next.
 */

import {
  ACTIVE_CKPT_HDR,
  ACTIVE_CKPT_SIZE,
  ACTIVE_SLOT_BASE,
  ACTIVE_SLOTS,
  buildFullBasePos,
  bytesCompare,
  bytesEqual,
  CKPT_RING_CAP,
  CKPT_RING_HDR,
  computeForestSnapshotHash,
  digestEqual,
  digestFromBytes,
  EMPTY_IMT_NODES,
  FOREST_SUBTREES,
  hashMerkle4ary,
  HIST_MERGES_CAP,
  HIST_OPS_CAP,
  IMT_DEPTH,
  IMT_RING,
  IMT_SHARDS,
  IMT_WITNESS_HDR,
  imtActiveDepth,
  imtShardOf,
  imtWitnessLen,
  MERKLE_DEPTH_4ARY,
  SEALED_SLOTS,
  sha256Slices,
  UNOCCUPIED_BASE_POS,
  UNOCCUPIED_ROOT,
  utf8,
  type DigestKb,
  type ParsedImtShard,
  type ParsedMaspPool,
} from "@audren-xyz/sdk";

/** The forest roots and base positions a proof is made against. */
export interface ForestSnapshot {
  forestRoots: DigestKb[];
  forestBasePos: Uint32Array;
}

/** One append, as needed to take it back: the four peaks it merged into their parent, if it merged any. */
interface Append {
  mergedLevel: number;
  children?: DigestKb[];
  basePos?: number[];
}

export class ForestPeaks {
  nextSeq = 0;
  private sealedCount = 0;
  private readonly roots: DigestKb[];
  private readonly basePos: Uint32Array;
  private readonly digits: Uint8Array;
  /** The last `HIST_OPS_CAP` appends, oldest first. */
  private readonly appends: Append[];

  constructor(from?: ForestPeaks) {
    this.roots = from ? [...from.roots] : new Array<DigestKb>(FOREST_SUBTREES).fill(UNOCCUPIED_ROOT);
    this.basePos = from ? from.basePos.slice() : new Uint32Array(ACTIVE_SLOTS).fill(UNOCCUPIED_BASE_POS);
    this.digits = from ? from.digits.slice() : new Uint8Array(MERKLE_DEPTH_4ARY);
    this.appends = from ? [...from.appends] : [];
    if (from) {
      this.nextSeq = from.nextSeq;
      this.sealedCount = from.sealedCount;
    }
  }

  /** Appends one note commitment, mirroring `program/src/helpers.rs::append_note_to_masp`: at most one merge. */
  append(cm: DigestKb): void {
    const level = this.digits.indexOf(4);
    const entry: Append = { mergedLevel: level };
    if (level >= 0) {
      const at = 4 * level;
      const children = this.roots.slice(ACTIVE_SLOT_BASE + at, ACTIVE_SLOT_BASE + at + 4);
      const basePos = Array.from(this.basePos.subarray(at, at + 4));
      entry.children = children;
      entry.basePos = basePos;
      this.clearSlots(at, 4);
      this.digits[level] = 0;
      const parent = hashMerkle4ary(level, children[0], children[1], children[2], children[3]);
      if (level + 1 < MERKLE_DEPTH_4ARY) {
        this.setSlot(at + 4 + this.digits[level + 1], parent, basePos[0]);
        this.digits[level + 1] += 1;
      } else {
        if (this.sealedCount >= SEALED_SLOTS) throw new Error("Epoch sealed subtrees exhausted");
        this.roots[this.sealedCount] = parent;
        this.sealedCount += 1;
      }
    }
    this.setSlot(this.digits[0], cm, this.nextSeq);
    this.digits[0] += 1;
    this.nextSeq += 1;
    this.appends.push(entry);
    if (this.appends.length > HIST_OPS_CAP) this.appends.shift();
  }

  /**
   * The forest as it was at `seq`, by undoing appends as `load_forest_at_target_seq` does on-chain, or
   * `null` where `RootHistory` no longer reaches: over 256 appends back, or over 64 merges.
   */
  at(seq: number): ForestSnapshot | null {
    const back = this.nextSeq - seq;
    if (!Number.isInteger(seq) || seq < 0 || back < 0 || back > this.appends.length) return null;
    const was = new ForestPeaks(this);
    let merges = 0;
    for (let i = 1; i <= back; i++) {
      const { mergedLevel, children, basePos } = this.appends[this.appends.length - i];
      was.digits[0] -= 1;
      was.clearSlots(was.digits[0], 1);
      if (!children || !basePos) continue;
      merges += 1;
      if (merges > HIST_MERGES_CAP) return null;
      if (mergedLevel + 1 < MERKLE_DEPTH_4ARY) {
        was.digits[mergedLevel + 1] -= 1;
        was.clearSlots(4 * (mergedLevel + 1) + was.digits[mergedLevel + 1], 1);
      } else {
        was.sealedCount -= 1;
        was.roots[was.sealedCount] = UNOCCUPIED_ROOT;
      }
      children.forEach((root, s) => was.setSlot(4 * mergedLevel + s, root, basePos[s]));
      was.digits[mergedLevel] = 4;
    }
    return was.snapshot();
  }

  /** Whether `RootHistory` still reaches the forest at `seq` once `more` notes have been added to this one. */
  keeps(seq: number, more: number): boolean {
    const back = this.nextSeq - seq;
    if (back < 0 || back > this.appends.length || back + more > HIST_OPS_CAP) return false;
    let merges = this.appends.slice(this.appends.length - back).filter((a) => a.mergedLevel >= 0).length;
    // Which appends merge follows from the digits alone.
    const digits = this.digits.slice();
    for (let i = 0; i < more; i++) {
      const level = digits.indexOf(4);
      if (level >= 0) {
        merges += 1;
        digits[level] = 0;
        if (level + 1 < digits.length) digits[level + 1] += 1;
      }
      digits[0] += 1;
    }
    return merges <= HIST_MERGES_CAP;
  }

  /** Whether `MaspPool` holds exactly this forest. */
  matches(pool: ParsedMaspPool): boolean {
    return (
      pool.nextSeq === this.nextSeq &&
      pool.sealedCount === this.sealedCount &&
      bytesEqual(pool.digits, this.digits) &&
      this.basePos.every((p, i) => p === pool.activeBasePos[i]) &&
      this.roots.every((root, i) => digestEqual(root, pool.roots[i]))
    );
  }

  snapshot(): ForestSnapshot {
    return { forestRoots: this.roots.map((r) => r.slice()), forestBasePos: buildFullBasePos(this.basePos, this.sealedCount) };
  }

  hash(): Uint8Array {
    return computeForestSnapshotHash(this.roots, buildFullBasePos(this.basePos, this.sealedCount));
  }

  /** The peaks as plain fields, for `RedundantForestClient`. */
  fields(): { roots: DigestKb[]; activeBasePos: Uint32Array; digits: Uint8Array; sealedCount: number; nextSeq: number } {
    return { roots: this.roots, activeBasePos: this.basePos, digits: this.digits, sealedCount: this.sealedCount, nextSeq: this.nextSeq };
  }

  private setSlot(active: number, root: DigestKb, basePos: number): void {
    this.roots[ACTIVE_SLOT_BASE + active] = root;
    this.basePos[active] = basePos;
  }

  private clearSlots(active: number, count: number): void {
    for (let i = active; i < active + count; i++) this.setSlot(i, UNOCCUPIED_ROOT, UNOCCUPIED_BASE_POS);
  }
}

/**
 * The forest pinned at `seq` in a `CheckpointRing` account, read as `load_forest_from_checkpoint` reads
 * it on-chain: active peaks from the ring, sealed roots from the live pool. `null` when `seq` is not pinned.
 */
export function pinnedForest(ring: Uint8Array, pool: ParsedMaspPool, seq: number): ForestSnapshot | null {
  const dv = new DataView(ring.buffer, ring.byteOffset, ring.byteLength);
  const count = Math.min(ring[14], CKPT_RING_CAP);
  for (let i = 0; i < count; i++) {
    const at = CKPT_RING_HDR + i * ACTIVE_CKPT_SIZE;
    if (dv.getUint32(at, true) !== seq) continue;
    const sealed = ring[at + 12];
    if (sealed > pool.sealedCount || seq > pool.nextSeq) return null;
    const basePosAt = at + ACTIVE_CKPT_HDR;
    const rootsAt = basePosAt + ACTIVE_SLOTS * 4;
    const active = Array.from({ length: ACTIVE_SLOTS }, (_, s) => digestFromBytes(ring.subarray(rootsAt + s * 32, rootsAt + (s + 1) * 32)));
    if (active.some((root) => root === null)) return null;
    const basePos = Uint32Array.from({ length: ACTIVE_SLOTS }, (_, s) => dv.getUint32(basePosAt + s * 4, true));
    const sealedRoots = Array.from({ length: SEALED_SLOTS }, (_, s) => (s < sealed ? pool.roots[s] : UNOCCUPIED_ROOT).slice());
    return { forestRoots: [...sealedRoots, ...(active as DigestKb[])], forestBasePos: buildFullBasePos(basePos, sealed) };
  }
  return null;
}

const IMT_LEAF_TAG = utf8("AUDR-IMTL|");
const IMT_NODE_TAG = utf8("AUDR-IMTN|");
const LAST_VALUE = new Uint8Array(32).fill(0xff);

function hashNode(level: number, left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256Slices(IMT_NODE_TAG, new Uint8Array([level]), left, right);
}

/** Length of the longest witness from a shard with `claimed` spends, all in its tree, and with up to `IMT_RING` more by the time it is used. */
export const grownWitnessLen = (claimed: number): number => imtWitnessLen(claimed + IMT_RING);

/**
 * One of the 64 nullifier shards (`ImtShard`), byte-for-byte what the SDK's `ImtShardClient` computes. A
 * nullifier in it is spent, in the tree or `pending`. It never changes: `plus` and `matchedTo` return the
 * next version. Leaf hashes are not stored, since a leaf and its successor give them back in one hash.
 */
export class NullifierShard {
  /** Spent but not in the tree yet, oldest first (at most `IMT_RING`). */
  pending: readonly Uint8Array[] = [];
  /** Leaf values by index, 32 bytes each. Leaf 0 is the zero sentinel. */
  private values = new Uint8Array(32);
  /** Index of each leaf's successor by value; 0 for the largest. */
  private successors = new Uint32Array(1);
  /** Leaf indexes by ascending value. */
  private sorted = new Uint32Array(1);
  /** `levels[k]` holds the hashes of level `k` up to the last leaf's ancestor, 32 bytes each, from level 1. */
  private levels: Uint8Array[] = [];
  private rootHash: Uint8Array | null = null;

  /** Leaves in the tree, the sentinel included: the index the next nullifier gets. */
  nextIdx(): number {
    return this.successors.length;
  }

  /** Nullifiers spent into this shard so far, in the tree or not. */
  claimed(): number {
    return this.nextIdx() - 1 + this.pending.length;
  }

  root(): Uint8Array {
    if (!this.rootHash) {
      const depth = imtActiveDepth(this.nextIdx());
      let node = this.node(depth, 0);
      for (let k = depth; k < IMT_DEPTH; k++) node = hashNode(k, node, EMPTY_IMT_NODES[k]);
      this.rootHash = node;
    }
    return this.rootHash.slice();
  }

  /** Whether `nullifier` is spent: in the tree or pending. */
  contains(nullifier: Uint8Array): boolean {
    return this.inTree(nullifier) || this.pending.some((nf) => bytesEqual(nf, nullifier));
  }

  /** Witness that `nullifier` is not spent, made from the tree as it is now. The program reads and dates it by its `base`. */
  buildWitness(nullifier: Uint8Array): Uint8Array {
    if (nullifier.length !== 32) throw new RangeError(`IMT nullifier must be exactly 32 bytes (got ${nullifier.length})`);
    if (this.contains(nullifier)) throw new Error("Nullifier already present in IMT shard");
    return this.treeWitness(nullifier);
  }

  /** Witnesses that make `FoldNullifiers` move the oldest pending nullifiers, up to `max` of them, into the tree. */
  foldWitnesses(max: number): Uint8Array[] {
    let shard: NullifierShard = this;
    return this.pending.slice(0, max).map((nullifier) => {
      const witness = shard.treeWitness(nullifier);
      shard = shard.withInTree([nullifier]);
      return witness;
    });
  }

  /**
   * This shard after `added` are spent into it in that order. All but the last `IMT_RING` of its claims are in
   * the account's tree for certain; `matchedTo` tells about those.
   */
  plus(added: readonly Uint8Array[]): NullifierShard {
    const queue = [...this.pending, ...added.map((nf) => nf.slice())];
    return this.folding(queue, Math.max(0, queue.length - IMT_RING));
  }

  /**
   * Whether `account` was read at a moment this shard can be compared with: later by fewer than `IMT_RING` folds, or
   * earlier by folds alone. A node that lags can miss a fold that was seen before, and nothing else shows that it does.
   */
  isComparableTo(account: ParsedImtShard): boolean {
    if (account.nextIdx < this.nextIdx()) return account.claimed === this.claimed();
    return account.claimed >= this.claimed() && account.nextIdx - 1 - this.claimed() < IMT_RING;
  }

  /** This shard with those of its nullifiers in the tree that `account` has there. Throws when the account holds other nullifiers. */
  matchedTo(account: ParsedImtShard): NullifierShard {
    const lags = account.nextIdx < this.nextIdx();
    const shard = lags ? this : this.folding(this.pending, Math.min(this.pending.length, account.nextIdx - this.nextIdx()));
    const folded = shard.nextIdx() - 1;
    if (
      (!lags && !bytesEqual(shard.root(), account.roots[folded % IMT_RING])) ||
      !shard.pending.every((nf, i) => bytesEqual(nf, account.log[(folded + i) % IMT_RING]))
    ) {
      throw new Error(`ImtShard #${account.shard} holds other nullifiers`);
    }
    return shard;
  }

  /** The next version: the first `count` of `queue` go into the tree, and the rest wait. */
  private folding(queue: readonly Uint8Array[], count: number): NullifierShard {
    const out = this.withInTree(queue.slice(0, count));
    out.pending = queue.slice(count);
    return out;
  }

  private inTree(nullifier: Uint8Array): boolean {
    return bytesEqual(this.value(this.sorted[this.predecessor(nullifier)]), nullifier);
  }

  private treeWitness(nullifier: Uint8Array): Uint8Array {
    const low = this.sorted[this.predecessor(nullifier)];
    if (bytesCompare(nullifier, this.successorValue(low)) >= 0) throw new Error("Invalid IMT non-membership interval");
    const base = this.nextIdx() - 1;
    const depth = imtActiveDepth(base + 1);
    const out = new Uint8Array(imtWitnessLen(base));
    out.set(this.value(low), 0);
    out.set(this.successorValue(low), 32);
    const dv = new DataView(out.buffer);
    dv.setUint32(64, this.successors[low], true);
    dv.setUint32(68, low, true);
    dv.setUint32(72, base, true);
    for (let k = 0, at = low; k < depth; k++, at >>>= 1) out.set(this.node(k, at ^ 1), IMT_WITNESS_HDR + k * 32);
    return out;
  }

  /**
   * A copy with `added` put into the tree in that order. Only the leaves that change and the nodes above
   * them are hashed. Throws on a nullifier the tree already holds.
   */
  private withInTree(added: readonly Uint8Array[]): NullifierShard {
    if (added.length === 0) return Object.assign(new NullifierShard(), this);
    const before = this.nextIdx();
    const count = before + added.length;
    const out = new NullifierShard();
    out.values = new Uint8Array(count * 32);
    out.values.set(this.values);
    added.forEach((nf, i) => {
      if (nf.length !== 32) throw new RangeError(`IMT nullifier must be exactly 32 bytes (got ${nf.length})`);
      out.values.set(nf, (before + i) * 32);
    });

    const fresh = Array.from(added, (_, i) => before + i).sort((a, b) => bytesCompare(out.value(a), out.value(b)));
    if (bytesEqual(out.value(fresh[fresh.length - 1]), LAST_VALUE)) throw new Error("Invalid IMT non-membership interval");
    out.sorted = new Uint32Array(count);
    let copied = 0;
    const places = fresh.map((leaf, i) => {
      const after = this.predecessor(out.value(leaf)) + 1;
      if (bytesEqual(this.value(this.sorted[after - 1]), out.value(leaf)) || (i > 0 && bytesEqual(out.value(fresh[i - 1]), out.value(leaf)))) {
        throw new Error("Nullifier already present in IMT shard");
      }
      out.sorted.set(this.sorted.subarray(copied, after), copied + i);
      out.sorted[after + i] = leaf;
      copied = after;
      return after + i;
    });
    out.sorted.set(this.sorted.subarray(copied), copied + fresh.length);

    out.successors = new Uint32Array(count);
    out.successors.set(this.successors);
    const changed: number[] = [];
    for (const place of places) {
      const leaf = out.sorted[place];
      const low = out.sorted[place - 1];
      out.successors[low] = leaf;
      out.successors[leaf] = place + 1 < count ? out.sorted[place + 1] : 0;
      changed.push(low, leaf);
    }

    const depth = imtActiveDepth(count);
    let dirty = Uint32Array.from(changed).sort();
    for (let k = 1; k <= depth; k++) {
      const level = new Uint8Array((((count - 1) >>> k) + 1) * 32);
      if (this.levels[k]) level.set(this.levels[k]);
      dirty = dirty.map((at) => at >>> 1).filter((at, i, all) => i === 0 || at !== all[i - 1]);
      for (const at of dirty) level.set(hashNode(k - 1, out.node(k - 1, 2 * at), out.node(k - 1, 2 * at + 1)), at * 32);
      out.levels[k] = level;
    }
    return out;
  }

  private value(leaf: number): Uint8Array {
    return this.values.subarray(leaf * 32, leaf * 32 + 32);
  }

  private successorValue(leaf: number): Uint8Array {
    return this.successors[leaf] === 0 ? LAST_VALUE : this.value(this.successors[leaf]);
  }

  private node(level: number, at: number): Uint8Array {
    if (at > (this.nextIdx() - 1) >>> level) return EMPTY_IMT_NODES[level];
    if (level > 0) return this.levels[level].subarray(at * 32, at * 32 + 32);
    const successor = new Uint8Array(4);
    new DataView(successor.buffer).setUint32(0, this.successors[at], true);
    return sha256Slices(IMT_LEAF_TAG, this.value(at), this.successorValue(at), successor);
  }

  /** Position in `sorted` of the largest value that is not above `nullifier`. */
  private predecessor(nullifier: Uint8Array): number {
    let low = 0;
    let high = this.sorted.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >>> 1;
      if (bytesCompare(this.value(this.sorted[mid]), nullifier) <= 0) low = mid;
      else high = mid - 1;
    }
    return low;
  }
}

const EMPTY_SHARD = new NullifierShard();

/** All nullifier shards of an epoch at one moment. */
export class NullifierTree {
  readonly shards: readonly NullifierShard[];

  constructor(shards?: readonly NullifierShard[]) {
    this.shards = shards ?? new Array<NullifierShard>(IMT_SHARDS).fill(EMPTY_SHARD);
  }

  /** The shard `nullifier` belongs to. */
  shardFor(nullifier: Uint8Array): NullifierShard {
    return this.shards[imtShardOf(nullifier)];
  }

  /** Whether `nullifier` is spent: in a tree or pending. */
  contains(nullifier: Uint8Array): boolean {
    return this.shardFor(nullifier).contains(nullifier);
  }

  /** How many shards these nullifiers would be the first to use. A shard's account is created by the first spend into it. */
  countNewShards(nullifiers: readonly Uint8Array[]): number {
    return new Set(nullifiers.map(imtShardOf).filter((id) => this.shards[id].claimed() === 0)).size;
  }

  buildWitness(nullifier: Uint8Array): Uint8Array {
    return this.shardFor(nullifier).buildWitness(nullifier);
  }

  /** SHA-256 over the roots of all shards. */
  hash(): Uint8Array {
    return sha256Slices(...this.shards.map((shard) => shard.root()));
  }

  /** These shards with some of them replaced by a later version. */
  with(changed: ReadonlyMap<number, NullifierShard>): NullifierTree {
    return changed.size === 0 ? this : new NullifierTree(this.shards.map((shard, id) => changed.get(id) ?? shard));
  }
}
