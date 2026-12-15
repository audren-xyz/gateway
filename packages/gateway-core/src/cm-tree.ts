/**
 * Depth-31 KoalaBear `Poseidon2-KB(t=16)` Commitment Tree Mirror for Zero-Indexer Gateways.
 * Reconstructs exact on-chain `PoolState.cm_root` purely from `CompactLedgerPage` bytes.
 */

import { bytesEqual } from "./imt.js";

export const TREE_DEPTH = 31;
const KB_P = 0x7f00_0001;
const KB_P_BIG = BigInt(KB_P);

function kbAdd(a: number, b: number): number {
  const s = a + b;
  return s >= KB_P ? s - KB_P : s;
}
function kbMul(a: number, b: number): number {
  return Number((BigInt(a) * BigInt(b)) % KB_P_BIG);
}
function kbCube(a: number): number {
  return kbMul(kbMul(a, a), a);
}
function kbNeg(x: number): number {
  return x === 0 ? 0 : KB_P - x;
}
function kbInvPow2(k: number): number {
  let res = 1n;
  let b = (1n << BigInt(k)) % KB_P_BIG;
  let e = KB_P_BIG - 2n;
  while (e > 0n) {
    if ((e & 1n) !== 0n) res = (res * b) % KB_P_BIG;
    b = (b * b) % KB_P_BIG;
    e >>= 1n;
  }
  return Number(res);
}

const INTERNAL_DIAG: number[] = [
  kbNeg(2), 1, 2, kbInvPow2(1), 3, 4, kbNeg(kbInvPow2(1)), kbNeg(3),
  kbNeg(4), kbInvPow2(8), kbInvPow2(3), kbInvPow2(24), kbNeg(kbInvPow2(8)), kbNeg(kbInvPow2(3)), kbNeg(kbInvPow2(4)), kbNeg(kbInvPow2(24)),
];

const EXT_RC_INIT: number[][] = [
  [0x7ee56a48, 0x11367045, 0x12e41941, 0x7ebbc12b, 0x1970b7d5, 0x662b60e8, 0x3e4990c6, 0x679f91f5, 0x350813bb, 0x00874ad4, 0x28a0081a, 0x18fa5872, 0x5f25b071, 0x5e5d5998, 0x5e6fd3e7, 0x5b2e2660],
  [0x6f1837bf, 0x3fe6182b, 0x1edd7ac5, 0x57470d00, 0x43d486d5, 0x1982c70f, 0x0ea53af9, 0x61d6165b, 0x51639c00, 0x2dec352c, 0x2950e531, 0x2d2cb947, 0x08256cef, 0x1a0109f6, 0x1f51faf3, 0x5cef1c62],
  [0x3d65e50e, 0x33d91626, 0x133d5a1e, 0x0ff49b0d, 0x38900cd1, 0x2c22cc3f, 0x28852bb2, 0x06c65a02, 0x7b2cf7bc, 0x68016e1a, 0x15e16bc0, 0x5248149a, 0x6dd212a0, 0x18d6830a, 0x5001be82, 0x64dac34e],
  [0x5902b287, 0x426583a0, 0x0c921632, 0x3fe028a5, 0x245f8e49, 0x43bb297e, 0x7873dbd9, 0x3cc987df, 0x286bb4ce, 0x640a8dcd, 0x512a8e36, 0x03a4cf55, 0x481837a2, 0x03d6da84, 0x73726ac7, 0x760e7fdf],
];

const EXT_RC_FINAL: number[][] = [
  [0x43e7dc24, 0x259a5d61, 0x27e85a3b, 0x1b9133fa, 0x343e5628, 0x485cd4c2, 0x16e269f5, 0x165b60c6, 0x25f683d9, 0x124f81f9, 0x174331f9, 0x77344dc5, 0x5a821dba, 0x5fc4177f, 0x54153bf5, 0x5e3f1194],
  [0x3bdbf191, 0x088c84a3, 0x68256c9b, 0x3c90bbc6, 0x6846166a, 0x03f4238d, 0x463335fb, 0x5e3d3551, 0x6e59ae6f, 0x32d06cc0, 0x596293f3, 0x6c87edb2, 0x08fc60b5, 0x34bcca80, 0x24f007f3, 0x62731c6f],
  [0x1e1db6c6, 0x0ca409bb, 0x585c1e78, 0x56e94edc, 0x16d22734, 0x18e11467, 0x7b2c3730, 0x770075e4, 0x35d1b18c, 0x22be3db5, 0x4fb1fbb7, 0x477cb3ed, 0x7d5311c6, 0x5b62ae7d, 0x559c5fa8, 0x77f15048],
  [0x3211570b, 0x490fef6a, 0x77ec311f, 0x2247171b, 0x4e0ac711, 0x2edf69c9, 0x3b5a8850, 0x65809421, 0x5619b4aa, 0x362019a7, 0x6bf9d4ed, 0x5b413dff, 0x617e181e, 0x5e7ab57b, 0x33ad7833, 0x3466c7ca],
];

const INT_RC: number[] = [
  0x54dfeb5d, 0x7d40afd6, 0x722cb316, 0x106a4573, 0x45a7ccdb, 0x44061375, 0x154077a5, 0x45744faa,
  0x4eb5e5ee, 0x3794e83f, 0x47c7093c, 0x5694903c, 0x69cb6299, 0x373df84c, 0x46a0df58, 0x46b8758a,
  0x3241ebcb, 0x0b09d233, 0x1af42357, 0x1e66cec2,
];

function applyExtMds(s: Uint32Array): void {
  for (let blk = 0; blk < 4; blk++) {
    const i0 = blk * 4;
    const x0 = s[i0], x1 = s[i0 + 1], x2 = s[i0 + 2], x3 = s[i0 + 3];
    const t01 = kbAdd(x0, x1);
    const t23 = kbAdd(x2, x3);
    const t0123 = kbAdd(t01, t23);
    const t01123 = kbAdd(t0123, x1);
    const t01233 = kbAdd(t0123, x3);
    s[i0 + 3] = kbAdd(t01233, kbAdd(x0, x0));
    s[i0 + 1] = kbAdd(t01123, kbAdd(x2, x2));
    s[i0] = kbAdd(t01123, t01);
    s[i0 + 2] = kbAdd(t01233, t23);
  }
  const c0 = kbAdd(kbAdd(s[0], s[4]), kbAdd(s[8], s[12]));
  const c1 = kbAdd(kbAdd(s[1], s[5]), kbAdd(s[9], s[13]));
  const c2 = kbAdd(kbAdd(s[2], s[6]), kbAdd(s[10], s[14]));
  const c3 = kbAdd(kbAdd(s[3], s[7]), kbAdd(s[11], s[15]));
  const cs = [c0, c1, c2, c3];
  for (let i = 0; i < 16; i++) s[i] = kbAdd(s[i], cs[i & 3]);
}

function applyIntMds(s: Uint32Array): void {
  let sum = 0;
  for (let i = 0; i < 16; i++) sum = kbAdd(sum, s[i]);
  for (let i = 0; i < 16; i++) s[i] = kbAdd(kbMul(s[i], INTERNAL_DIAG[i]), sum);
}

function merkleCompress(left: Uint32Array, right: Uint32Array): Uint32Array {
  const s = new Uint32Array(16);
  for (let i = 0; i < 8; i++) {
    s[i] = left[i];
    s[8 + i] = right[i];
  }
  applyExtMds(s);
  for (let r = 0; r < 4; r++) {
    const rc = EXT_RC_INIT[r];
    for (let i = 0; i < 16; i++) s[i] = kbCube(kbAdd(s[i], rc[i]));
    applyExtMds(s);
  }
  for (let r = 0; r < 20; r++) {
    s[0] = kbCube(kbAdd(s[0], INT_RC[r]));
    applyIntMds(s);
  }
  for (let r = 0; r < 4; r++) {
    const rc = EXT_RC_FINAL[r];
    for (let i = 0; i < 16; i++) s[i] = kbCube(kbAdd(s[i], rc[i]));
    applyExtMds(s);
  }
  const out = new Uint32Array(8);
  for (let i = 0; i < 8; i++) out[i] = kbAdd(s[i], left[i]);
  return out;
}

const CM_ZEROS: Uint32Array[] = (() => {
  const arr: Uint32Array[] = [new Uint32Array(8)];
  for (let i = 1; i <= TREE_DEPTH; i++) arr.push(merkleCompress(arr[i - 1], arr[i - 1]));
  return arr;
})();

export function digestToBytes(d: Uint32Array): Uint8Array {
  const out = new Uint8Array(32);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) dv.setUint32(i * 4, d[i], true);
  return out;
}

export function digestFromBytes(b: Uint8Array): Uint32Array {
  if (b.length < 32) throw new Error("Digest shorter than 32 bytes");
  const out = new Uint32Array(8);
  const dv = new DataView(b.buffer, b.byteOffset, 32);
  for (let i = 0; i < 8; i++) {
    const v = dv.getUint32(i * 4, true);
    if (v >= KB_P) throw new Error(`Non-canonical KoalaBear limb ${v}`);
    out[i] = v;
  }
  return out;
}

const ZERO_BYTES = new Uint8Array(32);

export class GatewayCommitmentTree {
  private nodes: Map<bigint, Uint32Array>[] = Array.from({ length: TREE_DEPTH + 1 }, () => new Map());
  nextBundleIdx = 0n;

  get(lvl: number, idx: bigint): Uint32Array {
    return this.nodes[lvl].get(idx) ?? CM_ZEROS[lvl];
  }

  rootBytes(): Uint8Array {
    return digestToBytes(this.get(TREE_DEPTH, 0n));
  }

  appendBundleBytes(c0b: Uint8Array, c1b: Uint8Array, c2b: Uint8Array): bigint {
    const c0 = digestFromBytes(c0b);
    const c1 = digestFromBytes(c1b);
    const c2 = digestFromBytes(c2b);
    const b = this.nextBundleIdx++;
    const base = b * 4n;
    const z0 = CM_ZEROS[0];
    if (!bytesEqual(c0b, ZERO_BYTES)) this.nodes[0].set(base, c0);
    if (!bytesEqual(c1b, ZERO_BYTES)) this.nodes[0].set(base + 1n, c1);
    if (!bytesEqual(c2b, ZERO_BYTES)) this.nodes[0].set(base + 2n, c2);
    const h01 = merkleCompress(c0, c1);
    const h23 = bytesEqual(c2b, ZERO_BYTES) ? CM_ZEROS[1] : merkleCompress(c2, z0);
    this.nodes[1].set(base / 2n, h01);
    this.nodes[1].set(base / 2n + 1n, h23);
    let cur = merkleCompress(h01, h23);
    let idx = b;
    this.nodes[2].set(idx, cur);
    for (let lvl = 2; lvl < TREE_DEPTH; lvl++) {
      const sib = this.get(lvl, idx ^ 1n);
      cur = (idx & 1n) === 0n ? merkleCompress(cur, sib) : merkleCompress(sib, cur);
      idx >>= 1n;
      this.nodes[lvl + 1].set(idx, cur);
    }
    return b;
  }
}
