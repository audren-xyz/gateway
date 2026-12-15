/**
 * Production Operator-Signed Solana Transaction v1 (`0x81`, `4,096 B`) Relay Executor
 * & `0x03 OpenPage` Pre-Opener for `audren-gateway/v1`.
 *
 * Works identically on Cloudflare Workers AND Node 22+ using `@noble/curves/ed25519` + `fetch`:
 * - Operator-signed Vault relay: streams `0x04 InitOrResetBuf` + `0x05 WriteChunk` uploads,
 *   confirms uploads, submits fused `0x08 VerifyAndMintTicket` (for `transact`/`escrow`) + confirms,
 *   then submits & confirms final `0x09 Transact` / `0x0A ExecViaEscrow` / fused `0x0B Exit`!
 * - Operator-signed Card relay: signs & confirms 1-TX `0x13 CardPay` / `0x14 CardSwap`!
 * - Passthrough relay: broadcasts pre-signed transactions & confirms via `getSignatureStatuses`!
 * - Operator `0x03 OpenPage` pre-opener: signs & confirms page rollover when pages hit 85%!
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import type { PagePreopenAction, PreopenSubmitter } from "./gma-sync.js";
import { base58Decode, base58Encode, deriveTicketPda, SYSTEM_PROGRAM_ID } from "./pda.js";
import type { RelayAccountMeta, RelayExecutor, RelayResult, RelayVaultParams } from "./router.js";

const SOLANA_TX_V1_PREFIX = 0x81;
const SOLANA_TX_V1_MAX_SIZE = 4_096;
const SOLANA_TX_V1_DEFAULT_LOADED_DATA = 64 * 1024 * 1024;
const CONFIG_MASK_PRIORITY_FEE = 0b11;
const CONFIG_MASK_COMPUTE_UNIT_LIMIT = 0b100;
const CONFIG_MASK_LOADED_DATA = 0b1000;
const FLAG_KEEP_BUFFER_OPEN = 0x80;
const VERIFY_FLAG_HAS_AUX = 0x40;

function toB64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}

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

function u16le(n: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, true);
  return b;
}

function u32le(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}

function u64le(n: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
}

export interface OperatorSigner {
  readonly publicKey: string;
  readonly publicKeyBytes: Uint8Array;
  sign(message: Uint8Array): Uint8Array;
}

/** Parse operator secret key from JSON byte array (`[u8; 64]`), base58, or hex string (`32` or `64` bytes). */
export function parseOperatorSecretKey(raw: string): OperatorSigner {
  const trimmed = raw.trim();
  let bytes: Uint8Array;
  if (trimmed.startsWith("[")) {
    bytes = new Uint8Array(JSON.parse(trimmed) as number[]);
  } else if (/^[0-9a-fA-F]{64,128}$/.test(trimmed)) {
    bytes = new Uint8Array(trimmed.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
  } else {
    bytes = base58Decode(trimmed);
  }
  if (bytes.length !== 32 && bytes.length !== 64) {
    throw new Error(`Invalid RELAYER_SECRET_KEY length ${bytes.length} (expected 32 or 64 bytes)`);
  }
  const seed = bytes.slice(0, 32);
  const pub = ed25519.getPublicKey(seed);
  return {
    publicKey: base58Encode(pub),
    publicKeyBytes: pub,
    sign(message: Uint8Array): Uint8Array {
      return ed25519.sign(message, seed);
    },
  };
}

interface CompiledIx {
  programId: string;
  keys: RelayAccountMeta[];
  data: Uint8Array;
}

export function compileAndSignV1Tx(params: {
  signer: OperatorSigner;
  recentBlockhash: string;
  instructions: CompiledIx[];
  computeUnitLimit: number;
  priorityFeeLamports?: bigint;
}): Uint8Array {
  const feePayer = params.signer.publicKey;
  const bh = base58Decode(params.recentBlockhash);
  if (bh.length !== 32) throw new Error("Invalid recentBlockhash");

  const map = new Map<string, { pk: Uint8Array; b58: string; isSigner: boolean; isWritable: boolean }>();
  const add = (b58: string, isSigner: boolean, isWritable: boolean) => {
    const prev = map.get(b58);
    if (!prev) map.set(b58, { pk: base58Decode(b58), b58, isSigner, isWritable });
    else {
      prev.isSigner = prev.isSigner || isSigner;
      prev.isWritable = prev.isWritable || isWritable;
    }
  };
  add(feePayer, true, true);
  for (const ix of params.instructions) {
    for (const k of ix.keys) add(k.pubkey, k.isSigner, k.isWritable);
    add(ix.programId, false, false);
  }
  const cmp32 = (a: Uint8Array, b: Uint8Array) => {
    for (let i = 0; i < 32; i++) if (a[i] !== b[i]) return a[i] - b[i];
    return 0;
  };
  const metas = Array.from(map.values()).sort((a, b) => {
    const af = a.b58 === feePayer ? 0 : 1;
    const bf = b.b58 === feePayer ? 0 : 1;
    if (af !== bf) return af - bf;
    const r = (m: { isSigner: boolean; isWritable: boolean }) => (m.isSigner ? 0 : 2) + (m.isWritable ? 0 : 1);
    return r(a) - r(b) || cmp32(a.pk, b.pk);
  });
  if (metas.length > 64) throw new Error(`V1 tx account count ${metas.length} > 64`);
  const numReqSigs = metas.filter((m) => m.isSigner).length;
  if (numReqSigs !== 1) throw new Error(`Operator-signed V1 tx must have exactly 1 signer, got ${numReqSigs}`);
  const numRoSigned = metas.filter((m) => m.isSigner && !m.isWritable).length;
  const numRoUnsigned = metas.filter((m) => !m.isSigner && !m.isWritable).length;
  const idxMap = new Map<string, number>();
  metas.forEach((m, i) => idxMap.set(m.b58, i));

  let mask = CONFIG_MASK_COMPUTE_UNIT_LIMIT | CONFIG_MASK_LOADED_DATA;
  const cfgVals: Uint8Array[] = [];
  if (params.priorityFeeLamports !== undefined && params.priorityFeeLamports > 0n) {
    mask |= CONFIG_MASK_PRIORITY_FEE;
    cfgVals.push(u64le(params.priorityFeeLamports));
  }
  cfgVals.push(u32le(params.computeUnitLimit));
  cfgVals.push(u32le(SOLANA_TX_V1_DEFAULT_LOADED_DATA));

  const headers: Uint8Array[] = [];
  const payloads: Uint8Array[] = [];
  for (const ix of params.instructions) {
    const pidIdx = idxMap.get(ix.programId)!;
    const accIdx = new Uint8Array(ix.keys.map((k) => idxMap.get(k.pubkey)!));
    headers.push(concat(new Uint8Array([pidIdx, accIdx.length]), u16le(ix.data.byteLength)));
    payloads.push(accIdx, ix.data);
  }
  const msg = concat(
    new Uint8Array([SOLANA_TX_V1_PREFIX, numReqSigs, numRoSigned, numRoUnsigned]),
    u32le(mask),
    bh,
    new Uint8Array([params.instructions.length, metas.length]),
    ...metas.map((m) => m.pk),
    ...cfgVals,
    ...headers,
    ...payloads,
  );
  const sig = params.signer.sign(msg);
  const wire = concat(msg, sig);
  if (wire.length > SOLANA_TX_V1_MAX_SIZE) {
    throw new Error(`Compiled V1 tx size ${wire.length} B exceeds ${SOLANA_TX_V1_MAX_SIZE} B`);
  }
  return wire;
}

export type VaultTxCompiler = (params: RelayVaultParams) => Promise<Uint8Array[]>;

export type ImtWitnessRefresher = (nf0: Uint8Array, nf1: Uint8Array) => Promise<[Uint8Array, Uint8Array]>;

export class SolanaRpcRelayExecutor implements RelayExecutor {
  private readonly rpcUrl: string;
  private readonly programId?: string;
  private readonly signer?: OperatorSigner;
  private readonly fetchImpl: typeof fetch;
  private readonly compileVaultTxs?: VaultTxCompiler;
  private readonly confirmOnChain: boolean;
  private readonly confirmTimeoutMs: number;
  private readonly priorityFeeLamports: bigint;
  private readonly refreshImtWitnesses?: ImtWitnessRefresher;

  constructor(opts: {
    rpcUrl: string;
    programId?: string;
    operatorSigner?: OperatorSigner;
    fetch?: typeof fetch;
    compileVaultTxs?: VaultTxCompiler;
    confirmOnChain?: boolean;
    confirmTimeoutMs?: number;
    priorityFeeLamports?: bigint;
    refreshImtWitnesses?: ImtWitnessRefresher;
  }) {
    this.rpcUrl = opts.rpcUrl;
    this.programId = opts.programId;
    this.signer = opts.operatorSigner;
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.compileVaultTxs = opts.compileVaultTxs;
    this.confirmOnChain = opts.confirmOnChain ?? true;
    this.confirmTimeoutMs = opts.confirmTimeoutMs ?? 45_000;
    this.priorityFeeLamports = opts.priorityFeeLamports ?? 1_000n;
    this.refreshImtWitnesses = opts.refreshImtWitnesses;
  }

  get isOperatorSigned(): boolean {
    return Boolean(this.signer && this.programId);
  }

  private async rpcCall<T>(method: string, params: unknown[]): Promise<T> {
    const resp = await this.fetchImpl(this.rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    if (!resp.ok) throw new Error(`RPC ${method} HTTP ${resp.status}`);
    const j = (await resp.json()) as { result?: T; error?: { message?: string } };
    if (j.error) throw new Error(j.error.message ?? `RPC ${method} error`);
    return j.result as T;
  }

  async getLatestBlockhash(): Promise<string> {
    const r = await this.rpcCall<{ value: { blockhash: string } }>("getLatestBlockhash", [
      { commitment: "confirmed" },
    ]);
    return r.value.blockhash;
  }

  async sendRawTransaction(txBytes: Uint8Array): Promise<string> {
    return this.rpcCall<string>("sendTransaction", [
      toB64(txBytes),
      { encoding: "base64", skipPreflight: false, preflightCommitment: "confirmed", maxRetries: 5 },
    ]);
  }

  async confirmSignature(signature: string, timeoutMs = this.confirmTimeoutMs): Promise<number | undefined> {
    if (!this.confirmOnChain) return undefined;
    const deadline = Date.now() + timeoutMs;
    let lastErr: Error | null = null;
    while (Date.now() < deadline) {
      try {
        const r = await this.rpcCall<{
          value: Array<{ slot: number; err: unknown; confirmationStatus?: string } | null>;
        }>("getSignatureStatuses", [[signature], { searchTransactionHistory: true }]);
        lastErr = null;
        const st = r?.value?.[0];
        if (st) {
          if (st.err) throw new Error(`Transaction ${signature} failed on-chain: ${JSON.stringify(st.err)}`);
          if (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized") return st.slot;
        }
      } catch (err) {
        const e = err instanceof Error ? err : new Error(String(err));
        if (e.message.includes("failed on-chain")) throw e;
        lastErr = e;
      }
      await new Promise((res) => setTimeout(res, 700));
    }
    throw new Error(
      `Transaction ${signature} confirmation timed out${lastErr ? ` (last RPC error: ${lastErr.message})` : ""}`,
    );
  }

  private async sendAndConfirmV1(
    instructions: CompiledIx[],
    computeUnitLimit: number,
    blockhash?: string,
  ): Promise<{ signature: string; slot?: number }> {
    if (!this.signer) throw new Error("Operator signer not configured");
    const bh = blockhash ?? (await this.getLatestBlockhash());
    const wire = compileAndSignV1Tx({
      signer: this.signer,
      recentBlockhash: bh,
      instructions,
      computeUnitLimit,
      priorityFeeLamports: this.priorityFeeLamports,
    });
    const signature = await this.sendRawTransaction(wire);
    const slot = await this.confirmSignature(signature);
    return { signature, slot };
  }

  async relayVault(params: RelayVaultParams): Promise<RelayResult> {
    // 1. Custom compiler callback takes priority
    if (this.compileVaultTxs) {
      const txs = await this.compileVaultTxs(params);
      const signatures: string[] = [];
      let lastSlot: number | undefined;
      for (const tx of txs) {
        const sig = await this.sendRawTransaction(tx);
        lastSlot = await this.confirmSignature(sig);
        signatures.push(sig);
      }
      return {
        status: lastSlot !== undefined ? "confirmed" : "submitted",
        signatures,
        finalSignature: signatures[signatures.length - 1],
        slot: lastSlot,
        uploadTxCount: Math.max(0, signatures.length - 2),
      };
    }

    // 2. Full Operator-Signed Pooled Upload + Fused Verify + Settle Pipeline!
    if (this.signer && this.programId && params.settlementAccounts && params.settlementAccounts.length > 0) {
      const pid = this.programId;
      const op = this.signer.publicKey;
      const payload = params.auxBytes?.length ? concat(params.proofBytes, params.auxBytes) : params.proofBytes;
      const totalLen = payload.length;
      const bhUpload = await this.getLatestBlockhash();

      // Pre-validate final settlement V1 envelope size (<= 4,096 B) BEFORE sending chunk 0!
      const preCheckAccs = params.settlementAccounts.map((a) => ({ ...a }));
      preCheckAccs[0] = { pubkey: op, isSigner: true, isWritable: true };
      if (params.kind === "exit") {
        preCheckAccs[params.bufferAccountIndex ?? 2] = { pubkey: params.bufferAddress, isSigner: false, isWritable: true };
      } else {
        const previewTk = deriveTicketPda(pid, op, 1n);
        preCheckAccs[params.ticketAccountIndex ?? 2] = { pubkey: previewTk.address, isSigner: false, isWritable: true };
        preCheckAccs[3] = { pubkey: op, isSigner: false, isWritable: true };
        if (params.bufferAccountIndex !== undefined && params.bufferAccountIndex < preCheckAccs.length) {
          preCheckAccs[params.bufferAccountIndex] = { pubkey: params.bufferAddress, isSigner: false, isWritable: true };
        }
      }
      const preCheckWire = compileAndSignV1Tx({
        signer: this.signer,
        recentBlockhash: bhUpload,
        instructions: [{ programId: pid, keys: preCheckAccs, data: params.settlementIxBytes }],
        computeUnitLimit: params.computeUnitLimit ?? 1_400_000,
        priorityFeeLamports: this.priorityFeeLamports,
      });
      const exitTailBudget = Math.max(0, Math.min(850, SOLANA_TX_V1_MAX_SIZE - preCheckWire.length - 4));
      const maxTail = params.kind === "exit" ? exitTailBudget : 3_100;
      const chunk0Len = Math.min(3_300, Math.max(0, totalLen - maxTail));
      const uploadSigs: string[] = [];

      // 2a. `0x04 InitOrResetBuf` with chunk0
      const d04 = concat(new Uint8Array([0x04]), u32le(totalLen), u32le(params.sessionId), new Uint8Array([0]), payload.subarray(0, chunk0Len));
      const tx04 = compileAndSignV1Tx({
        signer: this.signer,
        recentBlockhash: bhUpload,
        instructions: [
          {
            programId: pid,
            keys: [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
            ],
            data: d04,
          },
        ],
        computeUnitLimit: 30_000,
        priorityFeeLamports: this.priorityFeeLamports,
      });
      const sig04 = await this.sendRawTransaction(tx04);
      await this.confirmSignature(sig04);
      uploadSigs.push(sig04);

      // 2b. `0x05 WriteChunk` intermediate chunks
      let off = chunk0Len;
      let ci = 1;
      const chunkSigs: string[] = [];
      while (totalLen - off > maxTail) {
        const end = Math.min(off + 3_400, totalLen - maxTail);
        const d05 = concat(
          new Uint8Array([0x05]),
          u32le(params.sessionId),
          new Uint8Array([ci++]),
          u32le(off),
          payload.subarray(off, end),
        );
        const tx05 = compileAndSignV1Tx({
          signer: this.signer,
          recentBlockhash: bhUpload,
          instructions: [
            {
              programId: pid,
              keys: [
                { pubkey: op, isSigner: true, isWritable: true },
                { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
              ],
              data: d05,
            },
          ],
          computeUnitLimit: 25_000,
          priorityFeeLamports: this.priorityFeeLamports,
        });
        const sig = await this.sendRawTransaction(tx05);
        chunkSigs.push(sig);
        uploadSigs.push(sig);
        off = end;
      }
      // Confirm all uploaded chunks before verification!
      for (const cs of chunkSigs) await this.confirmSignature(cs);

      const tailOff = off;
      const tailBytes = payload.subarray(off);
      const signatures = [...uploadSigs];

      const patchFreshImtWitnesses = async (ixBytes: Uint8Array): Promise<Uint8Array> => {
        if (!this.refreshImtWitnesses || params.pubInputsBytes.length < 96) return ixBytes;
        const nf0 = params.pubInputsBytes.subarray(32, 64);
        const nf1 = params.pubInputsBytes.subarray(64, 96);
        const [w0, w1] = await this.refreshImtWitnesses(nf0, nf1);
        const out = ixBytes.slice();
        let wOff = -1;
        if (params.kind === "exit" && out.length >= 274 + 2080) wOff = 274;
        else if (params.kind === "escrow" && out.length >= 190 + 2080) wOff = 190;
        else if (params.kind === "transact" && out.length >= 4) {
          const nOut = out[1];
          const offT = 4 + nOut * 13;
          if (out.length === offT + 2080) wOff = offT;
        }
        if (wOff >= 0) {
          out.set(w0, wOff);
          out.set(w1, wOff + 1040);
        }
        return out;
      };

      if (params.kind === "exit") {
        // 2c-exit. Refresh IMT witnesses against live state + fused `0x0B Exit` with tail!
        const accounts = params.settlementAccounts.map((a) => ({ ...a }));
        accounts[0] = { pubkey: op, isSigner: true, isWritable: true };
        accounts[params.bufferAccountIndex ?? 2] = { pubkey: params.bufferAddress, isSigner: false, isWritable: true };
        const freshBase = await patchFreshImtWitnesses(params.settlementIxBytes);
        const exitData = tailBytes.length > 0 ? concat(freshBase, u32le(tailOff), tailBytes) : freshBase;
        // Ensure KEEP_BUFFER_OPEN is set on pooled buffer!
        const patched = exitData.slice();
        patched[1] |= FLAG_KEEP_BUFFER_OPEN;
        const { signature, slot } = await this.sendAndConfirmV1(
          [{ programId: pid, keys: accounts, data: patched }],
          params.computeUnitLimit ?? 1_400_000,
        );
        signatures.push(signature);
        return {
          status: slot !== undefined ? "confirmed" : "submitted",
          signatures,
          finalSignature: signature,
          slot,
          uploadTxCount: uploadSigs.length,
        };
      }

      // 2c-transact/escrow. Fused `0x08 VerifyAndMintTicket` -> confirm -> `0x09`/`0x0A` -> confirm!
      const tid = BigInt(Date.now()) * 1000n + BigInt(params.sessionId & 0x3ff);
      const tk = deriveTicketPda(pid, op, tid);
      const hasAux = Boolean(params.auxBytes && params.auxBytes.length > 0);
      const modeFlags = (params.mode & 0x0f) | FLAG_KEEP_BUFFER_OPEN | (hasAux ? VERIFY_FLAG_HAS_AUX : 0);
      const d08Parts: Uint8Array[] = [
        new Uint8Array([0x08, modeFlags]),
        u64le(tid),
        new Uint8Array([tk.bump]),
        base58Decode(op), // auth_exec locked to operator
        params.pubInputsBytes,
      ];
      if (hasAux) d08Parts.push(u16le(params.auxBytes!.length));
      if (tailBytes.length > 0) d08Parts.push(u32le(tailOff), tailBytes);
      const verRes = await this.sendAndConfirmV1(
        [
          {
            programId: pid,
            keys: [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
              { pubkey: tk.address, isSigner: false, isWritable: true },
              { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
            ],
            data: concat(...d08Parts),
          },
        ],
        1_400_000,
      );
      signatures.push(verRes.signature);

      const settleAccs = params.settlementAccounts.map((a) => ({ ...a }));
      settleAccs[0] = { pubkey: op, isSigner: true, isWritable: true };
      settleAccs[params.ticketAccountIndex ?? 2] = { pubkey: tk.address, isSigner: false, isWritable: true };
      settleAccs[3] = { pubkey: op, isSigner: false, isWritable: true }; // ticket_owner
      if (params.bufferAccountIndex !== undefined && params.bufferAccountIndex < settleAccs.length) {
        settleAccs[params.bufferAccountIndex] = { pubkey: params.bufferAddress, isSigner: false, isWritable: true };
      }
      const settleData = await patchFreshImtWitnesses(params.settlementIxBytes);
      // Ensure pooled buffer stays open if buffer is referenced by 0x09 or 0x0A
      if (params.kind === "transact" && settleData.length > 3) settleData[3] |= FLAG_KEEP_BUFFER_OPEN;
      if (params.kind === "escrow" && settleData.length > 4) settleData[4] |= FLAG_KEEP_BUFFER_OPEN;

      const setRes = await this.sendAndConfirmV1(
        [{ programId: pid, keys: settleAccs, data: settleData }],
        params.computeUnitLimit ?? (params.kind === "escrow" ? 800_000 : 350_000),
      );
      signatures.push(setRes.signature);
      return {
        status: setRes.slot !== undefined ? "confirmed" : "submitted",
        signatures,
        finalSignature: setRes.signature,
        slot: setRes.slot,
        uploadTxCount: uploadSigs.length,
      };
    }

    // 3. Pre-signed passthrough transaction mode (confirmed on-chain when RPC supports getSignatureStatuses)
    const sig = await this.sendRawTransaction(params.settlementIxBytes);
    const slot = await this.confirmSignature(sig);
    return {
      status: slot !== undefined ? "confirmed" : "submitted",
      signatures: [sig],
      finalSignature: sig,
      slot,
    };
  }

  async relayCard(params: {
    serializedTxBytes: Uint8Array;
    accounts?: RelayAccountMeta[];
    computeUnitLimit?: number;
  }): Promise<RelayResult> {
    if (this.signer && this.programId && params.accounts && params.accounts.length > 0) {
      const accs = params.accounts.map((a) => ({ ...a }));
      accs[0] = { pubkey: this.signer.publicKey, isSigner: true, isWritable: true };
      const res = await this.sendAndConfirmV1(
        [{ programId: this.programId, keys: accs, data: params.serializedTxBytes }],
        params.computeUnitLimit ?? 300_000,
      );
      return {
        status: res.slot !== undefined ? "confirmed" : "submitted",
        signatures: [res.signature],
        finalSignature: res.signature,
        slot: res.slot,
      };
    }
    const sig = await this.sendRawTransaction(params.serializedTxBytes);
    const slot = await this.confirmSignature(sig);
    return {
      status: slot !== undefined ? "confirmed" : "submitted",
      signatures: [sig],
      finalSignature: sig,
      slot,
    };
  }

  /** Build a real `PreopenSubmitter` that signs & confirms `0x03 OpenPage` transactions when a page hits 85%. */
  createPreopenSubmitter(poolPda: string): PreopenSubmitter | undefined {
    if (!this.signer || !this.programId) return undefined;
    const pid = this.programId;
    const op = this.signer.publicKey;
    return async (action: PagePreopenAction): Promise<string> => {
      const { signature } = await this.sendAndConfirmV1(
        [
          {
            programId: pid,
            keys: [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: poolPda, isSigner: false, isWritable: false },
              { pubkey: action.currentPagePda, isSigner: false, isWritable: false },
              { pubkey: action.targetPagePda, isSigner: false, isWritable: true },
              { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
            ],
            data: action.ixData,
          },
        ],
        60_000,
      );
      return signature;
    };
  }
}
