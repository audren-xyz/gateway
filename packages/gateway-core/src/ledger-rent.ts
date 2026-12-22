/**
 * Accounts a settlement adds to the ledger, and what they cost.
 *
 * Every spend appends to shared, permanent accounts: `LeafPage`, `CompactMemoPage`,
 * `CiphertextPage`, `NullifierPage` and `ImtShard`. Whoever sends the transaction that creates one
 * pays its rent and never gets it back. This module works out which of them a settlement is the
 * first to need, so that the rent is counted and paid for before anything is signed.
 */

import {
  COMPACT_MEMO_CAP,
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_SIZE,
  ctPagePda,
  IMT_SHARD_SIZE,
  imtShardPda,
  IX_TAG,
  LEAF_PAGE_CAP,
  LEAF_PAGE_SIZE,
  leafPagePda,
  memoPagePda,
  NF_PAGE_CAP,
  NF_PAGE_SIZE,
  nfPagePda,
  poolConfigPda,
  SYSTEM_PROGRAM_ID,
} from "@audren-xyz/sdk";

/** Pages opened with an instruction of their own. A `NullifierPage` or `ImtShard` is created by the settlement itself. */
export type LedgerPageKind = "leaf" | "memo" | "ct";

export interface LedgerPageRef {
  kind: LedgerPageKind;
  pageId: number;
  address: string;
  bump: number;
}

/** Which pages exist around the ledger's cursor, as last read from Solana. */
export interface LedgerPageState {
  /** Leaf pages that hold at least one note. */
  leafPages: number;
  /** Whether the leaf page after those exists. */
  nextLeafPageExists: boolean;
  activeMemoPageExists: boolean;
  nextMemoPageExists: boolean;
  /** Memos in the active memo page. */
  activeMemoCount: number;
  activeCtPageExists: boolean;
  nextCtPageExists: boolean;
}

export interface LedgerCursorState {
  nextSeq: number;
  nfCount: number;
  memoPageSeq: number;
  ctPageSeq: number;
  pages: LedgerPageState;
}

/** One account a settlement creates and pays the rent of. */
export interface LedgerAccount {
  /** `null` for the `ImtShard` of a note a quote does not name. */
  address: string | null;
  space: number;
}

/** What one settlement creates on the ledger. */
export interface LedgerOpens {
  /** Pages that take an instruction of their own. */
  pages: LedgerPageRef[];
  /** Every account created, those pages included. */
  accounts: LedgerAccount[];
}

const LEDGER_PAGE_SPACE: Readonly<Record<LedgerPageKind, number>> = Object.freeze({
  leaf: LEAF_PAGE_SIZE,
  memo: COMPACT_MEMO_PAGE_SIZE,
  ct: CT_PAGE_SIZE,
});

export const ledgerPageAccount = (page: LedgerPageRef): LedgerAccount => ({ address: page.address, space: LEDGER_PAGE_SPACE[page.kind] });

/** The `NullifierPage` that `nullifiers` spends create after `nfCount` earlier ones, if any. */
export function nullifierPageOpened(programId: string, epoch: number, nfCount: number, nullifiers: number): LedgerAccount | null {
  const lastPage = Math.floor((nfCount + nullifiers - 1) / NF_PAGE_CAP);
  if (nullifiers <= 0 || lastPage < Math.ceil(nfCount / NF_PAGE_CAP)) return null;
  return { address: nfPagePda(programId, epoch, lastPage).address, space: NF_PAGE_SIZE };
}

export function ledgerPageRef(programId: string, epoch: number, kind: LedgerPageKind, pageId: number): LedgerPageRef {
  const pda = kind === "leaf" ? leafPagePda : kind === "memo" ? memoPagePda : ctPagePda;
  return { kind, pageId, ...pda(programId, epoch, pageId) };
}

/**
 * What a settlement that appends `notes`, `compactMemos`, `mails` and `nullifiers` creates on the
 * ledger as last read. `newShards` lists the `ImtShard`s its nullifiers are the first to use, with
 * `null` for one that is not known yet.
 */
export function ledgerOpensFor(
  programId: string,
  epoch: number,
  appends: { nullifiers: number; notes: number; compactMemos: number; mails: number; newShards: readonly (number | null)[] },
  ledger: LedgerCursorState,
): LedgerOpens {
  const { pages: state } = ledger;
  const pages: LedgerPageRef[] = [];
  if (appends.notes > state.leafPages * LEAF_PAGE_CAP - ledger.nextSeq && !state.nextLeafPageExists) {
    pages.push(ledgerPageRef(programId, epoch, "leaf", state.leafPages));
  }
  if (appends.compactMemos > 0) {
    if (!state.activeMemoPageExists) {
      pages.push(ledgerPageRef(programId, epoch, "memo", ledger.memoPageSeq));
    } else if (state.activeMemoCount + appends.compactMemos > COMPACT_MEMO_CAP && !state.nextMemoPageExists) {
      pages.push(ledgerPageRef(programId, epoch, "memo", ledger.memoPageSeq + 1));
    }
  }
  if (appends.mails > 0 && !state.activeCtPageExists) pages.push(ledgerPageRef(programId, epoch, "ct", ledger.ctPageSeq));
  const nfPage = nullifierPageOpened(programId, epoch, ledger.nfCount, appends.nullifiers);
  return {
    pages,
    accounts: [
      ...pages.map(ledgerPageAccount),
      ...(nfPage ? [nfPage] : []),
      ...appends.newShards.map((shard) => ({
        address: shard === null ? null : imtShardPda(programId, epoch, shard).address,
        space: IMT_SHARD_SIZE,
      })),
    ],
  };
}

/** The instruction that opens one page (`0x0B` / `0x08` / `0x07`); a page that already exists makes it a no-op. */
export function openPageInstruction(params: { programId: string; epoch: number; payer: string; page: LedgerPageRef }): {
  programId: string;
  keys: { pubkey: string; isSigner: boolean; isWritable: boolean }[];
  data: Uint8Array;
} {
  const { programId, epoch, payer, page } = params;
  const data = new Uint8Array(10);
  const view = new DataView(data.buffer);
  data[0] = page.kind === "leaf" ? IX_TAG.InitLeafPage : page.kind === "memo" ? IX_TAG.InitCompactMemoPage : IX_TAG.InitCiphertextPage;
  view.setUint32(1, epoch, true);
  view.setUint32(5, page.pageId, true);
  data[9] = page.bump;
  return {
    programId,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      ...(page.kind === "leaf" ? [] : [{ pubkey: poolConfigPda(programId, epoch).address, isSigner: false, isWritable: false }]),
      { pubkey: page.address, isSigner: false, isWritable: true },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data,
  };
}
