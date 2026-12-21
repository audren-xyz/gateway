/**
 * Pre-upload validation of a settlement instruction's account list.
 *
 * The gateway pays for every proof-chunk transaction before the settlement that reimburses it is
 * even simulated. A settlement whose accounts cannot be the ones the program requires is therefore
 * rejected here, before chunk 0: every account whose address is determined by the program id, epoch,
 * nullifier, asset or ledger cursor is compared with the address the gateway derives itself.
 */

import { ctPagePda, leafPagePda, memoPagePda } from "@audren-xyz/sdk";
import { GatewayHttpError } from "./errors.js";

export interface SettlementAccountMeta {
  pubkey: string;
  isSigner: boolean;
  isWritable: boolean;
}

export interface FixedAccountExpectation {
  index: number;
  role: string;
  pubkey: string;
  /** `true` when the program writes to this account, so the caller must have marked it writable. */
  writable: boolean;
}

export interface CallerAccountExpectation {
  index: number;
  role: string;
  writable: boolean;
}

/** Where each program-determined account of one instruction sits, as decoded from its flags. */
export interface SettlementAccountLayout {
  fixed: FixedAccountExpectation[];
  /** Accounts the caller chooses (recipient, fee destination, escrow token accounts) and their required writability. */
  caller: CallerAccountExpectation[];
  /** Index of the first ledger page account (leaf, memo, ciphertext pages, then nullifier pages). */
  pagesStart: number;
  /** One past the last ledger page account (the proof buffer account, when present, follows). */
  pagesEnd: number;
  /** `0` when the instruction appends no note, otherwise the most leaf pages it can name (`1` or `2`). */
  leafPagesMax: number;
  memoPages: number;
  ctPages: number;
  nfPagesMin: number;
  nfPagesMax: number;
  /** Set when the instruction's flags and account count cannot describe a valid instruction. */
  invalidReason?: string;
}

export interface LedgerCursor {
  nextSeq: number;
  memoPageSeq: number;
  ctPageSeq: number;
}

function invalid(message: string, details?: Record<string, unknown>): GatewayHttpError {
  return new GatewayHttpError(400, "INVALID_SETTLEMENT_ACCOUNTS", message, details);
}

function stale(message: string): GatewayHttpError {
  return new GatewayHttpError(
    409,
    "STALE_LEDGER_ACCOUNTS",
    `${message} Refresh pool state (GET /v1/info) and rebuild the settlement instruction.`,
  );
}

function checkFixedAndCaller(label: string, layout: SettlementAccountLayout, accounts: readonly SettlementAccountMeta[]): void {
  if (layout.invalidReason) throw invalid(`${label}: ${layout.invalidReason}`);
  for (const f of layout.fixed) {
    const acc = accounts[f.index];
    if (!acc || acc.pubkey !== f.pubkey) {
      throw invalid(`${label} account #${f.index} must be the ${f.role} account ${f.pubkey}.`, {
        index: f.index,
        role: f.role,
        expected: f.pubkey,
      });
    }
    if (f.writable && !acc.isWritable) {
      throw invalid(`${label} account #${f.index} (${f.role}) must be writable.`, { index: f.index, role: f.role });
    }
  }
  for (const c of layout.caller) {
    const acc = accounts[c.index];
    if (!acc) throw invalid(`${label} is missing the ${c.role} account at index ${c.index}.`, { index: c.index, role: c.role });
    if (c.writable && !acc.isWritable) {
      throw invalid(`${label} account #${c.index} (${c.role}) must be writable.`, { index: c.index, role: c.role });
    }
  }
  for (let i = 1; i < accounts.length; i++) {
    if (accounts[i].isSigner) {
      throw invalid(`${label} account #${i} is marked as a signer; the operator fee payer is the only signer.`, { index: i });
    }
  }
}

/**
 * Throws unless `accounts` matches `layout` for the gateway's own view of the ledger: fixed accounts
 * equal the derived PDAs, written accounts are writable, no extra signer is requested, and each
 * ledger page is the active page (or its successor) of the cursor the gateway last verified.
 */
export function verifySettlementAccounts(params: {
  label: string;
  layout: SettlementAccountLayout;
  accounts: readonly SettlementAccountMeta[];
  programId: string;
  epoch: number;
  cursor: LedgerCursor;
}): void {
  const { label, layout, accounts, programId, epoch, cursor } = params;
  checkFixedAndCaller(label, layout, accounts);

  let idx = layout.pagesStart;
  const end = layout.pagesEnd;
  const pageAt = (i: number): SettlementAccountMeta | undefined => (i < end ? accounts[i] : undefined);
  const requireWritable = (i: number, role: string): void => {
    if (!accounts[i].isWritable) throw invalid(`${label} account #${i} (${role}) must be writable.`, { index: i, role });
  };

  if (layout.leafPagesMax > 0) {
    const active = cursor.nextSeq >>> 8;
    const first = pageAt(idx);
    let page = -1;
    for (const candidate of [active, active + 1]) {
      if (first?.pubkey === leafPagePda(programId, epoch, candidate).address) page = candidate;
    }
    if (page < 0) {
      throw stale(`${label} account #${idx} is not the active LeafPage #${active} for nextSeq=${cursor.nextSeq}.`);
    }
    requireWritable(idx, "leaf page");
    idx += 1;
    // A second leaf page is present only when the outputs can cross a page boundary.
    if (layout.leafPagesMax > 1 && pageAt(idx)?.pubkey === leafPagePda(programId, epoch, page + 1).address) {
      requireWritable(idx, "leaf page");
      idx += 1;
    }
  }

  if (layout.memoPages > 0) {
    const first = pageAt(idx);
    let page = -1;
    for (const candidate of [cursor.memoPageSeq, cursor.memoPageSeq + 1]) {
      if (first?.pubkey === memoPagePda(programId, epoch, candidate).address) page = candidate;
    }
    if (page < 0) throw stale(`${label} account #${idx} is not the active CompactMemoPage #${cursor.memoPageSeq}.`);
    requireWritable(idx, "memo page");
    idx += 1;
    if (layout.memoPages > 1) {
      if (pageAt(idx)?.pubkey !== memoPagePda(programId, epoch, page + 1).address) {
        throw stale(`${label} account #${idx} is not CompactMemoPage #${page + 1}.`);
      }
      requireWritable(idx, "memo page");
      idx += 1;
    }
  }

  if (layout.ctPages > 0) {
    const first = pageAt(idx);
    let page = -1;
    for (const candidate of [cursor.ctPageSeq, cursor.ctPageSeq + 1]) {
      if (first?.pubkey === ctPagePda(programId, epoch, candidate).address) page = candidate;
    }
    if (page < 0) throw stale(`${label} account #${idx} is not the active CiphertextPage #${cursor.ctPageSeq}.`);
    requireWritable(idx, "ciphertext page");
    idx += 1;
  }

  const nfPages = end - idx;
  if (nfPages < layout.nfPagesMin || nfPages > layout.nfPagesMax) {
    throw invalid(
      `${label} has ${accounts.length} accounts, which does not match the account layout its flags require.`,
      { expectedNullifierPages: `${layout.nfPagesMin}..${layout.nfPagesMax}`, found: nfPages },
    );
  }
}

/** Checks an instruction that has no ledger page accounts (`0x13 StartResumableSpend`). */
export function verifyFixedAccounts(label: string, layout: SettlementAccountLayout, accounts: readonly SettlementAccountMeta[]): void {
  checkFixedAndCaller(label, layout, accounts);
  if (accounts.length !== layout.pagesEnd) {
    throw invalid(`${label} must have exactly ${layout.pagesEnd} accounts; received ${accounts.length}.`);
  }
}
