/**
 * Pre-upload validation of a settlement instruction's account list.
 *
 * The gateway pays for every proof-chunk transaction before the settlement that reimburses it is
 * even simulated. A settlement whose accounts cannot be the ones the program requires is therefore
 * rejected here, before chunk 0: every account whose address is determined by the program id, epoch,
 * nullifier, asset or ledger cursor is compared with the address the gateway derives itself.
 */

import {
  ASSET_KIND,
  ASSET_VAULT_SIZE,
  assetVaultPda,
  bytesEqual,
  COMPACT_MEMO_CAP,
  ctPagePda,
  deriveNativeSolAssetId,
  LEAF_PAGE_CAP,
  leafPagePda,
  memoPagePda,
  parseAssetVault,
  SYSTEM_PROGRAM_ID,
  vaultAtaPda,
  vaultAuthPda,
  type AssetIdKb,
  type ParsedAssetVault,
} from "@audren-xyz/sdk";
import { GatewayHttpError } from "./errors.js";
import { base58Decode } from "./pda.js";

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
  /** Accounts that something else than the ledger determines (vaults, recipient, fee destination, escrow token accounts) and their required writability. */
  caller: CallerAccountExpectation[];
  /** Index of the first ledger page account (leaf, memo, ciphertext pages, then nullifier pages). */
  pagesStart: number;
  /** One past the last ledger page account (the proof buffer account, when present, follows). */
  pagesEnd: number;
  /** `0` when the instruction appends no note, otherwise the most leaf pages it can name (`1` or `2`). */
  leafPagesMax: number;
  /** Most notes the instruction appends. Without it, as many as `leafPagesMax` stands for. */
  notes?: number;
  /** Memo pages the instruction names. */
  memoPages: number;
  /** Compact memos the instruction writes. */
  compactMemos?: number;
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
  /** Memos in the active memo page. With it, a settlement whose memos need the next page as well has to name both. */
  activeMemoCount?: number;
}

function invalid(message: string, details?: Record<string, unknown>): GatewayHttpError {
  return new GatewayHttpError(400, "INVALID_SETTLEMENT_ACCOUNTS", message, details);
}

function stale(message: string): GatewayHttpError {
  return new GatewayHttpError(
    409,
    "STALE_LEDGER_ACCOUNTS",
    `${message} Nothing was sent and your funds are safe. Refresh pool state (GET /v1/info), rebuild the settlement instruction and send it again; the proof stays valid.`,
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
 * equal the derived PDAs, written accounts are writable, no extra signer is requested, and the ledger
 * pages are exactly those the program accepts at that cursor. The page after the active one is refused
 * where the active one belongs, and a second page where the settlement does not reach it: the program
 * would refuse either after the proof had been uploaded at the operator's expense.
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
  const isAt = (i: number, address: string): boolean => i < end && accounts[i]?.pubkey === address;
  const take = (address: string, role: string, missing: string): void => {
    if (!isAt(idx, address)) throw stale(`${label} account #${idx} is not ${missing}.`);
    if (!accounts[idx].isWritable) throw invalid(`${label} account #${idx} (${role}) must be writable.`, { index: idx, role });
    idx += 1;
  };

  if (layout.leafPagesMax > 0) {
    const active = cursor.nextSeq >>> 8;
    const notes = layout.notes ?? layout.leafPagesMax;
    const next = leafPagePda(programId, epoch, active + 1).address;
    take(leafPagePda(programId, epoch, active).address, "leaf page", `the active LeafPage #${active} for nextSeq=${cursor.nextSeq}`);
    if ((cursor.nextSeq & (LEAF_PAGE_CAP - 1)) + notes > LEAF_PAGE_CAP) {
      take(next, "leaf page", `LeafPage #${active + 1}, which its ${notes} notes reach from nextSeq=${cursor.nextSeq}`);
    } else if (isAt(idx, next)) {
      throw stale(`${label} account #${idx} is LeafPage #${active + 1}, which its ${notes} notes do not reach from nextSeq=${cursor.nextSeq}.`);
    }
  }

  if (layout.memoPages > 0) {
    const active = cursor.memoPageSeq;
    take(memoPagePda(programId, epoch, active).address, "memo page", `the active CompactMemoPage #${active}`);
    if (layout.memoPages > 1) {
      take(memoPagePda(programId, epoch, active + 1).address, "memo page", `CompactMemoPage #${active + 1}`);
    } else if ((cursor.activeMemoCount ?? 0) + (layout.compactMemos ?? 1) > COMPACT_MEMO_CAP) {
      throw stale(`${label} writes ${layout.compactMemos} memos, which reach CompactMemoPage #${active + 1}, and does not name that page.`);
    }
  }

  if (layout.ctPages > 0) {
    take(ctPagePda(programId, epoch, cursor.ctPageSeq).address, "ciphertext page", `the active CiphertextPage #${cursor.ctPageSeq}`);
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

/** Where an instruction names the vault of one asset, and the accounts that belong to that vault. */
export interface VaultAccounts {
  /** Which of its two vaults this is, for an instruction that names two. */
  side?: "source" | "destination";
  /** The asset: a token's mint, or the System Program for native SOL. */
  mint: string;
  tokenProgram: string;
  vault: number;
  authority?: number;
  /** The vault's token account; absent for native SOL. */
  token?: number;
}

/**
 * Throws unless the vault an instruction names is the one of its mint, and so is everything that belongs to
 * that vault. Returns the asset's id, which the proof commits to, and the vault (`null` for native SOL, which
 * needs no look at its vault).
 *
 * The id is a hash of the mint, its decimals and an attempt. The program took all three from the mint account
 * when it opened the vault, so they are read from there: `account` is the state of the vault the instruction names.
 */
export function verifyVaultAccounts(params: {
  label: string;
  at: VaultAccounts;
  accounts: readonly SettlementAccountMeta[];
  programId: string;
  epoch: number;
  account: AccountState | null;
  /** Decimals the mint account states. */
  decimals?: number;
  /** Error code of a refusal. */
  code?: string;
}): { assetId: AssetIdKb; vault: ParsedAssetVault | null } {
  const { label, at, accounts, programId, epoch, decimals, code = "INVALID_SETTLEMENT_ACCOUNTS" } = params;
  const role = `${at.side ? `${at.side} ` : ""}asset vault`;
  const named = accounts[at.vault]?.pubkey;
  const isSol = at.mint === SYSTEM_PROGRAM_ID;
  if (isSol && at.token !== undefined) {
    throw new GatewayHttpError(
      400,
      code,
      `${label} names token accounts for the ${role} of native SOL, which has none, so the program would refuse it. ${NOTHING_SENT} Build it without them, or use wrapped SOL where a token is needed.`,
      { index: at.token, role, mint: at.mint },
    );
  }
  const vault = isSol ? null : readVault(params.account, programId, epoch);
  if (!isSol && !vault) throw vaultNotFound(named);
  const isItsVault =
    vault?.mintKey === at.mint &&
    vault.tokProgKey === at.tokenProgram &&
    (decimals === undefined || vault.decimals === decimals) &&
    named === assetVaultPda(programId, epoch, vault.assetId).address;
  if (!isSol && !isItsVault) {
    throw new GatewayHttpError(
      400,
      code,
      `${label} account #${at.vault} (${named}) is not the ${role} of mint ${at.mint}${decimals === undefined ? "" : `, which has ${decimals} decimals`}. ${NOTHING_SENT} Look the token's vault up (findAsset in the SDK) with the decimals its mint account states, and build the settlement for that vault.`,
      { index: at.vault, role, mint: at.mint, ...(decimals === undefined ? {} : { decimals }) },
    );
  }
  const assetId = vault?.assetId ?? deriveNativeSolAssetId();
  const own: Array<[number | undefined, string, string]> = [
    [at.vault, role, assetVaultPda(programId, epoch, assetId).address],
    [at.authority, `${role} authority`, vaultAuthPda(programId, epoch, assetId).address],
    [at.token, `${role} token account`, vaultAtaPda(programId, epoch, assetId).address],
  ];
  for (const [index, what, expected] of own) {
    if (index !== undefined && accounts[index]?.pubkey !== expected) {
      throw new GatewayHttpError(400, code, `${label} account #${index} must be the ${what} ${expected}. ${NOTHING_SENT}`, { index, role: what, expected });
    }
  }
  return { assetId, vault };
}

/** What a settlement takes from and pays into the pool's vaults, and the accounts that decide whether the program lets it. */
export interface VaultFlow {
  /** Everything that leaves the source vault: the public amount or the swapped amount, and the relayer fee. */
  outflow: bigint;
  srcVault: string;
  /** The source vault's token account; absent for native SOL. */
  srcVaultToken?: string;
  /** Set for a swap (`0x05`, `0x0D`). */
  swap?: {
    srcMint: string;
    srcTokenProgram: string;
    dstVault: string;
    escrowAuthority: string;
    escrowSrc: string;
    escrowDst: string;
    /** `0x05` only: the output is paid into the destination vault by this same transaction. */
    settles?: {
      minOut: bigint;
      dstMint: string;
      dstTokenProgram: string;
      dstVaultToken: string;
      feeDest?: string;
      routerProgram: string;
      routerAccounts: readonly SettlementAccountMeta[];
    };
  };
}

/** An account as read from Solana; `data` may be cut off after `VAULT_FLOW_READ_BYTES`. */
export interface AccountState {
  owner: string;
  data: Uint8Array;
}

/** Leading bytes of an account that `verifyVaultFlow` needs (one more than a vault has, so that a longer one is recognised). */
export const VAULT_FLOW_READ_BYTES = ASSET_VAULT_SIZE + 1;

/** A proof whose `validUntilSlot` is closer than this (about one minute) cannot finish a multi-transaction relay. */
export const VALID_UNTIL_SAFETY_MARGIN_SLOTS = 150n;

/** Refuses a relay whose proof has expired, or will have before the settlement can land. */
export function refuseExpiredProof(validUntilSlot: bigint | undefined, slot: bigint): void {
  if (validUntilSlot === undefined) return;
  if (slot > validUntilSlot) {
    throw refuse(
      "PROOF_EXPIRED",
      `Proof validUntilSlot (${validUntilSlot}) is already behind current Solana slot (${slot}); regenerate with a fresh deadline.`,
    );
  }
  if (validUntilSlot < slot + VALID_UNTIL_SAFETY_MARGIN_SLOTS) {
    throw refuse(
      "PROOF_EXPIRES_TOO_SOON",
      `Proof validUntilSlot (${validUntilSlot}) is less than ${VALID_UNTIL_SAFETY_MARGIN_SLOTS} slots ahead of current slot ${slot}; a multi-transaction relay cannot finish in time. Regenerate with a later deadline.`,
      { currentSlot: slot.toString(), minValidUntilSlot: (slot + VALID_UNTIL_SAFETY_MARGIN_SLOTS).toString() },
    );
  }
}

/** Where the accounts of the swap's route start in a `0x05 ExecViaEscrowMasp`. */
const EXEC_ROUTE_START = 17;
const NOTHING_SENT = "Nothing was sent and your funds are safe.";
const refuse = (code: string, message: string, details?: Record<string, unknown>): GatewayHttpError =>
  new GatewayHttpError(422, code, message, details);

/** The refusal of a relay whose fee this gateway's own account cannot take now. That is its operator's to put right, not the client's. */
export function feeAccountUnusable(p: { mint: string; feeAccount: string; why: string }): GatewayHttpError {
  return new GatewayHttpError(
    503,
    "FEE_ACCOUNT_MISSING",
    `This gateway's fee account for ${p.mint === SYSTEM_PROGRAM_ID ? "SOL" : p.mint} ${p.why}, so no fee can be paid into it. ${NOTHING_SENT} Pay the fee in another asset or submit directly on Solana (Direct Self-Pay).`,
    { mint: p.mint, feeAta: p.feeAccount },
  );
}

const TOKEN_ACCOUNT_BYTES = 165;
const TOKEN_ACCOUNT_STATE_OFFSET = 108;
const TOKEN_ACCOUNT_INITIALIZED = 1;
const TOKEN_ACCOUNT_FROZEN = 2;

function readVault(account: AccountState | null | undefined, programId: string, epoch: number): ParsedAssetVault | null {
  if (account?.owner !== programId || account.data.length !== ASSET_VAULT_SIZE) return null;
  try {
    const vault = parseAssetVault(account.data);
    return vault.epoch === epoch ? vault : null;
  } catch {
    return null;
  }
}

const vaultNotFound = (address: string | undefined): GatewayHttpError =>
  new GatewayHttpError(
    422,
    "VAULT_NOT_FOUND",
    `This pool has no token vault at ${address}, which the settlement names. ${NOTHING_SENT} Choose another token. If the pool does take this one, look its vault up (findAsset in the SDK) with the decimals its mint account states, and build the settlement for that vault.`,
    { vault: address },
  );

/** The accounts `verifyVaultFlow` wants the state of. */
export function vaultFlowAccounts(flow: VaultFlow): string[] {
  const { swap } = flow;
  return [
    flow.srcVault,
    ...(flow.srcVaultToken ? [flow.srcVaultToken] : []),
    ...(swap ? [swap.dstVault, swap.escrowSrc, swap.escrowDst] : []),
    ...(swap?.settles ? [swap.settles.dstVaultToken, swap.settles.routerProgram, ...swap.settles.routerAccounts.map((a) => a.pubkey)] : []),
  ];
}

/**
 * Refuses, while refusing is free, a settlement that the vaults it touches make certain to fail: an
 * outflow above the source vault's limits, a frozen vault account, or a swap whose output the pool
 * cannot take. A destination vault with a deposit attester is one of those: the program wants that key's
 * signature on every deposit, and the only signature a gateway can give is its own.
 *
 * `accounts` holds the state of every address `vaultFlowAccounts` lists (`null` for one that does not
 * exist), `created` the associated token accounts the relay creates inside the settlement, and `named`
 * the accounts of the settlement as the relay is about to send it.
 */
export function verifyVaultFlow(params: {
  label: string;
  flow: VaultFlow;
  programId: string;
  epoch: number;
  operator: string;
  slot: bigint;
  accounts: ReadonlyMap<string, AccountState | null>;
  named: readonly string[];
  /** Address of each token account the relay creates, with who will own it and its mint. */
  created: ReadonlyMap<string, { owner: string; mint: string; tokenProgram: string }>;
}): void {
  const { label, flow, programId, epoch, accounts, created } = params;
  const isFrozen = (tokenAccount: string | undefined): boolean =>
    tokenAccount !== undefined && accounts.get(tokenAccount)?.data[TOKEN_ACCOUNT_STATE_OFFSET] === TOKEN_ACCOUNT_FROZEN;

  // The proof already shows that the source asset has a vault; what it cannot show is how much may leave it now.
  const src = readVault(accounts.get(flow.srcVault), programId, epoch);
  if (src?.guardEnabled) {
    if (flow.outflow > src.guardMaxSingle) {
      throw refuse(
        "VAULT_OUTFLOW_LIMIT",
        `This pool lets at most ${src.guardMaxSingle} base units of this token leave in one transaction, and this one takes ${flow.outflow}. ${NOTHING_SENT} Send a smaller amount.`,
        { maxAtomic: src.guardMaxSingle.toString() },
      );
    }
    const sameWindow = params.slot < src.winStart + src.guardWindowSlots;
    const net = (sameWindow ? src.winOut - src.winIn : 0n) + flow.outflow;
    if (net > src.guardMaxOut) {
      throw refuse(
        "VAULT_OUTFLOW_LIMIT",
        `This pool limits how much of this token can leave in a given time, and this amount goes over it. ${NOTHING_SENT} Send a smaller amount${flow.outflow > src.guardMaxOut ? "" : ", or try again later"}.`,
        { maxAtomic: src.guardMaxOut.toString(), windowEndsAtSlot: (src.winStart + src.guardWindowSlots).toString() },
      );
    }
  }
  if (isFrozen(flow.srcVaultToken)) {
    throw refuse("VAULT_FROZEN", `The issuer of this token has frozen the pool's account for it, so it cannot leave the pool now. ${NOTHING_SENT} Try again once the issuer has unfrozen it.`);
  }

  const { swap } = flow;
  if (!swap) return;
  const dst = readVault(accounts.get(swap.dstVault), programId, epoch);
  if (!dst || (dst.assetKind !== ASSET_KIND.SPL_TOKEN && dst.assetKind !== ASSET_KIND.TOKEN_2022)) {
    throw vaultNotFound(swap.dstVault);
  }
  if (dst.depositAttester !== SYSTEM_PROGRAM_ID) {
    throw refuse(
      "DEPOSIT_ATTESTER_REQUIRED",
      `Every deposit of the token this swap pays out needs the signature of that vault's deposit attester, which this gateway does not have. ${NOTHING_SENT} Choose another output token, or send the transaction yourself with the attester's signature.`,
      { depositAttester: dst.depositAttester },
    );
  }

  const badEscrow = (role: string, address: string, problem: string): GatewayHttpError =>
    invalid(`${label}: the escrow ${role} token account ${address} ${problem}. ${NOTHING_SENT}`, { role: `escrow ${role} token account` });
  for (const [role, address, mint, tokenProgram] of [
    ["source", swap.escrowSrc, swap.srcMint, swap.srcTokenProgram],
    ["destination", swap.escrowDst, dst.mintKey, dst.tokProgKey],
  ] as const) {
    const account = accounts.get(address);
    if (!account) {
      const spec = created.get(address);
      if (!spec) {
        throw badEscrow(role, address, `does not exist. Name it in ensureAtas (owner ${swap.escrowAuthority}, mint ${mint}, tokenProgram ${tokenProgram}) and the gateway creates it`);
      }
      if (spec.owner !== swap.escrowAuthority || spec.mint !== mint || spec.tokenProgram !== tokenProgram) {
        throw badEscrow(role, address, `must belong to the escrow authority ${swap.escrowAuthority} and hold mint ${mint}`);
      }
      continue;
    }
    const d = account.data;
    const u32At = (off: number): number => new DataView(d.buffer, d.byteOffset + off, 4).getUint32(0, true);
    const usable =
      account.owner === tokenProgram &&
      d.length >= TOKEN_ACCOUNT_BYTES &&
      d[TOKEN_ACCOUNT_STATE_OFFSET] === TOKEN_ACCOUNT_INITIALIZED &&
      bytesEqual(d.subarray(0, 32), base58Decode(mint)) &&
      bytesEqual(d.subarray(32, 64), base58Decode(swap.escrowAuthority)) &&
      u32At(72) === 0 && // no delegate
      u32At(129) === 0; // no close authority
    if (!usable) {
      throw badEscrow(role, address, `must be an unfrozen account of mint ${mint} that only the escrow authority ${swap.escrowAuthority} controls`);
    }
  }

  const { settles } = swap;
  if (!settles) return;
  if (dst.mintKey !== settles.dstMint || dst.tokProgKey !== settles.dstTokenProgram) {
    throw invalid(`${label}: the destination vault holds mint ${dst.mintKey} under token program ${dst.tokProgKey}, not what the instruction names. ${NOTHING_SENT}`);
  }
  if (dst.vaultTvlCap > 0n && swap.dstVault !== flow.srcVault && dst.trackedTvl + settles.minOut > dst.vaultTvlCap) {
    throw refuse("VAULT_CAP_REACHED", `The pool holds as much of the output token as it accepts, and this swap would go over that. ${NOTHING_SENT} Swap a smaller amount or choose another output token.`);
  }
  if (isFrozen(settles.dstVaultToken)) {
    throw refuse("VAULT_FROZEN", `The issuer of the output token has frozen the pool's account for it, so the swap could not be credited to you. ${NOTHING_SENT} Choose another output token.`);
  }
  if (!accounts.get(settles.routerProgram)) {
    throw invalid(`${label}: the swap program ${settles.routerProgram} does not exist. ${NOTHING_SENT}`);
  }
  const vaultTokens = [flow.srcVaultToken, settles.dstVaultToken];
  if (settles.feeDest !== undefined && [...vaultTokens, swap.escrowSrc, swap.escrowDst].includes(settles.feeDest)) {
    throw invalid(`${label}: the relayer fee cannot be paid to a vault or escrow account. ${NOTHING_SENT}`);
  }
  // `0x05`: 5 of the pool's accounts, the system program, the source vault's 3, what belongs to the swap, its route, and the pool's again.
  const poolAccounts = new Set([
    params.operator,
    ...params.named.slice(1, 5),
    ...params.named.slice(6, 9),
    ...params.named.slice(EXEC_ROUTE_START + settles.routerAccounts.length),
  ]);
  for (const a of settles.routerAccounts) {
    // Those that do not exist yet (an `ImtShard` or a page this settlement creates) have no owner to tell them by.
    const forbidden =
      poolAccounts.has(a.pubkey) || (a.pubkey === swap.escrowAuthority && a.isWritable) || accounts.get(a.pubkey)?.owner === programId;
    if (forbidden) {
      throw invalid(`${label}: the swap route may not use account ${a.pubkey}; the program keeps the pool's own accounts, the fee payer and the fee account out of a route. ${NOTHING_SENT}`);
    }
  }
}
