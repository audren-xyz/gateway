/**
 * Whether a Spending Card or swap-ticket instruction is one the program accepts, judged from the
 * account it names. The gateway checks this before it locks the Card or ticket or counts anything
 * against it, so that a request nobody signed can neither hold up nor use up what is someone else's.
 */

import {
  CARD_ACCOUNT_SIZE,
  CARD_FLAGS,
  CARD_MAX_TAPS,
  CARD_PROOF_LEN,
  CARD_RESHIELD_TAIL_LEN,
  computeCardSwapReshieldDst,
  escrowAuthPda,
  IX_TAG,
  MAGIC,
  maspPoolPda,
  parseCardState,
  poolConfigPda,
  RESERVED_ACCOUNT_KEYS,
  rootHistPda,
  SYSTEM_PROGRAM_ID,
  ticketCancelHash,
  verifyCardReclaimSig,
  verifyCardSig,
  verifyCardSwapSig,
  type ParsedCardAccount,
  type ParsedDefiTicket,
} from "@audren-xyz/sdk";
import { sha256 } from "@noble/hashes/sha2.js";
import { base58Decode } from "./pda.js";
import { GatewayHttpError } from "./errors.js";
import type { RelayAccountMeta } from "./router.js";
import type { SettlementAccountLayout, VaultAccounts } from "./settlement-accounts.js";

/** Fixed accounts of `0x12 CardSwap` before its route. */
const CARD_SWAP_ROUTE_START = 9;
/** Fixed accounts of `0x0E SettleDefiEscrow` before its optional second pages. */
const TICKET_FIXED_ACCOUNTS = 18;
const U64_MAX = 0xffff_ffff_ffff_ffffn;
const MAX_ROUTER_ACCOUNTS = 64;

/**
 * The program's hash of a route's accounts: every address, then every writable flag as the runtime
 * sets it. An account writable anywhere in the instruction is writable everywhere, except native
 * programs and sysvars; the program passes the Card itself on as read-only.
 */
function routeAccountsHash(accounts: readonly RelayAccountMeta[], start: number, end: number, card?: string): Uint8Array {
  const writable = new Set(accounts.filter((a) => a.isWritable && !RESERVED_ACCOUNT_KEYS.has(a.pubkey)).map((a) => a.pubkey));
  const route = accounts.slice(start, end);
  const bytes = new Uint8Array(route.length * 33);
  route.forEach((a, i) => {
    bytes.set(base58Decode(a.pubkey), i * 32);
    bytes[route.length * 32 + i] = a.pubkey !== card && writable.has(a.pubkey) ? 1 : 0;
  });
  return sha256(bytes);
}

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((v, i) => v === b[i]);

/**
 * Throws unless the Card's holder signed this instruction and the Card still accepts the signature. The
 * signature binds the Card's `config_hash`, which holds the cluster and everything the Card was opened with.
 * `ix` and `accounts` have the exact shape of their opcode; `feePayer` is the operator. The Vault that a reShield
 * pays into is left to `verifyVaultAccounts`, because telling it takes a look at the Vault.
 */
export async function assertCardAccepts(p: {
  card: ParsedCardAccount;
  ix: Uint8Array;
  accounts: readonly RelayAccountMeta[];
  feePayer: string;
  programId?: string;
  expectedEpoch?: number;
  currentSlot: () => Promise<bigint>;
}): Promise<void> {
  const { card, ix, accounts } = p;
  const view = new DataView(ix.buffer, ix.byteOffset, ix.byteLength);
  const cardPda = accounts[1].pubkey;
  const isNative = card.assetKind === 0;

  if (!isNative && accounts[2]?.pubkey !== card.cardAtaKey) {
    throw new GatewayHttpError(400, "INVALID_CARD_ACCOUNTS", "Account #2 must be the Card's canonical token account (card_ata).");
  }

  if (ix[0] === IX_TAG.CardReclaim) {
    if (accounts[isNative ? 2 : 5]?.pubkey !== card.reclaimDest) {
      throw new GatewayHttpError(400, "INVALID_CARD_ACCOUNTS", "0x11 CardReclaim pays only the reclaim address the Card was opened with.");
    }
    if (ix[1] === 0) {
      if (!verifyCardReclaimSig({ cardId: card.cardId, configHash: card.configHash, expectedRecoveryRoot: card.recoveryRoot, reclaimDest: card.reclaimDest, sig: ix.subarray(2) })) {
        throw invalidSignature();
      }
      return;
    }
    if (card.inactivitySlots === 0n) {
      throw new GatewayHttpError(
        409,
        "CARD_RECLAIM_TOO_EARLY",
        "This Card has no inactivity timeout, so it can only be reclaimed with its recovery signature.",
      );
    }
    if ((await p.currentSlot()) < card.reclaimAfterSlot) {
      throw new GatewayHttpError(
        409,
        "CARD_RECLAIM_TOO_EARLY",
        `This Card can be reclaimed without a signature from slot ${card.reclaimAfterSlot}.`,
      );
    }
    return;
  }

  const flags = ix[1];
  const isCardSwap = ix[0] === IX_TAG.CardSwap;
  const allowedFlagsMask = isCardSwap ? 0x07 : 0x03;
  if ((flags & ~allowedFlagsMask) !== 0) {
    throw new GatewayHttpError(400, "INVALID_CARD_INSTRUCTION", `Unsupported Card instruction flags 0x${flags.toString(16)}.`);
  }
  const leafIdx = view.getUint16(2, true);
  if (leafIdx < card.nextTap || leafIdx >= CARD_MAX_TAPS) {
    throw new GatewayHttpError(
      409,
      "CARD_TAP_USED",
      `This Card has already moved past tap #${leafIdx} (next: #${card.nextTap}). If the payment did not arrive, sign a new tap.`,
      { nextTap: card.nextTap },
    );
  }
  const expirySlot = view.getBigUint64(20, true);
  let swapDstCommitment: string | Uint8Array = accounts[3]?.pubkey ?? "";
  let swapRouterIxEnd = ix.length;
  let swapRouterEnd = accounts.length;
  if (ix[0] === IX_TAG.CardPay) {
    const amount = view.getBigUint64(4, true);
    const fee = view.getBigUint64(12, true);
    const closeCard = (flags & CARD_FLAGS.CLOSE_CARD) !== 0;
    const bindPayer = (flags & CARD_FLAGS.BIND_PAYER) !== 0;
    if ((fee > 0n && bindPayer) || (amount === 0n && fee === 0n && !closeCard) || amount + fee > U64_MAX) {
      throw new GatewayHttpError(
        400,
        "INVALID_CARD_INSTRUCTION",
        "0x0F CardPay has invalid flags or amounts (bind_payer requires fee=0, amount+fee must not overflow u64, and non-closing taps must transfer > 0).",
      );
    }
  } else {
    const hdrLen = 30 + CARD_PROOF_LEN;
    if (ix.length < hdrLen) {
      throw new GatewayHttpError(400, "INVALID_CARD_INSTRUCTION", "0x12 CardSwap instruction is truncated.");
    }
    const maxIn = view.getBigUint64(4, true);
    const minOut = view.getBigUint64(12, true);
    const routerIxLen = view.getUint16(28, true);
    const isReShield = (flags & CARD_FLAGS.RE_SHIELD) !== 0;
    const expectedIxLen = hdrLen + routerIxLen + (isReShield ? CARD_RESHIELD_TAIL_LEN : 0);
    if (ix.length !== expectedIxLen) {
      throw new GatewayHttpError(
        400,
        "INVALID_CARD_INSTRUCTION",
        `0x12 CardSwap byte length (${ix.length}) does not match header + routerIxLen (${routerIxLen})${isReShield ? ` + ${CARD_RESHIELD_TAIL_LEN} B reShield tail` : ""}.`,
      );
    }
    swapRouterIxEnd = hdrLen + routerIxLen;
    let nRouter: number;
    if (isReShield) {
      const tail = ix.subarray(swapRouterIxEnd);
      const tailView = new DataView(tail.buffer, tail.byteOffset, tail.byteLength);
      nRouter = tail[0];
      const tailEpoch = tailView.getUint32(1, true);
      if (p.expectedEpoch !== undefined && tailEpoch !== p.expectedEpoch) {
        throw new GatewayHttpError(
          400,
          "INVALID_CARD_INSTRUCTION",
          `0x12 CardSwap reShield targets epoch ${tailEpoch}, but this gateway serves epoch ${p.expectedEpoch}.`,
        );
      }
      const tailStart = CARD_SWAP_ROUTE_START + nRouter;
      if (accounts.length !== tailStart + 6 && accounts.length !== tailStart + 7) {
        throw new GatewayHttpError(
          400,
          "INVALID_CARD_ACCOUNTS",
          `0x12 CardSwap with CARD_FLAG_RE_SHIELD requires 9 + ${nRouter} router + 6 MASP accounts; received ${accounts.length}.`,
        );
      }
      if (accounts.length === tailStart + 7) throw attesterSignatureRequired(accounts[tailStart + 6].pubkey);
      for (let i = 0; i < 6; i++) {
        if (!accounts[tailStart + i]?.isWritable) {
          throw new GatewayHttpError(
            400,
            "INVALID_CARD_ACCOUNTS",
            `0x12 CardSwap reShield MASP account #${tailStart + i} must be writable.`,
          );
        }
      }
      if (p.programId !== undefined) {
        if (
          accounts[tailStart]?.pubkey !== maspPoolPda(p.programId, tailEpoch).address ||
          accounts[tailStart + 1]?.pubkey !== rootHistPda(p.programId, tailEpoch).address ||
          accounts[tailStart + 2]?.pubkey !== poolConfigPda(p.programId, tailEpoch).address
        ) {
          throw new GatewayHttpError(
            400,
            "INVALID_CARD_ACCOUNTS",
            "0x12 CardSwap reShield accounts do not match the canonical Audren pool PDAs for this epoch.",
          );
        }
      }
      swapDstCommitment = computeCardSwapReshieldDst({
        dstAta: accounts[3].pubkey,
        epoch: tailEpoch,
        ownerPk: tail.subarray(5, 37),
        rho: tail.subarray(37, 69),
        defiNonce: tail.subarray(69, 81),
        viewTag: tail.subarray(81, 84),
        mask16: tail.subarray(84, 100),
      });
    } else {
      nRouter = accounts.length - CARD_SWAP_ROUTE_START;
      swapDstCommitment = accounts[3].pubkey;
    }
    swapRouterEnd = CARD_SWAP_ROUTE_START + nRouter;
    if (maxIn === 0n || minOut === 0n || nRouter < 1 || nRouter > MAX_ROUTER_ACCOUNTS) {
      throw new GatewayHttpError(
        400,
        "INVALID_CARD_INSTRUCTION",
        "0x12 CardSwap requires maxIn > 0, minOut > 0, and 1..64 router accounts.",
      );
    }
    const routerProg = accounts[8]?.pubkey;
    if (
      !routerProg ||
      routerProg === SYSTEM_PROGRAM_ID ||
      (p.programId !== undefined && routerProg === p.programId) ||
      accounts[2]?.pubkey === accounts[3]?.pubkey
    ) {
      throw new GatewayHttpError(
        400,
        "INVALID_CARD_ACCOUNTS",
        "0x12 CardSwap router program or destination account violates the on-chain escrow firewall.",
      );
    }
  }
  const common = { cardId: card.cardId, configHash: card.configHash, expectedRoot: card.wotsRoot, leafIdx, expirySlot, flags };
  const boundPayer = (flags & CARD_FLAGS.BIND_PAYER) !== 0 ? p.feePayer : SYSTEM_PROGRAM_ID;
  const signed =
    ix[0] === IX_TAG.CardPay
      ? verifyCardSig({
          ...common,
          recipient: accounts[isNative ? 2 : 5].pubkey,
          relayer: view.getBigUint64(12, true) > 0n ? accounts[isNative ? 3 : 6].pubkey : boundPayer,
          amount: view.getBigUint64(4, true),
          fee: view.getBigUint64(12, true),
          proof: ix.subarray(28),
        })
      : verifyCardSwapSig({
          ...common,
          dstAta: swapDstCommitment,
          routerProg: accounts[8].pubkey,
          boundPayer,
          maxIn: view.getBigUint64(4, true),
          minOut: view.getBigUint64(12, true),
          routerIxHash: sha256(ix.subarray(30 + CARD_PROOF_LEN, swapRouterIxEnd)),
          routerAccsHash: routeAccountsHash(accounts, CARD_SWAP_ROUTE_START, swapRouterEnd, cardPda),
          proof: ix.subarray(30, 30 + CARD_PROOF_LEN),
        });
  if (!signed) throw invalidSignature();
  const slot = await p.currentSlot();
  if (slot > expirySlot) {
    throw new GatewayHttpError(
      422,
      "CARD_TAP_EXPIRED",
      `Card instruction expirySlot (${expirySlot}) is already behind current Solana slot (${slot}); sign a fresh tap.`,
      { currentSlot: slot.toString(), expirySlot: expirySlot.toString() },
    );
  }
}

/** A Vault can require its deposit attester to sign for everything that is paid into it. A gateway signs with its operator's key alone. */
export function attesterSignatureRequired(depositAttester?: string): GatewayHttpError {
  return new GatewayHttpError(
    422,
    "DEPOSIT_ATTESTER_REQUIRED",
    "The Vault this swap pays into only accepts what its deposit attester has signed for, and a gateway cannot add that signature. Nothing was sent and no funds moved. Have the attester sign, and submit the transaction directly on Solana (Direct Self-Pay).",
    depositAttester !== undefined ? { depositAttester } : undefined,
  );
}

function invalidSignature(): GatewayHttpError {
  return new GatewayHttpError(
    400,
    "INVALID_CARD_SIGNATURE",
    "The Card's signature does not match this instruction and its accounts. Sign the payment again with exactly the accounts, amounts and fee that are sent.",
  );
}

/** The two vaults that `0x0E SettleDefiEscrow` names, with their mints. */
export function ticketVaults(accounts: readonly RelayAccountMeta[]): VaultAccounts[] {
  return [
    { side: "source", mint: accounts[7].pubkey, tokenProgram: accounts[8].pubkey, vault: 5, token: 6 },
    { side: "destination", mint: accounts[14].pubkey, tokenProgram: accounts[15].pubkey, vault: 12, token: 13 },
  ];
}

/**
 * The accounts of `0x0E SettleDefiEscrow` that follow from the ledger: the pool and the pages it writes to.
 * The ticket, the escrow and the route behind them are what `assertTicketAccepts` compares with the ticket.
 */
export function ticketSettlementLayout(programId: string, epoch: number): SettlementAccountLayout {
  return {
    fixed: [
      { index: 1, role: "MaspPool", pubkey: maspPoolPda(programId, epoch).address, writable: true },
      { index: 2, role: "RootHistory", pubkey: rootHistPda(programId, epoch).address, writable: true },
      { index: 3, role: "PoolConfig", pubkey: poolConfigPda(programId, epoch).address, writable: true },
    ],
    caller: [
      { index: 4, role: "swap ticket", writable: true },
      { index: 5, role: "source asset vault", writable: true },
      { index: 6, role: "source vault token account", writable: true },
      { index: 12, role: "destination asset vault", writable: true },
      { index: 13, role: "destination vault token account", writable: true },
      { index: 10, role: "escrow source token account", writable: true },
      { index: 11, role: "escrow destination token account", writable: true },
    ],
    pagesStart: 16,
    pagesEnd: TICKET_FIXED_ACCOUNTS,
    leafPagesMax: 1,
    memoPages: 1,
    ctPages: 0,
    nfPagesMin: 0,
    nfPagesMax: 0,
  };
}

/** Owners of accounts that hold code or cluster state. */
const LOADER_AND_SYSVAR_OWNERS = new Set([
  "NativeLoader1111111111111111111111111111111",
  "BPFLoader1111111111111111111111111111111111",
  "BPFLoader2111111111111111111111111111111111",
  "BPFLoaderUpgradeab1e11111111111111111111111",
  "LoaderV411111111111111111111111111111111111",
  "Sysvar1111111111111111111111111111111111111",
]);
const TOKEN_ACCOUNT_SIZE = 165;
/** Most of a token account the gateway reads: its extensions included, unless it has far more than any known one. */
export const TOKEN_ACCOUNT_READ_BYTES = 1_024;
const TOKEN_STATE = { INITIALIZED: 1, FROZEN: 2 } as const;
const TOKEN_EXTENSION = { CONFIDENTIAL_TRANSFER_ACCOUNT: 5, MEMO_TRANSFER: 8 } as const;
/** Offset of `allow_non_confidential_credits` in a `ConfidentialTransferAccount`. */
const ALLOWS_PLAIN_CREDITS_OFFSET = 262;

/** Why an existing account cannot take a transfer of `mint`, or `undefined` when it can. */
export function tokenAccountRefusal(account: { owner: string; data: Uint8Array }, expected: { mint: string; tokenProgram: string }): string | undefined {
  const { data } = account;
  if (account.owner !== expected.tokenProgram || data.length < TOKEN_ACCOUNT_SIZE || (data.length > TOKEN_ACCOUNT_SIZE && data[TOKEN_ACCOUNT_SIZE] !== 2)) {
    return "is not a token account of the token's program";
  }
  if (data[108] === TOKEN_STATE.FROZEN) return "is frozen by the token's issuer";
  if (data[108] !== TOKEN_STATE.INITIALIZED) return "is not initialized";
  if (!sameBytes(data.subarray(0, 32), base58Decode(expected.mint))) return "holds another token";
  for (let at = TOKEN_ACCOUNT_SIZE + 1; at + 4 <= data.length; ) {
    const type = data[at] | (data[at + 1] << 8);
    const value = data.subarray(at + 4, at + 4 + (data[at + 2] | (data[at + 3] << 8)));
    if (type === 0) break;
    if (type === TOKEN_EXTENSION.MEMO_TRANSFER && value[0] === 1) return "accepts only transfers with a memo";
    if (type === TOKEN_EXTENSION.CONFIDENTIAL_TRANSFER_ACCOUNT && value[ALLOWS_PLAIN_CREDITS_OFFSET] === 0) return "accepts only confidential transfers";
    at += 4 + value.length;
  }
  return undefined;
}

/**
 * Why a payout of SOL to `address` would fail or be lost, or `undefined` when it can be made. `account`
 * is `null` for one that does not exist yet.
 */
export function solRecipientRefusal(address: string, account: { owner: string; data: Uint8Array } | null, programId: string): string | undefined {
  if (address === programId || RESERVED_ACCOUNT_KEYS.has(address)) return "is an account of Solana itself or a program";
  if (!account) return undefined;
  if (LOADER_AND_SYSVAR_OWNERS.has(account.owner)) return "is a program or an account of Solana itself";
  if (account.owner !== programId) return undefined;
  const { data } = account;
  const card = data.length === CARD_ACCOUNT_SIZE && new TextDecoder().decode(data.subarray(0, 8)) === MAGIC.CARD && !parseCardState(data).tombstone;
  return card ? undefined : "belongs to the Audren program and is not an open Card, so nobody could spend what it receives";
}

/**
 * Throws unless the open ticket accepts this `0x0E SettleDefiEscrow`: the swap it was opened for
 * while it is valid, its refund afterwards, or at any time its refund with the owner's cancel key. With `nextPages`, the ledger pages after the two that it
 * names, any second page has to be the one of its kind.
 */
export function assertTicketAccepts(p: {
  ticket: ParsedDefiTicket;
  epoch: number;
  ix: Uint8Array;
  accounts: readonly RelayAccountMeta[];
  slot: bigint;
  programId?: string;
  nextPages?: { leaf: string; memo: string };
}): void {
  const { ticket, ix, accounts } = p;
  const mismatch = (what: string) =>
    new GatewayHttpError(400, "INVALID_SETTLEMENT_ACCOUNTS", `0x0E SettleDefiEscrow names ${what} that this ticket was not opened with.`);
  if (
    ticket.epoch !== p.epoch ||
    accounts[5].pubkey !== ticket.srcVault ||
    accounts[10].pubkey !== ticket.escrowSrcAta ||
    accounts[11].pubkey !== ticket.escrowDstAta ||
    accounts[12].pubkey !== ticket.dstVault ||
    (p.programId !== undefined && accounts[9].pubkey !== escrowAuthPda(p.programId, p.epoch, ticket.nf1, ticket.escrowSalt).address)
  ) {
    throw mismatch("vault or escrow accounts");
  }
  const expired = p.slot > ticket.expirySlot;
  if (ix[1] === 2) {
    if (sameBytes(ticketCancelHash(ix.subarray(2)), ticket.cancelHash)) return;
    throw new GatewayHttpError(
      400,
      "WRONG_CANCEL_KEY",
      `This is not the cancel key of this swap, so nothing was sent; the swap is still open and its funds are safe. Send the key the swap was opened with (deriveTicketCancelKey in the SDK), or refund it without a key after slot ${ticket.expirySlot}.`,
      { expirySlot: ticket.expirySlot.toString() },
    );
  }
  if (ix[1] === 1) {
    if (expired) return;
    throw new GatewayHttpError(
      409,
      "TICKET_NOT_EXPIRED",
      `This swap ticket can still settle; anyone can refund it after slot ${ticket.expirySlot}. Its owner can end it now with the swap's cancel key (0x0E mode 2).`,
      { expirySlot: ticket.expirySlot.toString() },
    );
  }
  if (expired) {
    throw new GatewayHttpError(409, "TICKET_EXPIRED", `This swap ticket expired at slot ${ticket.expirySlot}. Send its refund instead.`, {
      expirySlot: ticket.expirySlot.toString(),
    });
  }
  // The route follows the second memo page the instruction announces and, at the end of a leaf page, a second leaf page.
  const first = TICKET_FIXED_ACCOUNTS + ix[2];
  const router = [first, first + 1].find((i) => accounts[i]?.pubkey === ticket.routerProg);
  if (
    router === undefined ||
    accounts.length < router + 1 + ticket.nRouter ||
    !sameBytes(sha256(ix.subarray(3)), ticket.routerIxHash) ||
    !sameBytes(routeAccountsHash(accounts, router + 1, router + 1 + ticket.nRouter), ticket.routerAccsHash)
  ) {
    throw mismatch("a route");
  }
  if (!p.nextPages) return;
  const secondPages = [...(router > first ? [p.nextPages.leaf] : []), ...(ix[2] === 1 ? [p.nextPages.memo] : [])];
  secondPages.forEach((page, i) => {
    const index = TICKET_FIXED_ACCOUNTS + i;
    if (accounts[index].pubkey === page && accounts[index].isWritable) return;
    throw new GatewayHttpError(
      409,
      "STALE_LEDGER_ACCOUNTS",
      `0x0E SettleDefiEscrow account #${index} must be the ledger page ${page}, writable. Refresh pool state (GET /v1/info) and rebuild the settlement instruction.`,
    );
  });
}
