/**
 * Whether a Spending Card or swap-ticket instruction is one the program accepts, judged from the
 * account it names. The gateway checks this before it locks the Card or ticket or counts anything
 * against it, so that a request nobody signed can neither hold up nor use up what is someone else's.
 */

import {
  assetVaultPda,
  CARD_FLAGS,
  CARD_MAX_TAPS,
  CARD_PROOF_LEN,
  CARD_RESHIELD_TAIL_LEN,
  computeCardSwapReshieldDst,
  deriveAssetId,
  IX_TAG,
  maspPoolPda,
  poolConfigPda,
  RESERVED_ACCOUNT_KEYS,
  rootHistPda,
  SYSTEM_PROGRAM_ID,
  vaultAtaPda,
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
 * Throws unless the Card's holder signed this instruction and the Card still accepts the signature.
 * `ix` and `accounts` have the exact shape of their opcode; `feePayer` is the operator.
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
      if (!verifyCardReclaimSig({ cardId: card.cardId, cardPda, expectedRecoveryRoot: card.recoveryRoot, reclaimDest: card.reclaimDest, sig: ix.subarray(2) })) {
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
          `0x12 CardSwap with CARD_FLAG_RE_SHIELD requires 9 + ${nRouter} router + 6 (or 7 with deposit_attester) MASP accounts; received ${accounts.length}.`,
        );
      }
      for (let i = 0; i < 6; i++) {
        if (!accounts[tailStart + i]?.isWritable) {
          throw new GatewayHttpError(
            400,
            "INVALID_CARD_ACCOUNTS",
            `0x12 CardSwap reShield MASP account #${tailStart + i} must be writable.`,
          );
        }
      }
      if (accounts.length === tailStart + 7 && !accounts[tailStart + 6]?.isSigner) {
        throw new GatewayHttpError(
          400,
          "INVALID_CARD_ACCOUNTS",
          "0x12 CardSwap reShield optional deposit_attester account must be a signer.",
        );
      }
      if (p.programId !== undefined) {
        const dstAssetId = deriveAssetId(base58Decode(accounts[6].pubkey));
        const expectedVaultAta = vaultAtaPda(p.programId, tailEpoch, dstAssetId).address;
        if (
          accounts[3]?.pubkey !== expectedVaultAta ||
          accounts[tailStart]?.pubkey !== maspPoolPda(p.programId, tailEpoch).address ||
          accounts[tailStart + 1]?.pubkey !== rootHistPda(p.programId, tailEpoch).address ||
          accounts[tailStart + 2]?.pubkey !== poolConfigPda(p.programId, tailEpoch).address ||
          accounts[tailStart + 3]?.pubkey !== assetVaultPda(p.programId, tailEpoch, dstAssetId).address
        ) {
          throw new GatewayHttpError(
            400,
            "INVALID_CARD_ACCOUNTS",
            "0x12 CardSwap reShield accounts do not match the canonical Audren MASP vault and pool PDAs for this epoch and destination mint.",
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
  const common = { cardId: card.cardId, cardPda, expectedRoot: card.wotsRoot, leafIdx, expirySlot, flags };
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

function invalidSignature(): GatewayHttpError {
  return new GatewayHttpError(
    400,
    "INVALID_CARD_SIGNATURE",
    "The Card's signature does not match this instruction and its accounts. Sign the payment again with exactly the accounts, amounts and fee that are sent.",
  );
}

/**
 * Throws unless the open ticket accepts this `0x0E SettleDefiEscrow`: the swap it was opened for
 * while it is valid, or its refund afterwards.
 */
export function assertTicketAccepts(p: {
  ticket: ParsedDefiTicket;
  epoch: number;
  ix: Uint8Array;
  accounts: readonly RelayAccountMeta[];
  slot: bigint;
}): void {
  const { ticket, ix, accounts } = p;
  const mismatch = (what: string) =>
    new GatewayHttpError(400, "INVALID_SETTLEMENT_ACCOUNTS", `0x0E SettleDefiEscrow names ${what} that this ticket was not opened with.`);
  if (
    ticket.epoch !== p.epoch ||
    accounts[5].pubkey !== ticket.srcVault ||
    accounts[10].pubkey !== ticket.escrowSrcAta ||
    accounts[11].pubkey !== ticket.escrowDstAta ||
    accounts[12].pubkey !== ticket.dstVault
  ) {
    throw mismatch("vault or escrow accounts");
  }
  const expired = p.slot > ticket.expirySlot;
  if (ix[1] === 1) {
    if (expired) return;
    throw new GatewayHttpError(409, "TICKET_NOT_EXPIRED", `This swap ticket can still settle; it can be refunded after slot ${ticket.expirySlot}.`, {
      expirySlot: ticket.expirySlot.toString(),
    });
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
}
