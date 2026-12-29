/**
 * Upkeep an operator-signed gateway does between relays: opening ledger pages before a relay needs
 * them, pinning checkpoints, returning the funds of swaps that expired unsettled, and closing proof
 * accounts that a failed relay left behind.
 *
 * Pages, also those a refund has to open, and pins are paid from the `ledger` part of the daily budget
 * and never get their rent back, so they stop when that part is used up, and whenever the operator's
 * wallet would be left with less than the relays that are running and one more need.
 */

import { bytesToHex } from "@noble/hashes/utils.js";
import { claimKey, releaseKey } from "./counter-store.js";
import { signatureOf, ConfirmationTimeoutError, GatewayHttpError } from "./errors.js";
import type { GmaSyncEngine, GmaSyncSnapshot } from "./gma-sync.js";
import { ledgerPageAccount } from "./ledger-rent.js";
import type { BudgetHold, GatewayPolicyEngine, LedgerRent, WorkingBalanceClaim } from "./pool-and-policy.js";
import type { ExpiredSwapTicket, SolanaRpcRelayExecutor } from "./rpc-executor.js";

export interface MaintenanceDeps {
  sync: Pick<GmaSyncEngine, "sync" | "ledgerChanged">;
  policy: GatewayPolicyEngine;
  executor: Pick<
    SolanaRpcRelayExecutor,
    | "isOperatorSigned"
    | "getOperatorBalanceLamports"
    | "getSlot"
    | "openLedgerPage"
    | "pinCheckpoint"
    | "sweepStaleProofAccounts"
    | "listExpiredSwapTickets"
    | "refundExpiredSwap"
  >;
  /** Receives one line per step that failed. */
  warn?: (message: string) => void;
}

export interface MaintenanceResult {
  /** Signatures of the page-opening transactions. */
  opened: string[];
  /** Signature of the checkpoint pin, when one was due. */
  pinned: string | null;
}

/** Longest one run's claim on the upkeep outlives an instance that died in the middle of it. */
const UPKEEP_CLAIM_TTL_MS = 300_000;

/** Refund transactions one run sends at most, and how many it prepares when Solana refuses some before they are sent. */
const REFUNDS_PER_RUN = 4;
const REFUND_ATTEMPTS_PER_RUN = 12;
/** Tickets one run looks up in the shared state at most, to see whether each is due. */
const REFUND_LOOKUPS_PER_RUN = 24;
/** Where the last look at more tickets than one listing can hold stopped. */
const REFUND_LIST_KEY = "swap-refunds-from";
/** A run starts no refund after this long, so that it is over before its claim lapses. */
const REFUND_RUN_MS = 120_000;
/** A refund that failed is tried again once the swap has been expired for twice as long, within these bounds. */
const REFUND_RETRY_MIN_MS = 10 * 60_000;
const REFUND_RETRY_MAX_MS = 24 * 3_600_000;
const SLOT_MS = 200;
const NO_ROOM_CODES: ReadonlySet<string> = new Set(["DAILY_BUDGET_REACHED", "OPERATOR_BALANCE_LOW", "SLOTS_BUSY"]);

const messageOf = (err: unknown): string => (err instanceof Error ? err.message : String(err));

function pinIsDue(snap: GmaSyncSnapshot, slot: bigint): boolean {
  const latestPinned = snap.checkpointSeqs.at(-1) ?? -1;
  return snap.nextSeq > 0 && snap.nextSeq > latestPinned && slot >= BigInt(snap.lastCheckpointSlot) + BigInt(snap.minCkptIntervalSlots);
}

/** How long a refund that failed waits for its next try: the longer its swap has been expired, the longer. */
const refundWaitMs = ({ expirySlot }: ExpiredSwapTicket, slot: bigint): number =>
  Math.min(REFUND_RETRY_MAX_MS, Math.max(REFUND_RETRY_MIN_MS, Number(slot - expirySlot) * SLOT_MS));

/**
 * The tickets one run looks at: all of them, longest expired first, unless there are more than it may
 * look up. It then draws them at random, each with a chance that goes down as its wait between two tries
 * goes up. So a crowd of tickets that can never be refunded, which anyone can open, neither keeps the
 * others from their turn nor uses up the shared state, and none is ever given up on.
 */
function ticketsToLookAt(tickets: ExpiredSwapTicket[], slot: bigint): ExpiredSwapTicket[] {
  if (tickets.length <= REFUND_LOOKUPS_PER_RUN) return tickets;
  return tickets
    .map((ticket) => ({ ticket, turn: -Math.log(1 - Math.random()) * refundWaitMs(ticket, slot) }))
    .sort((a, b) => a.turn - b.turn)
    .slice(0, REFUND_LOOKUPS_PER_RUN)
    .map(({ ticket }) => ticket);
}

type SpendOutcome = "confirmed" | "failed" | "not_broadcast" | "may_land";
/** What became of a transaction that ended in `err`: one that failed on-chain cost its fee. */
const outcomeOf = (err: unknown): SpendOutcome =>
  err instanceof ConfirmationTimeoutError ? "may_land" : signatureOf(err) !== undefined ? "failed" : "not_broadcast";

/**
 * Counts one transaction and the rent of the ledger accounts it opens on the day's `ledger` allowance, and
 * claims both from the operator's wallet. Returns what to call with its outcome, or `null` when there is no
 * room: the wallet has to keep enough for whatever is running and for one more relay.
 */
async function holdLedgerRent(
  { policy, executor }: Pick<MaintenanceDeps, "policy" | "executor">,
  opens: LedgerRent[],
): Promise<((outcome: SpendOutcome) => Promise<void>) | null> {
  const txFee = policy.config.baseTxFeeLamports;
  let balance: (WorkingBalanceClaim & { leave?: () => Promise<void> }) | null = null;
  let hold: BudgetHold;
  try {
    const lamports = opens.reduce((sum, o) => sum + o.lamports, txFee);
    balance = await policy.claimWorkingBalance(lamports, () => executor.getOperatorBalanceLamports("relay"), await policy.workingBalanceLamports());
    hold = await policy.hold(bytesToHex(crypto.getRandomValues(new Uint8Array(8))), {
      part: "ledger", txFee, maxTxs: 1, rent: 0n, repaid: 0n, ledgerOpens: opens, ledgerCredit: 0n,
    });
  } catch (err) {
    await balance?.release();
    if (err instanceof GatewayHttpError && NO_ROOM_CODES.has(err.code)) return null;
    throw err;
  }
  return async (outcome) => {
    // A transaction that may still land counts in full, and what it takes stays claimed until the claim
    // lapses. A page that did not get opened after all is still missing at the next run, which opens it.
    if (outcome === "may_land") await balance?.leave?.();
    else await balance?.release();
    await policy.settleHold(hold, outcome === "may_land" ? "confirmed" : outcome);
  };
}

/** The refund cannot be sent now for want of a ledger page, and neither can any other. */
class NoRoomForPage extends Error {}

/** Refunds one expired swap, and opens the ledger page it is written to if that is missing. */
async function refundSwap(deps: MaintenanceDeps, address: string): Promise<string | null> {
  let held: { accounts: string; end: (outcome: SpendOutcome) => Promise<void> } | null = null;
  let outcome: SpendOutcome = "not_broadcast";
  try {
    const signature = await deps.executor.refundExpiredSwap(address, {
      reserveLedgerAccounts: async (opened) => {
        const accounts = opened.map((a) => a.address).join();
        if (held?.accounts === accounts) return;
        await held?.end("not_broadcast");
        held = null;
        if (opened.length === 0) return;
        const end = await holdLedgerRent(deps, await deps.policy.ledgerRents(opened));
        if (!end) {
          throw new NoRoomForPage(
            "it needs a new ledger page, and today's allowance for ledger rent or the operator's wallet has no room for it. The funds are safe in escrow. Refunds go on as soon as somebody opens the page or there is room again, at the latest after UTC midnight if the wallet is funded.",
          );
        }
        held = { accounts, end };
      },
    });
    if (signature !== null) outcome = "confirmed";
    return signature;
  } catch (err) {
    outcome = outcomeOf(err);
    throw err;
  } finally {
    // Books that could not be closed stay counted for the day; the refund itself is done.
    await (held as { end: (outcome: SpendOutcome) => Promise<void> } | null)?.end(outcome).catch(() => {});
  }
}

/** Opens the pages the next settlements need and pins a checkpoint when one is due, unless another instance is doing so. */
export async function maintainLedger(deps: MaintenanceDeps): Promise<MaintenanceResult> {
  const nothing: MaintenanceResult = { opened: [], pinned: null };
  if (!deps.executor.isOperatorSigned) return nothing;
  const run = bytesToHex(crypto.getRandomValues(new Uint8Array(8)));
  try {
    const claim = await claimKey(deps.policy.state, "upkeep", run, UPKEEP_CLAIM_TTL_MS);
    return claim === "claimed" || claim === "same" ? await runUpkeep(deps) : nothing;
  } finally {
    await releaseKey(deps.policy.state, "upkeep", run);
  }
}

async function runUpkeep(deps: MaintenanceDeps): Promise<MaintenanceResult> {
  const result: MaintenanceResult = { opened: [], pinned: null };
  const { policy, executor } = deps;
  const warn = deps.warn ?? ((m: string) => console.warn(`[audren-gateway] ${m}`));

  /**
   * Sends one transaction on the ledger budget. Returns whether the budget had room for it, and the
   * wallet enough for it, for whatever is running and for one more relay.
   */
  const spend = async (
    what: string,
    opens: LedgerRent[],
    run: () => Promise<string | null>,
    done: (signature: string) => void,
  ): Promise<boolean> => {
    const end = await holdLedgerRent(deps, opens);
    if (!end) return false;
    let outcome: SpendOutcome = "not_broadcast";
    try {
      const signature = await run();
      if (signature !== null) {
        outcome = "confirmed";
        done(signature);
      }
    } catch (err) {
      warn(`${what} failed: ${messageOf(err)}`);
      outcome = outcomeOf(err);
    }
    await end(outcome);
    return true;
  };

  // A paused pool still takes refunds of expired swaps, and each one writes to these pages.
  const snap = await deps.sync.sync();
  for (const page of snap.pagesToOpen) {
    if (await policy.isOpening(page.address)) continue;
    const [rent] = await policy.ledgerRents([ledgerPageAccount(page)]);
    if (!(await spend(`opening ${page.kind} page #${page.pageId}`, [rent], () => executor.openLedgerPage(page), (signature) => result.opened.push(signature)))) break;
  }
  if (result.opened.length > 0) deps.sync.ledgerChanged();
  if (pinIsDue(snap, await executor.getSlot("relay"))) {
    await spend("pinning a checkpoint", [], () => executor.pinCheckpoint(), (signature) => {
      result.pinned = signature;
      deps.sync.ledgerChanged();
    });
  }
  return result;
}

/** Closes proof accounts that no relay uses any more, so their rent returns to the operator. */
export async function sweepProofAccounts(deps: Pick<MaintenanceDeps, "policy" | "executor" | "warn">): Promise<void> {
  try {
    await deps.executor.sweepStaleProofAccounts(deps.policy.state);
  } catch (err) {
    (deps.warn ?? ((m: string) => console.warn(`[audren-gateway] ${m}`)))(`stale proof account sweep failed: ${messageOf(err)}`);
  }
}

/**
 * Returns the funds of swaps that expired before they settled to their owners' Vaults, whoever opened
 * them and through whichever gateway. Solana does not act on an expiry by itself: someone has to send the
 * refund. The program decides where the money goes, so sending it needs no trust in the sender; the rent
 * of the closed ticket and escrow accounts goes to this operator and is more than the transaction costs.
 *
 * Returns the signatures of the refunds that confirmed. It never throws: a refund that fails is reported
 * and tried again later, less often the longer it has been failing, so it cannot hold up the others.
 */
export async function refundExpiredSwaps(deps: MaintenanceDeps): Promise<string[]> {
  const refunded: string[] = [];
  const { executor, sync } = deps;
  const state = deps.policy.state;
  const warn = deps.warn ?? ((m: string) => console.warn(`[audren-gateway] ${m}`));
  if (!executor.isOperatorSigned) return refunded;
  const run = bytesToHex(crypto.getRandomValues(new Uint8Array(8)));
  const startedAt = Date.now();
  let sent = 0;
  try {
    const claim = await claimKey(state, "swap-refunds", run, UPKEEP_CLAIM_TTL_MS);
    if (claim !== "claimed" && claim !== "same") return refunded;
    const from = await state.get(REFUND_LIST_KEY);
    const { slot, tickets, next, error } = await executor.listExpiredSwapTickets({ from });
    if (next !== undefined) await state.set(REFUND_LIST_KEY, next, REFUND_RETRY_MAX_MS);
    else if (from > 0) await state.subtract(REFUND_LIST_KEY, from);
    if (error !== undefined) warn(`Solana RPC could not list expired swaps in time, so the next look asks for fewer at once: ${messageOf(error)}`);
    let attempts = 0;
    for (const ticket of ticketsToLookAt(tickets, slot)) {
      const { address } = ticket;
      if (sent >= REFUNDS_PER_RUN || attempts >= REFUND_ATTEMPTS_PER_RUN || Date.now() - startedAt > REFUND_RUN_MS) break;
      if ((await state.get(`swap-refund|${address}`)) > 0) continue;
      attempts += 1;
      // Noted before it is sent, so an instance that dies here does not leave the next one repeating it.
      await state.set(`swap-refund|${address}`, 1, refundWaitMs(ticket, slot));
      try {
        const signature = await refundSwap(deps, address);
        if (signature === null) continue;
        sent += 1;
        refunded.push(signature);
      } catch (err) {
        // One that was sent counts, whether it failed on-chain or may still land.
        if (signatureOf(err) !== undefined) sent += 1;
        warn(`refunding the expired swap ${address} failed: ${messageOf(err)}`);
        if (err instanceof NoRoomForPage) {
          // Not this swap's doing: it does not have to wait longer than the others for it.
          await state.subtract(`swap-refund|${address}`, 1);
          break;
        }
      }
    }
  } catch (err) {
    warn(`looking for expired swaps failed: ${messageOf(err)}`);
  } finally {
    if (sent > 0) sync.ledgerChanged();
    await releaseKey(state, "swap-refunds", run).catch(() => {});
  }
  return refunded;
}
