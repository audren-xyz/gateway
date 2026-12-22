/**
 * Upkeep an operator-signed gateway does between relays: opening ledger pages before a relay needs
 * them, pinning checkpoints, and closing proof accounts that a failed relay left behind.
 *
 * Pages and pins are paid from the `ledger` part of the daily budget and never get their rent back,
 * so they stop when that part is used up, and whenever the operator's wallet would be left with less
 * than the relays that are running and one more need.
 */

import { bytesToHex } from "@noble/hashes/utils.js";
import { claimKey, releaseKey } from "./counter-store.js";
import { broadcastCountOf, ConfirmationTimeoutError, GatewayHttpError } from "./errors.js";
import type { GmaSyncEngine, GmaSyncSnapshot } from "./gma-sync.js";
import { ledgerPageAccount } from "./ledger-rent.js";
import type { BudgetHold, GatewayPolicyEngine, LedgerRent, WorkingBalanceClaim } from "./pool-and-policy.js";
import type { SolanaRpcRelayExecutor } from "./rpc-executor.js";

export interface MaintenanceDeps {
  sync: Pick<GmaSyncEngine, "sync" | "ledgerChanged">;
  policy: GatewayPolicyEngine;
  executor: Pick<
    SolanaRpcRelayExecutor,
    "isOperatorSigned" | "getOperatorBalanceLamports" | "getSlot" | "openLedgerPage" | "pinCheckpoint" | "sweepStaleProofAccounts"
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

const messageOf = (err: unknown): string => (err instanceof Error ? err.message : String(err));

function pinIsDue(snap: GmaSyncSnapshot, slot: bigint): boolean {
  const latestPinned = snap.checkpointSeqs.at(-1) ?? -1;
  return snap.nextSeq > 0 && snap.nextSeq > latestPinned && slot >= BigInt(snap.lastCheckpointSlot) + BigInt(snap.minCkptIntervalSlots);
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
  const txFee = policy.config.baseTxFeeLamports;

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
    let balance: WorkingBalanceClaim | null = null;
    let hold: BudgetHold;
    try {
      const lamports = opens.reduce((sum, o) => sum + o.lamports, txFee);
      balance = await policy.claimWorkingBalance(lamports, () => executor.getOperatorBalanceLamports("relay"), policy.workingBalanceLamports());
      hold = await policy.hold(bytesToHex(crypto.getRandomValues(new Uint8Array(8))), {
        part: "ledger", txFee, maxTxs: 1, rent: 0n, repaid: 0n, ledgerOpens: opens, ledgerCredit: 0n,
      });
    } catch (err) {
      await balance?.release();
      if (err instanceof GatewayHttpError && ["DAILY_BUDGET_REACHED", "OPERATOR_BALANCE_LOW", "SLOTS_BUSY"].includes(err.code)) return false;
      throw err;
    }
    let outcome: "confirmed" | "failed" | "not_broadcast" = "not_broadcast";
    let maySettleLater = false;
    try {
      const signature = await run();
      if (signature !== null) {
        outcome = "confirmed";
        done(signature);
      }
    } catch (err) {
      warn(`${what} failed: ${messageOf(err)}`);
      // A transaction that may still land counts in full, and one that failed on-chain cost its fee. A
      // page that did not get opened after all is still missing at the next run, which opens it.
      maySettleLater = err instanceof ConfirmationTimeoutError;
      if (maySettleLater) outcome = "confirmed";
      else if (broadcastCountOf(err) > 0) outcome = "failed";
    }
    // Until it is known to have left the wallet, what may still land stays claimed until the claim lapses.
    if (!maySettleLater) await balance.release();
    await policy.settleHold(hold, outcome);
    return true;
  };

  const snap = await deps.sync.sync();
  if (snap.paused === 0) {
    for (const page of snap.pagesToOpen) {
      if (await policy.isOpening(page.address)) continue;
      const [rent] = await policy.ledgerRents([ledgerPageAccount(page)]);
      if (!(await spend(`opening ${page.kind} page #${page.pageId}`, [rent], () => executor.openLedgerPage(page), (signature) => result.opened.push(signature)))) break;
    }
  }
  if (result.opened.length > 0) deps.sync.ledgerChanged();
  if (pinIsDue(snap, await executor.getSlot("relay"))) {
    await spend("pinning a checkpoint", [], () => executor.pinCheckpoint(), (signature) => {
      result.pinned = signature;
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
