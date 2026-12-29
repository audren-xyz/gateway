/**
 * What a relay takes for as long as it runs: a slot, a share of the operator's balance, the lock on its
 * note, the id of its operation. Each is a lease that lapses soon unless the relay renews it. A relay that
 * was cut off (Cloudflare drops a request some time after its client is gone, and with it every timer and
 * `finally`) renews nothing, so what it held is free again without anyone cleaning up; one that is slow but
 * alive keeps it.
 */

import { ownerTag, type GatewayCounterStore } from "./counter-store.js";

/** How often a running relay renews what it holds. */
export const LEASE_RENEWAL_MS = 10_000;
/** How long a slot stays taken after the last renewal. */
export const SLOT_LEASE_MS = 60_000;
/** No relay runs this long, so nothing is renewed any longer. */
const LONGEST_RELAY_MS = 900_000;

/** Calls `renew` every `LEASE_RENEWAL_MS` until the returned function is called. One that fails is made up for by the next. */
export function renewWhileRunning(renew: () => Promise<unknown>): () => void {
  let left = Math.floor(LONGEST_RELAY_MS / LEASE_RENEWAL_MS);
  const timer = setInterval(() => {
    if (left-- <= 0) clearInterval(timer);
    else renew().catch(() => {});
  }, LEASE_RENEWAL_MS);
  // Under Node a relay's own work keeps the process alive, not this.
  (timer as { unref?: () => void }).unref?.();
  return () => clearInterval(timer);
}

/** Starts the lifetime of a claim again, if `owner` still holds it. */
export async function renewKey(store: GatewayCounterStore, key: string, owner: string, ttlMs: number): Promise<boolean> {
  const tag = ownerTag(owner);
  return store.apply([
    { op: "expect", key, value: tag },
    { op: "subtract", key, amount: tag },
    { op: "add", key, amount: tag, limit: tag, ttlMs },
  ]);
}
