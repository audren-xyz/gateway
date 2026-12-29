/**
 * The gateway's view of `GatewayState`: the stores `gateway-core` counts, locks and records in,
 * backed by the Durable Object that every isolate of the Worker shares.
 */

import {
  stateUnavailable,
  type GatewayCounterStore,
  type GatewayOperationRecord,
  type GatewayOperationStore,
} from "@audren-xyz/gateway-core";
import type { GatewayState } from "./gateway-state.js";

type StateMethods = Pick<GatewayState, "apply" | "add" | "subtract" | "get" | "getAll" | "set" | "getOperation" | "setOperation">;
/** What the Worker calls on the object: every method answers with a promise. */
export type GatewayStateStub = {
  [K in keyof StateMethods]: (...args: Parameters<StateMethods[K]>) => Promise<Awaited<ReturnType<StateMethods[K]>>>;
};
export interface GatewayStateNamespace {
  getByName(name: string): GatewayStateStub;
}

/** How long an operation can be looked up, and replayed, by its id. */
const OPERATION_TTL_MS = 24 * 3_600_000;
const RETRY_DELAYS_MS = [50, 200];

/**
 * Calls the object. A stub belongs to the request that made it and is unusable once it has thrown,
 * so each attempt gets its own. Only calls that may safely run twice are retried, and only for
 * failures Cloudflare marks as transient.
 */
async function call<T>(ns: GatewayStateNamespace, repeatable: boolean, fn: (stub: GatewayStateStub) => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await fn(ns.getByName("gateway"));
    } catch (err) {
      const e = err as { retryable?: boolean; overloaded?: boolean; message?: string } | null;
      if (repeatable && e?.retryable && !e.overloaded && attempt < RETRY_DELAYS_MS.length) {
        await new Promise((resolve) => setTimeout(resolve, RETRY_DELAYS_MS[attempt]));
        continue;
      }
      console.error(JSON.stringify({ level: "error", name: "GATEWAY_STATE_UNAVAILABLE", message: e?.message ?? String(err) }));
      throw stateUnavailable();
    }
  }
}

export function sharedCounterStore(ns: GatewayStateNamespace): GatewayCounterStore {
  return {
    // Callers of `apply` guard it so that a second run is refused, which is what makes a retry safe.
    apply: (steps) => call(ns, true, (s) => s.apply(steps)),
    add: (key, amount, limit, ttlMs) => call(ns, false, (s) => s.add(key, amount, limit, ttlMs)),
    subtract: (key, amount) => call(ns, false, (s) => s.subtract(key, amount)),
    get: (key) => call(ns, true, (s) => s.get(key)),
    getAll: (keys) => call(ns, true, (s) => s.getAll(keys)),
    set: (key, value, ttlMs) => call(ns, true, (s) => s.set(key, value, ttlMs)),
  };
}

export function sharedOperationStore(ns: GatewayStateNamespace): GatewayOperationStore {
  return {
    async get(operationId) {
      const record = await call(ns, true, (s) => s.getOperation(operationId));
      return record === null ? null : (JSON.parse(record) as GatewayOperationRecord);
    },
    set: (record) => call(ns, true, (s) => s.setOperation(record.operationId, JSON.stringify(record), OPERATION_TTL_MS)),
  };
}
