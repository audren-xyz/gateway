import { claimKey, releaseKey, type GatewayOperationRecord } from "@audren-xyz/gateway-core";
import { sharedCounterStore, sharedOperationStore, type GatewayStateNamespace } from "../../src/shared-state.js";

export { GatewayState } from "../../src/gateway-state.js";

type Step = [method: string, ...args: unknown[]];

export default {
  /** Runs `steps` in order through the gateway's own store clients and answers with their results. */
  async fetch(request: Request, env: { GATEWAY_STATE: GatewayStateNamespace }): Promise<Response> {
    const counters = sharedCounterStore(env.GATEWAY_STATE);
    const operations = sharedOperationStore(env.GATEWAY_STATE);
    const methods: Record<string, (...args: never[]) => unknown> = {
      apply: counters.apply,
      add: counters.add,
      subtract: counters.subtract,
      get: counters.get,
      getAll: counters.getAll!,
      set: counters.set,
      claim: (key: string, owner: string, ttlMs: number) => claimKey(counters, key, owner, ttlMs),
      release: (key: string, owner: string) => releaseKey(counters, key, owner),
      setOperation: (record: GatewayOperationRecord) => operations.set(record),
      getOperation: (id: string) => operations.get(id),
    };
    const results: unknown[] = [];
    for (const [method, ...args] of (await request.json()) as Step[]) results.push((await methods[method](...(args as never[]))) ?? null);
    return Response.json(results);
  },
};
