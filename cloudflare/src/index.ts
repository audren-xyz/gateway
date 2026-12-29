/**
 * Cloudflare Worker Entrypoint for Audren Gateway (`audren-gateway/v1`).
 *
 * Statically bundles `@audren-xyz/sdk/wasm/audren_prover.wasm` as a `WebAssembly.Module`
 * so every incoming SmallWood+GKR spend proof is verified locally BEFORE chunk 0 (preventing
 * junk-proof operator SOL drain with zero dynamic WebAssembly compilation).
 */

import audrenProverWasm from "@audren-xyz/sdk/wasm/audren_prover.wasm";
import { maintainLedger, refundExpiredSwaps, sweepProofAccounts } from "@audren-xyz/gateway-core";
import { createCloudflareGatewayHandler, createCloudflareGatewayRuntime, serveAndKeepAlive, type Env } from "./runtime.js";

export { createCloudflareGatewayHandler, type Env };
export { GatewayState } from "./gateway-state.js";

/** Stale-proof-account sweep cadence: every 10 minutes, and at the next cron tick when a relay was refused because the operator's wallet was short. */
const SWEEP_PERIOD_MINUTES = 10;

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return serveAndKeepAlive(createCloudflareGatewayRuntime(env, undefined, audrenProverWasm).handler, request, ctx);
  },
  async scheduled(controller: ScheduledController, env: Env): Promise<void> {
    const rt = createCloudflareGatewayRuntime(env, undefined, audrenProverWasm);
    const due = Math.floor(controller.scheduledTime / 60_000) % SWEEP_PERIOD_MINUTES < 2;
    if (due || (await rt.policy.takeSweepRequest().catch(() => false))) await sweepProofAccounts(rt);
    try {
      await maintainLedger(rt);
    } finally {
      await refundExpiredSwaps(rt);
    }
  },
};
