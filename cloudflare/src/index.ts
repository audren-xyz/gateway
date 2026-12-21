/**
 * Cloudflare Worker Entrypoint for Audren Gateway (`audren-gateway/v1`).
 *
 * Statically bundles `@audren-xyz/sdk/wasm/audren_prover.wasm` as a `WebAssembly.Module`
 * so every incoming SmallWood+GKR spend proof is verified locally BEFORE chunk 0 (preventing
 * junk-proof operator SOL drain with zero dynamic WebAssembly compilation).
 */

import audrenProverWasm from "@audren-xyz/sdk/wasm/audren_prover.wasm";
import { createCloudflareGatewayHandler, createCloudflareGatewayRuntime, serveAndKeepAlive, type Env } from "./runtime.js";

export { createCloudflareGatewayHandler, type Env };

/** Stale-proof-account sweep cadence: one cron tick in every 10 minutes. */
const SWEEP_PERIOD_MINUTES = 10;

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return serveAndKeepAlive(createCloudflareGatewayRuntime(env, undefined, audrenProverWasm).handler, request, ctx);
  },
  async scheduled(controller: ScheduledController, env: Env): Promise<void> {
    const rt = createCloudflareGatewayRuntime(env, undefined, audrenProverWasm);
    if (Math.floor(controller.scheduledTime / 60_000) % SWEEP_PERIOD_MINUTES < 2) {
      await rt.executor.sweepStaleProofAccounts().catch((err) => {
        console.warn("[audren-gateway] stale proof account sweep failed:", err instanceof Error ? err.message : String(err));
      });
    }
    const snap = await rt.sync.sync();
    const submitter = rt.executor.createPreopenSubmitter(rt.poolConfigPda);
    if (submitter) {
      await rt.sync.executePreopenActions(submitter);
    }
    const pinCkpt = rt.executor.createPinCheckpointSubmitter();
    if (pinCkpt && snap.nextSeq > 0) {
      const latestPinned = snap.checkpointSeqs.length > 0 ? snap.checkpointSeqs[snap.checkpointSeqs.length - 1] : -1;
      if (snap.nextSeq > latestPinned) {
        const minInterval = BigInt(snap.minCkptIntervalSlots || "0");
        const lastSlot = BigInt(snap.lastCheckpointSlot || "0");
        const curSlot = await rt.executor.getSlot("relay").catch(() => null);
        if (curSlot === null || curSlot >= lastSlot + minInterval) {
          await pinCkpt().catch((err) => {
            console.warn("[audren-gateway] 0x16 PinCheckpoint failed:", err instanceof Error ? err.message : String(err));
          });
        }
      }
    }
  },
};
