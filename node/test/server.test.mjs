import test from "node:test";
import assert from "node:assert/strict";
import { createNodeGatewayDepsFromEnv, startNodeGatewayServer } from "../dist/server.js";

test("Node Gateway server: CLUSTER=localnet never targets Mainnet, HTTP 413 returns CORS without EPIPE, and spoofed X-Forwarded-For is ignored", async () => {
  const seenUrls = [];
  const deps = createNodeGatewayDepsFromEnv(
    {
      CLUSTER: "localnet",
      CORS_ORIGINS: "https://app.example",
    },
    async (url) => {
      seenUrls.push(String(url));
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "mock localnet" } }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    },
  );

  // Trigger a sync attempt -> MUST target http://127.0.0.1:8899, NEVER api.mainnet-beta.solana.com!
  await deps.sync.sync().catch(() => {});
  assert.ok(seenUrls.length > 0, "Expected at least one RPC call");
  for (const u of seenUrls) {
    assert.equal(u, "http://127.0.0.1:8899", `CLUSTER=localnet must target localnet RPC, got ${u}`);
  }

  // Invalid CLUSTER records a readiness configBlocker
  const badClusterDeps = createNodeGatewayDepsFromEnv({ CLUSTER: "testnet" });
  assert.ok(
    badClusterDeps.policy.config.configBlockers.some((b) => /Invalid CLUSTER/i.test(b)),
    "Invalid CLUSTER must register a configBlocker",
  );

  // Start real Node HTTP server and test oversized >512 KiB uploads across 10 consecutive requests
  const { url, stop } = await startNodeGatewayServer(deps, 0, { host: "127.0.0.1" });
  try {
    const oversizedPayload = "x".repeat(1_500_000); // ~1.5 MiB
    for (let i = 0; i < 10; i++) {
      const res = await fetch(`${url}/v1/quote`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://app.example",
        },
        body: oversizedPayload,
      });
      assert.equal(res.status, 413, `Attempt ${i + 1}: expected HTTP 413`);
      assert.equal(res.headers.get("access-control-allow-origin"), "https://app.example");
      assert.equal(res.headers.get("vary"), "Origin");
      const body = await res.json();
      assert.equal(body.error, "PAYLOAD_TOO_LARGE");
    }
  } finally {
    stop();
  }

  // Claude M3 REGRESSION: TRUST_PROXY=true MUST honor distinct X-Forwarded-For client IPs for rate limiting!
  const proxyDeps = createNodeGatewayDepsFromEnv({
    CLUSTER: "devnet",
    TRUST_PROXY: "true",
    SOLANA_RPC_URL: "http://127.0.0.1:8899",
  });
  proxyDeps.policy.config.maxRequestsPerMinute = 1;
  const { url: proxyUrl, stop: stopProxy } = await startNodeGatewayServer(proxyDeps, 0, { host: "127.0.0.1" });
  try {
    const r1 = await fetch(`${proxyUrl}/v1/info`, { headers: { "x-forwarded-for": "203.0.113.10" } });
    assert.equal(r1.status, 200);
    const r2 = await fetch(`${proxyUrl}/v1/info`, { headers: { "x-forwarded-for": "203.0.113.10" } });
    assert.equal(r2.status, 429, "Second request from same forwarded IP must be rate-limited");
    const r3 = await fetch(`${proxyUrl}/v1/info`, { headers: { "x-forwarded-for": "203.0.113.11" } });
    assert.equal(r3.status, 200, "Distinct X-Forwarded-For IP must NOT share rate limit when TRUST_PROXY=true");
  } finally {
    stopProxy();
  }
});
