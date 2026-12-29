// The Durable Object that budgets, locks and operation records live in, driven in real `workerd`.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { InMemoryCounterStore } from "@audren-xyz/gateway-core";
import { sharedCounterStore, sharedOperationStore } from "../dist/shared-state.js";

const cfDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PORT = 18798;

async function startWorker(persistTo) {
  const child = spawn(
    path.join(cfDir, "node_modules/.bin/wrangler"),
    ["dev", "--config", "test/state-worker/wrangler.jsonc", "--ip", "127.0.0.1", "--port", String(PORT), "--inspector-port", "0", "--persist-to", persistTo],
    { cwd: cfDir, stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false" } },
  );
  let logs = "";
  child.stdout.on("data", (d) => (logs += d));
  child.stderr.on("data", (d) => (logs += d));
  const run = async (...steps) => {
    const res = await fetch(`http://127.0.0.1:${PORT}/`, { method: "POST", body: JSON.stringify(steps) });
    if (!res.ok) throw new Error(`state worker answered ${res.status}: ${await res.text()}\n${logs}`);
    return res.json();
  };
  const stop = async () => {
    const exited = new Promise((resolve) => child.once("exit", resolve));
    child.kill("SIGTERM");
    await exited;
  };
  for (let i = 0; ; i++) {
    try {
      await run();
      return { run, stop };
    } catch (err) {
      if (i >= 100) { await stop(); throw err; }
      await new Promise((r) => setTimeout(r, 250));
    }
  }
}

test("GatewayState counts exactly like the in-process store, admits no more than a limit under concurrency, and survives a restart", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "gateway-state-"));
  let worker = await startWorker(dir);
  try {
    // The same random operations give the same answers on both stores.
    const local = new InMemoryCounterStore();
    let seed = 7;
    const rand = (n) => (seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648) % n;
    const steps = [];
    const expected = [];
    for (let i = 0; i < 600; i++) {
      const key = `k${rand(5)}`;
      const step = [
        () => ["add", key, rand(8), 20, 600_000],
        () => ["subtract", key, rand(12)],
        () => (rand(2) ? ["get", key] : ["getAll", ["k0", key, "never-set", "k3"]]),
        () => ["set", key, rand(30) + 0.5, 600_000],
        () => ["apply", Array.from({ length: 1 + rand(4) }, () => {
          const k = `k${rand(5)}`;
          return [{ op: "add", key: k, amount: rand(8), limit: 20, ttlMs: 600_000 }, { op: "subtract", key: k, amount: rand(12) }, { op: "expect", key: k, value: local.get(k) }][rand(3)];
        })],
      ][rand(5)]();
      steps.push(step);
      expected.push(local[step[0]](...step.slice(1)) ?? null);
    }
    assert.deepEqual(await worker.run(...steps), expected);

    // Sixty requests at once for a budget with room for twenty-five.
    const admitted = (await Promise.all(Array.from({ length: 60 }, () => worker.run(["add", "budget", 2, 50, 600_000])))).flat();
    assert.equal(admitted.filter(Boolean).length, 25);
    const claims = (await Promise.all(Array.from({ length: 30 }, (_, i) => worker.run(["claim", "note", `relay-${i}`, 600_000])))).flat();
    assert.equal(claims.filter((c) => c === "claimed").length, 1);
    assert.equal(claims.filter((c) => c === "other").length, 29);

    // A counter that expired is gone, and its key can be claimed again.
    assert.deepEqual(await worker.run(["claim", "short", "a", 150], ["claim", "short", "b", 150]), ["claimed", "other"]);
    await new Promise((r) => setTimeout(r, 250));
    assert.deepEqual(await worker.run(["get", "short"], ["claim", "short", "b", 600_000]), [0, "claimed"]);

    // Restarting the Worker forgets nothing.
    const record = { operationId: "op_1", revision: 1, requestHash: "h", status: "submitted", signatures: ["s"], budget: { lamports: "123456789012345678901" } };
    assert.deepEqual(await worker.run(["setOperation", record], ["setOperation", record]), [true, true], "a write whose answer was lost may be repeated");
    // Of thirty requests that replace the same record at once, one does; a late one replaces nothing.
    const next = (i) => ({ ...record, revision: 2, signatures: [`s${i}`] });
    const wrote = (await Promise.all(Array.from({ length: 30 }, (_, i) => worker.run(["setOperation", next(i)])))).flat();
    assert.equal(wrote.filter(Boolean).length, 1);
    Object.assign(record, next(wrote.indexOf(true)));
    assert.deepEqual(await worker.run(["setOperation", { ...record, revision: 1 }], ["setOperation", { ...record, revision: 4 }]), [false, false]);
    await worker.stop();
    worker = await startWorker(dir);
    assert.deepEqual(await worker.run(["get", "budget"], ["add", "budget", 2, 50, 600_000], ["getOperation", "op_1"], ["getOperation", "op_2"]), [50, false, record, null]);
  } finally {
    await worker.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("A state object that cannot be reached is a 503; only calls that may run twice are retried", async () => {
  const quiet = console.error;
  console.error = () => {};
  try {
    const namespace = (failures, error) => {
      const calls = [];
      const answer = (method) => async (...args) => {
        calls.push(method);
        if (failures-- > 0) throw Object.assign(new Error("internal detail"), error);
        return method === "getOperation" ? null : 5;
      };
      return { calls, getByName: () => ({ apply: answer("apply"), add: answer("add"), subtract: answer("subtract"), get: answer("get"), getAll: answer("getAll"), set: answer("set"), getOperation: answer("getOperation"), setOperation: answer("setOperation") }) };
    };
    const is503 = (e) => e.status === 503 && e.code === "GATEWAY_BUSY" && !/internal detail/.test(e.message);

    const flaky = namespace(2, { retryable: true });
    assert.equal(await sharedCounterStore(flaky).get("k"), 5);
    assert.deepEqual(flaky.calls, ["get", "get", "get"]);
    const several = namespace(2, { retryable: true });
    assert.equal(await sharedCounterStore(several).getAll(["k", "l"]), 5);
    assert.deepEqual(several.calls, ["getAll", "getAll", "getAll"], "all of them in one call");
    const guarded = namespace(2, { retryable: true });
    await sharedCounterStore(guarded).apply([{ op: "expect", key: "k", value: 0 }, { op: "add", key: "k", amount: 1, limit: 1, ttlMs: 1 }]);
    assert.deepEqual(guarded.calls, ["apply", "apply", "apply"]);
    const down = namespace(9, { retryable: true });
    await assert.rejects(async () => sharedOperationStore(down).get("op"), is503);
    assert.equal(down.calls.length, 3);
    for (const [method, error] of [["add", { retryable: true }], ["subtract", { retryable: true }], ["get", { retryable: true, overloaded: true }], ["get", {}]]) {
      const once = namespace(9, error);
      await assert.rejects(async () => sharedCounterStore(once)[method]("k", 1, 1, 1), is503);
      assert.deepEqual(once.calls, [method]);
    }
  } finally {
    console.error = quiet;
  }
});
