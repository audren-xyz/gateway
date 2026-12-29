/**
 * `GatewayState`: the one Durable Object behind a Cloudflare gateway.
 *
 * Workers answers requests from many isolates at once, so whatever has to hold for the whole gateway
 * (daily budgets, the lock on a note being relayed, quote use, waits after a failure, operation
 * records) is kept here. All of it guards one operator wallet, which is why there is one object.
 *
 * Every method is a single synchronous SQLite step, so concurrent calls cannot interleave inside one.
 */

import { DurableObject } from "cloudflare:workers";
import { followsStoredOperation, resolveCounterSteps, type CounterStep, type GatewayOperationRecord } from "@audren-xyz/gateway-core";

/** How often expired rows are deleted while there are rows. Reads ignore them from the moment they expire. */
const SWEEP_INTERVAL_MS = 3_600_000;

export class GatewayState extends DurableObject {
  constructor(ctx: DurableObjectState, env: Cloudflare.Env) {
    super(ctx, env);
    ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS counters (key TEXT PRIMARY KEY, value REAL NOT NULL, expires_at INTEGER NOT NULL) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS operations (id TEXT PRIMARY KEY, record TEXT NOT NULL, expires_at INTEGER NOT NULL) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS counters_expiry ON counters (expires_at);
      CREATE INDEX IF NOT EXISTS operations_expiry ON operations (expires_at);
    `);
  }

  private counter(key: string, now: number): number | null {
    const row = this.ctx.storage.sql
      .exec<{ value: number }>("SELECT value FROM counters WHERE key = ? AND expires_at > ?", key, now)
      .toArray()[0];
    return row ? row.value : null;
  }

  private async scheduleSweep(): Promise<void> {
    if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(Date.now() + SWEEP_INTERVAL_MS);
  }

  async apply(steps: readonly CounterStep[]): Promise<boolean> {
    const now = Date.now();
    const changed = resolveCounterSteps(steps, (key) => this.counter(key, now) ?? 0);
    if (!changed) return false;
    let started = false;
    this.ctx.storage.transactionSync(() => {
      for (const [key, { value, ttlMs }] of changed) {
        if (value === 0) {
          this.ctx.storage.sql.exec("DELETE FROM counters WHERE key = ?", key);
        } else if (ttlMs === undefined) {
          this.ctx.storage.sql.exec("UPDATE counters SET value = ? WHERE key = ?", value, key);
        } else {
          this.ctx.storage.sql.exec("INSERT OR REPLACE INTO counters (key, value, expires_at) VALUES (?, ?, ?)", key, value, now + ttlMs);
          started = true;
        }
      }
    });
    if (started) await this.scheduleSweep();
    return true;
  }

  async add(key: string, amount: number, limit: number, ttlMs: number): Promise<boolean> {
    return this.apply([{ op: "add", key, amount, limit, ttlMs }]);
  }

  async subtract(key: string, amount: number): Promise<void> {
    await this.apply([{ op: "subtract", key, amount }]);
  }

  get(key: string): number {
    return this.counter(key, Date.now()) ?? 0;
  }

  getAll(keys: readonly string[]): number[] {
    const now = Date.now();
    return keys.map((key) => this.counter(key, now) ?? 0);
  }

  async set(key: string, value: number, ttlMs: number): Promise<void> {
    this.ctx.storage.sql.exec("INSERT OR REPLACE INTO counters (key, value, expires_at) VALUES (?, ?, ?)", key, value, Date.now() + ttlMs);
    await this.scheduleSweep();
  }

  getOperation(id: string): string | null {
    const row = this.ctx.storage.sql
      .exec<{ record: string }>("SELECT record FROM operations WHERE id = ? AND expires_at > ?", id, Date.now())
      .toArray()[0];
    return row ? row.record : null;
  }

  async setOperation(id: string, record: string, ttlMs: number): Promise<boolean> {
    const stored = this.getOperation(id);
    if (!followsStoredOperation(stored === null ? null : (JSON.parse(stored) as GatewayOperationRecord), JSON.parse(record) as GatewayOperationRecord)) return false;
    this.ctx.storage.sql.exec("INSERT OR REPLACE INTO operations (id, record, expires_at) VALUES (?, ?, ?)", id, record, Date.now() + ttlMs);
    await this.scheduleSweep();
    return true;
  }

  override async alarm(): Promise<void> {
    const now = Date.now();
    this.ctx.storage.sql.exec("DELETE FROM counters WHERE expires_at <= ?", now);
    this.ctx.storage.sql.exec("DELETE FROM operations WHERE expires_at <= ?", now);
    const rows = this.ctx.storage.sql
      .exec<{ n: number }>("SELECT EXISTS (SELECT 1 FROM counters) OR EXISTS (SELECT 1 FROM operations) AS n")
      .one().n;
    if (rows) await this.ctx.storage.setAlarm(now + SWEEP_INTERVAL_MS);
  }
}
