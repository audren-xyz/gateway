/**
 * Counter store behind the gateway's per-client rate limiter, daily operator budget and per-upstream
 * call ceilings.
 *
 * The default `InMemoryCounterStore` lives in one Worker isolate or Node process. A deployment with
 * several replicas that needs deployment-wide limits injects a store backed by shared state (a
 * Durable Object, Redis, a SQL row) implementing the same three operations atomically.
 */

export interface GatewayCounterStore {
  /**
   * Adds `amount` to counter `key` iff the result stays `<= limit`, and reports whether it was added.
   * A counter expires `ttlMs` after its first increment. A store that cannot track another key
   * returns `false`: it never discards a live counter to make room.
   */
  add(key: string, amount: number, limit: number, ttlMs: number): boolean | Promise<boolean>;
  /** Subtracts `amount` from a live counter, never below zero. */
  subtract(key: string, amount: number): void | Promise<void>;
  /** Current value of a live counter, `0` when absent or expired. */
  get(key: string): number | Promise<number>;
}

interface CounterEntry {
  value: number;
  expiresAtMs: number;
}

export class InMemoryCounterStore implements GatewayCounterStore {
  private readonly entries = new Map<string, CounterEntry>();
  private readonly maxKeys: number;
  private readonly now: () => number;
  private lastSweepMs = 0;

  constructor(opts?: { maxKeys?: number; now?: () => number }) {
    this.maxKeys = Math.max(1, Math.floor(opts?.maxKeys ?? 50_000));
    this.now = opts?.now ?? Date.now;
  }

  get size(): number {
    return this.entries.size;
  }

  private sweep(nowMs: number): void {
    this.lastSweepMs = nowMs;
    for (const [k, e] of this.entries) {
      if (e.expiresAtMs <= nowMs) this.entries.delete(k);
    }
  }

  add(key: string, amount: number, limit: number, ttlMs: number): boolean {
    if (!Number.isFinite(amount) || amount < 0) return false;
    const nowMs = this.now();
    const cur = this.entries.get(key);
    if (cur && cur.expiresAtMs > nowMs) {
      if (cur.value + amount > limit) return false;
      cur.value += amount;
      return true;
    }
    if (amount > limit) return false;
    if (cur) this.entries.delete(key);
    if (this.entries.size >= this.maxKeys) {
      // A full table is swept at most once per second so a flood of fresh keys cannot turn every
      // request into a full scan; while it stays full of live counters, new keys are refused.
      if (nowMs - this.lastSweepMs >= 1_000) this.sweep(nowMs);
      if (this.entries.size >= this.maxKeys) return false;
    }
    this.entries.set(key, { value: amount, expiresAtMs: nowMs + ttlMs });
    return true;
  }

  subtract(key: string, amount: number): void {
    const cur = this.entries.get(key);
    if (!cur || cur.expiresAtMs <= this.now()) return;
    cur.value = Math.max(0, cur.value - Math.max(0, amount));
  }

  get(key: string): number {
    const cur = this.entries.get(key);
    if (!cur || cur.expiresAtMs <= this.now()) return 0;
    return cur.value;
  }
}

/** Per-minute call ceiling for one upstream, shared by every component that talks to it. */
export class UpstreamBudget {
  private readonly store: GatewayCounterStore;
  private readonly name: string;
  readonly callsPerMinute: number;

  constructor(opts: { store?: GatewayCounterStore; name: string; callsPerMinute: number }) {
    this.store = opts.store ?? new InMemoryCounterStore({ maxKeys: 8 });
    this.name = opts.name;
    this.callsPerMinute = Math.max(1, Math.floor(opts.callsPerMinute));
  }

  private key(nowMs: number): string {
    return `upstream|${this.name}|${Math.floor(nowMs / 60_000)}`;
  }

  /** Takes one call from this minute's budget; `false` once the ceiling is reached. */
  async tryConsume(nowMs = Date.now()): Promise<boolean> {
    return this.store.add(this.key(nowMs), 1, this.callsPerMinute, 120_000);
  }

  /**
   * Counts a call that must not be refused (a relay already in flight, or its cleanup) so that it
   * still shrinks the budget left for calls that can be refused.
   */
  async record(nowMs = Date.now()): Promise<void> {
    await this.store.add(this.key(nowMs), 1, Number.MAX_SAFE_INTEGER, 120_000);
  }
}
