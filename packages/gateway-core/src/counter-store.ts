/**
 * Counter store behind everything the gateway counts or locks: the operator's daily budgets, the
 * relay lock of each note, quote use, per-client rate limits and per-upstream call ceilings.
 *
 * `InMemoryCounterStore` lives in one process. A deployment that runs in several instances at once
 * (every Cloudflare Worker does) gives `GatewayPolicyEngine` a `stateStore` backed by shared state,
 * so a budget or a lock holds for the whole deployment: the Cloudflare gateway uses a Durable Object.
 */

import { sha256 } from "@noble/hashes/sha2.js";

/** One part of an `apply`. */
export type CounterStep =
  /** Adds `amount`, if the counter then stays `<= limit`. It expires `ttlMs` after it leaves zero. */
  | { op: "add"; key: string; amount: number; limit: number; ttlMs: number }
  /** Subtracts `amount`, never below zero. */
  | { op: "subtract"; key: string; amount: number }
  /** Holds only while the counter reads exactly `value` (`0` when it does not exist). */
  | { op: "expect"; key: string; value: number }
  /** Holds only while the counter reads `value` or more. */
  | { op: "atLeast"; key: string; value: number };

export interface GatewayCounterStore {
  /**
   * Carries out every step in order as one indivisible change, or none of them when one does not hold,
   * and reports which. A store may send the same change again after a lost answer, so callers include
   * a condition that the change itself makes untrue.
   */
  apply(steps: readonly CounterStep[]): boolean | Promise<boolean>;
  /**
   * Adds `amount` to counter `key` iff the result stays `<= limit`, and reports whether it was added.
   * A counter expires `ttlMs` after it leaves zero. A store that cannot track another key returns
   * `false`: it never discards a live counter to make room.
   */
  add(key: string, amount: number, limit: number, ttlMs: number): boolean | Promise<boolean>;
  /** Subtracts `amount` from a live counter, never below zero. A counter at zero no longer exists. */
  subtract(key: string, amount: number): void | Promise<void>;
  /** Current value of a live counter, `0` when absent or expired. */
  get(key: string): number | Promise<number>;
  /**
   * What `get` answers for each of `keys`, all as of one moment. A store whose calls can interleave with
   * those of other instances should have it: without it several counters are read one by one, and what
   * moves from one to another in between is seen twice or not at all.
   */
  getAll?(keys: readonly string[]): number[] | Promise<number[]>;
  /** Stores `value` under `key` for `ttlMs`, replacing whatever is there. A store with no room for another key ignores it. */
  set(key: string, value: number, ttlMs: number): void | Promise<void>;
}

interface CounterEntry {
  value: number;
  expiresAtMs: number;
}

/**
 * Works out what `steps` leave in each counter they change, given what the counters read now, or
 * `null` when a step does not hold. `ttlMs` is set for a counter that leaves zero, whose lifetime
 * starts with this change.
 */
export function resolveCounterSteps(
  steps: readonly CounterStep[],
  read: (key: string) => number,
): Map<string, { value: number; ttlMs?: number }> | null {
  const changed = new Map<string, { value: number; ttlMs?: number }>();
  for (const step of steps) {
    const value = changed.get(step.key)?.value ?? read(step.key);
    if (step.op === "expect") {
      if (value !== step.value) return null;
      continue;
    }
    if (step.op === "atLeast") {
      if (value < step.value) return null;
      continue;
    }
    if (!Number.isFinite(step.amount) || step.amount < 0) return null;
    if (step.op === "subtract") {
      if (value > 0) changed.set(step.key, { ...changed.get(step.key), value: Math.max(0, value - step.amount) });
      continue;
    }
    if (value + step.amount > step.limit) return null;
    if (step.amount > 0) {
      changed.set(step.key, { ...(value > 0 ? changed.get(step.key) : { ttlMs: step.ttlMs }), value: value + step.amount });
    }
  }
  return changed;
}

export class InMemoryCounterStore implements GatewayCounterStore {
  private readonly entries = new Map<string, CounterEntry>();
  private readonly maxKeys: number;
  private readonly now: () => number;
  private lastSweepMs = 0;

  constructor(opts?: { maxKeys?: number; now?: () => number }) {
    this.maxKeys = Math.max(1, Math.floor(opts?.maxKeys ?? 50_000));
    this.now = opts?.now ?? (() => Date.now());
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

  /** Whether `keys` new keys fit, after dropping expired ones when the table is full. */
  private hasRoom(nowMs: number, keys: number): boolean {
    if (this.entries.size + keys <= this.maxKeys) return true;
    // A full table is swept at most once per second so a flood of fresh keys cannot turn every
    // request into a full scan; while it stays full of live counters, new keys are refused.
    if (nowMs - this.lastSweepMs >= 1_000) this.sweep(nowMs);
    return this.entries.size + keys <= this.maxKeys;
  }

  apply(steps: readonly CounterStep[]): boolean {
    const nowMs = this.now();
    const changed = resolveCounterSteps(steps, (key) => this.valueAt(key, nowMs));
    if (!changed) return false;
    const live = (key: string) => (this.entries.get(key)?.expiresAtMs ?? 0) > nowMs;
    let keys = 0;
    for (const [key, { value }] of changed) keys += Number(value > 0) - Number(live(key));
    if (keys > 0 && !this.hasRoom(nowMs, keys)) return false;
    for (const [key, { value, ttlMs }] of changed) {
      if (value === 0) this.entries.delete(key);
      else this.entries.set(key, { value, expiresAtMs: ttlMs === undefined ? this.entries.get(key)!.expiresAtMs : nowMs + ttlMs });
    }
    return true;
  }

  add(key: string, amount: number, limit: number, ttlMs: number): boolean {
    return this.apply([{ op: "add", key, amount, limit, ttlMs }]);
  }

  subtract(key: string, amount: number): void {
    this.apply([{ op: "subtract", key, amount }]);
  }

  set(key: string, value: number, ttlMs: number): void {
    const nowMs = this.now();
    if (this.entries.has(key) || this.hasRoom(nowMs, 1)) this.entries.set(key, { value, expiresAtMs: nowMs + ttlMs });
  }

  private valueAt(key: string, nowMs: number): number {
    const cur = this.entries.get(key);
    return cur && cur.expiresAtMs > nowMs ? cur.value : 0;
  }

  get(key: string): number {
    return this.valueAt(key, this.now());
  }

  getAll(keys: readonly string[]): number[] {
    const nowMs = this.now();
    return keys.map((key) => this.valueAt(key, nowMs));
  }
}

/** Reads several counters, as of one moment where the store can. */
export async function readCounters(store: GatewayCounterStore, keys: readonly string[]): Promise<number[]> {
  if (keys.length === 0) return [];
  if (keys.length === 1 || !store.getAll) return Promise.all(keys.map((key) => store.get(key)));
  return store.getAll(keys);
}

const UTF8 = new TextEncoder();

/** A claim's owner as a positive integer below 2^48, so that it fits a counter exactly. */
export function ownerTag(owner: string): number {
  const h = sha256(UTF8.encode(owner));
  let tag = 0;
  for (let i = 0; i < 6; i++) tag = tag * 256 + h[i];
  return tag + 1;
}

/**
 * Claims `key` for `owner` until it is released or `ttlMs` passes, in one atomic change that includes
 * the steps in `along`: of several instances that claim the same key at once, one gets `"claimed"`;
 * the others learn whether it is held for the `"same"` owner or for an `"other"` one. For an owner
 * that claims a key once, `"same"` is its own claim, whose first answer was lost. `"unavailable"`
 * means the store could not take the key.
 */
export async function claimKey(
  store: GatewayCounterStore,
  key: string,
  owner: string,
  ttlMs: number,
  along: readonly CounterStep[] = [],
): Promise<"claimed" | "same" | "other" | "unavailable"> {
  const tag = ownerTag(owner);
  for (let attempt = 0; attempt < 2; attempt++) {
    if (await store.apply([{ op: "expect", key, value: 0 }, { op: "add", key, amount: tag, limit: tag, ttlMs }, ...along])) return "claimed";
    const holder = await store.get(key);
    if (holder !== 0) return holder === tag ? "same" : "other";
    // Released between the two reads: try once more.
  }
  return "unavailable";
}

/** Releases a claim, and carries out the steps in `along` with it, if `owner` still holds it. */
export async function releaseKey(store: GatewayCounterStore, key: string, owner: string, along: readonly CounterStep[] = []): Promise<void> {
  const tag = ownerTag(owner);
  await store.apply([
    { op: "expect", key, value: tag },
    { op: "subtract", key, amount: tag },
    ...along,
  ]);
}

/** Per-minute call ceiling for one upstream, shared by every component that talks to it. */
export class UpstreamBudget {
  private readonly store: GatewayCounterStore;
  private readonly name: string;
  readonly callsPerMinute: number;

  constructor(opts: { store?: GatewayCounterStore; name: string; callsPerMinute: number }) {
    this.store = opts.store ?? new InMemoryCounterStore({ maxKeys: 16 });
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
   * Takes one call for something the caller picked. Those calls can use half of the ceiling, however
   * many callers make them; the other half is only for calls that every user's request needs.
   */
  async tryConsumeLookup(nowMs = Date.now()): Promise<boolean> {
    const key = this.key(nowMs);
    const lookups = Math.max(1, Math.floor(this.callsPerMinute / 2));
    return this.store.apply([
      { op: "add", key, amount: 1, limit: this.callsPerMinute, ttlMs: 120_000 },
      { op: "add", key: `${key}|lookup`, amount: 1, limit: lookups, ttlMs: 120_000 },
    ]);
  }

  /**
   * Counts a call that is made whatever the ceiling: for a relay, its checks included, or its cleanup. It shrinks
   * the budget left for calls that can be refused, but all of them together by a quarter at most: anybody can ask
   * for relays that are then refused, and that must not keep the others from being answered.
   */
  async record(nowMs = Date.now()): Promise<void> {
    const key = this.key(nowMs);
    await this.store.apply([
      { op: "add", key: `${key}|relay`, amount: 1, limit: Math.floor(this.callsPerMinute / 4), ttlMs: 120_000 },
      { op: "add", key, amount: 1, limit: Number.MAX_SAFE_INTEGER, ttlMs: 120_000 },
    ]);
  }
}
