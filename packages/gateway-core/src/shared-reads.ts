/**
 * One read of something outside the gateway, shared by every request that needs it.
 *
 * Requests that ask for a key while it is being read wait for that read instead of starting their own,
 * and its answer, or its failure, serves the requests that follow for a while.
 *
 * A read belongs to the request that started it. Cloudflare may drop that request some time after its
 * client disconnects, and then the read never ends. So nobody waits for a read that is older than
 * `patienceMs`: the next request starts a new one.
 */

import { LruMap } from "./bounds.js";
import { UpstreamError } from "./errors.js";

interface SharedRead<T> {
  startedAtMs: number;
  answer: Promise<T>;
  /** Set once the read has ended: how long its answer or its failure is given to others. */
  usableUntilMs?: number;
}

/** Longest a request waits for a read that another one started. */
const DEFAULT_PATIENCE_MS = 5_000;
const ABANDONED = Symbol("abandoned");

export class SharedReads<T> {
  private readonly reads: LruMap<string, SharedRead<T>>;
  private readonly freshMs: (value: T) => number;
  private readonly failureMs: number;
  private readonly patienceMs: number;

  constructor(opts: { capacity: number; freshMs: (value: T) => number; failureMs: number; patienceMs?: number }) {
    this.reads = new LruMap(opts.capacity);
    this.freshMs = opts.freshMs;
    this.failureMs = opts.failureMs;
    this.patienceMs = opts.patienceMs ?? DEFAULT_PATIENCE_MS;
  }

  private usable(key: string): SharedRead<T> | undefined {
    const read = this.reads.get(key);
    if (!read) return undefined;
    const now = Date.now();
    return now < (read.usableUntilMs ?? read.startedAtMs + this.patienceMs) ? read : undefined;
  }

  /** Whether `get(key)` would be answered without a new read. */
  has(key: string): boolean {
    return this.usable(key) !== undefined;
  }

  async get(key: string, start: () => Promise<T>): Promise<T> {
    // A read that was abandoned is replaced by whoever notices first; everyone else waits for that one.
    for (let wait = 0; wait < 2; wait++) {
      const running = this.usable(key);
      if (!running) return this.begin(key, start);
      if (running.usableUntilMs !== undefined) return running.answer;
      const answer = await this.waitFor(running);
      if (answer !== ABANDONED) return answer;
    }
    throw new UpstreamError({ upstream: "rpc", kind: "timeout" });
  }

  private begin(key: string, start: () => Promise<T>): Promise<T> {
    const read: SharedRead<T> = { startedAtMs: Date.now(), answer: Promise.resolve().then(start) };
    this.reads.set(key, read);
    read.answer.then(
      (value) => void (read.usableUntilMs = Date.now() + this.freshMs(value)),
      () => void (read.usableUntilMs = Date.now() + this.failureMs),
    );
    return read.answer;
  }

  private async waitFor(read: SharedRead<T>): Promise<T | typeof ABANDONED> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const patience = new Promise<typeof ABANDONED>((resolve) => {
      timer = setTimeout(() => resolve(ABANDONED), Math.max(0, read.startedAtMs + this.patienceMs - Date.now()));
    });
    try {
      return await Promise.race([read.answer, patience]);
    } finally {
      clearTimeout(timer);
    }
  }
}
