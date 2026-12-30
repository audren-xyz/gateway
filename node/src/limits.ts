/** What one client, and all of them together, can make the HTTP server hold in memory or keep open. */

/** Largest request body the gateway reads. */
export const MAX_BODY_BYTES = 512 * 1024;

/** Open connections in all, and from one address (an IPv6 `/64` counts as one). */
export const MAX_CONNECTIONS = 1_024;
export const MAX_CONNECTIONS_PER_CLIENT = 64;

/** Longest a client may take to send its request headers, and its whole request. */
export const HEADERS_TIMEOUT_MS = 10_000;
export const REQUEST_TIMEOUT_MS = 30_000;
/**
 * How long an idle connection stays open. A wallet asks for a quote, computes its proof, which takes a slow phone many seconds,
 * and relays on the same connection. Longer than the 60 s after which most load balancers close theirs, so that they close first.
 */
export const KEEP_ALIVE_TIMEOUT_MS = 65_000;
/** How often connections are checked against the headers and request timeouts. */
export const TIMEOUT_CHECK_INTERVAL_MS = 5_000;

/** Longest a client may take to read an answer: this, and what its size takes at a slow phone's speed. */
const ANSWER_GRACE_MS = 30_000;
const ANSWER_BYTES_PER_MS = 32;

export const answerDeadlineMs = (bytes: number): number => ANSWER_GRACE_MS + bytes / ANSWER_BYTES_PER_MS;

/** Bodies and answers up to this size are not counted: `MAX_CONNECTIONS` bounds what they add up to. */
const UNCOUNTED_BYTES = 64 * 1024;
const MAX_BYTES_IN_FLIGHT = 96 * 1024 * 1024;
const MAX_BYTES_IN_FLIGHT_PER_CLIENT = 24 * 1024 * 1024;

/** Memory held by large request bodies that are arriving and large answers that are being read. */
export class BytesInFlight {
  private total = 0;
  private readonly byClient = new Map<string, number>();

  /** One request's part of it. */
  open(client: string): { resize(bytes: number): boolean; release(): void } {
    let held = 0;
    const set = (bytes: number): void => {
      const forClient = (this.byClient.get(client) ?? 0) + bytes - held;
      if (forClient > 0) this.byClient.set(client, forClient);
      else this.byClient.delete(client);
      this.total += bytes - held;
      held = bytes;
    };
    return {
      /** Says how much this request holds now; `false`, and nothing changes, when that is more than there is room for. */
      resize: (bytes) => {
        const wanted = bytes > UNCOUNTED_BYTES ? bytes : 0;
        const more = wanted - held;
        const fits = this.total + more <= MAX_BYTES_IN_FLIGHT && (this.byClient.get(client) ?? 0) + more <= MAX_BYTES_IN_FLIGHT_PER_CLIENT;
        if (more > 0 && !fits) return false;
        set(wanted);
        return true;
      },
      release: () => set(0),
    };
  }
}

/** Counts things that anybody can cause at will, and reports them in at most one log line per interval. */
export class Tally {
  private count = 0;
  private timer: NodeJS.Timeout | undefined;
  private readonly intervalMs: number;
  private readonly report: (count: number) => void;

  constructor(intervalMs: number, report: (count: number) => void) {
    this.intervalMs = intervalMs;
    this.report = report;
  }

  add(): void {
    this.count += 1;
    this.timer ??= setTimeout(() => this.flush(), this.intervalMs).unref();
  }

  flush(): void {
    clearTimeout(this.timer);
    this.timer = undefined;
    if (this.count > 0) this.report(this.count);
    this.count = 0;
  }
}
