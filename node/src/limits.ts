/** What one client, and all of them together, can make the HTTP server hold in memory or keep open. */
import { clientNetworks } from "@audren-xyz/gateway-core";

/** Largest request body the gateway reads. */
export const MAX_BODY_BYTES = 512 * 1024;

/** Open connections in all, and from one network, narrowest first: an address (an IPv6 `/64` counts as one), its `/56`, its `/48`. */
export const MAX_CONNECTIONS = 1_024;
export const MAX_CONNECTIONS_PER_NETWORK = [64, 128, 256] as const;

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
const MAX_BYTES_IN_FLIGHT_PER_NETWORK = [24 * 1024 * 1024, 32 * 1024 * 1024, 48 * 1024 * 1024] as const;

/** Counts what clients hold for every network they are in, since a provider hands one customer anything from a `/64` to a `/48`. */
export class HeldByNetwork {
  private readonly held = new Map<string, number>();
  private readonly limits: readonly number[];

  /** `limits` are what one network may hold, narrowest first. */
  constructor(limits: readonly number[]) {
    this.limits = limits;
  }

  /** Counts `amount` more, or less, for `client`; `false`, and nothing changes, when that is more than one of its networks may hold. */
  add(client: string, amount: number): boolean {
    const next = clientNetworks(client).map((network) => [network, (this.held.get(network) ?? 0) + amount] as const);
    if (amount > 0 && next.some(([, held], width) => held > this.limits[width])) return false;
    for (const [network, held] of next) {
      if (held > 0) this.held.set(network, held);
      else this.held.delete(network);
    }
    return true;
  }
}

/** Memory held by large request bodies that are arriving and large answers that are being read. */
export class BytesInFlight {
  private total = 0;
  private readonly byNetwork = new HeldByNetwork(MAX_BYTES_IN_FLIGHT_PER_NETWORK);

  /** One request's part of it. */
  open(client: string): { resize(bytes: number): boolean; release(): void } {
    let held = 0;
    const set = (bytes: number): boolean => {
      const more = bytes - held;
      if (more > 0 && this.total + more > MAX_BYTES_IN_FLIGHT) return false;
      if (!this.byNetwork.add(client, more)) return false;
      this.total += more;
      held = bytes;
      return true;
    };
    return {
      /** Says how much this request holds now; `false`, and nothing changes, when that is more than there is room for. */
      resize: (bytes) => set(bytes > UNCOUNTED_BYTES ? bytes : 0),
      release: () => void set(0),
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
