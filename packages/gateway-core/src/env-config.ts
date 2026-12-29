/**
 * Parsing of operator configuration shared by every runtime. A value that cannot be understood is
 * reported as a readiness blocker that names the variable and what it accepts, never what was typed
 * (a secret pasted into the wrong variable must not be published by `/v1/health`), and the setting
 * falls back to its most restrictive meaning, not its most permissive one.
 */
import type { GatewayMintPolicy } from "./pool-and-policy.js";

/** A yes/no setting. Unset means `fallback`; an unrecognised value is a blocker and means `whenInvalid`. */
export function envFlag(
  raw: string | undefined,
  name: string,
  opts: { fallback: boolean; whenInvalid: boolean },
  blockers: string[],
): boolean {
  if (raw === undefined || raw.trim() === "") return opts.fallback;
  const v = raw.trim().toLowerCase();
  if (v === "false" || v === "0" || v === "no") return false;
  if (v === "true" || v === "1" || v === "yes") return true;
  blockers.push(`${name} must be true or false.`);
  return opts.whenInvalid;
}

/** A number within `[min, max]`. Unset means `fallback`; anything else out of range is a blocker and means `fallback`. */
export function envNumber(
  raw: string | undefined,
  name: string,
  opts: { fallback: number; min: number; max: number; integer?: boolean },
  blockers: string[],
): number {
  if (raw === undefined || raw.trim() === "") return opts.fallback;
  const n = Number(raw.trim());
  if (!Number.isFinite(n) || n < opts.min || n > opts.max || (opts.integer === true && !Number.isInteger(n))) {
    blockers.push(`${name} must be ${opts.integer ? "an integer" : "a number"} between ${opts.min} and ${opts.max}.`);
    return opts.fallback;
  }
  return n;
}

/** One of a fixed set of words. Unset means `fallback`; an unrecognised value is a blocker and means `whenInvalid`. */
export function envChoice<T extends string>(
  raw: string | undefined,
  name: string,
  choices: readonly T[],
  opts: { fallback: T; whenInvalid: T },
  blockers: string[],
): T {
  if (raw === undefined || raw.trim() === "") return opts.fallback;
  const v = raw.trim().toLowerCase();
  const hit = choices.find((c) => c === v);
  if (hit !== undefined) return hit;
  blockers.push(`${name} must be one of: ${choices.join(", ")}.`);
  return opts.whenInvalid;
}

/**
 * `MINT_POLICY`. Unset means `allowlist` when `SUPPORTED_MINTS` names mints and `any` otherwise. An
 * unrecognised value is a blocker and means `allowlist`, so a typo never opens the gateway to every mint.
 */
export function envMintPolicy(raw: string | undefined, supportedMintCount: number, blockers: string[]): GatewayMintPolicy {
  return envChoice<GatewayMintPolicy>(
    raw,
    "MINT_POLICY",
    ["any", "allowlist"],
    { fallback: supportedMintCount > 0 ? "allowlist" : "any", whenInvalid: "allowlist" },
    blockers,
  );
}

/**
 * A positive price in USD, or `undefined` when unset. An unusable value is a blocker and means `NaN`, with
 * which the policy refuses whatever needs the price: the operator wanted a reference and there is none.
 */
export function envPositiveNumber(raw: string | undefined, name: string, blockers: string[]): number | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  const n = Number(raw.trim());
  if (Number.isFinite(n) && n > 0) return n;
  blockers.push(`${name} must be a positive number.`);
  return Number.NaN;
}
