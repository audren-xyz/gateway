import type { GatewayConfig } from '../config'
import type { GatewayHooks } from '../types'
import { onAuditAfterSubmit } from './audit'
import { createAuthHook } from './auth'
import { createGeoHook } from './geo'
import { createScreeningHook } from './screen'

/**
 * Custom operator hooks appended AFTER built-in opt-in middlewares (`geo`, `auth`, `screen`, `audit`).
 *
 * Operators can drop in any recipe from `./examples/` (or write custom rules) right here
 * without touching the 15-invariant Core Firewall (`src/firewall.ts`) or router (`src/router.ts`).
 */
export const CUSTOM_HOOKS: readonly GatewayHooks[] = []

/**
 * Compose the active ordered hook chain for this Gateway instance:
 *   1. `onRequest`: `[geo, auth, ...CUSTOM_HOOKS]`
 *   2. `onQuoteFee`: `[...CUSTOM_HOOKS]`
 *   3. `onBeforeBroadcast`: `[screen, ...CUSTOM_HOOKS]`
 *   4. `onAfterSubmit`: `[audit, ...CUSTOM_HOOKS]` (runs concurrently inside `ctx.waitUntil()`)
 */
export function resolveGatewayHooks(
  cfg: GatewayConfig,
  extraHooks: readonly GatewayHooks[] = CUSTOM_HOOKS,
): readonly GatewayHooks[] {
  const builtIns: GatewayHooks[] = [
    { onRequest: createGeoHook(cfg) },
    { onRequest: createAuthHook(cfg) },
    { onBeforeBroadcast: createScreeningHook(cfg) },
    { onAfterSubmit: onAuditAfterSubmit },
  ]
  return [...builtIns, ...extraHooks]
}
