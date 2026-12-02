import type { GatewayConfig } from '../config'
import type { GatewayRequestContext, HookDecision } from '../types'

/**
 * Opt-in GeoIP compliance middleware (`onRequest`).
 *
 * Ships DISABLED by default (`BLOCKED_COUNTRIES=""`, `BLOCKED_US_STATES=""`, `BLOCK_TOR_EXIT="false"`).
 * When active, checks Cloudflare's edge `request.cf.country` and `request.cf.regionCode`.
 */
export function createGeoHook(cfg: GatewayConfig) {
  const active =
    cfg.blockedCountries.size > 0 || cfg.blockedUsStates.size > 0 || cfg.blockTorExit

  return function onGeoRequest(ctx: GatewayRequestContext): HookDecision {
    if (!active) return { allow: true }
    if (ctx.route === 'info' && !cfg.geoBlockInfo) return { allow: true }

    const country = ctx.country?.trim().toUpperCase() || null
    const region = ctx.regionCode?.trim().toUpperCase() || null

    if (country === 'T1') {
      if (cfg.blockTorExit) {
        return {
          allow: false,
          status: 403,
          code: 'GEO_BLOCKED',
          error: 'Requests from this network region are not permitted by operator policy.',
        }
      }
      // Tor (`T1`) masks the client's origin country. When `GEO_FAIL_CLOSED="true"`, requests whose
      // jurisdiction cannot be determined still fail closed (503); operators who want to allow Tor
      // while enforcing country blocks must explicitly set `GEO_FAIL_CLOSED="false"`.
      if (cfg.geoFailClosed) {
        return {
          allow: false,
          status: 503,
          code: 'POLICY_ERROR',
          error: 'Unable to determine request region.',
        }
      }
    }

    if (!country || country === 'XX') {
      if (cfg.environment === 'local') return { allow: true }
      if (cfg.geoFailClosed) {
        return {
          allow: false,
          status: 503,
          code: 'POLICY_ERROR',
          error: 'Unable to determine request region.',
        }
      }
      return { allow: true }
    }

    if (cfg.blockedCountries.has(country)) {
      return {
        allow: false,
        status: 403,
        code: 'GEO_BLOCKED',
        error: 'Service is not available in your jurisdiction.',
      }
    }

    if (country === 'US' && cfg.blockedUsStates.size > 0) {
      if (!region) {
        if (cfg.geoFailClosed) {
          return {
            allow: false,
            status: 503,
            code: 'POLICY_ERROR',
            error: 'Unable to determine US state for geo policy.',
          }
        }
        return { allow: true }
      }
      if (cfg.blockedUsStates.has(region)) {
        return {
          allow: false,
          status: 403,
          code: 'GEO_BLOCKED',
          error: 'Service is not available in your jurisdiction.',
        }
      }
    }

    return { allow: true }
  }
}
