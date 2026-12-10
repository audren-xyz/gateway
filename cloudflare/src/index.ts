import { RelayGuard } from './guard-do'
import {
  clearGatewayRuntimeCaches,
  handleGatewayRequest,
  handleGatewayScheduled,
  type HandleGatewayOptions,
} from './router'
import type { GatewayEnv } from './types'

export {
  RelayGuard,
  clearGatewayRuntimeCaches,
  handleGatewayRequest,
  handleGatewayScheduled,
  type HandleGatewayOptions,
}

export default {
  async fetch(request: Request, env: GatewayEnv, ctx: ExecutionContext): Promise<Response> {
    return handleGatewayRequest(request, env, ctx, {
      getClientIp: (req) => req.headers.get('cf-connecting-ip')?.trim() || 'unknown',
    })
  },

  async scheduled(_controller: ScheduledController, env: GatewayEnv, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(handleGatewayScheduled(env))
  },
}
