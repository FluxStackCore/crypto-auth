/**
 * Middleware que REQUER privilégios de administrador
 * Bloqueia requisições não autenticadas (401) ou sem privilégios admin (403)
 */

import { AUTH_REQUIRED, cryptoAuthGuard } from './elysia-guard'
import type { Logger } from './helpers'

export interface CryptoAuthMiddlewareOptions {
  logger?: Logger
}

export const cryptoAuthAdmin = (options: CryptoAuthMiddlewareOptions = {}) =>
  cryptoAuthGuard((user) => {
    if (!user) return AUTH_REQUIRED
    if (user.isAdmin) return undefined

    options.logger?.warn('Admin access denied', {
      publicKey: user.publicKey.substring(0, 8) + '...',
      permissions: user.permissions
    })
    return {
      status: 403,
      body: {
        error: {
          message: 'Admin privileges required',
          code: 'ADMIN_REQUIRED',
          statusCode: 403,
          yourPermissions: user.permissions
        }
      }
    }
  }, options.logger)
