/**
 * Middleware que REQUER permissões específicas
 * Bloqueia requisições não autenticadas (401) ou sem as permissões necessárias (403)
 */

import { AUTH_REQUIRED, cryptoAuthGuard } from './elysia-guard'
import type { Logger } from './helpers'

export interface CryptoAuthMiddlewareOptions {
  logger?: Logger
}

export const cryptoAuthPermissions = (
  requiredPermissions: string[],
  options: CryptoAuthMiddlewareOptions = {}
) =>
  cryptoAuthGuard((user) => {
    if (!user) return AUTH_REQUIRED
    const has = (permission: string) => user.permissions.includes(permission) || user.permissions.includes('admin')
    if (requiredPermissions.every(has)) return undefined

    options.logger?.warn('Permission denied', {
      publicKey: user.publicKey.substring(0, 8) + '...',
      required: requiredPermissions,
      has: user.permissions
    })
    return {
      status: 403,
      body: {
        error: {
          message: 'Insufficient permissions',
          code: 'PERMISSION_DENIED',
          statusCode: 403,
          required: requiredPermissions,
          yours: user.permissions
        }
      }
    }
  }, options.logger)
