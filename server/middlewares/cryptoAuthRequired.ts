/**
 * Middleware que REQUER autenticação
 * Bloqueia requisições não autenticadas com 401
 */

import { AUTH_REQUIRED, cryptoAuthGuard } from './elysia-guard'
import type { Logger } from './helpers'

export interface CryptoAuthMiddlewareOptions {
  logger?: Logger
}

export const cryptoAuthRequired = (options: CryptoAuthMiddlewareOptions = {}) =>
  cryptoAuthGuard((user) => (user ? undefined : AUTH_REQUIRED), options.logger)
