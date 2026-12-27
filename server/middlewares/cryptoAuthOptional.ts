/**
 * Middleware OPCIONAL - adiciona user se autenticado, mas não requer
 * Não bloqueia requisições não autenticadas - permite acesso público
 */

import { cryptoAuthGuard } from './elysia-guard'
import type { Logger } from './helpers'

export interface CryptoAuthMiddlewareOptions {
  logger?: Logger
}

export const cryptoAuthOptional = (options: CryptoAuthMiddlewareOptions = {}) =>
  cryptoAuthGuard(() => undefined, options.logger)
