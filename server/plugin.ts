import { cryptoAuthConfig } from '../config'
import { createCryptoAuthService } from './createCryptoAuthService'
import type { Logger } from './CryptoAuthService'

/**
 * Plugin do FluxStack: `.use(cryptoAuthPlugin)` em `app/server/index.ts`. Cria o serviço, com a
 * configuração do `.env`, que os middlewares e o `CryptoAuthLiveProvider` usam. Sozinho não protege
 * nada: cada rota escolhe o seu middleware.
 */
export const cryptoAuthPlugin = {
  name: 'crypto-auth',
  description: 'Login por assinatura Ed25519, sem senha e sem sessão',
  setup: async ({ logger }: { logger: Logger }): Promise<void> => {
    if (!cryptoAuthConfig.enabled) {
      logger.warn('[crypto-auth] CRYPTO_AUTH_ENABLED=false: as rotas protegidas recusam todos os pedidos')
      return
    }
    Object.assign(globalThis, { cryptoAuthService: createCryptoAuthService(cryptoAuthConfig, logger) })
  },
}
