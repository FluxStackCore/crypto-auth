/**
 * Crypto Auth Plugin Configuration
 * Declarative config using FluxStack config system
 */

import { defineConfig, config } from '@fluxstack/config'

const cryptoAuthConfigSchema = {
  // Enable/disable plugin
  enabled: config.boolean('CRYPTO_AUTH_ENABLED', true),

  // Security settings
  maxTimeDrift: config.number('CRYPTO_AUTH_MAX_TIME_DRIFT', 300000, false), // 5 minutes in ms

  // Admin keys (array of public keys in hex format)
  adminKeys: config.array('CRYPTO_AUTH_ADMIN_KEYS', []),

  // Metrics and monitoring
  enableMetrics: config.boolean('CRYPTO_AUTH_ENABLE_METRICS', true),

  /**
   * @deprecated Não é usado — o plugin é stateless (sem sessões). Mantido apenas para
   * não quebrar o tipo público `CryptoAuthConfig`; será removido numa major.
   */
  sessionTimeout: config.number('CRYPTO_AUTH_SESSION_TIMEOUT', 1800000, false),

  /**
   * @deprecated Não é usado — o nonce é um counter monotônico (inteiro), não bytes
   * aleatórios. Mantido apenas para compatibilidade de tipos; será removido numa major.
   */
  nonceLength: config.number('CRYPTO_AUTH_NONCE_LENGTH', 16, false),

  /**
   * Requests autenticados por minuto por chave pública (janela deslizante em memória).
   * 0 desativa. Aplicado por `createCryptoAuthService(cryptoAuthConfig)`.
   */
  rateLimitPerMinute: config.number('CRYPTO_AUTH_RATE_LIMIT', 100, false),

  /**
   * Aceitar chaves fora de adminKeys/registeredKeys (default true = compat).
   * "Autenticado" prova POSSE de uma chave, não identidade: qualquer um gera um par novo.
   */
  allowUnregisteredKeys: config.boolean('CRYPTO_AUTH_ALLOW_UNREGISTERED_KEYS', true),

  /** Chaves públicas (hex) aceitas quando allowUnregisteredKeys=false. */
  registeredKeys: config.array('CRYPTO_AUTH_REGISTERED_KEYS', []),

  /** Permissões atribuídas a chaves não-admin. */
  defaultPermissions: config.array('CRYPTO_AUTH_DEFAULT_PERMISSIONS', ['read']),
} as const

export const cryptoAuthConfig = defineConfig(cryptoAuthConfigSchema)

export type CryptoAuthConfig = typeof cryptoAuthConfig
export default cryptoAuthConfig
