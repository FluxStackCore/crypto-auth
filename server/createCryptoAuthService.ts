/**
 * Factory que liga a config declarativa do plugin (`cryptoAuthConfig`) ao serviço.
 *
 * Aceita qualquer objeto com o formato da config (o próprio `cryptoAuthConfig` ou
 * um objeto literal em testes). Campos ausentes caem nos defaults do serviço.
 */

import { CryptoAuthService, type Logger } from './CryptoAuthService'

export interface CryptoAuthServiceFactoryConfig {
  maxTimeDrift?: number
  adminKeys?: readonly string[]
  rateLimitPerMinute?: number
  allowUnregisteredKeys?: boolean
  defaultPermissions?: readonly string[]
  registeredKeys?: readonly string[]
}

export function createCryptoAuthService(
  cfg: CryptoAuthServiceFactoryConfig,
  logger?: Logger,
): CryptoAuthService {
  return new CryptoAuthService({
    maxTimeDrift: cfg.maxTimeDrift ?? 300_000,
    adminKeys: [...(cfg.adminKeys ?? [])],
    rateLimitPerMinute: cfg.rateLimitPerMinute,
    allowUnregisteredKeys: cfg.allowUnregisteredKeys,
    defaultPermissions: cfg.defaultPermissions ? [...cfg.defaultPermissions] : undefined,
    registeredKeys: cfg.registeredKeys ? [...cfg.registeredKeys] : undefined,
    logger,
  })
}
