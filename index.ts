/**
 * FluxStack Crypto Auth Plugin
 * Sistema de autenticação baseado em criptografia Ed25519
 *
 * @module @fluxstack/plugin-crypto-auth
 */

// Re-export everything for convenience
export { cryptoAuthConfig, type CryptoAuthConfig } from './config'
export {
  CryptoAuthService,
  createCryptoAuthService,
  cryptoAuthPlugin,
  AuthMiddleware,
  CryptoAuthLiveProvider,
  cryptoAuthRequired,
  cryptoAuthAdmin,
  cryptoAuthPermissions,
  cryptoAuthOptional,
  getCryptoAuthUser,
  isCryptoAuthAuthenticated,
  isCryptoAuthAdmin,
  hasCryptoAuthPermission,
} from './server'
export type {
  AuthResult,
  CryptoAuthConfig as CryptoAuthServiceConfig,
  CryptoAuthServiceFactoryConfig,
  AuthMiddlewareConfig,
  AuthMiddlewareResult,
  RequestContext,
  CryptoAuthUser,
  CryptoAuthMiddlewareOptions,
} from './server'
export {
  CryptoAuthClient,
  type KeyPair,
  type AuthConfig,
  type SignedRequestOptions,
} from './client/CryptoAuthClient'
export { makeProtectedRouteCommand } from './cli/make-protected-route.command'
