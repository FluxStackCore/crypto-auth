/**
 * Crypto Auth Middleware Helpers
 * Funções compartilhadas para validação de autenticação
 */

import type { CryptoAuthService } from '../CryptoAuthService'
import { canonicalMessage, signableBody } from '../../shared/canonicalMessage'

/**
 * Helper to safely parse request.url which might be relative or absolute
 */
function parseRequestURL(request: Request): URL {
  try {
    // Try parsing as absolute URL first
    return new URL(request.url)
  } catch {
    // If relative, use host from headers or default to localhost
    const host = request.headers.get('host') || 'localhost'
    const protocol = request.headers.get('x-forwarded-proto') || 'http'
    return new URL(request.url, `${protocol}://${host}`)
  }
}

export interface CryptoAuthUser {
  publicKey: string
  isAdmin: boolean
  permissions: string[]
}

export interface Logger {
  debug(message: string, meta?: any): void
  info(message: string, meta?: any): void
  warn(message: string, meta?: any): void
  error(message: string, meta?: any): void
}

/** O serviço criado pelo `cryptoAuthPlugin`, ou posto pelo app em `globalThis`. */
export function findAuthService(): CryptoAuthService | undefined {
  return (globalThis as { cryptoAuthService?: CryptoAuthService }).cryptoAuthService
}

/**
 * Get auth service from global
 */
export function getAuthService(): CryptoAuthService {
  const service = findAuthService()
  if (!service) {
    throw new Error('CryptoAuthService not initialized. Make sure crypto-auth plugin is loaded.')
  }
  return service
}

/**
 * Get auth middleware from global
 */
export function getAuthMiddleware() {
  const middleware = (global as any).cryptoAuthMiddleware
  if (!middleware) {
    throw new Error('AuthMiddleware not initialized. Make sure crypto-auth plugin is loaded.')
  }
  return middleware
}

/**
 * Extract and validate authentication from request
 * Versão SÍNCRONA para evitar problemas com Elysia
 */
export interface AuthHeaders {
  publicKey: string
  timestamp: number
  nonce: string
  signature: string
}

/**
 * Converte o header x-timestamp em número de forma ESTRITA: só dígitos (ms desde epoch).
 * `parseInt` aceitaria '123abc', ' 123', '1e12' etc.
 */
export function parseTimestampHeader(value: string | null | undefined): number | null {
  if (!value || !/^\d+$/.test(value)) return null
  const n = Number(value)
  return Number.isSafeInteger(n) ? n : null
}

/**
 * Extrai os headers de autenticação a partir de um getter genérico
 * (usado tanto com `Headers` quanto com um objeto `Record<string, string>`).
 */
export function parseAuthHeaders(get: (name: string) => string | null | undefined): AuthHeaders | null {
  const publicKey = get('x-public-key')
  const nonce = get('x-nonce')
  const signature = get('x-signature')
  const timestamp = parseTimestampHeader(get('x-timestamp'))

  if (!publicKey || !nonce || !signature || timestamp === null) {
    return null
  }

  return { publicKey, timestamp, nonce, signature }
}

export function extractAuthHeaders(request: Request): AuthHeaders | null {
  return parseAuthHeaders(name => request.headers.get(name))
}

/**
 * O corpo cru, na forma em que entra na assinatura (ver `signableBody`), sem consumir o
 * stream original (clone). Métodos sem body → ''.
 *
 * Lança se o body já foi consumido: tratá-lo como vazio aceitaria uma assinatura
 * feita sobre '' para qualquer conteúdo.
 */
export async function readRawBody(request: Request): Promise<string> {
  if (request.bodyUsed) {
    throw new Error('Request body already consumed: pass the raw body to verify the signature')
  }
  return signableBody(new Uint8Array(await request.clone().arrayBuffer()))
}

/**
 * Build message for signature verification — canonical format shared with the
 * client (method:path+query:body). Includes query string and body so neither
 * can be tampered with after signing. Pass the already-read body string.
 */
export function buildMessage(request: Request, body = ''): string {
  const url = parseRequestURL(request)
  return canonicalMessage(request.method, url.pathname + url.search, body)
}

/**
 * Validate authentication synchronously. Pass `rawBody` when the request body
 * was already consumed (e.g. parsed by the framework).
 */
export async function validateAuthSync(request: Request, logger?: Logger, rawBody?: string): Promise<{
  success: boolean
  user?: CryptoAuthUser
  error?: string
}> {
  try {
    const authHeaders = extractAuthHeaders(request)

    if (!authHeaders) {
      return {
        success: false,
        error: 'Missing authentication headers'
      }
    }

    const authService = getAuthService()
    // Read the body without consuming the original stream (clone), so the route
    // handler can still read it. Methods without a body yield ''.
    const body = rawBody ?? await readRawBody(request)
    const message = buildMessage(request, body)

    const result = await authService.validateRequest({
      publicKey: authHeaders.publicKey,
      timestamp: authHeaders.timestamp,
      nonce: authHeaders.nonce,
      signature: authHeaders.signature,
      message
    })

    return result
  } catch (error) {
    logger?.error('Auth validation error', { error })
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Unknown error'
    }
  }
}

/**
 * Helper: Obter usuário autenticado do request
 */
export function getCryptoAuthUser(request: Request): CryptoAuthUser | null {
  return (request as any).user || null
}

/**
 * Helper: Verificar se request está autenticado
 */
export function isCryptoAuthAuthenticated(request: Request): boolean {
  return !!(request as any).user
}

/**
 * Helper: Verificar se usuário é admin
 */
export function isCryptoAuthAdmin(request: Request): boolean {
  const user = getCryptoAuthUser(request)
  return user?.isAdmin || false
}

/**
 * Helper: Verificar se usuário tem permissão específica
 */
export function hasCryptoAuthPermission(request: Request, permission: string): boolean {
  const user = getCryptoAuthUser(request)
  if (!user) return false
  return user.permissions.includes(permission) || user.permissions.includes('admin')
}
