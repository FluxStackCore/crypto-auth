/**
 * Base dos middlewares Elysia do crypto-auth.
 *
 * Os hooks são `scoped`: valem nas rotas de quem dá `.use()`. O padrão do Elysia
 * é `local`, em que o hook só vale dentro do próprio plugin — e a rota do app
 * ficaria aberta. As instâncias não têm `name` de propósito: o Elysia descarta
 * plugins de mesmo nome, e dois guards com permissões diferentes virariam um só.
 */

import { Elysia } from 'elysia'
import { readRawBody, validateAuthSync, type CryptoAuthUser, type Logger } from './helpers'

export interface Denied {
  status: 401 | 403
  body: unknown
}

export const AUTH_REQUIRED: Denied = {
  status: 401,
  body: {
    error: {
      message: 'Authentication required',
      code: 'CRYPTO_AUTH_REQUIRED',
      statusCode: 401
    }
  }
}

/** Corpo cru lido antes de o Elysia consumir o stream. */
const rawBodies = new WeakMap<Request, string>()
/** Uma validação por requisição: a segunda cairia na proteção contra replay do nonce. */
const validations = new WeakMap<Request, Promise<void>>()

function authenticate(request: Request, logger?: Logger): Promise<void> {
  let pending = validations.get(request)
  if (!pending) {
    pending = validateAuthSync(request, logger, rawBodies.get(request)).then((result) => {
      if (result.success && result.user) (request as Request & { user?: CryptoAuthUser }).user = result.user
    })
    validations.set(request, pending)
  }
  return pending
}

/**
 * Identifica o usuário e, se `check` devolver uma recusa, responde com ela.
 */
export function cryptoAuthGuard(
  check: (user: CryptoAuthUser | undefined) => Denied | undefined,
  logger?: Logger,
) {
  return new Elysia()
    .onParse({ as: 'scoped' }, async ({ request }) => {
      if (!rawBodies.has(request) && !request.bodyUsed) rawBodies.set(request, await readRawBody(request))
      // Sem retorno: o Elysia segue com o parser normal da rota.
    })
    .derive({ as: 'scoped' }, async ({ request }) => {
      await authenticate(request, logger)
      return {}
    })
    .onBeforeHandle({ as: 'scoped' }, ({ request, set }) => {
      const denied = check((request as Request & { user?: CryptoAuthUser }).user)
      if (!denied) return undefined
      set.status = denied.status
      return denied.body
    })
}
