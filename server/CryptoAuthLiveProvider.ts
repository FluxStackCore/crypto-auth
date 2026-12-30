// CryptoAuth -> LiveAuthProvider Adapter
//
// Integra o plugin crypto-auth com o sistema de autenticação de Live Components.
// Permite usar autenticação Ed25519 em componentes real-time.

import type { CryptoAuthService } from './CryptoAuthService'
import type {
  LiveAuthProvider,
  LiveAuthCredentials,
  LiveAuthContext,
} from '@fluxstack/live'
import { AuthenticatedContext, ANONYMOUS_CONTEXT } from '@fluxstack/live'
import { findAuthService } from './middlewares/helpers'
import { LIVE_AUTH_MESSAGE } from '../shared/canonicalMessage'

export class CryptoAuthLiveProvider implements LiveAuthProvider {
  readonly name = 'crypto-auth'
  /** Sem argumento, usa o serviço criado pelo `cryptoAuthPlugin`. */
  constructor(private readonly authService?: CryptoAuthService) {}

  async authenticate(credentials: LiveAuthCredentials): Promise<LiveAuthContext | null> {
    const { publicKey, signature, timestamp, nonce } = credentials

    // Exige todas as credenciais: a assinatura precisa cobrir timestamp+nonce
    // reais (anti-replay). Defaults silenciosos (timestamp=Date.now(), nonce='')
    // desabilitariam a proteção de replay — por isso são rejeitados.
    if (!publicKey || !signature || typeof timestamp !== 'number' || !nonce) {
      return null
    }

    const service: CryptoAuthService | undefined = this.authService ?? findAuthService()
    if (!service) return null

    const result = await service.validateRequest({
      publicKey: publicKey as string,
      timestamp: timestamp as number,
      nonce: nonce as string,
      signature: signature as string,
      // O client assina a mensagem fixa de handshake (não um request HTTP), então
      // uma assinatura de Live não é intercambiável com uma de request.
      message: LIVE_AUTH_MESSAGE,
    })

    if (!result.success || !result.user) {
      return null
    }

    return new AuthenticatedContext(
      {
        id: result.user.publicKey,
        roles: result.user.isAdmin ? ['admin'] : ['user'],
        permissions: result.user.permissions,
        publicKey: result.user.publicKey,
        isAdmin: result.user.isAdmin,
      },
      publicKey as string // token = publicKey
    )
  }
}
