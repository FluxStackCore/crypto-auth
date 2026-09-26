/**
 * Middleware de Autenticação Simplificado
 * Apenas valida autenticação - routing é feito pelos middlewares Elysia
 */

import type { CryptoAuthService } from './CryptoAuthService'
import { canonicalMessage } from '../shared/canonicalMessage'
import {
    buildMessage as buildRequestMessage,
    parseAuthHeaders,
    readRawBody,
} from './middlewares/helpers'

export interface Logger {
    debug(message: string, meta?: any): void
    info(message: string, meta?: any): void
    warn(message: string, meta?: any): void
    error(message: string, meta?: any): void
}

export interface AuthMiddlewareConfig {
    logger?: Logger
}

export interface AuthMiddlewareResult {
    success: boolean
    error?: string
    user?: {
        publicKey: string
        isAdmin: boolean
        permissions: string[]
    }
}

export interface RequestContext {
    path: string
    method: string
    headers: Record<string, string>
    /**
     * Request original. Quando presente, a mensagem é montada pelo MESMO helper dos
     * middlewares Elysia (path+query da URL + body cru lido de um clone).
     */
    request?: Request
    /** Body cru (string exatamente como recebida). Preferido sobre `body`. */
    rawBody?: string
    /**
     * @deprecated Body já parseado. Re-serializar com JSON.stringify pode divergir do que o
     * client assinou (espaços, ordem de chaves). Passe `rawBody` ou `request`.
     * Só é usado como fallback quando nenhum dos dois é fornecido.
     */
    body?: any
}

export class AuthMiddleware {
    private authService: CryptoAuthService
    private logger?: Logger

    constructor(authService: CryptoAuthService, config: AuthMiddlewareConfig = {}) {
        this.authService = authService
        this.logger = config.logger
    }

    /**
     * Autenticar requisição (sem path matching - é responsabilidade dos middlewares Elysia)
     */
    async authenticate(context: RequestContext): Promise<AuthMiddlewareResult> {
        const path = context.path
        const method = context.method

        // Extrair headers de autenticação
        const authHeaders = this.extractAuthHeaders(context.headers)
        if (!authHeaders) {
            this.logger?.warn("Headers de autenticação ausentes", {
                path,
                method,
                headers: Object.keys(context.headers)
            })

            return {
                success: false,
                error: "Headers de autenticação obrigatórios"
            }
        }

        // Validar assinatura da requisição
        try {
            const validationResult = await this.authService.validateRequest({
                publicKey: authHeaders.publicKey,
                timestamp: authHeaders.timestamp,
                nonce: authHeaders.nonce,
                signature: authHeaders.signature,
                message: await this.buildMessage(context)
            })

            if (!validationResult.success) {
                this.logger?.warn("Falha na validação da assinatura", {
                    path,
                    method,
                    publicKey: authHeaders.publicKey.substring(0, 8) + "...",
                    error: validationResult.error
                })

                return {
                    success: false,
                    error: validationResult.error
                }
            }

            this.logger?.debug("Requisição autenticada com sucesso", {
                path,
                method,
                publicKey: authHeaders.publicKey.substring(0, 8) + "...",
                isAdmin: validationResult.user?.isAdmin
            })

            return {
                success: true,
                user: validationResult.user
            }
        } catch (error) {
            this.logger?.error("Erro durante autenticação", {
                path,
                method,
                error
            })

            return {
                success: false,
                error: "Erro interno de autenticação"
            }
        }
    }

    /**
     * Extrair headers de autenticação
     */
    private extractAuthHeaders(headers: Record<string, string>) {
        // Mesmo parser dos middlewares Elysia (timestamp validado com /^\d+$/).
        return parseAuthHeaders(name => headers[name])
    }

    /**
     * Construir mensagem para assinatura — sempre sobre o body CRU, igual aos
     * middlewares Elysia (`middlewares/helpers.ts`).
     */
    private async buildMessage(context: RequestContext): Promise<string> {
        if (context.request) {
            const raw = context.rawBody ?? await readRawBody(context.request)
            return buildRequestMessage(context.request, raw)
        }
        if (context.rawBody !== undefined) {
            return canonicalMessage(context.method, context.path, context.rawBody)
        }
        if (context.body !== undefined && typeof context.body !== 'string') {
            this.logger?.warn('AuthMiddleware: body parseado sem rawBody — a re-serialização pode não bater com a assinatura', {
                path: context.path,
            })
        }
        // Fallback legado (body string é usado como está; objeto é re-serializado).
        return canonicalMessage(context.method, context.path, context.body)
    }

    /**
     * Verificar se usuário tem permissão
     */
    hasPermission(user: any, requiredPermission: string): boolean {
        if (!user || !user.permissions) {
            return false
        }

        return user.permissions.includes(requiredPermission) || user.permissions.includes('admin')
    }

    /**
     * Verificar se usuário é admin
     */
    isAdmin(user: any): boolean {
        return user && user.isAdmin === true
    }

    /**
     * Obter estatísticas do serviço de autenticação
     */
    getStats() {
        return this.authService.getStats()
    }
}
