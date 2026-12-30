/**
 * Cliente de Autenticação Criptográfica
 * Sistema baseado em assinatura Ed25519 SEM sessões no servidor
 *
 * Funcionamento:
 * 1. Cliente gera par de chaves Ed25519 localmente
 * 2. Chave privada NUNCA sai do navegador
 * 3. Cada requisição é assinada automaticamente
 * 4. Servidor valida assinatura usando chave pública recebida
 */

import { ed25519 } from '@noble/curves/ed25519'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import { canonicalMessage, LIVE_AUTH_MESSAGE, signableBody } from '../shared/canonicalMessage'

export interface KeyPair {
  publicKey: string
  privateKey: string
  createdAt: Date
}

export interface AuthConfig {
  storage?: 'localStorage' | 'sessionStorage' | 'memory'
  autoInit?: boolean
}

export interface SignedRequestOptions extends RequestInit {
  skipAuth?: boolean
}

/** Os bytes que vão sair e o tipo que o `fetch` daria a eles; texto sai como JSON. */
async function readBody(body: BodyInit | null | undefined) {
  if (body === null || body === undefined) return undefined
  const sent = new Response(body)
  const type = typeof body === 'string' ? 'application/json' : sent.headers.get('Content-Type')
  return { type, bytes: new Uint8Array(await sent.arrayBuffer()) }
}

/** Endereço relativo é resolvido pela página, como o `fetch` faz. */
const absoluteUrl = (url: string | URL): string =>
  typeof location === 'undefined' ? String(url) : new URL(url, location.href).href

export class CryptoAuthClient {
  private keys: KeyPair | null = null
  private config: AuthConfig
  private storage: Storage | Map<string, string>
  private readonly STORAGE_KEY = 'fluxstack_crypto_keys'

  constructor(config: AuthConfig = {}) {
    this.config = {
      storage: 'memory',
      autoInit: true,
      ...config
    }

    // Configurar storage
    if (this.config.storage === 'localStorage' && typeof localStorage !== 'undefined') {
      console.warn('[CryptoAuthClient] WARNING: Using localStorage to store private keys is insecure and vulnerable to XSS attacks. Consider using "memory" storage instead.')
      this.storage = localStorage
    } else if (this.config.storage === 'sessionStorage' && typeof sessionStorage !== 'undefined') {
      this.storage = sessionStorage
    } else {
      this.storage = new Map<string, string>()
    }

    // Auto-inicializar se configurado
    if (this.config.autoInit) {
      this.initialize()
    }
  }

  /**
   * Inicializar (gerar ou carregar chaves)
   */
  initialize(): KeyPair {
    // Tentar carregar chaves existentes
    const existingKeys = this.loadKeys()
    if (existingKeys) {
      this.keys = existingKeys
      return existingKeys
    }

    // Criar novo par de chaves
    return this.createNewKeys()
  }

  /**
   * Criar novo par de chaves
   * NUNCA envia chave privada ao servidor!
   */
  createNewKeys(): KeyPair {
    // Gerar par de chaves Ed25519
    const privateKey = ed25519.utils.randomPrivateKey()
    const publicKey = ed25519.getPublicKey(privateKey)

    const keys: KeyPair = {
      publicKey: bytesToHex(publicKey),
      privateKey: bytesToHex(privateKey),
      createdAt: new Date()
    }

    this.keys = keys
    this.saveKeys(keys)

    return keys
  }

  /**
   * O `fetch` do navegador, com o pedido assinado. Aceita os mesmos headers e corpos.
   */
  async fetch(url: string | URL, options: SignedRequestOptions = {}): Promise<Response> {
    const { skipAuth = false, ...init } = options
    if (skipAuth) return fetch(url, init)

    const headers = new Headers(init.headers)
    const body = await readBody(init.body)
    if (body && !headers.has('Content-Type') && body.type) headers.set('Content-Type', body.type)

    const { publicKey } = this.keys ?? this.initialize()
    const timestamp = Date.now()
    const nonce = this.nextCounter()
    const message = canonicalMessage(init.method || 'GET', absoluteUrl(url), body && signableBody(body.bytes))
    headers.set('x-public-key', publicKey)
    headers.set('x-timestamp', String(timestamp))
    headers.set('x-nonce', nonce)
    headers.set('x-signature', this.signMessage(message, timestamp, nonce))

    return fetch(url, { ...init, headers, ...(body && { body: body.bytes }) })
  }

  /**
   * Obter chaves atuais
   */
  getKeys(): KeyPair | null {
    return this.keys
  }

  /**
   * Verificar se tem chaves
   */
  isInitialized(): boolean {
    return this.keys !== null
  }

  /**
   * Limpar chaves (logout)
   */
  clearKeys(): void {
    this.keys = null
    if (this.storage instanceof Map) {
      this.storage.delete(this.STORAGE_KEY)
    } else {
      this.storage.removeItem(this.STORAGE_KEY)
    }
  }

  /**
   * Importar chave privada existente
   * @param privateKeyHex - Chave privada em formato hexadecimal (64 caracteres)
   * @returns KeyPair com as chaves importadas
   * @throws Error se a chave privada for inválida
   */
  importPrivateKey(privateKeyHex: string): KeyPair {
    // Validar formato
    if (!/^[a-fA-F0-9]{64}$/.test(privateKeyHex)) {
      throw new Error('Chave privada inválida. Deve ter 64 caracteres hexadecimais.')
    }

    try {
      // Converter hex para bytes
      const privateKeyBytes = hexToBytes(privateKeyHex)

      // Derivar chave pública da privada
      const publicKeyBytes = ed25519.getPublicKey(privateKeyBytes)

      const keys: KeyPair = {
        publicKey: bytesToHex(publicKeyBytes),
        privateKey: privateKeyHex.toLowerCase(),
        createdAt: new Date()
      }

      this.keys = keys
      this.saveKeys(keys)

      return keys
    } catch (error) {
      throw new Error('Erro ao importar chave privada: ' + (error as Error).message)
    }
  }

  /**
   * Exportar chave privada (para backup)
   * @returns Chave privada em formato hexadecimal
   * @throws Error se não houver chaves inicializadas
   */
  exportPrivateKey(): string {
    if (!this.keys) {
      throw new Error('Nenhuma chave inicializada para exportar')
    }

    return this.keys.privateKey
  }

  /**
   * Gerar credenciais para o handshake de Live Components (WebSocket).
   *
   * Diferente de um request HTTP, não há method/url/body — então assinamos a
   * mensagem fixa de handshake (LIVE_AUTH_MESSAGE) junto com timestamp + counter
   * monotônico. O servidor (CryptoAuthLiveProvider) valida via sliding window.
   * Passe o objeto retornado como `credentials` ao conectar o Live client.
   */
  getLiveAuthCredentials(): { publicKey: string; signature: string; timestamp: number; nonce: string } {
    if (!this.keys) {
      this.initialize()
    }
    if (!this.keys) {
      throw new Error('Chaves não inicializadas')
    }
    const timestamp = Date.now()
    const nonce = this.nextCounter()
    const signature = this.signMessage(LIVE_AUTH_MESSAGE, timestamp, nonce)
    return { publicKey: this.keys.publicKey, signature, timestamp, nonce }
  }

  /**
   * Assinar mensagem
   */
  private signMessage(message: string, timestamp: number, nonce: string): string {
    if (!this.keys) {
      throw new Error('Chaves não inicializadas')
    }

    // Construir mensagem completa: publicKey:timestamp:nonce:message
    const fullMessage = `${this.keys.publicKey}:${timestamp}:${nonce}:${message}`
    const messageBytes = new TextEncoder().encode(fullMessage)

    const privateKeyBytes = hexToBytes(this.keys.privateKey)
    // Ed25519 already performs internal hashing (SHA-512) per RFC 8032.
    // Signing a pre-hashed message is non-standard and incompatible with
    // standard Ed25519 verification.
    const signature = ed25519.sign(messageBytes, privateKeyBytes)

    return bytesToHex(signature)
  }

  /**
   * Gerar o próximo nonce monotônico (counter estritamente crescente).
   *
   * O servidor valida via sliding window por chave pública, então o counter
   * precisa só crescer. Para sobreviver a um reset de storage (ex.: memory
   * storage após reload) sem o servidor rejeitar por "counter <= highest",
   * o valor inicial é ancorado em Date.now() (ms): qualquer nova sessão começa
   * acima de counters passados. Persiste o último valor para garantir
   * monotonicidade dentro da mesma sessão/storage.
   */
  private nextCounter(): string {
    const KEY = this.STORAGE_KEY + ':counter'
    const read = (): number => {
      try {
        const raw = this.storage instanceof Map ? this.storage.get(KEY) : this.storage.getItem(KEY)
        const n = raw ? parseInt(raw, 10) : NaN
        return Number.isFinite(n) ? n : NaN as unknown as number
      } catch { return NaN as unknown as number }
    }
    const prev = read()
    // Counter DENSO (incremento de 1) para a janela deslizante do servidor tolerar
    // requests concorrentes fora de ordem. O tempo é usado só como PISO de
    // inicialização (1ª request ou após reset de storage), ancorando acima de
    // counters de sessões passadas — depois disso, +1 puro.
    const next = Number.isFinite(prev) ? prev + 1 : Date.now()
    try {
      if (this.storage instanceof Map) this.storage.set(KEY, String(next))
      else this.storage.setItem(KEY, String(next))
    } catch { /* best-effort persistence */ }
    return String(next)
  }

  /**
   * Carregar chaves do storage
   */
  private loadKeys(): KeyPair | null {
    try {
      let data: string | null

      if (this.storage instanceof Map) {
        data = this.storage.get(this.STORAGE_KEY) || null
      } else {
        data = this.storage.getItem(this.STORAGE_KEY)
      }

      if (!data) {
        return null
      }

      const parsed = JSON.parse(data)

      return {
        publicKey: parsed.publicKey,
        privateKey: parsed.privateKey,
        createdAt: new Date(parsed.createdAt)
      }
    } catch (error) {
      console.error('Erro ao carregar chaves:', error)
      return null
    }
  }

  /**
   * Salvar chaves no storage
   */
  private saveKeys(keys: KeyPair): void {
    try {
      const data = JSON.stringify({
        publicKey: keys.publicKey,
        privateKey: keys.privateKey,
        createdAt: keys.createdAt.toISOString()
      })

      if (this.storage instanceof Map) {
        this.storage.set(this.STORAGE_KEY, data)
      } else {
        this.storage.setItem(this.STORAGE_KEY, data)
      }
    } catch (error) {
      console.error('Erro ao salvar chaves:', error)
    }
  }
}
