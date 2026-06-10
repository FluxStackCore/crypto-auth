/**
 * Serviço de Autenticação Criptográfica
 * Implementa autenticação baseada em Ed25519 - SEM SESSÕES
 * Cada requisição é validada pela assinatura da chave pública
 */

import { ed25519 } from '@noble/curves/ed25519'
import { hexToBytes } from '@noble/hashes/utils'

export interface Logger {
  debug(message: string, meta?: any): void
  info(message: string, meta?: any): void
  warn(message: string, meta?: any): void
  error(message: string, meta?: any): void
}

export interface AuthResult {
  success: boolean
  error?: string
  user?: {
    publicKey: string
    isAdmin: boolean
    permissions: string[]
  }
}

export interface CryptoAuthConfig {
  maxTimeDrift: number
  adminKeys: string[]
  logger?: Logger
}

/** Per-key sliding-window replay state. */
interface NonceWindow {
  /** Highest counter accepted so far for this key. */
  highest: number
  /** Counters accepted within [highest - NONCE_WINDOW, highest]. */
  seen: Set<number>
  /** Server time (Date.now) of the last accepted request — for idle eviction. */
  lastSeenAt: number
}

export class CryptoAuthService {
  private config: CryptoAuthConfig
  private logger?: Logger

  /**
   * Replay defense: a monotonic counter nonce with a per-key SLIDING WINDOW
   * (like TLS/QUIC/AWS SigV4). For each public key we remember the highest
   * counter seen and a bounded set of recently-seen counters. This accepts
   * out-of-order concurrent requests within the window, rejects replays and
   * stale counters, uses bounded memory (O(keys × window)), and needs no
   * timer-based cleanup. The check+mark is synchronous (no await between them),
   * so there is no TOCTOU race.
   */
  private windows: Map<string, NonceWindow> = new Map()
  /** Window width (counters behind `highest` still accepted). */
  private readonly NONCE_WINDOW = 128
  /** Cap on the number of tracked keys (anti-DoS); evict idle keys past this. */
  private readonly MAX_KEYS = 100_000
  /** Idle keys older than this are evicted on insert pressure. */
  private readonly KEY_IDLE_MS = 24 * 60 * 60 * 1000
  /** Reject timestamps more than this far in the FUTURE (small clock-skew tolerance). */
  private readonly FUTURE_TOLERANCE_MS = 2_000

  constructor(config: CryptoAuthConfig) {
    this.config = config
    this.logger = config.logger
  }

  /**
   * Validar assinatura de requisição
   * PRINCIPAL: Valida se assinatura é válida para a chave pública fornecida
   */
  async validateRequest(data: {
    publicKey: string
    timestamp: number
    nonce: string
    signature: string
    message?: string
  }): Promise<AuthResult> {
    try {
      const { publicKey, timestamp, nonce, signature, message = "" } = data

      // Validar chave pública
      if (!this.isValidPublicKey(publicKey)) {
        return {
          success: false,
          error: "Chave pública inválida"
        }
      }

      // Verificar drift de tempo (previne replay temporal de longo prazo).
      // Timestamps no FUTURO (além de uma pequena tolerância de clock-skew) são
      // rejeitados — não têm uso legítimo e atrapalham a defesa de replay.
      const now = Date.now()
      const drift = now - timestamp // > 0 = passado, < 0 = futuro
      if (drift > this.config.maxTimeDrift || drift < -this.FUTURE_TOLERANCE_MS) {
        return {
          success: false,
          error: "Timestamp inválido ou expirado"
        }
      }

      // Counter monotônico (o nonce é um inteiro crescente por chave).
      const counter = Number(nonce)
      if (!Number.isInteger(counter) || counter < 0) {
        return { success: false, error: "Nonce (counter) inválido" }
      }

      // Pré-checagem na janela deslizante (replay/stale) — sem mutar ainda.
      const win = this.windows.get(publicKey)
      if (win) {
        if (counter <= win.highest - this.NONCE_WINDOW) {
          return { success: false, error: "Nonce muito antigo (fora da janela)" }
        }
        if (counter <= win.highest && win.seen.has(counter)) {
          return { success: false, error: "Nonce já utilizado (possível replay attack)" }
        }
      }

      // Construir mensagem para verificação
      const messageToVerify = `${publicKey}:${timestamp}:${nonce}:${message}`
      // Ed25519 already performs internal hashing (SHA-512) per RFC 8032.
      // Verify against raw message bytes to match the client's ed25519.sign(rawBytes).
      const messageBytes = new TextEncoder().encode(messageToVerify)

      // Verificar assinatura usando chave pública
      const publicKeyBytes = hexToBytes(publicKey)
      const signatureBytes = hexToBytes(signature)

      // ed25519.verify é SÍNCRONO — não há await entre a pré-checagem acima e a
      // marcação abaixo, então o check-and-set é atômico (sem TOCTOU race).
      const isValidSignature = ed25519.verify(signatureBytes, messageBytes, publicKeyBytes)

      if (!isValidSignature) {
        this.logger?.warn("Assinatura inválida", {
          publicKey: publicKey.substring(0, 8) + "..."
        })
        return {
          success: false,
          error: "Assinatura inválida"
        }
      }

      // Marcar o counter como usado e avançar/deslizar a janela (atômico).
      this.recordCounter(publicKey, counter, now)

      // Verificar se é admin
      const isAdmin = this.config.adminKeys.includes(publicKey)
      const permissions = isAdmin ? ['admin', 'read', 'write', 'delete'] : ['read']

      this.logger?.debug("Requisição autenticada", {
        publicKey: publicKey.substring(0, 8) + "...",
        isAdmin,
        permissions
      })

      return {
        success: true,
        user: {
          publicKey,
          isAdmin,
          permissions
        }
      }
    } catch (error) {
      this.logger?.error("Erro ao validar requisição", { error })
      return {
        success: false,
        error: "Erro interno ao validar requisição"
      }
    }
  }

  /**
   * Verificar se uma chave pública é válida
   */
  private isValidPublicKey(publicKey: string): boolean {
    try {
      if (publicKey.length !== 64) {
        return false
      }

      const bytes = hexToBytes(publicKey)
      return bytes.length === 32
    } catch {
      return false
    }
  }

  /**
   * Record an accepted counter for a key: advance `highest`, slide the window
   * (drop counters that fell below `highest - NONCE_WINDOW`) and add to `seen`.
   * Synchronous and bounded — no timers, memory is O(keys × window).
   */
  private recordCounter(publicKey: string, counter: number, serverNow: number): void {
    let win = this.windows.get(publicKey)
    if (!win) {
      this.evictIfNeeded(serverNow)
      win = { highest: counter, seen: new Set([counter]), lastSeenAt: serverNow }
      this.windows.set(publicKey, win)
      return
    }
    win.lastSeenAt = serverNow
    win.seen.add(counter)
    if (counter > win.highest) win.highest = counter
    // Slide: forget counters that are now outside the window.
    const floor = win.highest - this.NONCE_WINDOW
    if (win.seen.size > this.NONCE_WINDOW + 1) {
      for (const c of win.seen) if (c <= floor) win.seen.delete(c)
    }
  }

  /** Evict idle keys when the key table is at capacity (anti-DoS). */
  private evictIfNeeded(serverNow: number): void {
    if (this.windows.size < this.MAX_KEYS) return
    let removed = 0
    for (const [key, win] of this.windows) {
      if (serverNow - win.lastSeenAt > this.KEY_IDLE_MS) {
        this.windows.delete(key)
        removed++
      }
    }
    // If still full (all keys active), drop the oldest-seen to bound memory.
    if (this.windows.size >= this.MAX_KEYS) {
      let oldestKey: string | null = null
      let oldest = Infinity
      for (const [key, win] of this.windows) {
        if (win.lastSeenAt < oldest) { oldest = win.lastSeenAt; oldestKey = key }
      }
      if (oldestKey) { this.windows.delete(oldestKey); removed++ }
    }
    if (removed > 0) this.logger?.debug(`Evicted ${removed} idle/oldest nonce window(s)`)
  }

  /** @internal Test/diagnostic helper: size of a key's seen-window. */
  getKeyWindowSize(publicKey: string): number {
    return this.windows.get(publicKey)?.seen.size ?? 0
  }

  /**
   * Obter estatísticas do serviço
   */
  getStats() {
    return {
      trackedKeys: this.windows.size,
      nonceWindow: this.NONCE_WINDOW,
      adminKeys: this.config.adminKeys.length,
      maxTimeDrift: this.config.maxTimeDrift
    }
  }
}
