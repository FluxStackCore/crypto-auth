/**
 * Serviço de Autenticação Criptográfica
 * Implementa autenticação baseada em Ed25519 - SEM SESSÕES
 * Cada requisição é validada pela assinatura da chave pública
 */

import { ed25519 } from '@noble/curves/ed25519'
import { hexToBytes } from '@noble/hashes/utils'
import { RateLimiter } from './RateLimiter'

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
  /**
   * Máximo de requests AUTENTICADOS por minuto por chave pública (janela deslizante
   * em memória). 0/undefined = sem limite. Assinaturas inválidas não consomem cota,
   * então um atacante não consegue bloquear a chave de outra pessoa forjando requests.
   */
  rateLimitPerMinute?: number
  /**
   * Aceitar chaves que não estão em `adminKeys` nem em `registeredKeys` (default true,
   * compatível com o comportamento anterior). ATENÇÃO: "autenticado" prova apenas a
   * POSSE de uma chave privada — qualquer um pode gerar um par novo. Não é identidade.
   */
  allowUnregisteredKeys?: boolean
  /** Chaves públicas (hex) conhecidas, aceitas quando allowUnregisteredKeys=false. */
  registeredKeys?: string[]
  /** Permissões dadas a chaves não-admin (default ['read']). */
  defaultPermissions?: string[]
  /**
   * Máximo de chaves rastreadas na tabela anti-replay (default 100_000). Ao atingir,
   * chaves ociosas/mais antigas são evictadas — ver `evictIfNeeded` (sem reabrir replay).
   */
  maxTrackedKeys?: number
}

/**
 * Uma sequência de counters: a de um aparelho/aba. Cada client começa a contar no
 * próprio relógio, então a mesma chave em dois aparelhos gera duas sequências
 * distantes. Todo counter aceito está em `seen` ou em [lowest, highest - NONCE_WINDOW];
 * fora das faixas de todas as sequências, o counter nunca foi usado.
 */
interface CounterLane {
  lowest: number
  highest: number
  /** Counters aceitos dentro de (highest - NONCE_WINDOW, highest]. */
  seen: Set<number>
  /** Maior timestamp (do client) aceito nesta sequência. */
  maxTimestamp: number
}

/** Per-key sliding-window replay state. */
interface NonceWindow {
  /** Uma por aparelho em uso, no máximo MAX_LANES. */
  lanes: CounterLane[]
  /** Maior timestamp (do client) já aceito para esta chave — usado como floor ao evictar. */
  maxTimestamp: number
  /**
   * Timestamps <= este valor são rejeitados (herdado de uma tombstone/floor global quando
   * a janela é recriada após eviction). -Infinity quando não há histórico descartado.
   */
  minTimestamp: number
  /** Server time (Date.now) of the last accepted request — for idle eviction. */
  lastSeenAt: number
}

export class CryptoAuthService {
  private config: CryptoAuthConfig
  private logger?: Logger

  /**
   * Replay defense: a monotonic counter nonce with a per-key SLIDING WINDOW
   * (like TLS/QUIC/AWS SigV4). For each public key we remember the highest
   * counter seen and a bounded set of recently-seen counters, once per counter
   * sequence (device) using the key. This accepts out-of-order concurrent
   * requests within the window, rejects replays and stale counters, uses
   * bounded memory (O(keys × lanes × window)), and needs no timer-based
   * cleanup. The check+mark is synchronous (no await between them), so there is
   * no TOCTOU race.
   */
  private windows: Map<string, NonceWindow> = new Map()
  /** Window width (counters behind `highest` still accepted). */
  private readonly NONCE_WINDOW = 128
  /** Máximo de sequências (aparelhos) lembradas por chave; ver `openLane`. */
  private readonly MAX_LANES = 8
  /** Cap on the number of tracked keys (anti-DoS); evict idle keys past this. */
  private readonly MAX_KEYS: number
  /** Idle keys older than this are evicted on insert pressure. */
  private readonly KEY_IDLE_MS = 24 * 60 * 60 * 1000
  /** Reject timestamps more than this far in the FUTURE (small clock-skew tolerance). */
  private readonly FUTURE_TOLERANCE_MS = 2_000

  /**
   * Tombstones de chaves evictadas: publicKey → floor de timestamp. Requests daquela chave
   * com timestamp <= floor são rejeitados, então a eviction NÃO reabre replay de requests
   * capturados antes dela. Só é necessária enquanto floor >= now - maxTimeDrift (depois
   * disso o próprio check de drift rejeita). Limitada a MAX_KEYS entradas.
   */
  private tombstones: Map<string, number> = new Map()
  /**
   * Floor global: quando uma tombstone precisa ser descartada por falta de espaço, seu
   * floor sobe para cá e passa a valer para toda chave SEM janela e SEM tombstone.
   * Mantém a garantia anti-replay com memória O(1) sob pressão extrema.
   */
  private globalFloor = -Infinity

  private rateLimiter?: RateLimiter
  private registeredKeys: Set<string>
  private defaultPermissions: string[]

  constructor(config: CryptoAuthConfig) {
    this.config = config
    this.logger = config.logger
    this.MAX_KEYS = Math.max(1, config.maxTrackedKeys ?? 100_000)
    this.registeredKeys = new Set(config.registeredKeys ?? [])
    this.defaultPermissions = config.defaultPermissions ?? ['read']
    if (config.rateLimitPerMinute && config.rateLimitPerMinute > 0) {
      this.rateLimiter = new RateLimiter({
        limit: config.rateLimitPerMinute,
        windowMs: 60_000,
        maxKeys: this.MAX_KEYS,
      })
    }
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

      const isAdmin = this.config.adminKeys.includes(publicKey)

      // Chaves não registradas (opt-out via allowUnregisteredKeys=false).
      if (
        this.config.allowUnregisteredKeys === false &&
        !isAdmin &&
        !this.registeredKeys.has(publicKey)
      ) {
        return { success: false, error: "Chave pública não registrada" }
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
      const floor = win ? win.minTimestamp : this.floorFor(publicKey, now)
      if (timestamp <= floor) {
        return { success: false, error: "Timestamp anterior ao estado anti-replay descartado (possível replay attack)" }
      }
      if (win) {
        for (const lane of win.lanes) {
          if (lane.seen.has(counter)) {
            return { success: false, error: "Nonce já utilizado (possível replay attack)" }
          }
          if (counter >= lane.lowest && counter <= lane.highest - this.NONCE_WINDOW) {
            return { success: false, error: "Nonce muito antigo (fora da janela)" }
          }
        }
      }

      // Rate limit por chave: só CONSULTA aqui (a cota é consumida após a assinatura
      // ser validada, para que requests forjados não bloqueiem o dono da chave).
      if (this.rateLimiter && this.rateLimiter.isLimited(publicKey, now)) {
        return { success: false, error: "Rate limit excedido para esta chave" }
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
      this.recordCounter(publicKey, counter, timestamp, now)
      this.rateLimiter?.hit(publicKey, now)

      const permissions = isAdmin ? ['admin', 'read', 'write', 'delete'] : [...this.defaultPermissions]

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
   * Record an accepted counter for a key: advance `highest` of its lane, slide
   * the window (drop counters that fell below `highest - NONCE_WINDOW`) and add
   * to `seen`. A counter far from every lane starts a new one.
   * Synchronous and bounded — no timers.
   */
  private recordCounter(publicKey: string, counter: number, timestamp: number, serverNow: number): void {
    let win = this.windows.get(publicKey)
    if (!win) {
      this.evictIfNeeded(serverNow)
      // Herda o floor de uma eventual tombstone (ou do floor global) para que requests
      // capturados antes da eviction continuem rejeitados após a janela ser recriada.
      const minTimestamp = this.floorFor(publicKey, serverNow)
      this.tombstones.delete(publicKey)
      win = { lanes: [], maxTimestamp: timestamp, minTimestamp, lastSeenAt: serverNow }
      this.windows.set(publicKey, win)
    }
    win.lastSeenAt = serverNow
    if (timestamp > win.maxTimestamp) win.maxTimestamp = timestamp

    const lane = win.lanes.find(l => Math.abs(counter - l.highest) <= this.NONCE_WINDOW)
      ?? this.openLane(win, counter, timestamp, serverNow)
    lane.seen.add(counter)
    if (timestamp > lane.maxTimestamp) lane.maxTimestamp = timestamp
    if (counter < lane.lowest) lane.lowest = counter
    if (counter > lane.highest) lane.highest = counter
    // Slide: forget counters that are now outside the window.
    const floor = lane.highest - this.NONCE_WINDOW
    if (lane.seen.size > this.NONCE_WINDOW + 1) {
      for (const c of lane.seen) if (c <= floor) lane.seen.delete(c)
    }
  }

  /**
   * Começa uma sequência nova. Esquecer uma sequência não reabre replay: se o
   * último timestamp dela já expirou, o check de drift recusa; senão, ele vira o
   * floor da chave.
   */
  private openLane(win: NonceWindow, counter: number, timestamp: number, serverNow: number): CounterLane {
    win.lanes = win.lanes.filter(l => l.maxTimestamp >= serverNow - this.config.maxTimeDrift)
    if (win.lanes.length >= this.MAX_LANES) {
      const oldest = win.lanes.reduce((a, b) => (b.maxTimestamp < a.maxTimestamp ? b : a))
      win.lanes = win.lanes.filter(l => l !== oldest)
      win.minTimestamp = Math.max(win.minTimestamp, oldest.maxTimestamp)
    }
    const lane: CounterLane = { lowest: counter, highest: counter, seen: new Set(), maxTimestamp: timestamp }
    win.lanes.push(lane)
    return lane
  }

  /** Floor de timestamp para uma chave sem janela ativa (tombstone ou floor global). */
  private floorFor(publicKey: string, serverNow: number): number {
    const expiredBefore = serverNow - this.config.maxTimeDrift
    const tomb = this.tombstones.get(publicKey)
    if (tomb !== undefined) {
      if (tomb >= expiredBefore) return tomb
      this.tombstones.delete(publicKey) // expirou: o check de drift já cobre
    }
    return this.globalFloor >= expiredBefore ? this.globalFloor : -Infinity
  }

  /** Remove uma janela, deixando uma tombstone se ainda houver risco de replay. */
  private dropWindow(key: string, win: NonceWindow, serverNow: number): void {
    this.windows.delete(key)
    const floor = Math.max(win.maxTimestamp, win.minTimestamp)
    // Requests com timestamp < now - maxTimeDrift já são rejeitados pelo drift check.
    if (floor < serverNow - this.config.maxTimeDrift) return
    while (this.tombstones.size >= this.MAX_KEYS) {
      const [oldKey, oldFloor] = this.tombstones.entries().next().value as [string, number]
      this.tombstones.delete(oldKey)
      if (oldFloor > this.globalFloor) this.globalFloor = oldFloor
    }
    this.tombstones.set(key, floor)
  }

  /**
   * Evict idle keys when the key table is at capacity (anti-DoS).
   * A eviction não reabre replay: ver `dropWindow` (tombstones + floor global).
   */
  private evictIfNeeded(serverNow: number): void {
    if (this.windows.size < this.MAX_KEYS) return
    let removed = 0
    for (const [key, win] of this.windows) {
      if (serverNow - win.lastSeenAt > this.KEY_IDLE_MS) {
        this.dropWindow(key, win, serverNow)
        removed++
      }
    }
    // If still full (all keys active), drop the oldest-seen to bound memory.
    if (this.windows.size >= this.MAX_KEYS) {
      let oldestKey: string | null = null
      let oldestWin: NonceWindow | null = null
      let oldest = Infinity
      for (const [key, win] of this.windows) {
        if (win.lastSeenAt < oldest) { oldest = win.lastSeenAt; oldestKey = key; oldestWin = win }
      }
      if (oldestKey && oldestWin) { this.dropWindow(oldestKey, oldestWin, serverNow); removed++ }
    }
    if (removed > 0) this.logger?.debug(`Evicted ${removed} idle/oldest nonce window(s)`)
  }

  /** @internal Test/diagnostic helper: size of a key's seen-window (all lanes). */
  getKeyWindowSize(publicKey: string): number {
    return this.windows.get(publicKey)?.lanes.reduce((sum, lane) => sum + lane.seen.size, 0) ?? 0
  }

  /**
   * Obter estatísticas do serviço
   */
  getStats() {
    return {
      trackedKeys: this.windows.size,
      tombstones: this.tombstones.size,
      nonceWindow: this.NONCE_WINDOW,
      adminKeys: this.config.adminKeys.length,
      maxTimeDrift: this.config.maxTimeDrift,
      rateLimitPerMinute: this.config.rateLimitPerMinute ?? 0,
      allowUnregisteredKeys: this.config.allowUnregisteredKeys !== false,
    }
  }
}
