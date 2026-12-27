/**
 * Security tests for CryptoAuthService (server-side Ed25519 validation).
 *
 * The replay defense uses a MONOTONIC COUNTER NONCE with a SLIDING WINDOW per
 * public key (like TLS/QUIC/AWS SigV4): the server keeps the highest counter
 * seen and a window of recently-seen counters, so it can accept out-of-order
 * concurrent requests within the window while rejecting replays and old values
 * — with bounded memory (O(keys × window)) and no timer-based cleanup.
 *
 * Covers the audit findings: concurrent replay (TOCTOU), future timestamps,
 * unbounded growth (memory DoS), and brittle client-timestamp cleanup.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { ed25519 } from '@noble/curves/ed25519'
import { bytesToHex } from '@noble/hashes/utils'
import { CryptoAuthClient } from '../client/CryptoAuthClient'
import { CryptoAuthService } from '../server/CryptoAuthService'
import { LIVE_AUTH_MESSAGE } from '../shared/canonicalMessage'

function newKeypair() {
  const priv = ed25519.utils.randomPrivateKey()
  const pub = ed25519.getPublicKey(priv)
  return { priv, pubHex: bytesToHex(pub) }
}

/** Sign with the counter nonce as a string (the wire format). */
function sign(priv: Uint8Array, pubHex: string, timestamp: number, nonce: string, message = '') {
  const full = `${pubHex}:${timestamp}:${nonce}:${message}`
  return bytesToHex(ed25519.sign(new TextEncoder().encode(full), priv))
}

function makeReq(
  kp: { priv: Uint8Array; pubHex: string },
  over: Partial<{ timestamp: number; counter: number; message: string }> = {},
) {
  const timestamp = over.timestamp ?? Date.now()
  const counter = over.counter ?? 1
  const nonce = String(counter)
  const message = over.message ?? ''
  return {
    publicKey: kp.pubHex,
    timestamp,
    nonce,
    signature: sign(kp.priv, kp.pubHex, timestamp, nonce, message),
    message,
  }
}

describe('CryptoAuthService — monotonic nonce + sliding window', () => {
  let svc: CryptoAuthService
  let kp: ReturnType<typeof newKeypair>

  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-06-10T00:00:00Z'))
    svc = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [] })
    kp = newKeypair()
  })
  afterEach(() => { vi.useRealTimers() })

  test('accepts a fresh counter', async () => {
    expect((await svc.validateRequest(makeReq(kp, { counter: 1 }))).success).toBe(true)
  })

  test('accepts strictly increasing counters', async () => {
    for (let c = 1; c <= 5; c++) {
      expect((await svc.validateRequest(makeReq(kp, { counter: c }))).success).toBe(true)
    }
  })

  // --- Replay ------------------------------------------------------------------
  test('rejects sequential replay of the same counter', async () => {
    expect((await svc.validateRequest(makeReq(kp, { counter: 7 }))).success).toBe(true)
    expect((await svc.validateRequest(makeReq(kp, { counter: 7 }))).success).toBe(false)
  })

  test('rejects concurrent identical requests (exactly one wins)', async () => {
    const req = makeReq(kp, { counter: 3 })
    const results = await Promise.all([
      svc.validateRequest({ ...req }),
      svc.validateRequest({ ...req }),
      svc.validateRequest({ ...req }),
    ])
    expect(results.filter(r => r.success).length).toBe(1)
  })

  // --- Sliding window (out-of-order tolerance) --------------------------------
  test('accepts out-of-order counters within the window', async () => {
    expect((await svc.validateRequest(makeReq(kp, { counter: 10 }))).success).toBe(true)
    // 8 and 9 arrive late but are within the window behind 10 → accepted once.
    expect((await svc.validateRequest(makeReq(kp, { counter: 8 }))).success).toBe(true)
    expect((await svc.validateRequest(makeReq(kp, { counter: 9 }))).success).toBe(true)
    // but replaying 8 is still rejected
    expect((await svc.validateRequest(makeReq(kp, { counter: 8 }))).success).toBe(false)
  })

  test('rejects counters that fell out of the window (too old)', async () => {
    const W = (svc as any).NONCE_WINDOW ?? 128
    const first = makeReq(kp, { counter: 1 })
    expect((await svc.validateRequest(first)).success).toBe(true)
    for (const counter of [W, W + 50, W + 51]) {
      expect((await svc.validateRequest(makeReq(kp, { counter }))).success).toBe(true)
    }
    // 1 já saiu da janela, e 2 foi pulado: os dois são antigos nesta sequência
    expect((await svc.validateRequest({ ...first })).success).toBe(false)
    expect((await svc.validateRequest(makeReq(kp, { counter: 2 }))).error).toMatch(/muito antigo/)
  })

  // --- Mesma chave em vários aparelhos ------------------------------------------
  /** Aparelho com a chave importada; a contagem começa no relógio dele. */
  function device() {
    const client = new CryptoAuthClient({ autoInit: false })
    client.importPrivateKey(bytesToHex(kp.priv))
    return () => ({ ...client.getLiveAuthCredentials(), message: LIVE_AUTH_MESSAGE })
  }

  test('o aparelho mais antigo continua funcionando depois que outro usa a mesma chave', async () => {
    const phone = device()
    expect((await svc.validateRequest(phone())).success).toBe(true)
    vi.advanceTimersByTime(10_000)
    const laptop = device()
    for (let i = 0; i < 5; i++) {
      expect(await svc.validateRequest(laptop())).toMatchObject({ success: true })
      expect(await svc.validateRequest(phone())).toMatchObject({ success: true })
    }
  })

  test('com vários aparelhos, nenhum request aceito pode ser repetido', async () => {
    const W = (svc as any).NONCE_WINDOW as number
    const devices = Array.from({ length: 20 }, () => {
      vi.advanceTimersByTime(1_000)
      return device()
    })
    const captured = []
    for (let round = 0; round < 3; round++) {
      for (const next of devices) {
        vi.advanceTimersByTime(5)
        const req = next()
        captured.push(req)
        expect(await svc.validateRequest(req)).toMatchObject({ success: true })
      }
    }
    for (const req of captured) expect((await svc.validateRequest({ ...req })).success).toBe(false)
    // memória por chave continua limitada
    expect(svc.getKeyWindowSize(kp.pubHex)).toBeLessThanOrEqual(8 * (W + 1))
    expect((svc as any).windows.get(kp.pubHex).lanes.length).toBeLessThanOrEqual(8)
  })

  // --- Bounded memory ----------------------------------------------------------
  test('window memory per key is bounded (no unbounded Map growth)', async () => {
    const W = (svc as any).NONCE_WINDOW ?? 128
    // Feed well past the window so it must slide; W*3 proves the bound without
    // signing thousands of (slow) Ed25519 messages.
    for (let c = 1; c <= W * 3; c++) {
      await svc.validateRequest(makeReq(kp, { counter: c }))
    }
    const seenSize = (svc as any).getKeyWindowSize?.(kp.pubHex)
    expect(seenSize).toBeLessThanOrEqual(W + 1)
  })

  // --- Timestamp ---------------------------------------------------------------
  test('rejects a future timestamp (any future, beyond a tiny tolerance)', async () => {
    expect((await svc.validateRequest(makeReq(kp, { counter: 1, timestamp: Date.now() + 30_000 }))).success).toBe(false)
  })

  test('rejects a too-old timestamp beyond drift', async () => {
    expect((await svc.validateRequest(makeReq(kp, { counter: 1, timestamp: Date.now() - 5 * 60_000 }))).success).toBe(false)
  })

  test('accepts a slightly past timestamp within drift', async () => {
    expect((await svc.validateRequest(makeReq(kp, { counter: 1, timestamp: Date.now() - 30_000 }))).success).toBe(true)
  })

  // --- Isolation between keys --------------------------------------------------
  test('counters are tracked per public key', async () => {
    const kp2 = newKeypair()
    expect((await svc.validateRequest(makeReq(kp, { counter: 5 }))).success).toBe(true)
    // kp2 with counter=5 is independent → accepted
    expect((await svc.validateRequest(makeReq(kp2, { counter: 5 }))).success).toBe(true)
  })
})
