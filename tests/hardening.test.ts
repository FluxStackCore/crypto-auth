/**
 * Endurecimento do crypto-auth (v1.1.0):
 * 1. AuthMiddleware e helpers (validateAuthSync) usam o body CRU na mensagem assinada
 * 2. x-timestamp validado com /^\d+$/ (parseInt aceitava '123abc')
 * 3. rateLimitPerMinute por chave pública (janela deslizante em memória)
 * 4. eviction da tabela anti-replay não reabre replay
 * 5. allowUnregisteredKeys / defaultPermissions
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { ed25519 } from '@noble/curves/ed25519'
import { bytesToHex } from '@noble/hashes/utils'
import { CryptoAuthService } from '../server/CryptoAuthService'
import { AuthMiddleware } from '../server/AuthMiddleware'
import { validateAuthSync, extractAuthHeaders, parseTimestampHeader } from '../server/middlewares/helpers'
import { canonicalMessage } from '../shared/canonicalMessage'
import { createCryptoAuthService } from '../server/createCryptoAuthService'

function newKeypair() {
  const priv = ed25519.utils.randomPrivateKey()
  const pub = ed25519.getPublicKey(priv)
  return { priv, pubHex: bytesToHex(pub) }
}

function sign(priv: Uint8Array, pubHex: string, timestamp: number, nonce: string, message = '') {
  const full = `${pubHex}:${timestamp}:${nonce}:${message}`
  return bytesToHex(ed25519.sign(new TextEncoder().encode(full), priv))
}

function makeReq(
  kp: { priv: Uint8Array; pubHex: string },
  over: Partial<{ timestamp: number; counter: number; message: string }> = {},
) {
  const timestamp = over.timestamp ?? Date.now()
  const nonce = String(over.counter ?? 1)
  const message = over.message ?? ''
  return { publicKey: kp.pubHex, timestamp, nonce, signature: sign(kp.priv, kp.pubHex, timestamp, nonce, message), message }
}

function signedHeaders(kp: ReturnType<typeof newKeypair>, method: string, pathQuery: string, rawBody: string, counter: number) {
  const timestamp = Date.now()
  const nonce = String(counter)
  const msg = canonicalMessage(method, pathQuery, rawBody)
  return {
    'x-public-key': kp.pubHex,
    'x-timestamp': String(timestamp),
    'x-nonce': nonce,
    'x-signature': sign(kp.priv, kp.pubHex, timestamp, nonce, msg),
  }
}

// ---------------------------------------------------------------------------
// 1. Body cru unificado
// ---------------------------------------------------------------------------

describe('mensagem assinada usa o body cru nos dois caminhos', () => {
  // Body com espaços/ordem que JSON.stringify(JSON.parse(raw)) NÃO reproduz.
  const raw = '{ "b": 2,  "a": 1 }'
  let svc: CryptoAuthService
  let kp: ReturnType<typeof newKeypair>

  beforeEach(() => {
    svc = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [] })
    kp = newKeypair()
    ;(globalThis as any).cryptoAuthService = svc
  })
  afterEach(() => { delete (globalThis as any).cryptoAuthService })

  test('helpers.validateAuthSync (Request) valida assinatura sobre body cru', async () => {
    const headers = signedHeaders(kp, 'POST', '/api/items?x=1', raw, 1)
    const req = new Request('http://localhost/api/items?x=1', { method: 'POST', headers, body: raw })
    expect((await validateAuthSync(req)).success).toBe(true)
  })

  test('AuthMiddleware com rawBody valida (mesmo com body já parseado)', async () => {
    const headers = signedHeaders(kp, 'POST', '/api/items?x=1', raw, 2)
    const mw = new AuthMiddleware(svc)
    const res = await mw.authenticate({
      path: '/api/items?x=1', method: 'POST', headers, body: JSON.parse(raw), rawBody: raw,
    })
    expect(res.success).toBe(true)
  })

  test('AuthMiddleware com Request usa o mesmo helper (body lido do clone)', async () => {
    const headers = signedHeaders(kp, 'POST', '/api/items?x=1', raw, 3)
    const request = new Request('http://localhost/api/items?x=1', { method: 'POST', headers, body: raw })
    const mw = new AuthMiddleware(svc)
    const res = await mw.authenticate({ path: '/api/items', method: 'POST', headers, request })
    expect(res.success).toBe(true)
    // o body original continua legível pelo handler
    expect(await request.text()).toBe(raw)
  })

  test('mesma assinatura: ambos os caminhos concordam (replay do mesmo counter é rejeitado no 2º)', async () => {
    const headers = signedHeaders(kp, 'POST', '/api/items', raw, 4)
    const req = new Request('http://localhost/api/items', { method: 'POST', headers, body: raw })
    expect((await validateAuthSync(req)).success).toBe(true)
    const mw = new AuthMiddleware(svc)
    const res = await mw.authenticate({ path: '/api/items', method: 'POST', headers, rawBody: raw })
    expect(res.success).toBe(false)
    expect(res.error).toMatch(/replay|utilizado/i)
  })
})

// ---------------------------------------------------------------------------
// 2. Timestamp estrito
// ---------------------------------------------------------------------------

describe('x-timestamp estrito', () => {
  const base = { 'x-public-key': 'a'.repeat(64), 'x-nonce': '1', 'x-signature': 'b'.repeat(128) }

  test('helpers.extractAuthHeaders rejeita "123abc"', () => {
    const req = new Request('http://localhost/', { headers: { ...base, 'x-timestamp': `${Date.now()}abc` } })
    expect(extractAuthHeaders(req)).toBeNull()
  })

  test('helpers.extractAuthHeaders rejeita negativos/decimais/espaços', () => {
    // (espaços nas pontas são removidos pelo próprio `Headers`; testados direto abaixo)
    for (const ts of ['-1', '1.5', '1e12', '0x10', '']) {
      const req = new Request('http://localhost/', { headers: { ...base, 'x-timestamp': ts } })
      expect(extractAuthHeaders(req)).toBeNull()
    }
  })

  test('parseTimestampHeader rejeita espaços e sufixos', () => {
    for (const ts of [' 123', '123 ', '123abc', '+123']) expect(parseTimestampHeader(ts)).toBeNull()
    expect(parseTimestampHeader('123')).toBe(123)
  })

  test('helpers.extractAuthHeaders aceita dígitos puros', () => {
    const req = new Request('http://localhost/', { headers: { ...base, 'x-timestamp': '1700000000000' } })
    expect(extractAuthHeaders(req)?.timestamp).toBe(1700000000000)
  })

  test('AuthMiddleware rejeita "123abc" como headers ausentes/inválidos', async () => {
    const svc = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [] })
    const spy = vi.spyOn(svc, 'validateRequest')
    const mw = new AuthMiddleware(svc)
    const res = await mw.authenticate({ path: '/', method: 'GET', headers: { ...base, 'x-timestamp': `${Date.now()}abc` } })
    expect(res.success).toBe(false)
    expect(spy).not.toHaveBeenCalled()
  })
})

// ---------------------------------------------------------------------------
// 3. Rate limit por chave
// ---------------------------------------------------------------------------

describe('rateLimitPerMinute', () => {
  beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(new Date('2026-09-26T00:00:00Z')) })
  afterEach(() => { vi.useRealTimers() })

  test('bloqueia acima do limite por chave e libera após a janela deslizar', async () => {
    const svc = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [], rateLimitPerMinute: 3 })
    const kp = newKeypair()
    let c = 1
    for (let i = 0; i < 3; i++) expect((await svc.validateRequest(makeReq(kp, { counter: c++ }))).success).toBe(true)
    const blocked = await svc.validateRequest(makeReq(kp, { counter: c++ }))
    expect(blocked.success).toBe(false)
    expect(blocked.error).toMatch(/rate limit/i)

    // outra chave não é afetada
    expect((await svc.validateRequest(makeReq(newKeypair(), { counter: 1 }))).success).toBe(true)

    vi.advanceTimersByTime(60_001)
    expect((await svc.validateRequest(makeReq(kp, { counter: c++ }))).success).toBe(true)
  })

  test('assinaturas inválidas não consomem a cota da chave (sem lockout por spoof)', async () => {
    const svc = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [], rateLimitPerMinute: 2 })
    const kp = newKeypair()
    const attacker = newKeypair()
    for (let i = 1; i <= 5; i++) {
      const forged = { ...makeReq(attacker, { counter: i }), publicKey: kp.pubHex }
      expect((await svc.validateRequest(forged)).success).toBe(false)
    }
    expect((await svc.validateRequest(makeReq(kp, { counter: 1 }))).success).toBe(true)
  })

  test('0/undefined desativa o limite', async () => {
    const svc = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [] })
    const kp = newKeypair()
    for (let i = 1; i <= 200; i++) expect((await svc.validateRequest(makeReq(kp, { counter: i }))).success).toBe(true)
  })
})

// ---------------------------------------------------------------------------
// 4. Eviction não reabre replay
// ---------------------------------------------------------------------------

describe('eviction da tabela anti-replay', () => {
  beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(new Date('2026-09-26T00:00:00Z')) })
  afterEach(() => { vi.useRealTimers() })

  test('replay de chave evictada é rejeitado; request novo da mesma chave é aceito', async () => {
    const svc = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [], maxTrackedKeys: 2 })
    const a = newKeypair(), b = newKeypair(), c = newKeypair()
    const captured = makeReq(a, { counter: 1 })
    expect((await svc.validateRequest(captured)).success).toBe(true)
    vi.advanceTimersByTime(10)
    expect((await svc.validateRequest(makeReq(b, { counter: 1 }))).success).toBe(true)
    vi.advanceTimersByTime(10)
    expect((await svc.validateRequest(makeReq(c, { counter: 1 }))).success).toBe(true) // evicta A

    expect((await svc.validateRequest({ ...captured })).success).toBe(false)

    vi.advanceTimersByTime(10)
    expect((await svc.validateRequest(makeReq(a, { counter: 2 }))).success).toBe(true)
  })

  test('mesmo com overflow das tombstones o replay continua bloqueado (floor global)', async () => {
    const svc = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [], maxTrackedKeys: 1 })
    const a = newKeypair(), b = newKeypair(), c = newKeypair()
    const captured = makeReq(a, { counter: 1 })
    expect((await svc.validateRequest(captured)).success).toBe(true)
    vi.advanceTimersByTime(10)
    expect((await svc.validateRequest(makeReq(b, { counter: 1 }))).success).toBe(true) // evicta A
    vi.advanceTimersByTime(10)
    expect((await svc.validateRequest(makeReq(c, { counter: 1 }))).success).toBe(true) // evicta B (tombstone A sai)

    expect((await svc.validateRequest({ ...captured })).success).toBe(false)
  })
})

// ---------------------------------------------------------------------------
// 5. Chaves não registradas / permissões default
// ---------------------------------------------------------------------------

describe('allowUnregisteredKeys / defaultPermissions', () => {
  test('default (compat): chave autogerada é aceita com ["read"]', async () => {
    const svc = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [] })
    const res = await svc.validateRequest(makeReq(newKeypair()))
    expect(res.success).toBe(true)
    expect(res.user?.permissions).toEqual(['read'])
  })

  test('defaultPermissions customizável', async () => {
    const svc = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [], defaultPermissions: [] })
    const res = await svc.validateRequest(makeReq(newKeypair()))
    expect(res.success).toBe(true)
    expect(res.user?.permissions).toEqual([])
  })

  test('allowUnregisteredKeys=false rejeita chave desconhecida e aceita registrada/admin', async () => {
    const reg = newKeypair(), admin = newKeypair(), stranger = newKeypair()
    const svc = new CryptoAuthService({
      maxTimeDrift: 60_000,
      adminKeys: [admin.pubHex],
      allowUnregisteredKeys: false,
      registeredKeys: [reg.pubHex],
    })
    const r1 = await svc.validateRequest(makeReq(stranger))
    expect(r1.success).toBe(false)
    expect(r1.error).toMatch(/não registrada/)
    expect((await svc.validateRequest(makeReq(reg))).success).toBe(true)
    expect((await svc.validateRequest(makeReq(admin))).user?.isAdmin).toBe(true)
  })
})

describe('createCryptoAuthService (liga a config declarativa ao serviço)', () => {
  test('repassa rateLimitPerMinute, allowUnregisteredKeys, defaultPermissions e registeredKeys', async () => {
    const reg = newKeypair()
    const svc = createCryptoAuthService({
      maxTimeDrift: 60_000,
      adminKeys: [],
      rateLimitPerMinute: 1,
      allowUnregisteredKeys: false,
      defaultPermissions: ['read', 'comment'],
      registeredKeys: [reg.pubHex],
    })
    const ok = await svc.validateRequest(makeReq(reg, { counter: 1 }))
    expect(ok.user?.permissions).toEqual(['read', 'comment'])
    expect((await svc.validateRequest(makeReq(reg, { counter: 2 }))).error).toMatch(/rate limit/i)
    expect((await svc.validateRequest(makeReq(newKeypair()))).success).toBe(false)
  })
})
