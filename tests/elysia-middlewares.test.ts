/**
 * Middlewares num Elysia de verdade: a rota protegida responde 401/403 sem
 * credencial válida, e o corpo entregue ao handler é o corpo que foi assinado.
 */
import { describe, test, expect, beforeEach, afterEach } from 'vitest'
import { Elysia, t } from 'elysia'
import { ed25519 } from '@noble/curves/ed25519'
import { bytesToHex } from '@noble/hashes/utils'
import { CryptoAuthService } from '../server/CryptoAuthService'
import { canonicalMessage } from '../shared/canonicalMessage'
import { AuthMiddleware } from '../server/AuthMiddleware'
import {
  cryptoAuthRequired, cryptoAuthAdmin, cryptoAuthPermissions, cryptoAuthOptional, getCryptoAuthUser,
} from '../server/middlewares'

const newKey = () => {
  const priv = ed25519.utils.randomPrivateKey()
  return { priv, pub: bytesToHex(ed25519.getPublicKey(priv)) }
}
type Key = ReturnType<typeof newKey>

const user = newKey()
const admin = newKey()
let nonce = 0

/** `signedBody` = o que foi assinado; `body` = o que é enviado. */
function signed(key: Key, method: string, path: string, body?: string, signedBody = body ?? '') {
  const timestamp = Date.now()
  const n = String(++nonce)
  const full = `${key.pub}:${timestamp}:${n}:${canonicalMessage(method, path, signedBody)}`
  return new Request(`http://localhost${path}`, {
    method,
    body,
    headers: {
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      'x-public-key': key.pub,
      'x-timestamp': String(timestamp),
      'x-nonce': n,
      'x-signature': bytesToHex(ed25519.sign(new TextEncoder().encode(full), key.priv)),
    },
  })
}
const anonymous = (path: string, method = 'GET') => new Request(`http://localhost${path}`, { method })

beforeEach(() => {
  ;(globalThis as any).cryptoAuthService = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [admin.pub] })
})
afterEach(() => { delete (globalThis as any).cryptoAuthService })

describe('rota protegida', () => {
  test('required: 401 sem assinatura, 200 com ela', async () => {
    const app = new Elysia().use(cryptoAuthRequired()).get('/x', ({ request }) => getCryptoAuthUser(request)?.publicKey)
    expect((await app.handle(anonymous('/x'))).status).toBe(401)
    const ok = await app.handle(signed(user, 'GET', '/x'))
    expect(ok.status).toBe(200)
    expect(await ok.text()).toBe(user.pub)
  })

  test('admin: 401 anônimo, 403 usuário comum, 200 admin', async () => {
    const app = new Elysia().use(cryptoAuthAdmin()).get('/x', () => 'ok')
    expect((await app.handle(anonymous('/x'))).status).toBe(401)
    expect((await app.handle(signed(user, 'GET', '/x'))).status).toBe(403)
    expect((await app.handle(signed(admin, 'GET', '/x'))).status).toBe(200)
  })

  test('optional: deixa passar e informa o usuário', async () => {
    const app = new Elysia().use(cryptoAuthOptional()).get('/x', ({ request }) => getCryptoAuthUser(request)?.publicKey ?? 'ninguém')
    expect(await (await app.handle(anonymous('/x'))).text()).toBe('ninguém')
    expect(await (await app.handle(signed(user, 'GET', '/x'))).text()).toBe(user.pub)
  })

  test('vale dentro de group e não vaza para as outras rotas', async () => {
    const app = new Elysia()
      .get('/livre', () => 'ok')
      .group('/a', (g) => g.use(cryptoAuthRequired()).get('/x', () => 'a'))
      .group('/b', (g) => g.use(cryptoAuthRequired()).get('/x', () => 'b'))
      .get('/livre2', () => 'ok')
    expect((await app.handle(anonymous('/livre'))).status).toBe(200)
    expect((await app.handle(anonymous('/livre2'))).status).toBe(200)
    expect((await app.handle(anonymous('/a/x'))).status).toBe(401)
    expect((await app.handle(anonymous('/b/x'))).status).toBe(401)
  })

  test('protege as rotas de um plugin registrado depois', async () => {
    const app = new Elysia().use(cryptoAuthRequired()).use(new Elysia().get('/x', () => 'ok'))
    expect((await app.handle(anonymous('/x'))).status).toBe(401)
  })

  test('permissões diferentes na mesma app não se confundem', async () => {
    const app = new Elysia()
      .use(new Elysia().use(cryptoAuthPermissions([])).get('/leve', () => 'ok'))
      .use(new Elysia().use(cryptoAuthPermissions(['editar'])).get('/editar', () => 'ok'))
    expect((await app.handle(signed(user, 'GET', '/leve'))).status).toBe(200)
    expect((await app.handle(signed(user, 'GET', '/editar'))).status).toBe(403)
  })

  test('dois middlewares na mesma rota: a segunda leitura não é replay', async () => {
    const app = new Elysia().use(cryptoAuthRequired()).use(cryptoAuthAdmin()).get('/x', () => 'ok')
    expect((await app.handle(signed(admin, 'GET', '/x'))).status).toBe(200)
    expect((await app.handle(signed(user, 'GET', '/x'))).status).toBe(403)
  })

  test('a mesma assinatura enviada duas vezes é recusada', async () => {
    const app = new Elysia().use(cryptoAuthRequired()).get('/x', () => 'ok')
    const req = signed(user, 'GET', '/x')
    const copy = req.clone()
    expect((await app.handle(req)).status).toBe(200)
    expect((await app.handle(copy)).status).toBe(401)
  })
})

describe('corpo assinado', () => {
  const app = () => new Elysia().use(cryptoAuthRequired())
    .post('/x', ({ body }) => body, { body: t.Object({ valor: t.Number() }) })
  const raw = '{ "valor":  10 }'

  test('corpo íntegro passa e chega ao handler', async () => {
    const res = await app().handle(signed(user, 'POST', '/x', raw))
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ valor: 10 })
  })

  test.each([['corpo trocado', raw], ['assinatura de corpo vazio', '']])('%s é recusado', async (_n, assinado) => {
    const res = await app().handle(signed(user, 'POST', '/x', '{"valor":9999}', assinado))
    expect(res.status).toBe(401)
  })

  test('corpo consumido antes, sem cópia: recusa em vez de tratar como vazio', async () => {
    const early = new Elysia()
      .onParse(async ({ request }) => await request.json())
      .use(cryptoAuthRequired())
      .post('/x', ({ body }) => body)
    expect((await early.handle(signed(user, 'POST', '/x', '{"valor":9999}', ''))).status).toBe(401)
  })

  test('AuthMiddleware com request já consumido recusa', async () => {
    const req = signed(user, 'POST', '/x', '{"valor":9999}', '')
    await req.text()
    const mw = new AuthMiddleware((globalThis as any).cryptoAuthService)
    const res = await mw.authenticate({ path: '/x', method: 'POST', headers: Object.fromEntries(req.headers), request: req })
    expect(res.success).toBe(false)
  })
})
