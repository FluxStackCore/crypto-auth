/** `auth.fetch` aceita o que o `fetch` aceita, e o servidor confere o corpo que realmente chegou. */
import { afterAll, beforeAll, describe, expect, test, vi } from 'vitest'
import { Elysia } from 'elysia'
import { CryptoAuthClient } from '../client/CryptoAuthClient'
import { CryptoAuthService, cryptoAuthRequired } from '../server'

const url = 'http://localhost/eco'
let service: CryptoAuthService
const app = new Elysia()
  .use(cryptoAuthRequired())
  .get('/eco', ({ request }) => ({ tipo: request.headers.get('content-type') }))
  .post('/eco', async ({ body, request }) => ({
    teste: request.headers.get('x-teste'),
    tipo: request.headers.get('content-type'),
    corpo: body instanceof ArrayBuffer ? [...new Uint8Array(body)] : body,
  }))
  .post('/arquivo', async ({ body }) => [...new Uint8Array(await (body as { arquivo: File }).arquivo.arrayBuffer())])

/** O que sai do navegador; os testes de adulteração mexem aqui no meio do caminho. */
let caminho = (request: Request): Request | Promise<Request> => request

beforeAll(() => {
  service = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [] })
  Object.assign(globalThis, { cryptoAuthService: service })
  vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => app.handle(await caminho(new Request(input, init))))
})
afterAll(() => {
  vi.unstubAllGlobals()
  Reflect.deleteProperty(globalThis, 'cryptoAuthService')
})

const enviar = async (init: RequestInit, to = url) => {
  const response = await new CryptoAuthClient().fetch(to, { method: 'POST', ...init })
  return { status: response.status, body: response.ok ? await response.json() : undefined }
}

describe('CryptoAuthClient.fetch', () => {
  test('texto continua saindo como JSON', async () => {
    expect((await enviar({ body: '{"a":1}' })).body).toMatchObject({ corpo: { a: 1 }, tipo: 'application/json' })
  })

  test.each([
    ['Headers', new Headers({ 'x-teste': 'ok' })],
    ['lista de pares', [['x-teste', 'ok']] as [string, string][]],
    ['objeto', { 'x-teste': 'ok' }],
  ])('mantém os headers passados como %s', async (_nome, headers) => {
    expect((await enviar({ body: '{}', headers })).body.teste).toBe('ok')
  })

  test('o Content-Type escolhido vale, com qualquer combinação de maiúsculas', async () => {
    expect((await enviar({ body: 'oi', headers: { 'content-type': 'text/plain' } })).body).toMatchObject({
      corpo: 'oi',
      tipo: 'text/plain',
    })
  })

  test('sem corpo, não inventa Content-Type', async () => {
    const response = await new CryptoAuthClient().fetch(url)
    expect(await response.json()).toEqual({ tipo: null })
  })

  test('URLSearchParams', async () => {
    expect((await enviar({ body: new URLSearchParams({ a: '1' }) })).body.corpo).toEqual({ a: '1' })
  })

  const binario = new Uint8Array([0, 255, 254, 128, 10])
  test('FormData com arquivo binário chega inteiro', async () => {
    const form = new FormData()
    form.set('arquivo', new File([binario], 'a.bin'))
    expect(await enviar({ body: form }, 'http://localhost/arquivo')).toEqual({ status: 200, body: [...binario] })
  })

  test('bytes, inclusive com BOM no início', async () => {
    const headers = { 'content-type': 'application/octet-stream' }
    expect((await enviar({ body: binario, headers })).body.corpo).toEqual([...binario])
    expect((await enviar({ body: '\uFEFFoi', headers })).status).toBe(200)
  })

  test('trocar um byte do arquivo no caminho invalida a assinatura', async () => {
    // Em UTF-8, 255 e 254 são inválidos e viram o mesmo caractere: a troca não pode passar por isso.
    caminho = (request) => new Request(request, { body: new Uint8Array([0, 254, 254, 128, 10]) })
    try {
      expect((await enviar({ body: binario })).status).toBe(401)
    } finally {
      caminho = (request) => request
    }
  })
})
