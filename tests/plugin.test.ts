/** `cryptoAuthPlugin`: o que `plugin:add` manda registrar com `.use()`. */
import { afterEach, describe, expect, test, vi } from 'vitest'
import { Elysia } from 'elysia'
import { cryptoAuthConfig, CryptoAuthLiveProvider, cryptoAuthPlugin, cryptoAuthRequired } from '../index'
import { CryptoAuthClient } from '../client/CryptoAuthClient'

const logger = { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }
const status = async (request: Request) =>
  (await new Elysia().use(cryptoAuthRequired()).get('/perfil', () => 'ok').handle(request)).status

async function signed(): Promise<Request> {
  let request: Request | undefined
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    request = new Request(url, init)
    return new Response()
  })
  await new CryptoAuthClient().fetch('http://localhost/perfil')
  vi.unstubAllGlobals()
  return request as Request
}

afterEach(() => {
  Reflect.deleteProperty(globalThis, 'cryptoAuthService')
  vi.restoreAllMocks()
})

describe('cryptoAuthPlugin', () => {
  test('registrado, os middlewares e o Live conferem assinaturas', async () => {
    await cryptoAuthPlugin.setup({ logger })
    expect(await status(await signed())).toBe(200)
    expect(await status(new Request('http://localhost/perfil'))).toBe(401)
    expect(await new CryptoAuthLiveProvider().authenticate(new CryptoAuthClient().getLiveAuthCredentials())).not.toBeNull()
  })

  test('desligado ou não registrado, ninguém entra', async () => {
    expect(await status(await signed())).toBe(401)
    expect(await new CryptoAuthLiveProvider().authenticate(new CryptoAuthClient().getLiveAuthCredentials())).toBeNull()
    vi.spyOn(cryptoAuthConfig, 'enabled', 'get').mockReturnValue(false)
    await cryptoAuthPlugin.setup({ logger })
    expect(await status(await signed())).toBe(401)
  })
})
