/** O nonce do cliente: uma sequência por instância, que o servidor nunca aceita duas vezes. */
import { afterEach, describe, expect, test, vi } from 'vitest'
import { CryptoAuthClient } from '../client/CryptoAuthClient'
import { CryptoAuthService } from '../server/CryptoAuthService'
import { LIVE_AUTH_MESSAGE } from '../shared/canonicalMessage'

class FakeStorage {
  constructor(readonly items = new Map<string, string>()) {}
  getItem = (key: string) => this.items.get(key) ?? null
  setItem = (key: string, value: string) => void this.items.set(key, value)
  removeItem = (key: string) => void this.items.delete(key)
}

const tab = (storage: FakeStorage) => {
  vi.stubGlobal('sessionStorage', storage)
  return new CryptoAuthClient({ storage: 'sessionStorage' })
}
const nonces = (client: CryptoAuthClient, count: number) =>
  Array.from({ length: count }, () => Number(client.getLiveAuthCredentials().nonce))

afterEach(() => vi.unstubAllGlobals())

describe('nonce do CryptoAuthClient', () => {
  test('cresce de um em um, para pedidos fora de ordem caberem na janela do servidor', () => {
    const [first = 0, ...rest] = nonces(new CryptoAuthClient(), 5)
    expect(rest).toEqual([first + 1, first + 2, first + 3, first + 4])
    expect(Number.isSafeInteger(first)).toBe(true)
  })

  test('aba duplicada e página recarregada têm a própria sequência, com a mesma chave', async () => {
    const service = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [] })
    const send = (credentials: ReturnType<CryptoAuthClient['getLiveAuthCredentials']>) =>
      service.validateRequest({ ...credentials, message: LIVE_AUTH_MESSAGE })

    const original = new FakeStorage()
    const first = tab(original)
    await send(first.getLiveAuthCredentials())
    // Ao duplicar a aba, o navegador copia o sessionStorage.
    const tabs = [first, tab(new FakeStorage(new Map(original.items))), tab(original)]
    expect(new Set(tabs.map((client) => client.getKeys()?.publicKey)).size).toBe(1)

    for (let round = 0; round < 5; round++) {
      for (const client of tabs) {
        const credentials = client.getLiveAuthCredentials()
        expect((await send(credentials)).success).toBe(true)
        expect((await send(credentials)).success).toBe(false) // copiado, nunca vale de novo
      }
    }
  })
})
