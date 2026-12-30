/** Recarregar a página com a chave no sessionStorage mantém o usuário. */
import { Window } from 'happy-dom'
import { act, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { CryptoAuthClient } from '../client'
import { AuthProvider, LoginButton, useAuth, type AuthContextValue } from '../client/react'

let page: Window
beforeEach(() => {
  page = new Window({ url: 'http://localhost/' })
  vi.stubGlobal('window', page)
  vi.stubGlobal('document', page.document)
  vi.stubGlobal('sessionStorage', page.sessionStorage)
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
})
afterEach(() => vi.unstubAllGlobals())

/** Monta numa página nova; devolve o elemento e como sair dela. */
async function open(node: ReactNode) {
  const element = document.createElement('div')
  const root = createRoot(element)
  await act(async () => root.render(node))
  return { element, close: () => act(async () => root.unmount()) }
}

test('AuthProvider recupera a chave guardada, sem criar uma sozinho', async () => {
  let auth!: AuthContextValue
  const Probe = () => {
    auth = useAuth()
    return null
  }
  const app = (
    <AuthProvider config={{ storage: 'sessionStorage' }}>
      <Probe />
    </AuthProvider>
  )

  const first = await open(app)
  expect(auth.hasKeys).toBe(false)
  await act(async () => auth.createKeys())
  const publicKey = auth.keys?.publicKey
  await first.close()

  await open(app)
  expect(auth.keys?.publicKey).toBe(publicKey)
  expect(auth.client.getKeys()?.publicKey).toBe(publicKey)
})

test('LoginButton também', async () => {
  new CryptoAuthClient({ storage: 'sessionStorage' })
  const { element } = await open(
    <LoginButton authClient={new CryptoAuthClient({ storage: 'sessionStorage', autoInit: false })} />,
  )
  expect(element.textContent).toContain('Autenticado')
})
