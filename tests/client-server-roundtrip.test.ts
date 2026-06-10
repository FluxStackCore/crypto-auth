/**
 * End-to-end roundtrip: a request signed the way the CLIENT signs it must
 * validate on the SERVER, and tampering with query/body must break validation.
 * This pins the client↔server message agreement the audit found broken.
 */
import { describe, test, expect, beforeEach } from 'vitest'
import { ed25519 } from '@noble/curves/ed25519'
import { bytesToHex } from '@noble/hashes/utils'
import { CryptoAuthService } from '../server/CryptoAuthService'
import { canonicalMessage } from '../shared/canonicalMessage'

function keypair() {
  const priv = ed25519.utils.randomPrivateKey()
  return { priv, pubHex: bytesToHex(ed25519.getPublicKey(priv)) }
}

/** Sign exactly like the client: nonce=counter, message=canonical(method,url,body). */
function signedRequest(
  kp: { priv: Uint8Array; pubHex: string },
  method: string, url: string, body: unknown, counter: number,
) {
  const timestamp = Date.now()
  const nonce = String(counter)
  const message = canonicalMessage(method, url, body)
  const full = `${kp.pubHex}:${timestamp}:${nonce}:${message}`
  const signature = bytesToHex(ed25519.sign(new TextEncoder().encode(full), kp.priv))
  return { publicKey: kp.pubHex, timestamp, nonce, signature, message }
}

/** What the SERVER reconstructs (helpers.buildMessage equivalent): path+query+body. */
function serverMessage(method: string, url: string, body: unknown) {
  const u = new URL(url, 'http://_')
  return canonicalMessage(method, u.pathname + u.search, body)
}

describe('client ↔ server signed-message roundtrip', () => {
  let svc: CryptoAuthService
  let kp: ReturnType<typeof keypair>
  let counter = 1
  beforeEach(() => {
    svc = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [] })
    kp = keypair()
    counter = Date.now()
  })

  test('GET with query validates', async () => {
    const req = signedRequest(kp, 'GET', 'https://api/x?page=2', undefined, counter++)
    const r = await svc.validateRequest({ ...req, message: serverMessage('GET', '/x?page=2', undefined) })
    expect(r.success).toBe(true)
  })

  test('POST with JSON body validates', async () => {
    const body = { amount: 10, to: 'bob' }
    const req = signedRequest(kp, 'POST', 'https://api/transfer', body, counter++)
    const r = await svc.validateRequest({ ...req, message: serverMessage('POST', '/transfer', body) })
    expect(r.success).toBe(true)
  })

  test('tampered query is REJECTED (server message differs)', async () => {
    const req = signedRequest(kp, 'GET', 'https://api/transfer?amount=10', undefined, counter++)
    // Attacker changes the query before it reaches the server.
    const r = await svc.validateRequest({ ...req, message: serverMessage('GET', '/transfer?amount=1000', undefined) })
    expect(r.success).toBe(false)
  })

  test('tampered body is REJECTED', async () => {
    const signedBody = { amount: 10 }
    const req = signedRequest(kp, 'POST', 'https://api/transfer', signedBody, counter++)
    const r = await svc.validateRequest({ ...req, message: serverMessage('POST', '/transfer', { amount: 999999 }) })
    expect(r.success).toBe(false)
  })
})
