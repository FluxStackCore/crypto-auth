/**
 * Tests for the Live Components (WebSocket) auth handshake via CryptoAuthLiveProvider.
 *
 * Audit pendency: the provider validated WITHOUT a message and defaulted
 * timestamp/nonce, so the signature covered nothing and replay protection was
 * effectively disabled. The handshake now signs a fixed purpose message
 * (LIVE_AUTH_MESSAGE) with a real timestamp+counter, validated by the service's
 * sliding window.
 */
import { describe, test, expect, beforeEach } from 'vitest'
import { ed25519 } from '@noble/curves/ed25519'
import { bytesToHex } from '@noble/hashes/utils'
import { CryptoAuthService } from '../server/CryptoAuthService'
import { CryptoAuthLiveProvider } from '../server/CryptoAuthLiveProvider'
import { CryptoAuthClient } from '../client/CryptoAuthClient'
import { LIVE_AUTH_MESSAGE } from '../shared/canonicalMessage'

function keypair() {
  const priv = ed25519.utils.randomPrivateKey()
  return { priv, pubHex: bytesToHex(ed25519.getPublicKey(priv)) }
}

/** Sign the Live handshake exactly as the client should. */
function liveCreds(kp: { priv: Uint8Array; pubHex: string }, counter: number, timestamp = Date.now()) {
  const nonce = String(counter)
  const full = `${kp.pubHex}:${timestamp}:${nonce}:${LIVE_AUTH_MESSAGE}`
  const signature = bytesToHex(ed25519.sign(new TextEncoder().encode(full), kp.priv))
  return { publicKey: kp.pubHex, signature, timestamp, nonce }
}

describe('CryptoAuthLiveProvider — WebSocket handshake', () => {
  let svc: CryptoAuthService
  let provider: CryptoAuthLiveProvider
  let kp: ReturnType<typeof keypair>
  let counter = 1

  beforeEach(() => {
    svc = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [] })
    provider = new CryptoAuthLiveProvider(svc)
    kp = keypair()
    counter = Date.now()
  })

  test('authenticates a valid signed handshake', async () => {
    const ctx = await provider.authenticate(liveCreds(kp, counter++))
    expect(ctx).not.toBeNull()
    // Use the cross-version accessor (`user` exists in both old/new live APIs).
    const session = (ctx as any).session ?? (ctx as any).user
    expect(session?.id).toBe(kp.pubHex)
  })

  test('rejects when publicKey/signature missing', async () => {
    expect(await provider.authenticate({})).toBeNull()
    expect(await provider.authenticate({ publicKey: kp.pubHex })).toBeNull()
  })

  test('rejects a bad signature', async () => {
    const creds = liveCreds(kp, counter++)
    creds.signature = creds.signature.replace(/^./, c => (c === 'a' ? 'b' : 'a'))
    expect(await provider.authenticate(creds)).toBeNull()
  })

  test('rejects a signature made for an HTTP request (not interchangeable)', async () => {
    // Sign an HTTP-style message instead of LIVE_AUTH_MESSAGE.
    const timestamp = Date.now()
    const nonce = String(counter++)
    const full = `${kp.pubHex}:${timestamp}:${nonce}:GET:/users`
    const signature = bytesToHex(ed25519.sign(new TextEncoder().encode(full), kp.priv))
    const ctx = await provider.authenticate({ publicKey: kp.pubHex, signature, timestamp, nonce })
    expect(ctx).toBeNull()
  })

  test('rejects replay of the same handshake (nonce reuse)', async () => {
    const creds = liveCreds(kp, counter++)
    expect(await provider.authenticate({ ...creds })).not.toBeNull()
    expect(await provider.authenticate({ ...creds })).toBeNull()
  })

  test('rejects a stale timestamp', async () => {
    const creds = liveCreds(kp, counter++, Date.now() - 5 * 60_000)
    expect(await provider.authenticate(creds)).toBeNull()
  })

  test('requires timestamp and nonce (no silent defaults)', async () => {
    // A signature without a matching timestamp/nonce must not pass.
    const creds = liveCreds(kp, counter++)
    expect(await provider.authenticate({ publicKey: creds.publicKey, signature: creds.signature })).toBeNull()
  })

  test('maps admin keys to the admin role', async () => {
    const adminSvc = new CryptoAuthService({ maxTimeDrift: 60_000, adminKeys: [kp.pubHex] })
    const adminProvider = new CryptoAuthLiveProvider(adminSvc)
    const ctx = await adminProvider.authenticate(liveCreds(kp, counter++))
    // hasRole() exists across live versions; avoids coupling to session/user shape.
    expect((ctx as any).hasRole('admin')).toBe(true)
  })

  // End-to-end: client.getLiveAuthCredentials() must authenticate on the server.
  test('client-generated Live credentials authenticate on the server', async () => {
    const client = new CryptoAuthClient({ autoInit: true }) as any
    const creds = client.getLiveAuthCredentials()
    expect(creds.publicKey).toBeTruthy()
    expect(creds.signature).toBeTruthy()
    const ctx = await provider.authenticate(creds)
    expect(ctx).not.toBeNull()
  })

  test('two client handshakes are not replayable (distinct counters)', async () => {
    const client = new CryptoAuthClient({ autoInit: true }) as any
    const c1 = client.getLiveAuthCredentials()
    const c2 = client.getLiveAuthCredentials()
    expect(c1.nonce).not.toBe(c2.nonce)
    expect(await provider.authenticate(c1)).not.toBeNull()
    expect(await provider.authenticate(c2)).not.toBeNull()
    // replay c1 → rejected
    expect(await provider.authenticate({ ...c1 })).toBeNull()
  })
})
