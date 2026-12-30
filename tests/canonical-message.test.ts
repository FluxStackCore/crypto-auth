/**
 * Tests for the canonical signed-message format shared by client and server.
 * Guards against the audit finding: client and server reconstructing the
 * message differently (body/query escaping the signature).
 */
import { describe, test, expect } from 'vitest'
import { canonicalMessage, serializeBody, toPathWithQuery, signableBody } from '../shared/canonicalMessage'

describe('canonicalMessage', () => {
  test('absolute and relative URLs reduce to the same path+query', () => {
    const abs = canonicalMessage('GET', 'https://api.example.com/users?page=2')
    const rel = canonicalMessage('GET', '/users?page=2')
    expect(abs).toBe(rel)
    expect(abs).toBe('GET:/users?page=2')
  })

  test('query string IS part of the signed message (anti-forgery)', () => {
    const a = canonicalMessage('GET', '/transfer?amount=10&to=bob')
    const b = canonicalMessage('GET', '/transfer?amount=1000&to=bob')
    expect(a).not.toBe(b) // changing the query changes the message → sig won't match
  })

  test('body IS part of the signed message', () => {
    const a = canonicalMessage('POST', '/transfer', { amount: 10 })
    const b = canonicalMessage('POST', '/transfer', { amount: 1000 })
    expect(a).not.toBe(b)
    expect(a).toBe('POST:/transfer:{"amount":10}')
  })

  test('method is case-normalized', () => {
    expect(canonicalMessage('post', '/x')).toBe(canonicalMessage('POST', '/x'))
  })

  test('string body passes through unchanged', () => {
    expect(canonicalMessage('PUT', '/x', 'raw-body')).toBe('PUT:/x:raw-body')
  })

  test('empty/no body omits the trailing segment', () => {
    expect(canonicalMessage('GET', '/x')).toBe('GET:/x')
    expect(canonicalMessage('GET', '/x', '')).toBe('GET:/x')
    expect(canonicalMessage('GET', '/x', null)).toBe('GET:/x')
  })

  test('":" da URL não se confunde com o separador do body', () => {
    // Antes as duas viravam `POST:/pay?to=bob:100`: dava para mover o fim da query para o body.
    const inQuery = canonicalMessage('POST', '/pay?to=bob:100')
    const inBody = canonicalMessage('POST', '/pay?to=bob', '100')
    expect(inQuery).not.toBe(inBody)
    expect(canonicalMessage('POST', '/a:b', 'c')).not.toBe(canonicalMessage('POST', '/a', 'b:c'))
    // só muda para URL com ":"; o body segue intacto
    expect(inBody).toBe('POST:/pay?to=bob:100')
    expect(inQuery).toBe('POST:/pay?to=bob%3A100')
  })

  test('toPathWithQuery strips the host', () => {
    expect(toPathWithQuery('https://h.com/a/b?q=1')).toBe('/a/b?q=1')
  })

  test('serializeBody is deterministic for objects', () => {
    expect(serializeBody({ a: 1 })).toBe('{"a":1}')
    expect(serializeBody('s')).toBe('s')
    expect(serializeBody(undefined)).toBe('')
  })
})

describe('signableBody', () => {
  const bytes = (text: string) => new TextEncoder().encode(text)

  test('texto fica como está; arquivo vira hash', () => {
    expect(signableBody(bytes('{"a":"é"}'))).toBe('{"a":"é"}')
    expect(signableBody(new Uint8Array([255]))).toMatch(/^sha256:[0-9a-f]{64}$/)
    expect(signableBody(new Uint8Array([255]))).not.toBe(signableBody(new Uint8Array([254])))
  })

  test('um texto igual ao hash de um arquivo não tem a mesma assinatura', () => {
    const signed = signableBody(new Uint8Array([255]))
    expect(signableBody(bytes(signed))).not.toBe(signed)
  })
})
