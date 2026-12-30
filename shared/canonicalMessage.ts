/**
 * Canonical signed-message format — SHARED by client and server.
 *
 * The Ed25519 signature must cover the request in a way that BOTH sides
 * reconstruct identically, otherwise either (a) legitimate requests fail to
 * validate, or (b) parts of the request (body, query string) escape the
 * signature and can be tampered with by a MITM. The audit found exactly this:
 * the client signed `method:fullUrl:body` while the server validated
 * `method:pathname` (no query, no body).
 *
 * Canonical form: `METHOD:pathname+search:body`
 *  - METHOD uppercased
 *  - pathname + search (query string) — host is intentionally EXCLUDED, since it
 *    varies by proxy/origin and is not security-relevant to the route identity.
 *    A `:` in it is written as `%3A`, so the next `:` always starts the body:
 *    otherwise `/pay?to=bob:100` and `/pay?to=bob` + body `100` would sign alike
 *  - body: text as-is; bytes that are not valid UTF-8 (a file) as `sha256:<hex>`,
 *    because different bytes would decode to the same text (see `signableBody`)
 *
 * Keep this the single source of truth — never reconstruct the message ad hoc.
 */

import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex } from '@noble/hashes/utils'

/**
 * Fixed message signed during the Live Components (WebSocket) handshake.
 *
 * Unlike an HTTP request there is no method/url/body to bind, so the client
 * signs this constant purpose string together with timestamp+nonce. Using a
 * distinct, non-empty message means a Live-auth signature is NOT interchangeable
 * with an HTTP-request signature (which is `METHOD:path...`), and the
 * timestamp+nonce still provide anti-replay via the server's sliding window.
 */
export const LIVE_AUTH_MESSAGE = 'LIVE:auth'

/** Normalize any URL/path string to `pathname + search` (no host). */
export function toPathWithQuery(url: string): string {
  try {
    // Absolute URL → take path+query only.
    const u = new URL(url)
    return u.pathname + u.search
  } catch {
    // Relative path: parse against a dummy base to split path/query safely.
    try {
      const u = new URL(url, 'http://_')
      return u.pathname + u.search
    } catch {
      return url // last resort: use as-is
    }
  }
}

const HASH_PREFIX = 'sha256:'

/** O corpo como entra na assinatura. Texto que imita um hash também vira hash: um não passa pelo outro. */
export function signableBody(bytes: Uint8Array): string {
  try {
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
    if (!text.startsWith(HASH_PREFIX)) return text
  } catch {
    // Não é texto
  }
  return HASH_PREFIX + bytesToHex(sha256(bytes))
}

/** Serialize a request body deterministically for signing. */
export function serializeBody(body?: unknown): string {
  if (body === undefined || body === null || body === '') return ''
  if (typeof body === 'string') return body
  try {
    return JSON.stringify(body)
  } catch {
    return ''
  }
}

/**
 * Build the canonical message both sides sign/verify.
 * @param method HTTP method
 * @param url    full URL or relative path (will be reduced to path+query)
 * @param body   request body (string or JSON-serializable), optional
 */
export function canonicalMessage(method: string, url: string, body?: unknown): string {
  const m = (method || 'GET').toUpperCase()
  const pathQuery = toPathWithQuery(url).replace(/:/g, '%3A')
  const b = serializeBody(body)
  return b ? `${m}:${pathQuery}:${b}` : `${m}:${pathQuery}`
}
