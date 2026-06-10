/**
 * Tests for the client monotonic counter nonce (nextCounter).
 *
 * The server validates replay via a per-key sliding window, so the client must
 * emit a strictly-increasing, DENSE counter (so concurrent out-of-order requests
 * fall within the window), persisted across calls, and anchored above past
 * sessions on a storage reset.
 */
import { describe, test, expect } from 'vitest'
import { CryptoAuthClient } from '../client/CryptoAuthClient'

function nextN(client: any, n: number): number[] {
  return Array.from({ length: n }, () => Number(client.nextCounter()))
}

describe('CryptoAuthClient.nextCounter — monotonic dense counter', () => {
  test('is strictly increasing', () => {
    const c = new CryptoAuthClient({ autoInit: false }) as any
    const seq = nextN(c, 10)
    for (let i = 1; i < seq.length; i++) {
      expect(seq[i]).toBeGreaterThan(seq[i - 1])
    }
  })

  test('is dense (+1 steps) after the first value', () => {
    const c = new CryptoAuthClient({ autoInit: false }) as any
    const seq = nextN(c, 5)
    for (let i = 1; i < seq.length; i++) {
      expect(seq[i] - seq[i - 1]).toBe(1)
    }
  })

  test('persists across calls (no reset between requests)', () => {
    const c = new CryptoAuthClient({ autoInit: false }) as any
    const a = Number(c.nextCounter())
    const b = Number(c.nextCounter())
    expect(b).toBe(a + 1)
  })

  test('first value is time-anchored (above past sessions) on a fresh store', () => {
    const c = new CryptoAuthClient({ autoInit: false }) as any
    const first = Number(c.nextCounter())
    // Anchored on Date.now() ms → comfortably above any small counter a previous
    // (reset) session would have produced.
    expect(first).toBeGreaterThan(1e12)
  })

  test('after a storage wipe, restarts ABOVE nothing-known but stays usable', () => {
    const c = new CryptoAuthClient({ autoInit: false }) as any
    const before = Number(c.nextCounter())
    // Simulate storage reset (e.g. memory store lost on reload).
    c.storage.clear?.()
    const after = Number(c.nextCounter())
    // New anchor is time-based again; both are valid large integers.
    expect(Number.isInteger(after)).toBe(true)
    expect(after).toBeGreaterThan(1e12)
    expect(before).toBeGreaterThan(1e12)
  })
})
