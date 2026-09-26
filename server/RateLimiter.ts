/**
 * Rate limiter por chave com janela deslizante (sliding log) em memória.
 *
 * - Memória limitada: no máximo `limit` timestamps por chave e `maxKeys` chaves
 *   (ao exceder, a chave menos recentemente usada é descartada — ordem de inserção do Map).
 * - Estado apenas em memória: reinicia no restart e NÃO é compartilhado entre instâncias.
 */

export interface RateLimiterOptions {
  /** Máximo de hits permitidos dentro de `windowMs`. */
  limit: number
  /** Largura da janela em ms. */
  windowMs: number
  /** Máximo de chaves rastreadas. */
  maxKeys: number
}

export class RateLimiter {
  private hits = new Map<string, number[]>()

  constructor(private readonly opts: RateLimiterOptions) {}

  /** Remove hits fora da janela e devolve a lista (ou undefined). */
  private prune(key: string, now: number): number[] | undefined {
    const list = this.hits.get(key)
    if (!list) return undefined
    const floor = now - this.opts.windowMs
    let i = 0
    while (i < list.length && list[i]! <= floor) i++
    if (i > 0) list.splice(0, i)
    if (list.length === 0) {
      this.hits.delete(key)
      return undefined
    }
    return list
  }

  /** true se a chave já atingiu o limite na janela atual (não consome cota). */
  isLimited(key: string, now: number): boolean {
    const list = this.prune(key, now)
    return !!list && list.length >= this.opts.limit
  }

  /** Registra um hit para a chave. */
  hit(key: string, now: number): void {
    const list = this.prune(key, now)
    if (list) {
      list.push(now)
      if (list.length > this.opts.limit) list.shift()
      // move para o fim (LRU simples via ordem de inserção)
      this.hits.delete(key)
      this.hits.set(key, list)
      return
    }
    if (this.hits.size >= this.opts.maxKeys) {
      const oldest = this.hits.keys().next().value
      if (oldest !== undefined) this.hits.delete(oldest)
    }
    this.hits.set(key, [now])
  }

  /** Quantidade de chaves rastreadas (diagnóstico). */
  get size(): number {
    return this.hits.size
  }
}
