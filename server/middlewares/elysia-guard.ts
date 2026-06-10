/**
 * Elysia guard utility (self-contained, no @core dependency)
 */

import { Elysia } from 'elysia'

/**
 * Create a guard middleware (blocking middleware that validates conditions)
 */
export function createGuard<TContext = unknown>(options: {
  name: string
  check: (context: TContext) => boolean | Promise<boolean>
  onFail: (set: unknown, context: TContext) => unknown
}) {
  return new Elysia({ name: options.name })
    .onBeforeHandle(async (ctx) => {
      const passed = await options.check(ctx as TContext)
      if (!passed) {
        return options.onFail((ctx as unknown as TContext & { set: unknown }).set, ctx as unknown as TContext)
      }
    })
}
