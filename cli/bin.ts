#!/usr/bin/env bun
/** `bunx crypto-auth-route <nome>`: gera um arquivo de rotas protegidas. */
import { parseArgs } from 'node:util'
import { makeProtectedRouteCommand } from './make-protected-route.command'

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    auth: { type: 'string', short: 'a', default: 'required' },
    output: { type: 'string', short: 'o', default: 'app/server/routes' },
    force: { type: 'boolean', short: 'f', default: false },
  },
})

await makeProtectedRouteCommand.handler(positionals, values, { workingDir: process.cwd() })
