/** `bunx crypto-auth-route <nome>` gera um arquivo que compila. */
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { afterAll, expect, test } from 'vitest'
import ts from 'typescript'

// Dentro do pacote, para os imports das rotas geradas resolverem.
const dir = mkdtempSync(join(import.meta.dirname, 'rotas-'))
afterAll(() => rmSync(dir, { recursive: true, force: true }))

const run = (...args: string[]) =>
  spawnSync('bun', [join(import.meta.dirname, '../cli/bin.ts'), ...args, '--output', '.'], { cwd: dir, encoding: 'utf-8' })

test.each(['required', 'admin', 'optional', 'public'])('--auth %s, com hífen no nome', (auth) => {
  const name = `my-${auth}`
  expect(run(name, '--auth', auth).status).toBe(0)
  const file = join(dir, `${name}.routes.ts`)
  const source = readFileSync(file, 'utf-8')
  expect(source).toContain(`export const my${auth[0]?.toUpperCase()}${auth.slice(1)}Routes = new Elysia({ prefix: '/${name}' })`)
  expect(source).not.toContain('any')

  const program = ts.createProgram([file], {
    strict: true,
    noEmit: true,
    skipLibCheck: true,
    target: ts.ScriptTarget.ESNext,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    types: ['node'],
  })
  const errors = ts.getPreEmitDiagnostics(program).map((d) => ts.flattenDiagnosticMessageText(d.messageText, '\n'))
  expect(errors).toEqual([])
}, 60_000)

test('recusa nome e tipo inválidos, e não sobrescreve sem --force', () => {
  expect(run().status).toBe(1)
  expect(run('2fa').status).toBe(1)
  expect(run('posts', '--auth', 'outra').status).toBe(1)
  expect(run('posts').status).toBe(0)
  expect(run('posts').status).toBe(1)
  expect(run('posts', '--force').status).toBe(0)
}, 60_000)
