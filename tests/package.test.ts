/** O pacote como quem instala o recebe: tipos gerados e `/client` sem React. Lê `dist/`; `bun run test` o monta antes. */
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { afterAll, describe, expect, test } from 'vitest'
import ts from 'typescript'
import pkg from '../package.json'

const root = join(import.meta.dirname, '..')
// Dentro do pacote, para o nome dele resolver pelos `exports`.
const dir = mkdtempSync(join(import.meta.dirname, 'pacote-'))
afterAll(() => rmSync(dir, { recursive: true, force: true }))

const entries = Object.entries(pkg.exports).filter(([name]) => !name.includes('*'))

/** Os pacotes que um arquivo carrega, seguindo os imports relativos. */
function packagesOf(file: string, seen = new Set<string>()): string[] {
  if (seen.has(file)) return []
  seen.add(file)
  const path = ['', '.ts', '.tsx', '/index.ts'].map((end) => file + end).find((name) => /\.[jt]sx?$/.test(name) && existsSync(name))
  if (!path) throw new Error(`não achei ${file}`)
  // Sem os tipos: `import type` não chega a quem executa.
  const { outputText } = ts.transpileModule(readFileSync(path, 'utf-8'), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ESNext, jsx: ts.JsxEmit.ReactJSX },
    fileName: path,
  })
  return ts
    .preProcessFile(outputText)
    .importedFiles.flatMap(({ fileName }) => (fileName.startsWith('.') ? packagesOf(join(dirname(path), fileName), seen) : [fileName]))
}

describe('pacote publicado', () => {
  test.each(entries)('%s: tipos gerados e arquivos no lugar', (_name, target) => {
    expect(target.types).toMatch(/^\.\/dist\/.+\.d\.ts$/)
    for (const file of Object.values(target)) expect(existsSync(join(root, file)), file).toBe(true)
  })

  test.each(['.', './client', './server', './config'] as const)('%s não precisa de React', (name) => {
    for (const file of [pkg.exports[name].bun, pkg.exports[name].default]) {
      expect(packagesOf(join(root, file)).filter((used) => used.startsWith('react'))).toEqual([])
    }
  })

  test.each([
    ['bundler', ts.ModuleKind.ESNext, ts.ModuleResolutionKind.Bundler],
    ['nodenext', ts.ModuleKind.NodeNext, ts.ModuleResolutionKind.NodeNext],
  ])('tsc com moduleResolution %s', (name, module, moduleResolution) => {
    const file = join(dir, `${name}.ts`)
    writeFileSync(
      file,
      `import { cryptoAuthPlugin, cryptoAuthConfig } from '@fluxstack/plugin-crypto-auth'
import { CryptoAuthClient } from '@fluxstack/plugin-crypto-auth/client'
import { AuthProvider, useAuth } from '@fluxstack/plugin-crypto-auth/client/react'
import { cryptoAuthRequired } from '@fluxstack/plugin-crypto-auth/server'
import { CryptoAuthService } from '@fluxstack/plugin-crypto-auth/server/CryptoAuthService'
import { makeProtectedRouteCommand } from '@fluxstack/plugin-crypto-auth/cli/make-protected-route.command'
const enabled: boolean = cryptoAuthConfig.enabled // tem padrão: nunca undefined
const key: string = new CryptoAuthClient().initialize().publicKey
// @ts-expect-error os tipos chegam: não viraram any
const wrong: number = new CryptoAuthClient().initialize().publicKey
export { cryptoAuthPlugin, AuthProvider, useAuth, cryptoAuthRequired, CryptoAuthService, makeProtectedRouteCommand, enabled, key, wrong }
`,
    )
    const options = { strict: true, noEmit: true, skipLibCheck: true, target: ts.ScriptTarget.ES2022, module, moduleResolution, types: ['node'] }
    const errors = ts.getPreEmitDiagnostics(ts.createProgram([file], options))
    expect(errors.map((error) => ts.flattenDiagnosticMessageText(error.messageText, '\n'))).toEqual([])
  }, 60_000)
})
