import { defineConfig } from 'tsup'

// JS para Node e bundlers, e os tipos para todos; o Bun lê o TypeScript direto (condição `bun` do exports).
// Uma entrada por módulo público, para `./server/*` e `./cli/*` resolverem.
export default defineConfig({
  entry: ['index.ts', 'config/index.ts', 'client/index.ts', 'client/react.ts', 'server/**/*.ts', 'cli/*.ts'],
  format: ['esm'],
  dts: true,
  clean: true,
  outDir: 'dist',
})
