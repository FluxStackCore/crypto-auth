# Changelog

## 1.3.2 — 2027-01-02

### Corrigido
- `npm install` falhava num projeto com o `@fluxstack/live` 0.15 (`ERESOLVE`). Agora aceita qualquer `0.x` a partir da 0.10.

## 1.3.1 — 2027-01-01

### Mudou
- Aceita o `@fluxstack/live` 0.14.

## 1.3.0 — 2026-12-30

### Mudou
- **Atenção:** `AuthProvider`, `useAuth`, `LoginButton`, `ProtectedRoute` e `withAuth` saíram de `/client`. Troque o
  import por `@fluxstack/plugin-crypto-auth/client/react`.

### Corrigido
- `@fluxstack/plugin-crypto-auth/client` exigia `react` instalado, mesmo para usar só o `CryptoAuthClient`.
- O pacote traz tipos gerados (`.d.ts`). Antes o `tsc` lia o código-fonte e falhava com `moduleResolution: nodenext`.
- `npm pack` sempre monta `dist/` antes de empacotar.
- Pede `@fluxstack/config` 1.1 ou mais novo: os tipos gerados usam os dele.
- Aceita o `@fluxstack/live` 0.13.

## 1.2.0 — 2026-12-30

### Adicionado
- `cryptoAuthPlugin`, para registrar com `.use()` no FluxStack. Com ele, `new CryptoAuthLiveProvider()`
  dispensa o serviço. `CRYPTO_AUTH_ENABLED=false` passa a valer: as rotas protegidas recusam todos.
- `bunx crypto-auth-route <nome>` gera um arquivo de rotas. O comando `flux crypto-auth:make:route`, que
  aparecia nos exemplos, nunca chegou à CLI do FluxStack.
- `restoreKeys()` no cliente: a chave em uso ou a guardada, sem criar outra.
- Aceita `@fluxstack/live` 0.12.

### Corrigido
- `AuthProvider` e `LoginButton` não achavam a chave guardada em `sessionStorage` ao recarregar a página.
- Aba duplicada com `sessionStorage` tinha os primeiros pedidos recusados como repetidos. O nonce agora é de
  cada instância do cliente. **Atenção:** o servidor precisa ser 1.1.0 ou mais novo.
- `auth.fetch` perdia headers passados como `Headers` e recusava `FormData`, `URLSearchParams` e bytes.
  **Atenção:** para enviar arquivos, atualize cliente e servidor; texto e JSON não mudam. Sem corpo, não
  envia mais `Content-Type`.
- Rota gerada com hífen no nome (`my-posts`) não compilava.

## 1.1.0 — 2026-12-27

### Segurança
- **Os middlewares não protegiam nenhuma rota:** `cryptoAuthRequired`, `cryptoAuthAdmin`,
  `cryptoAuthPermissions` e `cryptoAuthOptional` só agiam dentro do próprio plugin, e a rota do
  app respondia 200 sem credencial. Agora valem nas rotas registradas depois do `.use()`.
  **Atenção ao atualizar:** rotas que respondiam sem assinatura passam a dar 401/403.
- Dois `cryptoAuthPermissions` com permissões diferentes não são mais tratados como o mesmo plugin.
- Corpo já consumido não é mais conferido como se fosse vazio: o corpo cru é guardado antes do
  parse, e sem ele a requisição é recusada (`readRawBody` lança).
- Vários middlewares na mesma rota validam a assinatura uma vez só (a segunda parecia replay).
- **Separador ambíguo na assinatura:** `:` no path ou na query é assinado como `%3A`. Antes,
  `/pay?to=bob:100` e `/pay?to=bob` com body `100` tinham a mesma assinatura. **Atenção:** para
  URLs com `:`, cliente e servidor precisam estar os dois na 1.1.0; as demais não mudam.
- **Body cru unificado:** `AuthMiddleware` agora monta a mensagem assinada com o mesmo helper
  dos middlewares Elysia (`server/middlewares/helpers.ts`). Novos campos em `RequestContext`:
  `request` (usa path+query da URL e o body lido de um clone) e `rawBody`. `body` parseado
  ficou `@deprecated` (re-serializar com `JSON.stringify` diverge do que o client assinou).
- **Timestamp estrito:** `x-timestamp` só é aceito se casar `/^\d+$/` (antes `parseInt`
  aceitava `'123abc'`). Parser único (`parseAuthHeaders`) para os dois caminhos.
- **Eviction não reabre replay:** ao evictar uma chave da tabela anti-replay fica uma
  tombstone com o maior timestamp aceito; requests com timestamp <= floor são rejeitados.
  Se as tombstones estourarem, o floor sobe para um floor global (memória O(1)).
- **Rate limit por chave:** `rateLimitPerMinute` (janela deslizante em memória, limitada em
  chaves). Assinaturas inválidas não consomem cota (sem lockout por spoof da chave pública).
- **Chaves não registradas:** novas opções `allowUnregisteredKeys` (default `true`, compat),
  `registeredKeys` e `defaultPermissions` (default `['read']`).

### Corrigido
- **Mesma chave em dois aparelhos:** o mais antigo ficava preso em "Nonce muito antigo" assim que
  o outro fazia um request. O servidor agora acompanha uma sequência por aparelho (até 8 por chave).
- Importar a raiz do pacote não exige mais `react`, que é opcional (só `/client` usa).
- O pacote funciona em Node: as entradas têm JavaScript compilado em `dist/`. O Bun segue lendo o
  TypeScript. Testes e arquivos de CI saíram do pacote publicado.

### Adicionado
- `createCryptoAuthService(config, logger?)` — liga a config declarativa ao serviço.
- `RateLimiter`, `parseTimestampHeader`, `parseAuthHeaders`, `readRawBody`.
- Opção `maxTrackedKeys` no serviço (default 100 000).
- `getStats()` inclui `tombstones`, `rateLimitPerMinute`, `allowUnregisteredKeys`.
- Scripts `test` (`vitest run`) e `typecheck`; README.md, LICENSE (MIT), CHANGELOG.md.

### Deprecado
- Config `sessionTimeout` e `nonceLength`: nunca foram usadas (plugin stateless; nonce é
  counter). Mantidas só para não quebrar o tipo `CryptoAuthConfig`; saem numa major.
