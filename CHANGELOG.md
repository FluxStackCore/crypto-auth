# Changelog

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
