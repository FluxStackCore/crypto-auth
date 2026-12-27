# @fluxstack/plugin-crypto-auth

Autenticação **Ed25519** para FluxStack, sem sessões: a chave privada fica no browser e cada
request é assinado (`publicKey:timestamp:nonce:METHOD:path+query:body`, com `:` da URL como `%3A`). O servidor valida a
assinatura, o drift de tempo e um nonce monotônico com janela deslizante (anti-replay).

Especificação completa (formato da mensagem, handshake Live, storage da chave, autorização):
**[SPEC.md](./SPEC.md)**.

## Instalação

```bash
bun add @fluxstack/plugin-crypto-auth @fluxstack/config @fluxstack/live elysia @noble/curves@1 @noble/hashes@1
```

`react` só é necessário para os componentes de `@fluxstack/plugin-crypto-auth/client`.

## Uso rápido

```ts
import { cryptoAuthConfig, createCryptoAuthService, cryptoAuthRequired } from '@fluxstack/plugin-crypto-auth'

const service = createCryptoAuthService(cryptoAuthConfig, logger)
;(globalThis as any).cryptoAuthService = service   // usado pelos middlewares Elysia

app.use(cryptoAuthRequired()).post('/api/items', handler)
```

Se usar `AuthMiddleware` direto, passe o **body cru** (`rawBody`) ou o `request` original —
nunca só o body parseado.

## Configuração (env)

| Variável | Default | Descrição |
|---|---|---|
| `CRYPTO_AUTH_MAX_TIME_DRIFT` | `300000` | Idade máxima do timestamp (ms) |
| `CRYPTO_AUTH_ADMIN_KEYS` | `[]` | Chaves admin (`admin`, `read`, `write`, `delete`) |
| `CRYPTO_AUTH_RATE_LIMIT` | `100` | Requests autenticados/min por chave (0 = off) |
| `CRYPTO_AUTH_ALLOW_UNREGISTERED_KEYS` | `true` | Aceitar qualquer chave válida |
| `CRYPTO_AUTH_REGISTERED_KEYS` | `[]` | Chaves aceitas quando o item acima é `false` |
| `CRYPTO_AUTH_DEFAULT_PERMISSIONS` | `read` | Permissões de chaves não-admin |
| `CRYPTO_AUTH_SESSION_TIMEOUT`, `CRYPTO_AUTH_NONCE_LENGTH` | — | **Deprecadas**, sem efeito |

## Limitações de segurança (leia antes de usar em produção)

- **Autenticado ≠ identificado.** Uma assinatura válida prova apenas a **posse** de uma chave
  privada. Qualquer pessoa gera um par novo em milissegundos; com `allowUnregisteredKeys=true`
  (default) toda chave nova vira um usuário com `defaultPermissions`. Para controle de acesso
  real use `adminKeys`/`registeredKeys` + `allowUnregisteredKeys=false`, ou associe a chave a
  uma conta no seu domínio.
- **Estado anti-replay e rate limit só em memória.** Reiniciar o processo zera as janelas de
  nonce: um request capturado nos últimos `maxTimeDrift` ms pode ser reenviado logo após o
  restart. Com **várias instâncias** atrás de um balanceador, cada uma tem sua tabela — o mesmo
  request pode ser aceito uma vez por instância, e o rate limit vale por instância. Mitigue com
  `maxTimeDrift` curto e sticky sessions. Um store externo (ex.: Redis) não foi exposto porque a
  checagem+marcação precisa ser atômica e hoje é síncrona; exigiria um compare-and-set atômico
  (script Lua) e tornaria a validação assíncrona.
- **Eviction.** A tabela é limitada (`maxTrackedKeys`, default 100 000). Chaves evictadas deixam
  uma tombstone com o maior timestamp aceito, então a eviction não reabre replay; sob pressão
  extrema o floor vira global e requests de chaves novas com timestamp antigo são rejeitados.
- **Vários aparelhos.** A mesma chave funciona em até 8 aparelhos ou abas ao mesmo tempo. Acima
  disso, um request que chegar atrasado pode ser recusado; o seguinte passa.
- **Chave no browser.** Com `storage: 'localStorage'` a chave é legível por qualquer XSS. Prefira
  `memory` ou `sessionStorage` (ver SPEC §5).
- **Sem TLS não há segurança.** A assinatura protege integridade, não confidencialidade.

## Testes

```bash
bun install
bun run test        # vitest
bun run typecheck
bun run build       # dist/, roda sozinho antes do npm publish
```

Licença: MIT.
