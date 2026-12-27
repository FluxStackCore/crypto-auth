# @fluxstack/plugin-crypto-auth

**Login sem senha e sem sessão: o navegador assina cada pedido.**

O usuário tem um par de chaves Ed25519. A privada fica no navegador e nunca é enviada; o servidor recebe a pública e confere a assinatura. Não há senha para vazar nem tabela de sessões para manter.

Feito para [FluxStack](https://github.com/FluxStackCore/FluxStack) e para qualquer app [Elysia](https://elysiajs.com). Também autentica Live Components.

> Leia as [limitações de segurança](#limitações-de-segurança) antes de usar em produção. A principal: no padrão, **qualquer chave válida entra**.

## Instalação

```bash
bun add @fluxstack/plugin-crypto-auth @fluxstack/config @fluxstack/live elysia @noble/curves@1 @noble/hashes@1
```

`react` só é necessário para os componentes de `@fluxstack/plugin-crypto-auth/client`.

## Uso

No servidor:

```ts
import { Elysia } from 'elysia'
import {
  createCryptoAuthService,
  cryptoAuthConfig,
  cryptoAuthRequired,
  getCryptoAuthUser,
} from '@fluxstack/plugin-crypto-auth'

// Os middlewares encontram o serviço por aqui.
Object.assign(globalThis, { cryptoAuthService: createCryptoAuthService(cryptoAuthConfig) })

const app = new Elysia()
  .get('/api/status', () => 'aberta')
  .use(cryptoAuthRequired()) // vale para as rotas registradas depois desta linha
  .get('/api/perfil', ({ request }) => ({ chave: getCryptoAuthUser(request)?.publicKey }))
  .listen(3000)
```

No navegador, troque `fetch` pelo do cliente:

```ts
import { CryptoAuthClient } from '@fluxstack/plugin-crypto-auth/client'

const auth = new CryptoAuthClient() // cria o par de chaves
const resposta = await auth.fetch('/api/perfil') // vai assinado
```

| Middleware | Deixa passar |
|---|---|
| `cryptoAuthRequired()` | Quem assinou |
| `cryptoAuthAdmin()` | Chaves de `CRYPTO_AUTH_ADMIN_KEYS` |
| `cryptoAuthPermissions(['write'])` | Quem tem todas as permissões da lista |
| `cryptoAuthOptional()` | Todos, e identifica quem assinou |

Se usar o `AuthMiddleware` direto, passe o **corpo cru** (`rawBody`) ou o `request` original, nunca só o corpo já interpretado: é ele que foi assinado.

### A chave do usuário

O cliente guarda a chave em memória, e um reload cria outra. Para mantê-la, use `new CryptoAuthClient({ storage: 'sessionStorage' })` ou deixe o usuário levar a sua com `exportPrivateKey()` e `importPrivateKey()`. `clearKeys()` é o logout.

### Live Components

No servidor, registre `new CryptoAuthLiveProvider(service)` com `liveServer.useAuth(...)`; em um projeto FluxStack, com `registerAuthProvider(...)` de `@core/server/live`. No navegador, autentique a conexão com as credenciais de `auth.getLiveAuthCredentials()`.

## O que é assinado

```text
publicKey:timestamp:nonce:METHOD:path+query:body
```

Os `:` da URL entram como `%3A`. O servidor confere a assinatura, a idade do pedido e o nonce, um número que só cresce, com uma janela para os que chegam fora de ordem. Um pedido copiado não é aceito de novo.

O formato completo, o handshake dos Live Components, o armazenamento da chave e a autorização estão no **[SPEC.md](./SPEC.md)**.

## Configuração

| Variável | Padrão | Para que serve |
|---|---|---|
| `CRYPTO_AUTH_ALLOW_UNREGISTERED_KEYS` | `true` | Aceita qualquer chave válida |
| `CRYPTO_AUTH_REGISTERED_KEYS` | `[]` | Chaves aceitas quando a opção acima é `false` |
| `CRYPTO_AUTH_ADMIN_KEYS` | `[]` | Chaves com `admin`, `read`, `write` e `delete` |
| `CRYPTO_AUTH_DEFAULT_PERMISSIONS` | `read` | Permissões das demais chaves |
| `CRYPTO_AUTH_MAX_TIME_DRIFT` | `300000` | Idade máxima de um pedido, em ms |
| `CRYPTO_AUTH_RATE_LIMIT` | `100` | Pedidos autenticados por minuto e por chave; `0` desliga |

`CRYPTO_AUTH_SESSION_TIMEOUT` e `CRYPTO_AUTH_NONCE_LENGTH` estão obsoletas e não têm efeito.

## Limitações de segurança

- **Autenticado não é identificado.** Uma assinatura válida prova só a **posse** de uma chave, e qualquer pessoa gera um par novo em milissegundos. Com `CRYPTO_AUTH_ALLOW_UNREGISTERED_KEYS=true`, que é o padrão, toda chave nova vira um usuário com as permissões padrão. Para controlar o acesso de verdade, cadastre as chaves aceitas e mude a opção para `false`, ou associe cada chave a uma conta do seu sistema.
- **A proteção contra repetição e o limite de pedidos ficam em memória.** Reiniciar o processo zera as janelas de nonce: um pedido capturado nos últimos `CRYPTO_AUTH_MAX_TIME_DRIFT` ms pode ser reenviado logo depois. Com **várias instâncias**, cada uma tem a sua tabela: o mesmo pedido pode ser aceito uma vez em cada, e o limite vale por instância. Reduza o tempo máximo e use sticky sessions. Não há opção de guardar isso fora (Redis, por exemplo): conferir e marcar o nonce precisa ser uma operação atômica, e hoje ela é síncrona.
- **A tabela de chaves tem limite** (`maxTrackedKeys`, 100.000 por padrão). Ao descartar uma chave, o servidor guarda o maior timestamp aceito dela, então o descarte não reabre a repetição. Sob pressão extrema esse piso passa a valer para todos, e pedidos de chaves novas com timestamp antigo são recusados.
- **Vários aparelhos.** A mesma chave funciona em até 8 aparelhos ou abas ao mesmo tempo. Acima disso, um pedido que chegar atrasado pode ser recusado; o seguinte passa.
- **A chave está no navegador.** Com `storage: 'localStorage'`, qualquer XSS consegue lê-la. Prefira `memory` ou `sessionStorage` (SPEC, seção 5).
- **Sem HTTPS não há segurança.** A assinatura protege a integridade do pedido, não o sigilo.

## Desenvolvimento

```bash
bun install
bun run test
bun run typecheck
bun run build       # dist/; roda sozinho antes do npm publish
```

## Licença

MIT
