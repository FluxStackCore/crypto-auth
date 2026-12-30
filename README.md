# @fluxstack/plugin-crypto-auth

**Login sem senha e sem sessão: o navegador assina cada pedido.**

O usuário tem um par de chaves Ed25519. A privada fica no navegador e nunca é enviada; o servidor recebe a pública e confere a assinatura. Não há senha para vazar nem tabela de sessões para manter.

Feito para [FluxStack](https://github.com/FluxStackCore/FluxStack) e para qualquer app [Elysia](https://elysiajs.com). Também autentica Live Components.

> Leia as [limitações de segurança](#limitações-de-segurança) antes de usar em produção. A principal: no padrão, **qualquer chave válida entra**.

## Instalação

```bash
bun add @fluxstack/plugin-crypto-auth @fluxstack/config @fluxstack/live elysia @noble/curves@1 @noble/hashes@1
```

`react` só é necessário para os componentes, em `@fluxstack/plugin-crypto-auth/client/react`.

## Em um projeto FluxStack

```bash
bun run cli plugin:add @fluxstack/plugin-crypto-auth
```

Registre em `app/server/index.ts`:

```ts
import { cryptoAuthPlugin } from '@fluxstack/plugin-crypto-auth'

const framework = new FluxStackFramework()
  .use(cryptoAuthPlugin)
```

O plugin prepara a conferência das assinaturas, mas não fecha rota nenhuma: cada arquivo de rotas escolhe o seu middleware. Para começar com um pronto:

```bash
bunx crypto-auth-route posts --auth required   # ou admin, optional, public
```

Ele cria `app/server/routes/posts.routes.ts` e mostra como registrar. Para tirar o plugin, apague primeiro o que o importa e depois rode `bun run cli plugin:remove @fluxstack/plugin-crypto-auth`.

## Em qualquer app Elysia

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

## No navegador

Troque `fetch` pelo do cliente:

```ts
import { CryptoAuthClient } from '@fluxstack/plugin-crypto-auth/client'

const auth = new CryptoAuthClient() // cria o par de chaves
const resposta = await auth.fetch('/api/perfil') // vai assinado
```

Os headers e corpos são os do `fetch`: `Headers`, `FormData` com arquivos, `URLSearchParams`. Texto sai como `application/json`, a menos que você passe outro `Content-Type`.

| Middleware | Deixa passar |
|---|---|
| `cryptoAuthRequired()` | Quem assinou |
| `cryptoAuthAdmin()` | Chaves de `CRYPTO_AUTH_ADMIN_KEYS` |
| `cryptoAuthPermissions(['write'])` | Quem tem todas as permissões da lista |
| `cryptoAuthOptional()` | Todos, e identifica quem assinou |

Se usar o `AuthMiddleware` direto, passe o **corpo cru** (`rawBody`) ou o `request` original, nunca só o corpo já interpretado: é ele que foi assinado.

### A chave do usuário

O cliente guarda a chave em memória, e um reload cria outra. Para mantê-la, use `new CryptoAuthClient({ storage: 'sessionStorage' })` (no React, `<AuthProvider config={{ storage: 'sessionStorage' }}>`, de `@fluxstack/plugin-crypto-auth/client/react`) ou deixe o usuário levar a sua com `exportPrivateKey()` e `importPrivateKey()`. `clearKeys()` é o logout.

### Live Components

No servidor, registre `new CryptoAuthLiveProvider(service)` com `liveServer.useAuth(...)`. Em um projeto FluxStack com o plugin registrado, basta `registerAuthProvider(new CryptoAuthLiveProvider())`, de `@core/server/live`.

No navegador, passe uma **função**:

```tsx
<LiveComponentsProvider auth={() => auth.getLiveAuthCredentials()}>
```

Cada assinatura vale uma vez só, e a conexão pode cair e voltar: com a função, cada conexão leva uma assinatura nova. Um objeto pronto só serve para a primeira. A função exige `@fluxstack/live-client` e `@fluxstack/live-react` 0.12 ou mais novos.

## O que é assinado

```text
publicKey:timestamp:nonce:METHOD:path+query:body
```

Os `:` da URL entram como `%3A`, e um corpo que não é texto entra como `sha256:<hash>`. O servidor confere a assinatura, a idade do pedido e o nonce, um número que só cresce em cada aba, com uma janela para os que chegam fora de ordem. Um pedido copiado não é aceito de novo.

O formato completo, o handshake dos Live Components, o armazenamento da chave e a autorização estão no **[SPEC.md](./SPEC.md)**.

## Configuração

| Variável | Padrão | Para que serve |
|---|---|---|
| `CRYPTO_AUTH_ENABLED` | `true` | `false`: o plugin não confere assinaturas, e as rotas protegidas recusam todos |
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
bun run build       # dist/; roda sozinho antes dos testes, do npm pack e do npm publish
```

## Licença

MIT
