# Spec — `@fluxstack/plugin-crypto-auth`

> Autenticação **sem sessão** via assinatura **Ed25519**. Cada request (e o handshake
> de Live Components) é assinado com a chave privada do usuário; o servidor valida
> com a pública. Não há sessão/cookie para roubar nem estado de sessão para escalar.
> Spec gerada/atualizada em **2026-06-10** (pós-hardening de segurança).

## 1. Modelo

```
CLIENT gera par Ed25519 no browser  → privada NUNCA sai do client
  → assina cada request (e o handshake Live)
SERVER valida a assinatura com a pública  → "é mesmo quem diz ser?"
  → zero sessão no servidor
```

**Quando usar vs Session/Token (auth Laravel-style da app):**
- **SessionGuard/TokenGuard** — auth clássica (cookie/Bearer), estado no servidor. Padrão.
- **crypto-auth** — quando você quer **zero-session** (escala horizontal trivial, sem
  sessão compartilhada entre instâncias), provar identidade por chave, ou não ter cookie
  de sessão como superfície de ataque. É **opcional e plugável** (mais uma estratégia).

## 2. Fluxo de assinatura (HTTP)

Mensagem canônica assinada (cliente e servidor **idênticos** — `shared/canonicalMessage.ts`):

```
canonical = METHOD:pathname+search:body      (host EXCLUÍDO; query e body INCLUÍDOS;
                                              ":" em pathname+search vira "%3A")
fullMessage = `${publicKey}:${timestamp}:${nonce}:${canonical}`
signature   = ed25519.sign(fullMessage, privateKey)
```

Headers enviados: `x-public-key`, `x-timestamp`, `x-nonce`, `x-signature`.

O servidor **reconstrói** a `canonical` a partir do request **real** (não confia na
enviada pelo cliente) e verifica a assinatura. → query string e body **não podem ser
adulterados** após assinar (MITM forgery bloqueado).

## 3. Anti-replay — nonce monotônico + sliding window

(Substituiu o esquema antigo de nonce aleatório, que tinha race TOCTOU, DoS de memória
e cleanup frágil.)

- O `nonce` é um **counter monotônico** (inteiro crescente) por chave pública.
  - Cliente: `nextCounter()` — denso (+1), ancorado em `Date.now()` na 1ª request /
    após reset de storage (sobrevive a reset sem o servidor rejeitar).
- Servidor (`CryptoAuthService`): por chave, mantém até `MAX_LANES` **sequências**
  `{ lowest, highest, seen, maxTimestamp }`, uma por aparelho/aba. A mesma chave em dois
  aparelhos gera contagens distantes, e uma não pode invalidar a outra.
  - `counter` já em `seen` de alguma sequência → **rejeita** (replay).
  - `lowest <= counter <= highest - NONCE_WINDOW` → **rejeita** (velho, fora da janela).
  - a até `NONCE_WINDOW` de uma sequência → aceita, marca, desliza a janela.
  - longe de todas → nunca foi usado: aceita e abre uma sequência.
  - Sequência descartada (limite atingido) deixa seu maior timestamp como piso da chave.
- **Check+mark é síncrono** (sem `await` no meio) → sem race de replay concorrente.
- **Memória O(chaves × sequências × janela)**; sem timer de cleanup; eviction de chaves ociosas.

| Parâmetro | Default | Onde |
|---|---|---|
| `NONCE_WINDOW` | 128 | `CryptoAuthService.ts` |
| `MAX_LANES` | 8 | idem (aparelhos simultâneos por chave) |
| `MAX_KEYS` | 100 000 | idem (anti-DoS, evicta ociosas) |
| `FUTURE_TOLERANCE_MS` | 2 000 | timestamp futuro além disso é rejeitado |
| `maxTimeDrift` | 300 000 (5min) | `config` / `CRYPTO_AUTH_MAX_TIME_DRIFT` |

## 4. Handshake de Live Components (WebSocket)

Não há method/url/body — então o cliente assina a **mensagem fixa** `LIVE_AUTH_MESSAGE`
(`'LIVE:auth'`) com timestamp + counter. Uma assinatura de Live **não é
intercambiável** com uma de request HTTP (o `message` difere).

```ts
// client
const creds = cryptoAuthClient.getLiveAuthCredentials() // {publicKey, signature, timestamp, nonce}
// → passar como credentials ao conectar o Live client

// server
new CryptoAuthLiveProvider(service)  // exige publicKey+signature+timestamp+nonce; valida via sliding window
```

## 5. Storage da chave privada (client)

`storage: 'memory' | 'sessionStorage' | 'localStorage'` (default **memory**).
`localStorage` emite **warning** — é vulnerável a XSS (chave persistida acessível a
qualquer script). Prefira `memory` (some no reload, mais seguro) ou `sessionStorage`.

## 6. Autorização

`adminKeys` (config) lista chaves públicas admin → recebem role `admin` +
permissões `read/write/delete`. Demais chaves: `defaultPermissions` (default `read`).
Com `allowUnregisteredKeys=false`, só `adminKeys` + `registeredKeys` são aceitas (v1.1.0). Middlewares Elysia:
`cryptoAuthRequired`, `cryptoAuthAdmin`, `cryptoAuthOptional`, `cryptoAuthPermissions`.

## 7. Pontos de atenção / o que ainda dá pra melhorar

- **Rotação de chaves do client** — hoje o par é estático por sessão; um
  `rotateKeys()` periódico limitaria o estrago de um vazamento.
- **`rateLimitPerMinute`** — implementado na v1.1.0 (janela deslizante em memória, por chave; ver README).
- **Persistência do counter** — em `memory` storage o counter reinicia a cada reload
  (ancorado no tempo, então funciona, mas não é estritamente sequencial entre sessões).
- **Packaging** — aceita `@fluxstack/live` 0.10 e 0.11; manter alinhado ao monorepo.

## 8. Status de segurança (auditoria 2026-06-10)

Auditoria multi-agente + verificação adversarial. **Corrigido:** race TOCTOU de replay,
body/query fora da assinatura (3 `buildMessage` divergentes → 1 canônico), timestamp
futuro, DoS de memória, cleanup por timestamp do cliente, handshake Live sem `message`.
**44 testes** (service, counter, canonical, roundtrip client↔server, live-auth).

## 9. Arquivos-chave

`server/CryptoAuthService.ts` (validação + sliding window) · `server/AuthMiddleware.ts` ·
`server/middlewares/*` · `server/CryptoAuthLiveProvider.ts` · `client/CryptoAuthClient.ts` ·
`shared/canonicalMessage.ts` (formato compartilhado) · `tests/*`.
