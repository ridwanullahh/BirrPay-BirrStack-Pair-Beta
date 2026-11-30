# birrstack-server

> BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
> wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.

**BirrStack Server** — the server tier of BirrStack: a fully fledged, enterprise-grade,
military-grade secure API/backend server built **from the ground up** on `node:http` with
**zero npm runtime dependencies** and near-zero RAM (SPEC: `docs/server/SPEC.md`).

## Highlights

- **Zero deps, from scratch**: router (param trie), streaming body parser with hard caps,
  compression, hardened headers, CORS — pure node.
- **Military-grade security**: AES-256-GCM secret vault, constant-time compares,
  deny-by-default RBAC, JWT (HS256/512, kid rotation), scrypt passwords, hashed API keys,
  bounded token-bucket rate limiting, replay guard, SSRF-guarded `safeFetch`, hardened
  headers, slowloris timeouts, leak-proof 500s, bounded everything.
- **Enterprise ops**: `/health`, `/ready`, Prometheus `/metrics`, OpenAPI 3.1 at
  `/openapi.json`, structured JSON logs with redaction + ring buffer, graceful drain.
- **Services built in**: Lightbase realtime adapter, AI combo router (multi-provider,
  failover, circuit breakers, sandbox mode), zero-dep SMTP, Flutterwave payments (+sandbox),
  job queue with retries/backoff, cron scheduler, SSE hub + from-scratch WebSocket server.
- **Multi-language ready**: `birr-server clients <typescript|python|go|swift|kotlin>`
  generates zero-dep clients from the live OpenAPI — native mobile consumes the same wire.
- **Multi-app**: mount N apps in ONE process (`/app1/*`, `/app2/*`, …) — fleet mode; each
  app declares its env contract (audited at boot), routes with auth/schemas, jobs, cron.

## Quick start

```bash
npm run build          # tsc → dist/
npm test               # 66-test suite (security, auth, kernel e2e, services, realtime)
npm run bench:memory   # honest RSS proof (child-process measured)
npm run battle         # end-to-end fleet battle script
```

Programmatic:

```js
import { createBirrServer, defineApp } from 'birrstack-server';

const app = defineApp({
  name: 'myapp', mount: '/myapp', version: '1.0.0',
  env: ['MYAPP_LIGHTBASE_API_KEY'],           // audited, vault-openable
  routes: [
    { method: 'GET', path: '/hello', auth: 'public', handler: () => ({ salam: true }) },
    { method: 'POST', path: '/items', auth: { roles: ['admin'] }, schema: { fields: { name: { type: 'string', required: true } } }, handler: (ctx) => ctx.body.value },
  ],
});

const server = createBirrServer({ port: 8080, cors: { origins: ['https://myapp.pages.dev'] } }, [app]);
await server.listen();
```

CLI:

```bash
birr-server serve app.mjs          # boot from an app-definition module
birr-server keygen                 # 32-byte base64 key (JWT/vault)
birr-server seal '<secret>'        # vault-seal (BIRR_VAULT_KEY set)
birr-server clients python out.py  # generate SDK from /openapi.json
```

*SubhaanALLAH wa bihamdih — may ALLAH put barakah in this server.*
