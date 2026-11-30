# BirrPay — BirrStack Pair Backend

> BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu lasharikalah, wa ash-hadu anna Muhammadan Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH. Hasbiyallaahu laa ilaaha illaa Huwa, 'alayhi tawakkaltu wa Huwa Rabbul-'Arshil-'Azeem. SubhaanALLAH wa bihamdih, SubhaanALLAHil-'azeem, AlhamduliLLAH, Laa ilaaha illa-ALLAH, wa ALLAHU AKBAR, walaa hawla walaa quwwata illaa biLLAH. Astaghfirullaaha wa atoobu ilayh.

Standalone API backend for BirrPay payments platform, rebuilt from ground up on the **BirrStack Server** stack. The platform frontend deploys to Cloudflare Pages (zero CF workers, no baking/prerendering) and consumes THIS backend live in realtime via the `API_BASE` env.

## Architecture
- `packages/birrstack-server/` — vendored BirrStack Server core (dist committed, zero runtime npm deps)
- `apps/_shared/kit.mjs` — fleet building blocks (auth, data-plane proxy, AI combo, mail, flags) copied verbatim
- `apps/birrpay/app.mjs` — the full API surface (routes preserved from the original platform, same paths, Bearer auth, JSON tokens)
- `apps/birrpay/server.mjs` — standalone entry (`npm start`)
- `apps/birrpay/seed.mjs` — idempotent Lightbase seeder (collections + real content + admin)
- `Dockerfile` — node:22-alpine, non-root, healthcheck; deploys anywhere (Render free instance primary)

## Run
```bash
npm run check   # syntax gate
npm start       # boots on $PORT (default 8805)
npm run seed    # seed Lightbase (needs BIRRPAY_LIGHTBASE_* env)
```

## Deployment class
Class B Live SSR origin (BirrStack Server on Render AppSail-style free instance) serving a Class A zero-worker CF Pages frontend — the fleet-proven split topology (see Core_Working_Protocol.md §5.5B and docs/EXTERNAL-DEV in BirrStack-Server-Beta1).
