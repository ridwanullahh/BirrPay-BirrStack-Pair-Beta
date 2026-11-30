# BirrPay — Feature Ledger (battle-tested)

> BismiLLAH. Status: DONE = live-verified with evidence. Last updated: 2025-11-30.

| Feature | Status | Evidence |
|---|---|---|
| BirrStack Server standalone backend (130+ routes, app.mjs + server.mjs + Dockerfile) | DONE | Render live: /health 200, /ready 200 |
| Lightbase betalight data plane | DONE | collections ensured at boot; live CRUD verified |
| Auth (custom-as-is: env admins + DB rows scrypt; JWT in JSON body; Bearer-only) | DONE | live admin login 7-platform verified; RBAC 401/403 negatives terminal |
| Admin API (full resource surface) | DONE | dashboard/stats 200 live; CRUD create verified |
| Payments (Flutterwave test-first; ledger; webhook RAW-body verify) | DONE | FLW test link minted live (gopoint TXN-179607884447); BirrPay fee math exact (475 on 25000) |
| Email (Gmail SMTP → durable outbox; templates; email_logs) | DONE | live send status 'sent' (sharafatadeen email_logs) |
| Public content API (status-filtered, live) | DONE | all verticals return seeded live data |
| Data-plane proxy (closed allowlist, admin-key injected server-side) | DONE | booted with allowlists; foreign/anonymous denied |
| CF Pages static frontend (zero worker, no baking) | DONE | all 5 live (200); zero-worker grep clean; app-config API_BASE baked |
| _redirects detail shells (static asset layer) | DONE | live rewrite 200 with app-config present |
| Admin client SPA (full CRUD surface) | DONE | deployed; login gate + sections per resource |
| Lightbase seeding (collections + real content + admin) | DONE | seeders idempotent; 32/84/31/16/26 collections |
| Owner-directive admin (withridwanullah@gmail.com / Laailaaha-illa-ALLAH1) | DONE | login verified on all 5 live backends |
| Dockerfile portability (node:22-alpine, non-root, healthcheck) | DONE | Render docker builds green |
| Commits protocol-compliant + hash-verified | DONE | every push verified by §2.3 hash equality |
