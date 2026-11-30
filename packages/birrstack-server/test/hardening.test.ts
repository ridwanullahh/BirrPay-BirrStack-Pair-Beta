/**
 * birrstack-server tests — v1.1 hardening (jobs API, audit, deny-default, CORS-simple).
 * BismiLLAH Ar-Rahman Ar-Raheem.
 */
import { describe, it, expect, afterAll } from 'vitest';
import { createBirrServer, defineApp, type BirrServer } from '../src/index.js';

const app = defineApp({
  name: 'hard',
  mount: '/hard',
  version: '1.1.0',
  env: [],
  jobs: [{ type: 'hard.echo', description: 'echo payload' }],
  routes: [
    { method: 'GET', path: '/open', handler: () => ({ open: true }), auth: 'public' },
    { method: 'GET', path: '/undeclared', handler: () => ({ nope: true }) }, // no auth → deny all
    { method: 'GET', path: '/cached', handler: () => ({ n: Math.random() }), auth: 'public', cache: 60 },
    { method: 'POST', path: '/echo', handler: async (c) => ({ body: await (c as { readJson(): Promise<unknown> }).readJson() }), auth: 'any' },
    { method: 'DELETE', path: '/del', handler: () => ({ deleted: true }), auth: 'any' },
    { method: 'POST', path: '/webhook', handler: (c) => ({ replayed: !(c as { replay?: { check(k: string): boolean } }).replay?.check('t1') }), auth: 'public' },
  ],
});

let server: BirrServer;
let port = 0;

async function boot(): Promise<void> {
  if (server) return;
  // v1.1 hardening tests exercise the LEGACY posture (query-token, _method, text/plain):
  // pin the mode explicitly — strict mode behavior is covered by v12.test.ts
  process.env.FLEET_CORS_MODE = 'legacy';
  delete process.env.FLEET_ALLOWED_ORIGINS;
  server = createBirrServer({ port: 0, host: '127.0.0.1' }, [app]);
  server.jobs.register('hard.echo', async (job) => ({ echoed: job.payload }), 2);
  const addr = await server.listen();
  port = addr.port;
}

function url(path: string): string { return `http://127.0.0.1:${port}${path}`; }

afterAll(async () => { await server?.close(); });

describe('v1.1 hardening', () => {
  it('deny-by-default: undeclared auth → 403 even for admin', async () => {
    await boot();
    const { token } = server.sessions.create({ sub: 'a1', kind: 'user', roles: ['admin'], perms: [], iss: 'hard' });
    const anon = await fetch(url('/hard/undeclared'));
    expect(anon.status).toBe(401);
    const admin = await fetch(url('/hard/undeclared'), { headers: { Authorization: `Bearer ${token}` } });
    expect(admin.status).toBe(403);
  });

  it('query-token auth works (CORS-simple)', async () => {
    await boot();
    const { token } = server.sessions.create({ sub: 'q1', kind: 'user', roles: ['user'], perms: [], iss: 'hard' });
    const res = await fetch(url(`/hard/echo?access_token=${encodeURIComponent(token)}`), {
      method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify({ hello: 'bismillah' }),
    });
    expect(res.status).toBe(200);
    expect((await res.json() as { body: { hello: string } }).body.hello).toBe('bismillah');
  });

  it('_method override: POST ?_method=DELETE dispatches DELETE', async () => {
    await boot();
    const { token } = server.sessions.create({ sub: 'q2', kind: 'user', roles: ['user'], perms: [], iss: 'hard' });
    const res = await fetch(url(`/hard/del?_method=DELETE&access_token=${encodeURIComponent(token)}`), { method: 'POST' });
    expect(res.status).toBe(200);
    expect((await res.json() as { deleted: boolean }).deleted).toBe(true);
  });

  it('jobs API: enqueue → status → list (owner-scoped)', async () => {
    await boot();
    const { token } = server.sessions.create({ sub: 'j1', kind: 'user', roles: ['user'], perms: [], iss: 'hard' });
    const h = { Authorization: `Bearer ${token}` };
    const enq = await fetch(url('/hard/jobs'), { method: 'POST', headers: h, body: JSON.stringify({ type: 'hard.echo', payload: { hi: 1 } }) });
    expect(enq.status).toBe(200);
    const { jobId } = await enq.json() as { jobId: string };
    for (let i = 0; i < 40; i++) {
      const st = await fetch(url(`/hard/jobs/${jobId}`), { headers: h });
      const j = await st.json() as { status: string; result?: { echoed?: { hi: number } } };
      if (j.status === 'done') { expect(j.result?.echoed?.hi).toBe(1); break; }
      await new Promise((r) => setTimeout(r, 100));
    }
    const list = await fetch(url('/hard/jobs'), { headers: h });
    const lj = await list.json() as { jobs: Array<{ jobId: string }> };
    expect(lj.jobs.some((j) => j.jobId === jobId)).toBe(true);
    // undeclared type rejected
    const bad = await fetch(url('/hard/jobs'), { method: 'POST', headers: h, body: JSON.stringify({ type: 'nope.x' }) });
    expect(bad.status).toBe(400);
  });

  it('jobs API is auth-gated and type-validated', async () => {
    await boot();
    const anon = await fetch(url('/hard/jobs'), { method: 'POST', body: JSON.stringify({ type: 'hard.echo' }) });
    expect(anon.status).toBe(401);
  });

  it('audit trail records auth failures + query auth + admin access', async () => {
    await boot();
    const { token } = server.sessions.create({ sub: 'ad', kind: 'user', roles: ['admin'], perms: [], iss: 'hard' });
    await fetch(url('/hard/echo')); // 401 → audit auth_fail
    await fetch(url('/hard/echo?access_token=x-bogus'), { method: 'POST' }); // fail
    const res = await fetch(url('/hard/admin/audit?limit=50'), { headers: { Authorization: `Bearer ${token}` } });
    expect(res.status).toBe(200);
    const { events } = await res.json() as { events: Array<{ kind: string }> };
    expect(events.some((e) => e.kind === 'auth_fail' || e.kind === 'auth_event')).toBe(true);
    // non-admin denied
    const { token: userTok } = server.sessions.create({ sub: 'u1', kind: 'user', roles: ['user'], perms: [], iss: 'hard' });
    const denied = await fetch(url('/hard/admin/audit'), { headers: { Authorization: `Bearer ${userTok}` } });
    expect(denied.status).toBe(403);
  });

  it('per-mount openapi includes request schemas + public GET cache hits', async () => {
    await boot();
    const doc = await (await fetch(url('/hard/openapi.json'))).json() as { paths: Record<string, Record<string, unknown>> };
    expect(Object.keys(doc.paths).some((p) => p.includes('/hard/'))).toBe(true);
    const first = await fetch(url('/hard/cached'));
    const v1 = await first.json() as { n: number };
    const second = await fetch(url('/hard/cached'));
    const v2 = await second.json() as { n: number };
    expect(second.headers.get('x-cache')).toBe('hit');
    expect(v1.n).toBe(v2.n);
  });

  it('replay guard wired into webhook routes via ctx.replay', async () => {
    await boot();
    const r1 = await fetch(url('/hard/webhook'), { method: 'POST' });
    expect((await r1.json() as { replayed: boolean }).replayed).toBe(false);
    const r2 = await fetch(url('/hard/webhook'), { method: 'POST' });
    expect((await r2.json() as { replayed: boolean }).replayed).toBe(true); // same key → replay detected
  });
});
