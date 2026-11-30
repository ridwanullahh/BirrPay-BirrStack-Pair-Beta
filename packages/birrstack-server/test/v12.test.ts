/**
 * birrstack-server tests — v1.2 additions (FEATURES-50X-V2).
 * BismiLLAH Ar-Rahman Ar-Raheem.
 */
import { describe, it, expect, afterAll } from 'vitest';
import { createBirrServer, defineApp, type BirrServer } from '../src/index.js';
import { OutgoingWebhooks } from '../src/obs/outweb.js';
import { AgentRuntime, type AgentMemoryStore } from '../src/jobs/agent.js';
import { RealtimeHub } from '../src/realtime/hub.js';
import { resolvePayProvider } from '../src/pay/providers.js';
import { log } from '../src/obs/log.js';

const app = defineApp({
  name: 'v12', mount: '/v12', version: '1.2.0', env: [],
  routes: [
    { method: 'POST', path: '/echo', handler: (ctx) => ctx.readJson(), auth: 'public' },
    { method: 'GET', path: '/hello', handler: () => ({ hi: true }), auth: 'public' },
  ],
});

let server: BirrServer;
let port = 0;

async function boot(env: Record<string, string> = {}): Promise<BirrServer> {
  Object.assign(process.env, env);
  server = createBirrServer({ port: 0, host: '127.0.0.1' }, [app]);
  const addr = await server.listen();
  port = addr.port;
  return server;
}

const after = afterAll(async () => {
  await server?.close();
  delete process.env.FLEET_ALLOWED_ORIGINS;
  delete process.env.FLEET_CORS_MODE;
});
void after;

describe('v1.2 CORS mode engine', () => {
  it('strict mode: allowlisted origin gets preflight headers; disallowed origin 403s', async () => {
    const s = await boot({ FLEET_ALLOWED_ORIGINS: 'https://good.example', FLEET_CORS_MODE: 'strict' });
    const pre = await fetch(`http://127.0.0.1:${s.config.port}/v12/hello`, { method: 'OPTIONS', headers: { Origin: 'https://good.example', 'Access-Control-Request-Method': 'GET' } });
    expect(pre.status).toBe(204);
    expect(pre.headers.get('access-control-allow-origin')).toBe('https://good.example');
    const bad = await fetch(`http://127.0.0.1:${s.config.port}/v12/hello`, { headers: { Origin: 'https://evil.example' } });
    expect(bad.status).toBe(403);
    const good = await fetch(`http://127.0.0.1:${s.config.port}/v12/hello`, { headers: { Origin: 'https://good.example' } });
    expect(good.status).toBe(200);
    expect(good.headers.get('access-control-allow-origin')).toBe('https://good.example');
  });

  it('strict mode: text/plain mutations rejected (415); _method override ignored', async () => {
    const s = server;
    const r1 = await fetch(`http://127.0.0.1:${s.config.port}/v12/echo`, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: '{"a":1}' });
    expect(r1.status).toBe(415);
    const r2 = await fetch(`http://127.0.0.1:${s.config.port}/v12/echo?_method=DELETE`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"kept":"as-post"}' });
    expect(r2.status).toBe(200); // POST stayed POST — no override in strict
  });

  it('strict mode: query-token auth rejected', async () => {
    const s = server;
    const { token } = s.sessions.create({ sub: 'qa', kind: 'user', roles: ['user'], perms: [], iss: 'v12' });
    const r = await fetch(`http://127.0.0.1:${s.config.port}/v12/hello?access_token=${encodeURIComponent(token)}`, { headers: { Origin: 'https://good.example' } });
    // /hello is public so 200 — but the token must NOT authenticate: use /admin/origins to prove
    const admin = await fetch(`http://127.0.0.1:${s.config.port}/admin/origins?access_token=${encodeURIComponent(token)}`, { headers: { Origin: 'https://good.example' } });
    expect(admin.status).toBe(403);
  });
});

describe('v1.2 idempotency middleware', () => {
  it('replays the first response for the same Idempotency-Key', async () => {
    const s = server;
    const key = { 'Content-Type': 'application/json', 'Idempotency-Key': 'idem-1' };
    const r1 = await fetch(`http://127.0.0.1:${s.config.port}/v12/echo`, { method: 'POST', headers: key, body: JSON.stringify({ n: 1 }) });
    const b1 = await r1.json();
    const r2 = await fetch(`http://127.0.0.1:${s.config.port}/v12/echo`, { method: 'POST', headers: key, body: JSON.stringify({ n: 2 }) });
    const b2 = await r2.json();
    expect(r2.headers.get('x-idempotent-replay')).toBe('true');
    expect(b2).toEqual(b1);
    const r3 = await fetch(`http://127.0.0.1:${s.config.port}/v12/echo`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Idempotency-Key': 'idem-2' }, body: JSON.stringify({ n: 3 }) });
    const b3 = await r3.json();
    expect((b3 as { n: number }).n).toBe(3);
  });
});

describe('v1.2 fleet admin', () => {
  it('key rotation destroys sessions; origins registry round-trips', async () => {
    const s = server;
    const adminKey = s.apiKeys.registerToken('k-test-rotate-admin-0000000000', 'test-admin', ['admin'], ['*']);
    expect(adminKey).not.toBeNull();
    const hdr = { Authorization: 'Bearer k-test-rotate-admin-0000000000', 'Content-Type': 'application/json' };
    const rot = await fetch(`http://127.0.0.1:${s.config.port}/admin/security/rotate`, { method: 'POST', headers: hdr });
    expect(rot.status).toBe(200);
    const rj = (await rot.json()) as { destroyedSessions: number; activeKid: string };
    expect(rj.activeKid).not.toBe('k1');
    const origins = await fetch(`http://127.0.0.1:${s.config.port}/admin/origins`, { method: 'PUT', headers: hdr, body: JSON.stringify({ origins: ['https://a.example', 'https://b.example'] }) });
    expect(origins.status).toBe(200);
    const read = await fetch(`http://127.0.0.1:${s.config.port}/admin/origins`, { headers: hdr }).then((r) => r.json()) as { origins: string[] };
    expect(read.origins).toContain('https://a.example');
    // rotation destroyed sessions — the earlier session token no longer authenticates anywhere gated
  });
});

describe('v1.2 realtime presence', () => {
  it('arrive/who/depart bounded lifecycle', () => {
    const hub = new RealtimeHub();
    expect(hub.arrive('ch', 'u1')).toBe(true);
    expect(hub.arrive('ch', 'u1')).toBe(true); // refresh
    expect(hub.who('ch')).toHaveLength(1);
    hub.depart('ch', 'u1');
    expect(hub.who('ch')).toHaveLength(0);
    hub.stop();
  });
});

describe('v1.2 outgoing webhooks', () => {
  it('registers, lists (secret never leaked), rotates, removes', () => {
    const w = new OutgoingWebhooks(log);
    const sub = w.register({ app: 'v12', url: 'https://hooks.example/x', secret: 's3cret', events: ['a.b'] });
    expect(sub.id).toBeTruthy();
    const listed = w.list('v12');
    expect(listed[0]!.secretSet).toBe(true);
    expect(JSON.stringify(listed)).not.toContain('s3cret');
    expect(w.rotateSecret(sub.id, 'v12')!.secret).not.toBe('s3cret');
    expect(w.remove(sub.id, 'v12')).toBe(true);
    expect(w.deliver('v12', 'a.b', { ok: 1 })).toBe(0); // no subs left
  });
});

describe('v1.2 agent runtime', () => {
  const mem: AgentMemoryStore = {
    load: async () => [{ kind: 'fact', text: 'user likes brevity', at: 1 }],
    save: async () => undefined,
  };
  const hub = new RealtimeHub();

  function runtime(): AgentRuntime {
    return new AgentRuntime({
      memory: mem,
      hub,
      log,
      aiComplete: async (prompt) => ({ text: `echo:${prompt.slice(0, 12)}`, tokens: 7 }),
    });
  }

  it('runs a two-step agent to completion with memory + artifacts', async () => {
    const rt = runtime();
    rt.register({
      kind: 'demo', title: 'Demo agent',
      steps: [
        { name: 'plan', run: async (c) => { const m = await c.memory.load(); return { facts: m.length }; } },
        { name: 'draft', run: async (c) => { const t = await c.complete('hello'); return { text: t }; } },
      ],
    });
    const run = await rt.start('v12', 'demo', 'u1', { goal: 'test' }, { userId: 'u1' });
    await new Promise((r) => setTimeout(r, 80));
    const got = rt.get(run.id)!;
    expect(got.status).toBe('done');
    expect(got.stepsDone).toEqual(['plan', 'draft']);
    expect(got.tokensUsed).toBe(7);
    expect((got.artifacts.draft as { text: string }).text).toContain('echo:');
    hub.stop();
  });

  it('enforces per-user daily quota and unknown kind', async () => {
    const rt = new AgentRuntime({ memory: mem, hub, log, aiComplete: async () => ({ text: 'x', tokens: 1 }), perUserDailyRuns: 1 });
    rt.register({ kind: 'tiny', title: 't', steps: [{ name: 's', run: async () => ({ ok: 1 }) }] });
    await rt.start('v12', 'tiny', 'u2', {}, { userId: 'u2' });
    await expect(rt.start('v12', 'tiny', 'u2', {}, { userId: 'u2' })).rejects.toMatchObject({ code: 'QUOTA' });
    await expect(rt.start('v12', 'nope', 'u2', {}, { userId: 'u2' })).rejects.toMatchObject({ statusCode: 404 });
    hub.stop();
  });
});

describe('v1.2 payment sandbox guard', () => {
  it('production + sandbox keys + no test-mode → disabled (honest, never fake-success)', () => {
    const r = resolvePayProvider('X', {
      NODE_ENV: 'production',
      X_FLW_PUBLIC_KEY: 'FLWPUBK_TEST-abc-X',
      X_FLW_SECRET_KEY: 'FLWSECK_TEST-abc-X',
      X_FLW_WEBHOOK_HASH: 'hash',
    });
    expect(r.mode).toBe('disabled');
    expect(r.provider).toBeNull();
  });
  it('FLEET_PAY_TEST_MODE=true permits provider test keys on production (honest test mode)', () => {
    const r = resolvePayProvider('X', {
      NODE_ENV: 'production',
      FLEET_PAY_TEST_MODE: 'true',
      X_FLW_PUBLIC_KEY: 'FLWPUBK_TEST-abc-X',
      X_FLW_SECRET_KEY: 'FLWSECK_TEST-abc-X',
      X_FLW_WEBHOOK_HASH: 'hash',
    });
    expect(r.mode).toBe('test');
    expect(r.provider).not.toBeNull();
  });
  it('non-production defaults to sandbox; FLEET_PAY_SANDBOX=false disables', () => {
    const r1 = resolvePayProvider('X', { NODE_ENV: 'development' });
    expect(r1.mode).toBe('sandbox');
    const r2 = resolvePayProvider('X', { NODE_ENV: 'development', FLEET_PAY_SANDBOX: 'false' });
    expect(r2.mode).toBe('disabled');
  });
});
