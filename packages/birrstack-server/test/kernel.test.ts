/**
 * birrstack-server tests — kernel end-to-end over real HTTP.
 * BismiLLAH Ar-Rahman Ar-Raheem.
 */
import { describe, it, expect, afterAll } from 'vitest';
import { createBirrServer, defineApp, AppError, type BirrServer } from '../src/index.js';
import { hashPassword } from '../src/auth/password.js';

const echoApp = defineApp({
  name: 'echo',
  mount: '/echo',
  version: '1.0.0',
  env: ['ECHO_SECRET'],
  routes: [
    {
      method: 'GET', path: '/ping', handler: () => ({ pong: true }),
      auth: 'public', openapi: { summary: 'Ping', tag: 'core' },
    },
    {
      method: 'POST', path: '/users', handler: (ctx) => {
        const c = ctx as never as { body: { kind: string; value: { name: string } } };
        return { created: true, name: c.body.value.name };
      },
      auth: { roles: ['admin'] },
      schema: { fields: { name: { type: 'string', required: true, max: 20 } } },
      openapi: { summary: 'Create user', tag: 'users' },
    },
    {
      method: 'GET', path: '/secret', handler: () => ({ ok: true }),
      auth: 'any', rate: 'auth',
    },
    {
      method: 'POST', path: '/fail', handler: () => { throw new AppError(400, 'bad input', 'BAD'); },
      auth: 'public',
    },
    {
      method: 'POST', path: '/boom', handler: () => { throw new Error('stack leak attempt'); },
      auth: 'public',
    },
    {
      method: 'GET', path: '/stream', handler: (ctx) => {
        const c = ctx as never as { stream: (s: ReadableStream<Uint8Array>, ct: string) => unknown };
        const enc = new TextEncoder();
        const s = new ReadableStream<Uint8Array>({
          start(controller) {
            for (const chunk of ['a', 'b', 'c']) controller.enqueue(enc.encode(chunk));
            controller.close();
          },
        });
        return c.stream(s, 'text/plain');
      },
      auth: 'public',
    },
    {
      method: 'POST', path: '/jobs/send', handler: (ctx) => {
        const c = ctx as never as { state: Map<string, unknown>; json: (v: unknown) => unknown; readJson: () => Promise<{ n: number }> };
        void c;
        return { queued: true };
      },
      auth: 'public',
    },
  ],
  jobs: [{ type: 'echo.work' }],
  onBoot: (bctx) => {
    // app receives its declared env only
    if (bctx.env('ECHO_SECRET') === undefined) bctx.log.warn('ECHO_SECRET missing (expected in test without env)');
  },
  health: () => ({ custom: 'healthy' }),
});

let server: BirrServer;
let base = '';

async function boot(): Promise<void> {
  if (server) return;
  process.env.ECHO_SECRET = 'echo-secret-value';
  server = createBirrServer(
    { port: 0, host: '127.0.0.1', title: 'Echo Test', cors: { origins: ['https://app.example.com'], maxAgeSec: 300 } },
    [echoApp],
  );
  server.jobs.register('echo.work', async () => ({ done: true }), 1);
  const { port } = await server.listen();
  base = `http://127.0.0.1:${port}`;
}

afterAll(async () => { await server?.close(); });

describe('kernel e2e (real http)', () => {
  it('boots and serves fleet health', async () => {
    await boot();
    const res = await fetch(base + '/health');
    expect(res.status).toBe(200);
    const json = await res.json() as { status: string; mounts: Record<string, unknown> };
    expect(json.status).toBe('ok');
    expect(json.mounts.echo).toBeTruthy();
    expect((json.mounts.echo as { custom: string }).custom).toBe('healthy');
  });

  it('public route works with hardening headers', async () => {
    const res = await fetch(base + '/echo/ping');
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ pong: true });
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-request-id')).toBeTruthy();
  });

  it('CORS preflight + origin echo', async () => {
    const pre = await fetch(base + '/echo/ping', {
      method: 'OPTIONS',
      headers: { Origin: 'https://app.example.com', 'Access-Control-Request-Method': 'POST' },
    });
    expect(pre.status).toBe(204);
    expect(pre.headers.get('access-control-allow-origin')).toBe('https://app.example.com');
    const bad = await fetch(base + '/echo/ping', { headers: { Origin: 'https://evil.example.com' } });
    expect(bad.headers.get('access-control-allow-origin')).toBeNull();
  });

  it('401 without auth, 200 with bootstrap key, 403 without role', async () => {
    const adminToken = server.apiKeys.create('tester', ['admin'], ['*']).token;
    const userToken = server.apiKeys.create('plain', ['user'], []).token;
    const no = await fetch(base + '/echo/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'Ali' }) });
    expect(no.status).toBe(401);
    const forbidden = await fetch(base + '/echo/users', { method: 'POST', headers: { Authorization: `Bearer ${userToken}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'Ali' }) });
    expect(forbidden.status).toBe(403);
    const ok = await fetch(base + '/echo/users', { method: 'POST', headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'Ali' }) });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ created: true, name: 'Ali' });
  });

  it('validation rejects invalid bodies pre-handler', async () => {
    const adminToken = server.apiKeys.create('tester2', ['admin'], ['*']).token;
    const res = await fetch(base + '/echo/users', { method: 'POST', headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' }, body: JSON.stringify({}) });
    expect(res.status).toBe(400);
    const json = await res.json() as { error: { code: string } };
    expect(json.error.code).toBe('VALIDATION');
    const tooLong = await fetch(base + '/echo/users', { method: 'POST', headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'x'.repeat(25) }) });
    expect(tooLong.status).toBe(400);
  });

  it('any-auth accepts session tokens', async () => {
    const { token } = server.sessions.create({ sub: 'u9', kind: 'user', roles: ['user'], perms: [], iss: 'echo' });
    const res = await fetch(base + '/echo/secret', { headers: { Authorization: `Bearer ${token}` } });
    expect(res.status).toBe(200);
    const anon = await fetch(base + '/echo/secret');
    expect(anon.status).toBe(401);
  });

  it('AppError surfaces code; unknown errors leak nothing', async () => {
    const bad = await fetch(base + '/echo/fail', { method: 'POST' });
    expect(bad.status).toBe(400);
    expect(((await bad.json()) as { error: { code: string } }).error.code).toBe('BAD');
    const boom = await fetch(base + '/echo/boom', { method: 'POST' });
    expect(boom.status).toBe(500);
    const body = await boom.json() as { error: { message: string; code: string } };
    expect(body.error.message).toBe('internal error');
    expect(body.error.code).toBe('INTERNAL');
    expect(JSON.stringify(body)).not.toContain('stack leak');
  });

  it('streams responses', async () => {
    const res = await fetch(base + '/echo/stream');
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('abc');
  });

  it('rate limiter trips on auth class', async () => {
    // find or create an auth-class route indirectly: hammer /echo/secret
    const { token } = server.sessions.create({ sub: 'flooder', kind: 'user', roles: [], perms: [], iss: 'echo' });
    let lastStatus = 200;
    for (let i = 0; i < 30; i++) {
      lastStatus = (await fetch(base + '/echo/secret', { headers: { Authorization: `Bearer ${token}` } })).status;
    }
    expect(lastStatus).toBe(429);
    const retryAfter = (await fetch(base + '/echo/secret', { headers: { Authorization: `Bearer ${token}` } })).headers.get('retry-after');
    expect(Number(retryAfter)).toBeGreaterThan(0);
  });

  it('trailing slashes canonicalize; unknown routes 404 cleanly', async () => {
    expect((await fetch(base + '/echo/ping/')).status).toBe(200);
    const nf = await fetch(base + '/echo/definitely-not-here');
    expect(nf.status).toBe(404);
    expect(((await nf.json()) as { error: { code: string } }).error.code).toBe('NOT_FOUND');
  });

  it('ETag revalidation returns 304', async () => {
    const first = await fetch(base + '/echo/ping');
    const etag = first.headers.get('etag')!;
    expect(etag).toBeTruthy();
    const second = await fetch(base + '/echo/ping', { headers: { 'If-None-Match': etag } });
    expect(second.status).toBe(304);
  });

  it('openapi.json documents the fleet', async () => {
    const res = await fetch(base + '/openapi.json');
    const spec = await res.json() as { paths: Record<string, unknown>; info: { title: string } };
    expect(spec.info.title).toContain('Echo');
    expect(Object.keys(spec.paths)).toContain('/echo/ping');
  });

  it('graceful close drains', async () => {
    // separate short-lived server to not kill the shared one
    const s2 = createBirrServer({ port: 0, host: '127.0.0.1' }, [defineApp({
      name: 'tiny', mount: '/tiny', version: '1', env: [],
      routes: [{ method: 'GET', path: '/', handler: () => ({ ok: 1 }), auth: 'public' }],
    })]);
    const { port } = await s2.listen();
    const t0 = Date.now();
    await s2.close();
    expect(Date.now() - t0).toBeLessThan(10_000);
    void port;
  });
});

describe('kernel inject (no sockets)', () => {
  it('inject works for dispatch tests', async () => {
    await boot();
    const res = await server.inject('GET', '/echo/ping');
    expect(res.status).toBe(200);
    expect(res.json()).toEqual({ pong: true });
    const noAuth = await server.inject('POST', '/echo/users', { body: { name: 'X' } });
    expect(noAuth.status).toBe(401);
  });
});

describe('password integration', () => {
  it('hashes a realistic password quickly', async () => {
    const h = await hashPassword('Str0ng-Passphrase-2026!');
    expect(h.startsWith('scrypt$')).toBe(true);
  });
});
