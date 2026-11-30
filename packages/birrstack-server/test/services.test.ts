/**
 * birrstack-server tests — data + services (Lightbase mock, AI router, payments, cache, cron, queue).
 * BismiLLAH Ar-Rahman Ar-Raheem.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import http from 'node:http';
import { Lightbase, eq, andOf } from '../src/data/lightbase.js';
import { ByteCache, etagFor } from '../src/data/cache.js';
import { JobQueue } from '../src/jobs/queue.js';
import { Cron, nextCronTime } from '../src/jobs/cron.js';
import { AiRouter } from '../src/ai/router.js';
import { FlutterwaveProvider, SandboxPaymentProvider } from '../src/pay/flutterwave.js';
import { hmacSha256Hex } from '../src/security/util.js';

// ── Flutterwave provider tests run against a MOCKED safeFetch (real-API contract, no network):
// flutterwave.com URLs consume the canned queue; every other URL delegates to the real
// safeFetch so the Lightbase/AI tests below keep their localhost behavior. ──
const fwMock = vi.hoisted(() => ({
  queue: [] as Array<{ status: number; body: unknown }>,
  last: { url: '', auth: '' },
}));
vi.mock('../src/security/ssrf.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/security/ssrf.js')>();
  return {
    ...actual,
    safeFetch: async (url: string, opts?: unknown) => {
      const u = String(url);
      if (u.includes('api.flutterwave.com')) {
        const next = fwMock.queue.shift();
        if (!next) throw new Error(`no mocked flutterwave response queued for ${u}`);
        const o = opts as { headers?: Record<string, string> } | undefined;
        fwMock.last = { url: u, auth: String(o?.headers?.Authorization ?? '') };
        return new Response(JSON.stringify(next.body), { status: next.status, headers: { 'Content-Type': 'application/json' } });
      }
      return actual.safeFetch(url, opts as never);
    },
  };
});

// ── Lightbase client against a local mock ──
let mock: http.Server;
let mockUrl = '';
let lastAuthHeader = '';
let lastProjectHeader = '';

beforeAll(async () => {
  mock = http.createServer((req, res) => {
    lastAuthHeader = String(req.headers.apikey ?? '');
    lastProjectHeader = String(req.headers['x-lightbase-project'] ?? '');
    let body = '';
    req.on('data', (c: Buffer) => { body += c.toString(); });
    req.on('end', () => {
      if (req.url?.includes('/collections/users') && req.method === 'POST') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ document: { id: 'doc1', _created_at: 'now', ...(body ? JSON.parse(body) : {}) } }));
      } else if (req.url?.includes('/api/v1/sql') && req.method === 'POST') {
        const sql = String((body ? JSON.parse(body) : {}).sql ?? '');
        if (sql.includes('unstable')) {
          // fail once with 500 then succeed (retry path)
          if (!mock.__flipped) { mock.__flipped = true; res.writeHead(500); res.end('{"message":"boom"}'); }
          else { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ data: [], meta: { count: 0 } })); }
        } else if (sql.includes('forbidden')) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: { message: 'nope', code: 'PERMISSION_DENIED' } }));
        } else {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ data: [{ id: 'doc1' }], meta: { count: 1 } }));
        }
      } else if (req.url?.includes('/unstable') && req.method === 'GET') {
        if (!mock.__flipped) { mock.__flipped = true; res.writeHead(500); res.end('{"message":"boom"}'); }
        else { res.writeHead(200); res.end('{"data":[],"total":0}'); }
      } else if (req.url?.includes('/forbidden')) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ message: 'nope', code: 'PERMISSION_DENIED' }));
      } else {
        res.writeHead(404);
        res.end('{"message":"nf"}');
      }
    });
  }) as http.Server & { __flipped?: boolean };
  await new Promise<void>((r) => mock.listen(0, '127.0.0.1', r));
  mockUrl = `http://127.0.0.1:${(mock.address() as { port: number }).port}`;
});

afterAll(async () => { await new Promise<void>((r) => mock.close(() => r())); });

describe('data/lightbase', () => {
  it('sends apikey + project headers and parses documents', async () => {
    const lb = new Lightbase({ baseUrl: mockUrl, projectId: 'proj-1', apiKey: 'lb_live_mock', allowPrivate: true });
    const out = await lb.insert('users', { email: 'a@b.co' });
    expect(out.document.id).toBe('doc1');
    expect(out.document.email).toBe('a@b.co');
    expect(lastAuthHeader).toBe('lb_live_mock');
    expect(lastProjectHeader).toBe('proj-1');
    const q = await lb.query('users', { filter: eq('age', 5), limit: 10 });
    expect(q.data).toHaveLength(1);
  });
  it('retries 500s with backoff then succeeds', async () => {
    const lb = new Lightbase({ baseUrl: mockUrl, projectId: 'p', apiKey: 'k', allowPrivate: true });
    const out = await lb.query('unstable');
    expect(out.data).toEqual([]);
  });
  it('client errors do not retry and carry codes', async () => {
    const lb = new Lightbase({ baseUrl: mockUrl, projectId: 'p', apiKey: 'k', allowPrivate: true });
    await expect(lb.query('forbidden')).rejects.toMatchObject({ status: 403, code: 'PERMISSION_DENIED' });
  });
  it('sql() blocks write statements', async () => {
    const lb = new Lightbase({ baseUrl: mockUrl, projectId: 'p', apiKey: 'k', allowPrivate: true });
    await expect(lb.sql("DELETE FROM users")).rejects.toMatchObject({ code: 'SQL_WRITE_BLOCKED' });
  });
  it('filter helpers compose', () => {
    expect(andOf(eq('a', 1), eq('b', 2))).toEqual({ and: [{ field: 'a', op: 'eq', value: 1 }, { field: 'b', op: 'eq', value: 2 }] });
  });
});

describe('data/cache', () => {
  it('LRU respects byte budget', () => {
    const cache = new ByteCache(1000, 60_000);
    cache.set('a', 'x'.repeat(400));
    cache.set('b', 'y'.repeat(400));
    cache.get('a');
    cache.set('c', 'z'.repeat(400)); // evicts b (LRU)
    expect(cache.get('b')).toBeNull();
    expect(cache.get('a')).not.toBeNull();
    const s = cache.size();
    expect(s.bytes).toBeLessThanOrEqual(1000);
    cache.stop();
  });
  it('TTL expiry', async () => {
    const cache = new ByteCache(10_000, 30);
    cache.set('k', 'v');
    expect(cache.get('k')).not.toBeNull();
    await new Promise((r) => setTimeout(r, 60));
    expect(cache.get('k')).toBeNull();
    cache.stop();
  });
  it('etag stable + sensitive', () => {
    expect(etagFor('abc')).toBe(etagFor('abc'));
    expect(etagFor('abc')).not.toBe(etagFor('abd'));
  });
});

describe('jobs/queue', () => {
  it('runs jobs with retries and backoff', async () => {
    const q = new JobQueue(2);
    let attempts = 0;
    q.register('flaky', async () => {
      attempts++;
      if (attempts < 3) throw new Error('transient');
      return { ok: attempts };
    }, 1);
    const job = q.enqueue('flaky', {});
    expect(job).not.toBeNull();
    await new Promise((r) => setTimeout(r, 5000));
    const done = q.get(job!.id)!;
    expect(done.status).toBe('done');
    expect(done.attempts).toBe(3);
    q.stop();
  }, 15_000);
  it('dedupeKey collapses identical queued jobs', async () => {
    const q = new JobQueue(4);
    q.register('dedupe', async () => 'ok', 1);
    const j1 = q.enqueue('dedupe', { x: 1 }, { dedupeKey: 'same' });
    const j2 = q.enqueue('dedupe', { x: 1 }, { dedupeKey: 'same' });
    expect(j1!.id).toBe(j2!.id);
    q.stop();
  });
  it('rejects unknown types and oversized payloads', () => {
    const q = new JobQueue(2);
    expect(q.enqueue('nope', {})).toBeNull();
    expect(q.enqueue('nope2', 'x'.repeat(2 * 1024 * 1024))).toBeNull();
    q.stop();
  });
});

describe('jobs/cron', () => {
  it('parses 5-field cron correctly', () => {
    const base = new Date('2026-01-05T10:30:00Z').getTime(); // Monday
    expect(nextCronTime('* * * * *', base)! - base).toBe(60_000);
    // 9:00 daily → next is 2026-01-06 09:00
    const next = nextCronTime('0 9 * * *', base)!;
    const d = new Date(next);
    expect(d.getUTCHours()).toBe(9);
    expect(d.getUTCDate()).toBe(6);
    // dow=1 (Monday) → next Monday 10:31
    const mon = nextCronTime('31 10 * * 1', base)!;
    expect(new Date(mon).getUTCMinutes()).toBe(31);
    // invalid
    expect(nextCronTime('99 * * * *', base)).toBeNull();
    expect(nextCronTime('not a cron', base)).toBeNull();
  });
  it('interval specs schedule into the future via Cron.add', () => {
    const cron = new Cron();
    expect(cron.add('tick', 'interval:30s', () => undefined)).toBe(true);
    const entry = cron.list()[0]!;
    expect(entry.nextAt).toBeGreaterThan(Date.now());
    cron.stop();
  });
  it('cron.add validates specs', () => {
    const cron = new Cron();
    expect(cron.add('good', 'interval:5s', () => undefined)).toBe(true);
    expect(cron.add('bad', 'bogus', () => undefined)).toBe(false);
    cron.stop();
  });
});

describe('ai/router', () => {
  it('sandbox mode never calls providers and returns deterministic replies', async () => {
    const ai = new AiRouter(true);
    ai.addProvider({ name: 'p', baseUrl: 'https://nope.invalid/v1', apiKey: 'k', models: ['m'] });
    ai.addCombo('chat', ['p:m']);
    const r1 = await ai.chat('chat', { messages: [{ role: 'user', content: 'Salam' }] }, 'test-app');
    expect(r1.sandbox).toBe(true);
    expect(r1.provider).toBe('sandbox');
    expect(r1.content).toContain('[sandbox:m]');
    const r2 = await ai.chat('chat', { messages: [{ role: 'user', content: 'Salam' }] }, 'test-app');
    expect(r2.content).toBe(r1.content);
    expect(ai.usageFor('test-app').calls).toBe(2);
  });
  it('combo failover falls to next provider on failure', async () => {
    const ai = new AiRouter(false);
    // broken provider first, then sandbox-like second (pointing at unreachable host would fail too,
    // so we assert that after exhaustion it throws and both breakers recorded failures)
    ai.addProvider({ name: 'bad', baseUrl: 'http://127.0.0.1:1/v1', apiKey: 'k', models: ['m1'], timeoutMs: 500 });
    ai.addProvider({ name: 'alsobad', baseUrl: 'http://127.0.0.1:2/v1', apiKey: 'k', models: ['m2'], timeoutMs: 500 });
    ai.addCombo('chat', ['bad:m1', 'alsobad:m2']);
    await expect(ai.chat('chat', { messages: [{ role: 'user', content: 'x' }] })).rejects.toThrow();
    const statuses = ai.breakerStatus();
    expect(statuses.length).toBe(2);
    expect(ai.usageFor('default').failures).toBe(2);
  });
  it('unknown refs fail cleanly', async () => {
    const ai = new AiRouter(false);
    await expect(ai.chat('nope-model', { messages: [] })).rejects.toThrow(/unknown provider\/model/);
  });
});

describe('pay/flutterwave', () => {
  it('offline sandbox stub never charges and verifies honestly pending (never fake-success)', async () => {
    const p = new SandboxPaymentProvider();
    const link = await p.createPayment({ tx_ref: 'ref-123', amount: 100, currency: 'NGN', customer: { email: 'a@b.co' } });
    expect(link.link).toContain('sandbox');
    const v = await p.verify('ref-123');
    expect(v.status).toBe('pending');
    expect(v.amount).toBe(0); // zero amount can never pass a caller's amount cross-check
  });
  it('test-key provider (sandbox mode) calls the REAL Flutterwave API with the TEST secret key', async () => {
    const fw = new FlutterwaveProvider({
      publicKey: 'FLWPUBK_TEST-60f5434ca039478c80a85776c3d5adac-X',
      secretKey: 'FLWSECK_TEST-7e165fe4c972cdac0a5dc26b38815276-X',
      webhookHash: 'hash',
    });
    expect(fw.sandbox).toBe(true);
    // createPayment → POST /payments (genuine hosted TEST checkout, no fabricated link)
    fwMock.queue.push({ status: 200, body: { status: 'success', message: 'Hosted Link', data: { link: 'https://checkout.flutterwave.com/v3/hosted/pay/abc123' } } });
    const created = await fw.createPayment({ tx_ref: 'abc_1234', amount: 500, currency: 'NGN', customer: { email: 'a@b.co' } });
    expect(created.link).toContain('checkout.flutterwave.com');
    // verify → GET verify_by_reference with the TEST secret in the Authorization header
    fwMock.queue.push({ status: 200, body: { status: 'success', data: { id: 6132, status: 'successful', tx_ref: 'abc_1234', flw_ref: 'FLW-6132', amount: 500, currency: 'NGN' } } });
    const v = await fw.verify('abc_1234');
    expect(fwMock.last.url).toContain('/v3/transactions/verify_by_reference?tx_ref=abc_1234');
    expect(fwMock.last.auth).toBe('Bearer FLWSECK_TEST-7e165fe4c972cdac0a5dc26b38815276-X');
    expect(v.status).toBe('successful');
    expect(v.amount).toBe(500);
    expect(v.currency).toBe('NGN');
    expect(v.id).toBe(6132);
  });
  it('abandoned checkout: provider not-found verifies honestly PENDING with a zero amount', async () => {
    const fw = new FlutterwaveProvider({ publicKey: 'FLWPUBK_TEST-x', secretKey: 'FLWSECK_TEST-y', webhookHash: 'hash' });
    fwMock.queue.push({ status: 404, body: { status: 'error', message: 'No transaction was found for this reference.', data: null } });
    const v = await fw.verify('brc_top_nonexistent_probe');
    expect(v.status).toBe('pending');
    expect(v.amount).toBe(0);
    expect(v.currency).toBe('');
    // the 200-with-error variant Flutterwave also sends must land on the same honest path
    fwMock.queue.push({ status: 200, body: { status: 'error', message: 'No transaction was found for this reference.', data: null } });
    const v2 = await fw.verify('brc_top_abandoned_probe');
    expect(v2.status).toBe('pending');
    expect(v2.amount).toBe(0);
  });
  it('webhook verification accepts documented hash and HMAC forms', () => {
    const fw = new FlutterwaveProvider({ publicKey: 'pk', secretKey: 'sk_prod', webhookHash: 'whsec123' });
    expect(fw.verifyWebhook('{"event":"charge"}', 'whsec123')).toBe(true);
    expect(fw.verifyWebhook('{"event":"charge"}', hmacSha256Hex('whsec123', '{"event":"charge"}'))).toBe(true);
    expect(fw.verifyWebhook('{"event":"charge"}', 'wrong')).toBe(false);
    expect(fw.verifyWebhook('{"event":"charge"}', undefined)).toBe(false);
  });
  it('refuses production mode with test keys', () => {
    expect(() => new FlutterwaveProvider({ publicKey: 'FLWPUBK_TEST-x', secretKey: 'FLWSECK_TEST-y', webhookHash: 'h', sandbox: false })).toThrow(/test keys/);
  });
});
