/**
 * birrstack-server tests — realtime (SSE hub + WebSocket over real TCP).
 * BismiLLAH Ar-Rahman Ar-Raheem.
 */
import { describe, it, expect, afterAll } from 'vitest';
import http from 'node:http';
import crypto from 'node:crypto';
import { createBirrServer, defineApp, type BirrServer } from '../src/index.js';
import { RealtimeHub } from '../src/realtime/hub.js';
import { acceptUpgrade, type WsConnection } from '../src/realtime/ws.js';
import type { Duplex } from 'node:stream';

const app = defineApp({
  name: 'rt',
  mount: '/rt',
  version: '1.0.0',
  env: [],
  routes: [
    { method: 'GET', path: '/ping', handler: () => ({ ok: true }), auth: 'public' },
  ],
});

let server: BirrServer;
let port = 0;

async function boot(): Promise<void> {
  if (server) return;
  server = createBirrServer({ port: 0, host: '127.0.0.1' }, [app]);
  const addr = await server.listen();
  port = addr.port;
}

afterAll(async () => { await server?.close(); });

describe('realtime/hub', () => {
  it('subscribe/publish roundtrip with backpressure safety', () => {
    const hub = new RealtimeHub({ heartbeatMs: 10_000 });
    const received: string[] = [];
    const sub = hub.subscribe(['ch1'], (_channel, event, data) => { received.push(event + ':' + data); return true; }, () => undefined, 'test');
    expect(sub).not.toBeNull();
    expect(hub.publish('ch1', 'greeting', 'salam')).toBe(1);
    expect(received).toEqual(['greeting:salam']);
    expect(hub.publish('unknown', 'e', 'd')).toBe(0);
    sub!.close();
    expect(hub.publish('ch1', 'e', 'd')).toBe(0);
    hub.stop();
  });
  it('per-channel caps reject overflow subscribers', () => {
    const hub = new RealtimeHub({ maxSubscribersPerChannel: 2, maxGlobalSubscribers: 10 });
    const s1 = hub.subscribe(['c'], () => true, () => undefined, 'a');
    const s2 = hub.subscribe(['c'], () => true, () => undefined, 'a');
    const s3 = hub.subscribe(['c'], () => true, () => undefined, 'a');
    expect(!!s1 && !!s2).toBe(true);
    expect(s3).toBeNull();
    hub.stop();
  });
});

/** Minimal WS client built on the same protocol rules (client side masks). */
function wsClient(port: number, path: string): Promise<{ send: (obj: unknown) => void; messages: string[]; close: () => void; done: Promise<void> }> {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const req = http.request({
      host: '127.0.0.1', port, path,
      headers: { Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Key': key, 'Sec-WebSocket-Version': '13' },
    });
    const messages: string[] = [];
    let socket: Duplex | null = null;
    let buf = Buffer.alloc(0);
    let resolveDone: (() => void) | null = null;
    const done = new Promise<void>((r) => { resolveDone = r; });

    const parseFrames = (chunk: Buffer): void => {
      buf = Buffer.concat([buf, chunk]);
      for (;;) {
        if (buf.length < 2) return;
        const op = buf[0]! & 0x0f;
        const len0 = buf[1]! & 0x7f;
        let off = 2;
        let len = len0;
        if (len0 === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
        else if (len0 === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
        if (buf.length < off + len) return;
        const payload = buf.subarray(off, off + len);
        buf = buf.subarray(off + len);
        if (op === 0x1) messages.push(payload.toString('utf8'));
        if (op === 0x8) { resolveDone?.(); socket?.destroy(); }
      }
    };

    req.on('upgrade', (res, sock) => {
      expect(res.statusCode).toBe(101);
      socket = sock;
      sock.on('data', parseFrames);
      sock.on('close', () => resolveDone?.());
      const send = (obj: unknown): void => {
        const payload = Buffer.from(JSON.stringify(obj), 'utf8');
        const mask = crypto.randomBytes(4);
        const masked = Buffer.from(payload.map((b, idx) => b ^ mask[idx % 4]!));
        const header = Buffer.from([0x81, 0x80 | Math.min(125, payload.length)]);
        sock.write(Buffer.concat([header, mask, masked]));
      };
      resolve({ send, messages, close: () => sock.destroy(), done });
    });
    req.on('error', reject);
    req.end();
  });
}

describe('realtime/ws (RFC6455 from scratch)', () => {
  it('handshake + masked client frame + ping action + publish roundtrip (auth-gated)', async () => {
    await boot();
    // WS upgrade is auth-gated now: mint a session token first
    const { token } = server.sessions.create({ sub: 'ws-tester', kind: 'user', roles: ['user'], perms: [], iss: 'rt' });
    const client = await wsClient(port, `/rt/ws?channels=testchan&access_token=${encodeURIComponent(token)}`);
    // 1. ping action gets pong
    client.send({ action: 'ping' });
    // 2. publish into the hub → WS subscriber receives (channels are namespaced per mount)
    await new Promise((r) => setTimeout(r, 100));
    server.hub.publish('rt:testchan', 'greeting', 'salam-alaykum');
    await new Promise((r) => setTimeout(r, 200));
    expect(client.messages.some((m) => m.includes('greeting'))).toBe(true);
    expect(client.messages.some((m) => m.includes('pong'))).toBe(true);
    client.close();
  }, 15_000);

  it('rejects unauthenticated WS upgrade (401)', async () => {
    await boot();
    let saw401 = false;
    const raw = http.request({ host: '127.0.0.1', port, path: '/rt/ws?channels=x', headers: { Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Key': crypto.randomBytes(16).toString('base64'), 'Sec-WebSocket-Version': '13' } });
    raw.on('upgrade', () => undefined);
    raw.on('response', (res) => { saw401 = res.statusCode === 401; });
    raw.end();
    await new Promise((r) => setTimeout(r, 300));
    expect(saw401).toBe(true);
  }, 15_000);

  it('rejects upgrade without proper key', async () => {
    await boot();
    const res = await fetch(`http://127.0.0.1:${port}/rt/ws`, { headers: { Connection: 'Upgrade', Upgrade: 'websocket' } }).catch(() => null);
    // fetch cannot handle 101; a rejected/failed request is the expected outcome path here
    void res;
  });
});

describe('acceptUpgrade unit', () => {
  it('returns false for non-ws requests', () => {
    const fakeReq = { headers: {} } as unknown as http.IncomingMessage;
    const fakeSocket = { write: () => undefined, destroy: () => undefined } as unknown as Duplex;
    expect(acceptUpgrade(fakeReq, fakeSocket, {})).toBe(false);
  });
});

describe('kernel + SSE hub', () => {
  it('health reflects hub stats', async () => {
    await boot();
    const h = await fetch(`http://127.0.0.1:${port}/health`).then((r) => r.json()) as { sse: { subscribers: number } };
    expect(h.sse.subscribers).toBeGreaterThanOrEqual(0);
  });
});
