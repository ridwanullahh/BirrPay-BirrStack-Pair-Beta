/**
 * birrstack-server — outgoing signed webhooks (obs/outweb).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * HMAC-SHA256-signed deliveries with bounded retries and a bounded delivery history
 * ring. Zero deps; SSRF-guarded via safeFetch. Memory: subscriptions capped, history
 * capped — drop-oldest everywhere.
 */

import nodeCrypto from 'node:crypto';
import { safeFetch } from '../security/ssrf.js';
import type { Logger } from './log.js';
export interface WebhookSubscription {
  id: string;
  app: string;
  url: string;
  /** signing secret (rotatable) */
  secret: string;
  /** events this subscription wants (e.g. ['research.done','draft.done'] or ['*']) */
  events: string[];
  active: boolean;
  createdAt: number;
}

export interface WebhookDelivery {
  id: string;
  subscriptionId: string;
  app: string;
  event: string;
  ok: boolean;
  status?: number;
  attempts: number;
  at: number;
  error?: string;
}

const MAX_SUBS = 500;
const MAX_HISTORY = 200;
const RETRY_DELAYS = [1_000, 5_000, 30_000, 120_000, 600_000]; // capped backoff, 5 attempts
const TIMEOUT_MS = 10_000;

export class OutgoingWebhooks {
  private subs = new Map<string, WebhookSubscription>();
  private history: WebhookDelivery[] = [];
  private seq = 0;

  constructor(private log: Logger) {}

  register(sub: Omit<WebhookSubscription, 'id' | 'createdAt' | 'active'> & { id?: string; active?: boolean }): WebhookSubscription {
    if (this.subs.size >= MAX_SUBS) {
      // drop-oldest inactive first, then oldest
      let victim: string | null = null;
      for (const [id, s] of this.subs) if (!s.active) { victim = id; break; }
      if (!victim) victim = this.subs.keys().next().value ?? null;
      if (victim) this.subs.delete(victim);
    }
    const full: WebhookSubscription = {
      id: sub.id ?? 'wh' + (++this.seq).toString(36),
      app: sub.app,
      url: sub.url,
      secret: sub.secret,
      events: sub.events.length ? sub.events : ['*'],
      active: sub.active ?? true,
      createdAt: Date.now(),
    };
    this.subs.set(full.id, full);
    return full;
  }

  remove(id: string, app: string): boolean {
    const s = this.subs.get(id);
    if (!s || s.app !== app) return false;
    this.subs.delete(id);
    return true;
  }

  rotateSecret(id: string, app: string): WebhookSubscription | null {
    const s = this.subs.get(id);
    if (!s || s.app !== app) return null;
    s.secret = nodeCrypto.randomBytes(32).toString('base64url');
    return s;
  }

  list(app: string): Array<Omit<WebhookSubscription, 'secret'>> {
    return [...this.subs.values()].filter((s) => s.app === app)
      .map(({ secret, ...rest }) => ({ ...rest, secretSet: !!secret }));
  }

  /** Deliver an event to every matching active subscription. Never throws. */
  deliver(app: string, event: string, payload: unknown): number {
    let queued = 0;
    for (const sub of this.subs.values()) {
      if (!sub.active || sub.app !== app) continue;
      if (!sub.events.includes('*') && !sub.events.includes(event)) continue;
      void this.deliverOne(sub, app, event, payload, 0);
      queued++;
    }
    return queued;
  }

  private async deliverOne(sub: WebhookSubscription, app: string, event: string, payload: unknown, attempt: number): Promise<void> {
    const body = JSON.stringify({ id: 'ev' + (++this.seq).toString(36), event, app, payload, at: new Date().toISOString() });
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const sig = nodeCrypto.createHmac('sha256', sub.secret).update(`${timestamp}.${body}`).digest('hex');
    let ok = false;
    let status: number | undefined;
    let error: string | undefined;
    try {
      const res = await safeFetch(sub.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Birr-Event': event,
          'X-Birr-Timestamp': timestamp,
          'X-Birr-Signature': `sha256=${sig}`,
        },
        body,
        timeoutMs: TIMEOUT_MS,
      });
      status = res.status;
      ok = res.status >= 200 && res.status < 300;
      if (!ok) error = `status ${res.status}`;
      // drain small bodies honestly
      try { await res.arrayBuffer(); } catch { /* ignore */ }
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    }
    this.remember({ id: 'dl' + (++this.seq).toString(36), subscriptionId: sub.id, app, event, ok, status, attempts: attempt + 1, at: Date.now(), error });
    if (!ok && attempt < RETRY_DELAYS.length) {
      setTimeout(() => { void this.deliverOne(sub, app, event, payload, attempt + 1); }, RETRY_DELAYS[attempt]).unref?.();
    } else if (!ok) {
      this.log.warn('webhook delivery failed permanently', { app, event, url: sub.url, attempts: attempt + 1 });
    }
  }

  private remember(d: WebhookDelivery): void {
    this.history.push(d);
    if (this.history.length > MAX_HISTORY) this.history.splice(0, this.history.length - MAX_HISTORY);
  }

  recent(app: string, limit = 50): WebhookDelivery[] {
    return this.history.filter((d) => d.app === app).slice(-limit).reverse();
  }

  stats(): { subscriptions: number; history: number } {
    return { subscriptions: this.subs.size, history: this.history.length };
  }
}
