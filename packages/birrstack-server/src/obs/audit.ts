/**
 * birrstack-server — audit trail (obs/audit).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Structured audit trail for auth events, permission denials, admin mutations,
 * secret access (SPEC §5.9). Bounded ring (never grows past cap); optional sink
 * (e.g. Lightbase collection) fire-and-forget with bounded in-flight queue.
 * Redaction-friendly: callers must not pass secrets; records are size-capped.
 */

import { log } from './log.js';

export interface AuditEvent {
  ts: number;
  app: string;
  kind: string;
  detail?: Record<string, unknown>;
}

export interface AuditOptions {
  /** optional async sink (fire-and-forget); return value ignored */
  sink?: (event: AuditEvent) => void | Promise<void>;
  /** max sink queue depth (drops beyond — never memory-bounds) */
  sinkQueueCap?: number;
}

const MAX_DETAIL_CHARS = 2000;

export class AuditTrail {
  private ring: AuditEvent[] = [];
  private sinkQueue: AuditEvent[] = [];
  private draining = false;
  private readonly cap: number;
  private readonly sink?: (event: AuditEvent) => void | Promise<void>;
  private readonly sinkQueueCap: number;
  private counts = new Map<string, number>();

  constructor(cap = 2000, opts: AuditOptions = {}) {
    this.cap = Math.max(100, Math.min(cap, 20_000));
    this.sink = opts.sink;
    this.sinkQueueCap = opts.sinkQueueCap ?? 500;
  }

  record(app: string, kind: string, detail?: Record<string, unknown>): void {
    let safeDetail: Record<string, unknown> | undefined;
    if (detail) {
      try {
        const json = JSON.stringify(detail);
        safeDetail = json.length > MAX_DETAIL_CHARS ? { truncated: json.slice(0, MAX_DETAIL_CHARS) } : detail;
      } catch { safeDetail = { unserializable: true }; }
    }
    const event: AuditEvent = { ts: Date.now(), app, kind, ...(safeDetail ? { detail: safeDetail } : {}) };
    this.ring.push(event);
    if (this.ring.length > this.cap) this.ring.splice(0, this.ring.length - this.cap);
    this.counts.set(kind, (this.counts.get(kind) ?? 0) + 1);
    if (this.sink) {
      this.sinkQueue.push(event);
      if (this.sinkQueue.length > this.sinkQueueCap) this.sinkQueue.splice(0, this.sinkQueue.length - this.sinkQueueCap);
      void this.drainSink();
    }
  }

  /** most recent events, newest first; optionally filtered by app */
  recent(limit = 100, app?: string): AuditEvent[] {
    const out: AuditEvent[] = [];
    for (let i = this.ring.length - 1; i >= 0 && out.length < limit; i--) {
      const e = this.ring[i]!;
      if (!app || e.app === app || app === 'fleet') out.push(e);
    }
    return out;
  }

  stats(): { recorded: number; ring: number; kinds: Record<string, number> } {
    const kinds: Record<string, number> = {};
    for (const [k, v] of this.counts) kinds[k] = v;
    return { recorded: [...this.counts.values()].reduce((a, b) => a + b, 0), ring: this.ring.length, kinds };
  }

  private async drainSink(): Promise<void> {
    if (this.draining) return;
    this.draining = true;
    try {
      while (this.sinkQueue.length) {
        const event = this.sinkQueue.shift()!;
        try { await this.sink?.(event); } catch (e) { log.warn('audit sink failed', { error: e instanceof Error ? e.message : String(e) }); }
      }
    } finally {
      this.draining = false;
    }
  }

  stop(): void {
    this.ring.length = 0;
    this.sinkQueue.length = 0;
    this.counts.clear();
  }
}
