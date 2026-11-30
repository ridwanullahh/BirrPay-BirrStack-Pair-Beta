/**
 * birrstack-server — byte-budgeted cache (data/cache).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * LRU + TTL with a hard BYTE budget (SPEC §6): entries larger than the budget
 * are rejected; eviction by least-recent-use until under budget. Periodic sweep.
 * ETag helpers included.
 */

import { createHash } from 'node:crypto';

interface Entry {
  key: string;
  value: Buffer;
  expiresAt: number;
  createdAt: number;
  bytes: number;
  /** last access tick for LRU */
  tick: number;
  stale?: boolean;
}

export class ByteCache {
  private map = new Map<string, Entry>();
  private tick = 0;
  private bytesUsed = 0;
  private sweepTimer: NodeJS.Timeout | null = null;

  constructor(private maxBytes = 8 * 1024 * 1024, private defaultTtlMs = 30_000) {
    this.sweepTimer = setInterval(() => this.sweep(), 30_000);
    this.sweepTimer.unref?.();
  }

  get(key: string): Buffer | null {
    const e = this.map.get(key);
    if (!e) return null;
    const now = Date.now();
    if (now >= e.expiresAt) { this.delete(key); return null; }
    e.tick = ++this.tick;
    // move to end (Map iteration order = insertion; re-insert for LRU)
    this.map.delete(key);
    this.map.set(key, e);
    return e.value;
  }

  /** Get even if expired (stale-while-revalidate). */
  getStale(key: string): Buffer | null {
    const e = this.map.get(key);
    return e ? e.value : null;
  }

  isStale(key: string): boolean {
    const e = this.map.get(key);
    return e ? Date.now() >= e.expiresAt : true;
  }

  set(key: string, value: Buffer | string, ttlMs?: number): void {
    const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
    if (buf.length > this.maxBytes) return; // never let one entry own the budget
    this.delete(key);
    while (this.bytesUsed + buf.length > this.maxBytes) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.delete(oldest);
    }
    this.bytesUsed += buf.length;
    this.map.set(key, {
      key, value: buf,
      expiresAt: Date.now() + (ttlMs ?? this.defaultTtlMs),
      createdAt: Date.now(),
      bytes: buf.length,
      tick: ++this.tick,
    });
  }

  delete(key: string): void {
    const e = this.map.get(key);
    if (e) { this.bytesUsed -= e.bytes; this.map.delete(key); }
  }

  size(): { entries: number; bytes: number } {
    return { entries: this.map.size, bytes: this.bytesUsed };
  }

  private sweep(): void {
    const now = Date.now();
    for (const [k, e] of this.map) if (now >= e.expiresAt) this.delete(k);
  }

  stop(): void {
    if (this.sweepTimer) { clearInterval(this.sweepTimer); this.sweepTimer = null; }
    this.map.clear();
    this.bytesUsed = 0;
  }
}

/** Strong ETag from body bytes. */
export function etagFor(body: Buffer | string): string {
  return '"' + createHash('sha256').update(body).digest('base64url').slice(0, 24) + '"';
}
