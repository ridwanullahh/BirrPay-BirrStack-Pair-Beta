/**
 * birrstack-server — sessions (auth/sessions).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Server-side session store: hashed token at rest (SHA-256), bounded size with
 * LRU eviction + sweep (SPEC §6). Sessions are memory-resident by default;
 * a durable store adapter can be plugged (e.g. Lightbase) for multi-instance.
 */

import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { Principal } from './principal.js';

export interface Session {
  id: string;
  tokenHash: string;
  principal: Principal;
  createdAt: number;
  lastSeen: number;
  expiresAt: number;
  ip?: string;
  ua?: string;
}

const MAX_SESSIONS_DEFAULT = 50_000;
const SWEEP_INTERVAL_MS = 60_000;

export class SessionStore {
  private byId = new Map<string, Session>();
  private byUser = new Map<string, Set<string>>();
  /** O(1) token-hash → session index (bounded by byId) */
  private byHash = new Map<string, string>();
  private sweepTimer: NodeJS.Timeout | null = null;

  constructor(private maxSessions = MAX_SESSIONS_DEFAULT, private defaultTtlMs = 7 * 24 * 3600 * 1000) {
    this.sweepTimer = setInterval(() => this.sweep(), SWEEP_INTERVAL_MS);
    this.sweepTimer.unref?.();
  }

  private static hash(token: string): string {
    return createHash('sha256').update(token).digest('base64url');
  }

  create(principal: Principal, opts: { ttlMs?: number; ip?: string; ua?: string } = {}): { token: string; session: Session } {
    const token = randomBytes(32).toString('base64url');
    const now = Date.now();
    const session: Session = {
      id: createHash('sha256').update(token).digest('base64url').slice(0, 16),
      tokenHash: SessionStore.hash(token),
      principal: { ...principal, roles: [...principal.roles], perms: [...principal.perms] },
      createdAt: now,
      lastSeen: now,
      expiresAt: now + (opts.ttlMs ?? this.defaultTtlMs),
      ip: opts.ip,
      ua: opts.ua?.slice(0, 256),
    };
    // bound: evict oldest lastSeen when full
    if (this.byId.size >= this.maxSessions) {
      let oldestKey: string | null = null;
      let oldestSeen = Infinity;
      // sample 32 entries for O(1)-ish eviction (exact LRU not worth it)
      let i = 0;
      for (const [k, s] of this.byId) {
        if (s.lastSeen < oldestSeen) { oldestSeen = s.lastSeen; oldestKey = k; }
        if (++i >= 32) break;
      }
      if (oldestKey) this.destroy(oldestKey);
    }
    this.byId.set(session.id, session);
    this.byHash.set(session.tokenHash, session.id);
    const set = this.byUser.get(principal.sub) ?? new Set<string>();
    set.add(session.id);
    this.byUser.set(principal.sub, set);
    return { token, session };
  }

  /** Validate token → session (touch lastSeen). O(1) via hash index; constant-time compare. */
  get(token: string): Session | null {
    const hash = SessionStore.hash(token);
    const id = this.byHash.get(hash);
    if (!id) return null;
    const s = this.byId.get(id);
    if (!s) { this.byHash.delete(hash); return null; }
    if (!timingSafeEqual(Buffer.from(s.tokenHash), Buffer.from(hash))) return null;
    const now = Date.now();
    if (now >= s.expiresAt) { this.destroy(s.id); return null; }
    s.lastSeen = now;
    return s;
  }

  destroy(sessionId: string): void {
    const s = this.byId.get(sessionId);
    if (!s) return;
    this.byId.delete(sessionId);
    this.byHash.delete(s.tokenHash);
    const set = this.byUser.get(s.principal.sub);
    if (set) { set.delete(sessionId); if (!set.size) this.byUser.delete(s.principal.sub); }
  }

  destroyAllForUser(sub: string): number {
    const set = this.byUser.get(sub);
    if (!set) return 0;
    const n = set.size;
    for (const id of set) {
      const s = this.byId.get(id);
      if (s) this.byHash.delete(s.tokenHash);
      this.byId.delete(id);
    }
    this.byUser.delete(sub);
    return n;
  }

  /** Revoke everything (master-key rotation). */
  destroyAll(): number {
    const n = this.byId.size;
    this.byId.clear();
    this.byUser.clear();
    this.byHash.clear();
    return n;
  }

  count(): number {
    return this.byId.size;
  }

  private sweep(): void {
    const now = Date.now();
    for (const [id, s] of this.byId) if (now >= s.expiresAt) this.destroy(id);
  }

  stop(): void {
    if (this.sweepTimer) { clearInterval(this.sweepTimer); this.sweepTimer = null; }
    this.destroyAll();
  }
}
