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
const MAX_SESSIONS_DEFAULT = 50_000;
const SWEEP_INTERVAL_MS = 60_000;
export class SessionStore {
    maxSessions;
    defaultTtlMs;
    byId = new Map();
    byUser = new Map();
    /** O(1) token-hash → session index (bounded by byId) */
    byHash = new Map();
    sweepTimer = null;
    constructor(maxSessions = MAX_SESSIONS_DEFAULT, defaultTtlMs = 7 * 24 * 3600 * 1000) {
        this.maxSessions = maxSessions;
        this.defaultTtlMs = defaultTtlMs;
        this.sweepTimer = setInterval(() => this.sweep(), SWEEP_INTERVAL_MS);
        this.sweepTimer.unref?.();
    }
    static hash(token) {
        return createHash('sha256').update(token).digest('base64url');
    }
    create(principal, opts = {}) {
        const token = randomBytes(32).toString('base64url');
        const now = Date.now();
        const session = {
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
            let oldestKey = null;
            let oldestSeen = Infinity;
            // sample 32 entries for O(1)-ish eviction (exact LRU not worth it)
            let i = 0;
            for (const [k, s] of this.byId) {
                if (s.lastSeen < oldestSeen) {
                    oldestSeen = s.lastSeen;
                    oldestKey = k;
                }
                if (++i >= 32)
                    break;
            }
            if (oldestKey)
                this.destroy(oldestKey);
        }
        this.byId.set(session.id, session);
        this.byHash.set(session.tokenHash, session.id);
        const set = this.byUser.get(principal.sub) ?? new Set();
        set.add(session.id);
        this.byUser.set(principal.sub, set);
        return { token, session };
    }
    /** Validate token → session (touch lastSeen). O(1) via hash index; constant-time compare. */
    get(token) {
        const hash = SessionStore.hash(token);
        const id = this.byHash.get(hash);
        if (!id)
            return null;
        const s = this.byId.get(id);
        if (!s) {
            this.byHash.delete(hash);
            return null;
        }
        if (!timingSafeEqual(Buffer.from(s.tokenHash), Buffer.from(hash)))
            return null;
        const now = Date.now();
        if (now >= s.expiresAt) {
            this.destroy(s.id);
            return null;
        }
        s.lastSeen = now;
        return s;
    }
    destroy(sessionId) {
        const s = this.byId.get(sessionId);
        if (!s)
            return;
        this.byId.delete(sessionId);
        this.byHash.delete(s.tokenHash);
        const set = this.byUser.get(s.principal.sub);
        if (set) {
            set.delete(sessionId);
            if (!set.size)
                this.byUser.delete(s.principal.sub);
        }
    }
    destroyAllForUser(sub) {
        const set = this.byUser.get(sub);
        if (!set)
            return 0;
        const n = set.size;
        for (const id of set) {
            const s = this.byId.get(id);
            if (s)
                this.byHash.delete(s.tokenHash);
            this.byId.delete(id);
        }
        this.byUser.delete(sub);
        return n;
    }
    /** Revoke everything (master-key rotation). */
    destroyAll() {
        const n = this.byId.size;
        this.byId.clear();
        this.byUser.clear();
        this.byHash.clear();
        return n;
    }
    count() {
        return this.byId.size;
    }
    sweep() {
        const now = Date.now();
        for (const [id, s] of this.byId)
            if (now >= s.expiresAt)
                this.destroy(id);
    }
    stop() {
        if (this.sweepTimer) {
            clearInterval(this.sweepTimer);
            this.sweepTimer = null;
        }
        this.destroyAll();
    }
}
//# sourceMappingURL=sessions.js.map