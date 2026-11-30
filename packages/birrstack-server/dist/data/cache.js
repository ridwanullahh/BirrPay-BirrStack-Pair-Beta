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
export class ByteCache {
    maxBytes;
    defaultTtlMs;
    map = new Map();
    tick = 0;
    bytesUsed = 0;
    sweepTimer = null;
    constructor(maxBytes = 8 * 1024 * 1024, defaultTtlMs = 30_000) {
        this.maxBytes = maxBytes;
        this.defaultTtlMs = defaultTtlMs;
        this.sweepTimer = setInterval(() => this.sweep(), 30_000);
        this.sweepTimer.unref?.();
    }
    get(key) {
        const e = this.map.get(key);
        if (!e)
            return null;
        const now = Date.now();
        if (now >= e.expiresAt) {
            this.delete(key);
            return null;
        }
        e.tick = ++this.tick;
        // move to end (Map iteration order = insertion; re-insert for LRU)
        this.map.delete(key);
        this.map.set(key, e);
        return e.value;
    }
    /** Get even if expired (stale-while-revalidate). */
    getStale(key) {
        const e = this.map.get(key);
        return e ? e.value : null;
    }
    isStale(key) {
        const e = this.map.get(key);
        return e ? Date.now() >= e.expiresAt : true;
    }
    set(key, value, ttlMs) {
        const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
        if (buf.length > this.maxBytes)
            return; // never let one entry own the budget
        this.delete(key);
        while (this.bytesUsed + buf.length > this.maxBytes) {
            const oldest = this.map.keys().next().value;
            if (oldest === undefined)
                break;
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
    delete(key) {
        const e = this.map.get(key);
        if (e) {
            this.bytesUsed -= e.bytes;
            this.map.delete(key);
        }
    }
    size() {
        return { entries: this.map.size, bytes: this.bytesUsed };
    }
    sweep() {
        const now = Date.now();
        for (const [k, e] of this.map)
            if (now >= e.expiresAt)
                this.delete(k);
    }
    stop() {
        if (this.sweepTimer) {
            clearInterval(this.sweepTimer);
            this.sweepTimer = null;
        }
        this.map.clear();
        this.bytesUsed = 0;
    }
}
/** Strong ETag from body bytes. */
export function etagFor(body) {
    return '"' + createHash('sha256').update(body).digest('base64url').slice(0, 24) + '"';
}
//# sourceMappingURL=cache.js.map