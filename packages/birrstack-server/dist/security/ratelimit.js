/**
 * birrstack-server — token-bucket rate limiter (security/ratelimit).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Memory discipline (SPEC §5.4, §6): sharded fixed maps with HARD entry caps —
 * unique attacker IPs cannot exhaust memory. Periodic sweep removes stale buckets.
 * Rate classes: 'public' (default), 'auth' (login/refresh), 'expensive' (AI/renders),
 * 'burst' (realtime connect).
 */
export const RATE_RULES = {
    public: { capacity: 120, refillPerSec: 2 },
    auth: { capacity: 10, refillPerSec: 0.1 },
    expensive: { capacity: 20, refillPerSec: 0.2 },
    burst: { capacity: 30, refillPerSec: 1 },
};
const SHARDS = 8;
const MAX_ENTRIES_PER_SHARD = 10_000;
const SWEEP_INTERVAL_MS = 60_000;
const STALE_MS = 300_000;
export class RateLimiter {
    shards;
    sweepTimer = null;
    staleMs;
    constructor(staleMs = STALE_MS) {
        this.shards = Array.from({ length: SHARDS }, () => new Map());
        this.staleMs = staleMs;
        this.sweepTimer = setInterval(() => this.sweep(), SWEEP_INTERVAL_MS);
        this.sweepTimer.unref?.();
    }
    shardFor(key) {
        let h = 0;
        for (let i = 0; i < key.length; i += 4)
            h = (h * 31 + key.charCodeAt(i)) | 0;
        return this.shards[Math.abs(h) % SHARDS];
    }
    /** Consume n tokens for identity key under rule class. */
    take(key, cls, n = 1) {
        const rule = RATE_RULES[cls];
        const shard = this.shardFor(key);
        const now = Date.now();
        if (!shard.has(key) && shard.size >= MAX_ENTRIES_PER_SHARD) {
            // hard cap: reject new identities (attackers cannot create unbounded state)
            return { allowed: false, remaining: 0, retryAfterSec: 60 };
        }
        const b = shard.get(key);
        let tokens;
        let last;
        if (!b) {
            tokens = rule.capacity;
            last = now;
        }
        else {
            const elapsedSec = (now - b.last) / 1000;
            tokens = Math.min(rule.capacity, b.tokens + elapsedSec * rule.refillPerSec);
            last = now;
        }
        if (tokens < n) {
            shard.set(key, { tokens, last });
            const deficit = n - tokens;
            return { allowed: false, remaining: Math.floor(tokens), retryAfterSec: Math.max(1, Math.ceil(deficit / rule.refillPerSec)) };
        }
        tokens -= n;
        shard.set(key, { tokens, last });
        return { allowed: true, remaining: Math.floor(tokens), retryAfterSec: 0 };
    }
    /** Peek without consuming. */
    peek(key, cls) {
        const rule = RATE_RULES[cls];
        const b = this.shardFor(key).get(key);
        if (!b)
            return rule.capacity;
        const elapsedSec = (Date.now() - b.last) / 1000;
        return Math.floor(Math.min(rule.capacity, b.tokens + elapsedSec * rule.refillPerSec));
    }
    sweep() {
        const cutoff = Date.now() - this.staleMs;
        for (const shard of this.shards) {
            for (const [k, b] of shard) {
                if (b.last < cutoff)
                    shard.delete(k);
            }
        }
    }
    /** Total tracked identities (for metrics/health). */
    size() {
        let n = 0;
        for (const s of this.shards)
            n += s.size;
        return n;
    }
    stop() {
        if (this.sweepTimer) {
            clearInterval(this.sweepTimer);
            this.sweepTimer = null;
        }
        for (const s of this.shards)
            s.clear();
    }
}
//# sourceMappingURL=ratelimit.js.map