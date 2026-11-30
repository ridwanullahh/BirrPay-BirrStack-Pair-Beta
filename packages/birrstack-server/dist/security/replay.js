/**
 * birrstack-server — replay guard (security/replay).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * For signed internal calls and webhooks (SPEC §5.6): timestamp tolerance window +
 * bounded nonce store (sharded, capped, swept). Same memory discipline as the
 * rate limiter: attackers cannot create unbounded state.
 */
import { safeEqual, hmacSha256Hex } from './util.js';
const NONCE_SHARDS = 4;
const MAX_NONCES_PER_SHARD = 5000;
const NONCE_TTL_MS = 300_000; // 5 minutes
const SWEEP_INTERVAL_MS = 60_000;
export class ReplayGuard {
    windowMs;
    shards;
    sweepTimer = null;
    constructor(windowMs = 300_000) {
        this.windowMs = windowMs;
        this.shards = Array.from({ length: NONCE_SHARDS }, () => new Map());
        this.sweepTimer = setInterval(() => this.sweep(), SWEEP_INTERVAL_MS);
        this.sweepTimer.unref?.();
    }
    shardFor(key) {
        let h = 0;
        for (let i = 0; i < key.length; i += 3)
            h = (h * 33 + key.charCodeAt(i)) | 0;
        return this.shards[Math.abs(h) % NONCE_SHARDS];
    }
    /** Check-and-record a nonce. Returns false if replayed or state full. */
    check(nonce) {
        if (!nonce || nonce.length > 256)
            return false;
        const shard = this.shardFor(nonce);
        const now = Date.now();
        if (!shard.has(nonce) && shard.size >= MAX_NONCES_PER_SHARD)
            return false;
        const seenAt = shard.get(nonce);
        if (seenAt !== undefined && now - seenAt < this.windowMs)
            return false;
        shard.set(nonce, now);
        return true;
    }
    /** Verify timestamp is within tolerance. */
    checkTimestamp(timestampMs) {
        return Math.abs(Date.now() - timestampMs) <= this.windowMs;
    }
    /** Verify HMAC signature over `payload` (constant-time). */
    verifySignature(payload, signatureHex, secret) {
        if (!signatureHex || signatureHex.length !== 64)
            return false;
        return safeEqual(hmacSha256Hex(secret, payload), signatureHex.toLowerCase());
    }
    sweep() {
        const cutoff = Date.now() - this.windowMs - NONCE_TTL_MS;
        for (const shard of this.shards) {
            for (const [k, t] of shard)
                if (t < cutoff)
                    shard.delete(k);
        }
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
//# sourceMappingURL=replay.js.map