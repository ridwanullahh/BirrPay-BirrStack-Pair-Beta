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
export type RateClass = 'public' | 'auth' | 'expensive' | 'burst';
export interface RateRule {
    /** bucket capacity (burst size) */
    capacity: number;
    /** refill tokens per second */
    refillPerSec: number;
}
export declare const RATE_RULES: Record<RateClass, RateRule>;
export interface RateDecision {
    allowed: boolean;
    remaining: number;
    retryAfterSec: number;
}
export declare class RateLimiter {
    private shards;
    private sweepTimer;
    private staleMs;
    constructor(staleMs?: number);
    private shardFor;
    /** Consume n tokens for identity key under rule class. */
    take(key: string, cls: RateClass, n?: number): RateDecision;
    /** Peek without consuming. */
    peek(key: string, cls: RateClass): number;
    private sweep;
    /** Total tracked identities (for metrics/health). */
    size(): number;
    stop(): void;
}
//# sourceMappingURL=ratelimit.d.ts.map