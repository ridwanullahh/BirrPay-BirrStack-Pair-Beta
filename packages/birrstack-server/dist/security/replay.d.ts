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
export declare class ReplayGuard {
    private windowMs;
    private shards;
    private sweepTimer;
    constructor(windowMs?: number);
    private shardFor;
    /** Check-and-record a nonce. Returns false if replayed or state full. */
    check(nonce: string): boolean;
    /** Verify timestamp is within tolerance. */
    checkTimestamp(timestampMs: number): boolean;
    /** Verify HMAC signature over `payload` (constant-time). */
    verifySignature(payload: string, signatureHex: string, secret: string): boolean;
    private sweep;
    stop(): void;
}
//# sourceMappingURL=replay.d.ts.map