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
export declare class ByteCache {
    private maxBytes;
    private defaultTtlMs;
    private map;
    private tick;
    private bytesUsed;
    private sweepTimer;
    constructor(maxBytes?: number, defaultTtlMs?: number);
    get(key: string): Buffer | null;
    /** Get even if expired (stale-while-revalidate). */
    getStale(key: string): Buffer | null;
    isStale(key: string): boolean;
    set(key: string, value: Buffer | string, ttlMs?: number): void;
    delete(key: string): void;
    size(): {
        entries: number;
        bytes: number;
    };
    private sweep;
    stop(): void;
}
/** Strong ETag from body bytes. */
export declare function etagFor(body: Buffer | string): string;
//# sourceMappingURL=cache.d.ts.map