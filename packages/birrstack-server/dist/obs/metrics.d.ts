/**
 * birrstack-server — metrics (obs/metrics).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Prometheus text exposition (v0.0.4). Memory discipline (SPEC §6):
 * - label cardinality caps: routes are collapsed to their pattern (never raw URLs),
 *   identities are NEVER labels, per-metric series budget (default 200) with
 *   least-recently-created eviction.
 * - Histograms use fixed buckets; sums/counts only — no per-observation storage.
 */
export interface Counter {
    help: string;
}
export declare class Metrics {
    private counters;
    private gauges;
    private counterMeta;
    private histogramMeta;
    private histograms;
    private maxSeries;
    private created;
    constructor(maxSeries?: number);
    private evictIfNeeded;
    incCounter(name: string, labels?: Record<string, string>, value?: number, help?: string): void;
    setGauge(name: string, value: number, help?: string): void;
    observe(name: string, labels: Record<string, string>, value: number, buckets?: number[], help?: string): void;
    private encodeLabels;
    /** Prometheus text format. */
    render(): string;
    /** Wipe all series (used in tests and on shutdown). */
    reset(): void;
}
//# sourceMappingURL=metrics.d.ts.map