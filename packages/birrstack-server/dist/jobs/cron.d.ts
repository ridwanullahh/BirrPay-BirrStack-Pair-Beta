/**
 * birrstack-server — cron scheduler (jobs/cron).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Drift-corrected scheduler. Two forms:
 *   'interval:<seconds>'              — fixed cadence
 *   '<min> <hour> <dom> <month> <dow>' — 5-field cron (numbers, *, ranges, lists, steps)
 * Bounded: one timer total; jobs are scheduled by nearest-next computation.
 */
export interface CronJob {
    name: string;
    spec: string;
    run: () => Promise<void> | void;
    running?: boolean;
    lastRun?: number;
    lastError?: string;
    nextAt: number;
}
/** Next fire time for a 5-field cron after `after` (epoch ms). */
export declare function nextCronTime(spec: string, after: number): number | null;
export declare class Cron {
    private jobs;
    private timer;
    add(name: string, spec: string, run: () => Promise<void> | void): boolean;
    remove(name: string): void;
    private computeNext;
    private reschedule;
    private fire;
    list(): Array<Pick<CronJob, 'name' | 'spec' | 'nextAt' | 'lastRun' | 'lastError' | 'running'>>;
    stop(): void;
}
//# sourceMappingURL=cron.d.ts.map