/**
 * birrstack-server — job queue (jobs/queue).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * In-process job queue (SPEC §3): concurrency-limited workers per job type,
 * exponential backoff retries, priorities, cancellation, bounded retention
 * (done jobs: last 200). Honest boundary: memory-resident; producers of
 * must-not-lose work re-enqueue idempotently or persist to Lightbase.
 */
export type JobStatus = 'queued' | 'running' | 'done' | 'failed' | 'cancelled';
export interface Job<T = unknown> {
    id: string;
    type: string;
    payload: unknown;
    status: JobStatus;
    priority: number;
    attempts: number;
    maxAttempts: number;
    nextRunAt: number;
    createdAt: number;
    startedAt?: number;
    finishedAt?: number;
    result?: T;
    error?: string;
    cancelled?: boolean;
    app: string;
    /** completion callback (fire-and-forget; carried per-job) */
    onDone?: (result: unknown, job: {
        id: string;
        type: string;
    }) => void;
}
export type JobWorker<T = unknown> = (job: Job, signal: AbortSignal) => Promise<T>;
export interface EnqueueOptions {
    priority?: number;
    delayMs?: number;
    maxAttempts?: number;
    /** replace an identical queued job of same type+payloadKey (idempotency) */
    dedupeKey?: string;
    /** completion callback (fire-and-forget; e.g. webhook delivery) */
    onDone?: (result: unknown, job: {
        id: string;
        type: string;
    }) => void;
}
export declare class JobQueue {
    private globalConcurrency;
    private workers;
    private jobs;
    private waiting;
    private running;
    private dedupe;
    private concurrency;
    private tickTimer;
    private controllers;
    private running_;
    constructor(globalConcurrency?: number);
    register(type: string, worker: JobWorker, concurrency?: number): void;
    hasWorker(type: string): boolean;
    enqueue(type: string, payload: unknown, opts?: EnqueueOptions): Job | null;
    cancel(jobId: string): boolean;
    get(jobId: string): Job | undefined;
    private tick;
    private start;
    private retainBounded;
    stats(): {
        queued: number;
        running: number;
        tracked: number;
    };
    stop(): void;
}
//# sourceMappingURL=queue.d.ts.map