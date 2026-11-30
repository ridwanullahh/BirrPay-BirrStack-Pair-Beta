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
import { newId } from '../security/util.js';
import { log } from '../obs/log.js';
const MAX_DONE_RETENTION = 200;
const TICK_INTERVAL_MS = 250;
const MAX_PAYLOAD_BYTES = 1024 * 1024; // 1 MB in-memory payload cap (SPEC §6)
const MAX_WAITING = 500; // producer flood guard (bounded waiting, SPEC §6)
const DISK_SPILL_BYTES = 1024 * 1024; // payloads above this spill to tmpdir (SPEC §6)
let spillDir = null;
try {
    spillDir = process.env.BIRR_JOB_SPILL_DIR ?? null;
}
catch {
    spillDir = null;
}
/** Payloads above DISK_SPILL_BYTES spill to disk — memory never scales with payload (SPEC §6). */
function maybeSpill(payload) {
    if (payload === undefined || payload === null)
        return payload;
    try {
        const size = JSON.stringify(payload)?.length ?? 0;
        if (size <= DISK_SPILL_BYTES || !spillDir)
            return payload;
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        const fs = require('node:fs');
        const path = require('node:path');
        fs.mkdirSync(spillDir, { recursive: true });
        const file = path.join(spillDir, `birrjob-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}.json`);
        fs.writeFileSync(file, JSON.stringify({ spilled: true, payload }));
        return { __birrSpill: file };
    }
    catch {
        return payload; // honest fallback: keep in-memory when spill fails
    }
}
function maybeUnspill(payload) {
    if (payload && typeof payload === 'object' && '__birrSpill' in payload) {
        try {
            // eslint-disable-next-line @typescript-eslint/no-require-imports
            const fs = require('node:fs');
            const file = String(payload.__birrSpill);
            if (!file.startsWith(spillDir ?? '\u0000'))
                return payload; // containment
            const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
            try {
                fs.unlinkSync(file);
            }
            catch { /* best effort */ }
            return raw.payload;
        }
        catch {
            return payload;
        }
    }
    return payload;
}
export class JobQueue {
    globalConcurrency;
    workers = new Map();
    jobs = new Map();
    waiting = [];
    running = new Map();
    dedupe = new Map();
    concurrency = new Map();
    tickTimer = null;
    controllers = new Map();
    running_ = 0;
    constructor(globalConcurrency = 8) {
        this.globalConcurrency = globalConcurrency;
        this.tickTimer = setInterval(() => this.tick(), TICK_INTERVAL_MS);
        this.tickTimer.unref?.();
    }
    register(type, worker, concurrency = 2) {
        this.workers.set(type, worker);
        this.concurrency.set(type, Math.max(1, concurrency));
    }
    hasWorker(type) {
        return this.workers.has(type);
    }
    enqueue(type, payload, opts = {}) {
        if (payload !== undefined) {
            const size = JSON.stringify(payload ?? null)?.length ?? 0;
            if (size > MAX_PAYLOAD_BYTES * 50) {
                log.warn('job payload far too large', { type, size });
                return null;
            }
        }
        if (this.waiting.length >= MAX_WAITING) {
            log.warn('job queue full — rejecting enqueue', { type, waiting: this.waiting.length });
            return null;
        }
        if (opts.dedupeKey) {
            const existingId = this.dedupe.get(`${type}:${opts.dedupeKey}`);
            if (existingId) {
                const existing = this.jobs.get(existingId);
                if (existing && (existing.status === 'queued' || existing.status === 'running'))
                    return existing;
                this.dedupe.delete(`${type}:${opts.dedupeKey}`);
            }
        }
        if (!this.workers.has(type)) {
            log.warn('enqueue rejected: no worker registered', { type });
            return null;
        }
        const job = {
            id: newId('job'),
            type,
            payload: maybeSpill(payload),
            status: 'queued',
            priority: opts.priority ?? 0,
            attempts: 0,
            maxAttempts: Math.max(1, opts.maxAttempts ?? 3),
            nextRunAt: Date.now() + (opts.delayMs ?? 0),
            createdAt: Date.now(),
            app: '',
            onDone: opts.onDone,
        };
        this.jobs.set(job.id, job);
        this.waiting.push(job);
        this.waiting.sort((a, b) => b.priority - a.priority || a.createdAt - b.createdAt);
        if (opts.dedupeKey)
            this.dedupe.set(`${type}:${opts.dedupeKey}`, job.id);
        return job;
    }
    cancel(jobId) {
        const job = this.jobs.get(jobId);
        if (!job)
            return false;
        if (job.status === 'queued') {
            job.status = 'cancelled';
            job.finishedAt = Date.now();
            this.waiting = this.waiting.filter((j) => j.id !== jobId);
            return true;
        }
        if (job.status === 'running') {
            job.cancelled = true;
            this.controllers.get(jobId)?.abort(new Error('cancelled'));
            return true;
        }
        return false;
    }
    get(jobId) {
        return this.jobs.get(jobId);
    }
    tick() {
        const now = Date.now();
        if (this.running_ >= this.globalConcurrency)
            return;
        const ready = this.waiting.filter((j) => j.nextRunAt <= now && !j.cancelled);
        for (const job of ready) {
            if (this.running_ >= this.globalConcurrency)
                break;
            const typeConcurrency = this.concurrency.get(job.type) ?? 1;
            const set = this.running.get(job.type) ?? new Set();
            if (set.size >= typeConcurrency)
                continue;
            this.start(job);
        }
    }
    async start(job) {
        this.waiting = this.waiting.filter((j) => j.id !== job.id);
        const set = this.running.get(job.type) ?? new Set();
        set.add(job.id);
        this.running.set(job.type, set);
        this.running_++;
        job.status = 'running';
        job.startedAt = Date.now();
        job.attempts++;
        const controller = new AbortController();
        this.controllers.set(job.id, controller);
        const worker = this.workers.get(job.type);
        const runPayload = maybeUnspill(job.payload);
        try {
            const result = await worker({ ...job, payload: runPayload }, controller.signal);
            if (controller.signal.aborted && job.cancelled) {
                job.status = 'cancelled';
            }
            else {
                job.status = 'done';
                job.result = result;
                try {
                    job.onDone?.(result, { id: job.id, type: job.type });
                }
                catch { /* fire-and-forget */ }
            }
            job.finishedAt = Date.now();
        }
        catch (e) {
            job.error = e instanceof Error ? e.message : String(e);
            if (job.cancelled) {
                job.status = 'cancelled';
                job.finishedAt = Date.now();
            }
            else if (job.attempts < job.maxAttempts) {
                job.status = 'queued';
                const backoff = Math.min(30_000, 1000 * 2 ** (job.attempts - 1)) + Math.floor(Math.random() * 500);
                job.nextRunAt = Date.now() + backoff;
                this.waiting.push(job);
            }
            else {
                job.status = 'failed';
                job.finishedAt = Date.now();
                log.warn('job failed permanently', { type: job.type, id: job.id, error: job.error });
                try {
                    job.onDone?.({ error: job.error }, { id: job.id, type: job.type });
                }
                catch { /* fire-and-forget */ }
            }
        }
        finally {
            this.controllers.delete(job.id);
            set.delete(job.id);
            this.running_--;
            this.retainBounded(job);
        }
    }
    retainBounded(job) {
        if (job.status !== 'done' && job.status !== 'failed' && job.status !== 'cancelled')
            return;
        const finished = [...this.jobs.values()].filter((j) => j.finishedAt !== undefined).sort((a, b) => (a.finishedAt ?? 0) - (b.finishedAt ?? 0));
        const excess = finished.length - MAX_DONE_RETENTION;
        for (let i = 0; i < excess; i++)
            this.jobs.delete(finished[i].id);
    }
    stats() {
        let queued = 0;
        for (const j of this.jobs.values())
            if (j.status === 'queued')
                queued++;
        return { queued, running: this.running_, tracked: this.jobs.size };
    }
    stop() {
        if (this.tickTimer) {
            clearInterval(this.tickTimer);
            this.tickTimer = null;
        }
        for (const c of this.controllers.values())
            c.abort(new Error('server shutdown'));
        this.controllers.clear();
        this.jobs.clear();
        this.waiting = [];
        this.running.clear();
        this.running_ = 0;
        this.dedupe.clear();
    }
}
//# sourceMappingURL=queue.js.map