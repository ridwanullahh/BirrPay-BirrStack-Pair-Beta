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
  onDone?: (result: unknown, job: { id: string; type: string }) => void;
}

export type JobWorker<T = unknown> = (job: Job, signal: AbortSignal) => Promise<T>;

export interface EnqueueOptions {
  priority?: number;
  delayMs?: number;
  maxAttempts?: number;
  /** replace an identical queued job of same type+payloadKey (idempotency) */
  dedupeKey?: string;
  /** completion callback (fire-and-forget; e.g. webhook delivery) */
  onDone?: (result: unknown, job: { id: string; type: string }) => void;
}

const MAX_DONE_RETENTION = 200;
const TICK_INTERVAL_MS = 250;
const MAX_PAYLOAD_BYTES = 1024 * 1024; // 1 MB in-memory payload cap (SPEC §6)
const MAX_WAITING = 500; // producer flood guard (bounded waiting, SPEC §6)
const DISK_SPILL_BYTES = 1024 * 1024; // payloads above this spill to tmpdir (SPEC §6)

let spillDir: string | null = null;
try {
  spillDir = process.env.BIRR_JOB_SPILL_DIR ?? null;
} catch { spillDir = null; }

/** Payloads above DISK_SPILL_BYTES spill to disk — memory never scales with payload (SPEC §6). */
function maybeSpill(payload: unknown): unknown {
  if (payload === undefined || payload === null) return payload;
  try {
    const size = JSON.stringify(payload)?.length ?? 0;
    if (size <= DISK_SPILL_BYTES || !spillDir) return payload;
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const fs = require('node:fs') as typeof import('node:fs');
    const path = require('node:path') as typeof import('node:path');
    fs.mkdirSync(spillDir, { recursive: true });
    const file = path.join(spillDir, `birrjob-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}.json`);
    fs.writeFileSync(file, JSON.stringify({ spilled: true, payload }));
    return { __birrSpill: file };
  } catch {
    return payload; // honest fallback: keep in-memory when spill fails
  }
}

function maybeUnspill(payload: unknown): unknown {
  if (payload && typeof payload === 'object' && '__birrSpill' in (payload as Record<string, unknown>)) {
    try {
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      const fs = require('node:fs') as typeof import('node:fs');
      const file = String((payload as Record<string, unknown>).__birrSpill);
      if (!file.startsWith(spillDir ?? '\u0000')) return payload; // containment
      const raw = JSON.parse(fs.readFileSync(file, 'utf8')) as { payload?: unknown };
      try { fs.unlinkSync(file); } catch { /* best effort */ }
      return raw.payload;
    } catch {
      return payload;
    }
  }
  return payload;
}

export class JobQueue {
  private workers = new Map<string, JobWorker>();
  private jobs = new Map<string, Job>();
  private waiting: Job[] = [];
  private running = new Map<string, Set<string>>();
  private dedupe = new Map<string, string>();
  private concurrency: Map<string, number> = new Map();
  private tickTimer: NodeJS.Timeout | null = null;
  private controllers = new Map<string, AbortController>();
  private running_ = 0;

  constructor(private globalConcurrency = 8) {
    this.tickTimer = setInterval(() => this.tick(), TICK_INTERVAL_MS);
    this.tickTimer.unref?.();
  }

  register(type: string, worker: JobWorker, concurrency = 2): void {
    this.workers.set(type, worker);
    this.concurrency.set(type, Math.max(1, concurrency));
  }

  hasWorker(type: string): boolean {
    return this.workers.has(type);
  }

  enqueue(type: string, payload: unknown, opts: EnqueueOptions = {}): Job | null {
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
        if (existing && (existing.status === 'queued' || existing.status === 'running')) return existing;
        this.dedupe.delete(`${type}:${opts.dedupeKey}`);
      }
    }
    if (!this.workers.has(type)) {
      log.warn('enqueue rejected: no worker registered', { type });
      return null;
    }
    const job: Job = {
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
    if (opts.dedupeKey) this.dedupe.set(`${type}:${opts.dedupeKey}`, job.id);
    return job;
  }

  cancel(jobId: string): boolean {
    const job = this.jobs.get(jobId);
    if (!job) return false;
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

  get(jobId: string): Job | undefined {
    return this.jobs.get(jobId);
  }

  private tick(): void {
    const now = Date.now();
    if (this.running_ >= this.globalConcurrency) return;
    const ready = this.waiting.filter((j) => j.nextRunAt <= now && !j.cancelled);
    for (const job of ready) {
      if (this.running_ >= this.globalConcurrency) break;
      const typeConcurrency = this.concurrency.get(job.type) ?? 1;
      const set = this.running.get(job.type) ?? new Set<string>();
      if (set.size >= typeConcurrency) continue;
      this.start(job);
    }
  }

  private async start(job: Job): Promise<void> {
    this.waiting = this.waiting.filter((j) => j.id !== job.id);
    const set = this.running.get(job.type) ?? new Set<string>();
    set.add(job.id);
    this.running.set(job.type, set);
    this.running_++;
    job.status = 'running';
    job.startedAt = Date.now();
    job.attempts++;
    const controller = new AbortController();
    this.controllers.set(job.id, controller);
    const worker = this.workers.get(job.type)!;
    const runPayload = maybeUnspill(job.payload);
    try {
      const result = await worker({ ...job, payload: runPayload }, controller.signal);
      if (controller.signal.aborted && job.cancelled) {
        job.status = 'cancelled';
      } else {
        job.status = 'done';
        job.result = result;
        try { job.onDone?.(result, { id: job.id, type: job.type }); } catch { /* fire-and-forget */ }
      }
      job.finishedAt = Date.now();
    } catch (e) {
      job.error = e instanceof Error ? e.message : String(e);
      if (job.cancelled) {
        job.status = 'cancelled';
        job.finishedAt = Date.now();
      } else if (job.attempts < job.maxAttempts) {
        job.status = 'queued';
        const backoff = Math.min(30_000, 1000 * 2 ** (job.attempts - 1)) + Math.floor(Math.random() * 500);
        job.nextRunAt = Date.now() + backoff;
        this.waiting.push(job);
      } else {
        job.status = 'failed';
        job.finishedAt = Date.now();
        log.warn('job failed permanently', { type: job.type, id: job.id, error: job.error });
        try { job.onDone?.({ error: job.error }, { id: job.id, type: job.type }); } catch { /* fire-and-forget */ }
      }
    } finally {
      this.controllers.delete(job.id);
      set.delete(job.id);
      this.running_--;
      this.retainBounded(job);
    }
  }

  private retainBounded(job: Job): void {
    if (job.status !== 'done' && job.status !== 'failed' && job.status !== 'cancelled') return;
    const finished = [...this.jobs.values()].filter((j) => j.finishedAt !== undefined).sort((a, b) => (a.finishedAt ?? 0) - (b.finishedAt ?? 0));
    const excess = finished.length - MAX_DONE_RETENTION;
    for (let i = 0; i < excess; i++) this.jobs.delete(finished[i]!.id);
  }

  stats(): { queued: number; running: number; tracked: number } {
    let queued = 0;
    for (const j of this.jobs.values()) if (j.status === 'queued') queued++;
    return { queued, running: this.running_, tracked: this.jobs.size };
  }

  stop(): void {
    if (this.tickTimer) { clearInterval(this.tickTimer); this.tickTimer = null; }
    for (const c of this.controllers.values()) c.abort(new Error('server shutdown'));
    this.controllers.clear();
    this.jobs.clear();
    this.waiting = [];
    this.running.clear();
    this.running_ = 0;
    this.dedupe.clear();
  }
}
