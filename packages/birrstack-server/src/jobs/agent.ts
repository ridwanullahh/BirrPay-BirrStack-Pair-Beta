/**
 * birrstack-server — long-running agent runtime (jobs/agent).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Checkpointed multi-step agents on top of the bounded process: plan → steps →
 * checkpoint per step → SSE milestones (`agent:<runId>` channels) → artifacts.
 * AbortSignal-aware; human-in-the-loop checkpoints; scoped memory (project/item/user)
 * read before planning and written after steps; per-run token ceilings and per-user
 * daily ceilings; resume-from-last-checkpoint when a persistent store is provided.
 * Memory discipline: step outputs capped, run table capped, drop-oldest. Zero deps.
 */

import type { RealtimeHub } from '../realtime/hub.js';
import type { Logger } from '../obs/log.js';

// ── public shapes ──

export interface AgentMemoryEntry { kind: string; text: string; at: number; by?: string }
export interface AgentMemoryScope { userId: string; projectId?: string; itemId?: string }

export interface AgentMemoryStore {
  load(scope: AgentMemoryScope, limit?: number): Promise<AgentMemoryEntry[]>;
  save(scope: AgentMemoryScope, entry: AgentMemoryEntry): Promise<void>;
}

export interface AgentRunRecord {
  id: string;
  app: string;
  kind: string;
  owner: string;
  status: 'queued' | 'running' | 'awaiting_approval' | 'done' | 'failed' | 'cancelled';
  input: Record<string, unknown>;
  scope: AgentMemoryScope;
  currentStep: string | null;
  stepsDone: string[];
  artifacts: Record<string, unknown>;
  tokensUsed: number;
  error?: string;
  startedAt?: number;
  finishedAt?: number;
  /** process-internal: set when a cancel interrupted the current step */
  signalAborted?: boolean;
}

export interface AgentStepContext {
  run: AgentRunRecord;
  input: Record<string, unknown>;
  artifacts: Record<string, unknown>;
  /** scoped memory: read (bounded) — agents should ground plans in this */
  memory: {
    load(limit?: number): Promise<AgentMemoryEntry[]>;
    save(kind: string, text: string): Promise<void>;
  };
  /** AI completion injected by the app (combo router backed); honors run ceiling */
  complete(prompt: string, opts?: { maxTokens?: number; system?: string }): Promise<string>;
  /** milestone emission → SSE channel agent:<runId> + job-style progress */
  emit(step: string, milestone: string, data?: unknown): void;
  signal: AbortSignal;
}

export interface AgentStepDef {
  name: string;
  run(ctx: AgentStepContext): Promise<Record<string, unknown>>;
}

export interface AgentKindDef {
  kind: string;
  title: string;
  steps: AgentStepDef[];
  /** step names that pause the run for human approval */
  checkpoints?: string[];
  /** awaiting-approval timeout → cancel (default 24h) */
  checkpointTimeoutMs?: number;
  /** hard token ceiling per run (default 50_000) */
  maxTokensPerRun?: number;
  /** per-step wall-clock budget in ms (default 300_000 — 5min; over-budget steps fail honestly) */
  stepTimeoutMs?: number;
  /** auto-write a run summary into scoped memory when done (default true) */
  persistSummary?: boolean;
}

export interface AgentRuntimeOptions {
  /** persisted run store (Lightbase-backed) — enables resume-after-crash + listing beyond ring */
  store?: {
    save(run: AgentRunRecord): Promise<void>;
    get(id: string): Promise<AgentRunRecord | null>;
    list(owner: string, app: string, limit?: number): Promise<AgentRunRecord[]>;
  };
  memory: AgentMemoryStore;
  aiComplete(prompt: string, opts: { maxTokens?: number; system?: string; caller: string; app: string; signal?: AbortSignal }): Promise<{ text: string; tokens: number }>;
  hub: RealtimeHub;
  log: Logger;
  maxRunsInMemory?: number;
  perUserDailyRuns?: number;
}

export class AgentRuntime {
  private kinds = new Map<string, AgentKindDef>();
  private runs = new Map<string, AgentRunRecord>();
  private seq = 0;
  private daily = new Map<string, { day: string; count: number }>();
  private readonly maxRuns: number;
  private readonly dailyCap: number;

  constructor(private opts: AgentRuntimeOptions) {
    this.maxRuns = opts.maxRunsInMemory ?? 500;
    this.dailyCap = opts.perUserDailyRuns ?? 50;
  }

  register(def: AgentKindDef): void {
    if (!def.steps.length) throw new Error(`agent kind ${def.kind} needs steps`);
    this.kinds.set(def.kind, def);
  }

  kindsFor(app: string): Array<{ kind: string; title: string; steps: string[]; checkpoints: string[] }> {
    return [...this.kinds.values()]
      .filter((k) => k.kind.startsWith(app + ':') || !k.kind.includes(':'))
      .map((k) => ({ kind: k.kind, title: k.title, steps: k.steps.map((s) => s.name), checkpoints: k.checkpoints ?? [] }));
  }

  get(id: string): AgentRunRecord | null {
    return this.runs.get(id) ?? null;
  }

  async listRuns(owner: string, app: string, limit = 50): Promise<AgentRunRecord[]> {
    if (this.opts.store) {
      try { return await this.opts.store.list(owner, app, limit); } catch { /* fall through to ring */ }
    }
    return [...this.runs.values()].filter((r) => r.owner === owner && r.app === app).slice(-limit).reverse();
  }

  stats(): { kinds: number; runsInMemory: number } {
    return { kinds: this.kinds.size, runsInMemory: this.runs.size };
  }

  /** Enqueue a run. Throws (4xx-ish codes as Error) on validation/quota issues. */
  async start(app: string, kind: string, owner: string, input: Record<string, unknown>, scope: AgentMemoryScope): Promise<AgentRunRecord> {
    const def = this.kinds.get(kind) ?? this.kinds.get(`${app}:${kind}`);
    if (!def) throw Object.assign(new Error(`unknown agent kind ${kind}`), { statusCode: 404, code: 'NOT_FOUND' });
    // daily quota (bounded table)
    const day = new Date().toISOString().slice(0, 10);
    const d = this.daily.get(owner);
    if (d && d.day === day && d.count >= this.dailyCap) {
      throw Object.assign(new Error('daily agent run quota reached'), { statusCode: 429, code: 'QUOTA' });
    }
    this.daily.set(owner, { day, count: d && d.day === day ? d.count + 1 : 1 });

    const run: AgentRunRecord = {
      id: 'ar' + (++this.seq).toString(36) + Date.now().toString(36),
      app, kind: def.kind, owner, status: 'queued',
      input: this.bounded(input), scope,
      currentStep: null, stepsDone: [], artifacts: {}, tokensUsed: 0,
      startedAt: Date.now(),
    };
    this.remember(run);
    await this.persist(run);
    void this.execute(def, run).catch(() => undefined); // errors land in the record
    return run;
  }

  cancel(id: string, owner: string, isAdmin: boolean): boolean {
    const run = this.runs.get(id);
    if (!run || (run.owner !== owner && !isAdmin)) return false;
    if (['done', 'failed', 'cancelled'].includes(run.status)) return false;
    run.status = 'cancelled';
    run.finishedAt = Date.now();
    this.persist(run);
    this.milestone(run, 'cancelled', { reason: 'by_request' });
    return true;
  }

  approve(id: string, owner: string, isAdmin: boolean): boolean {
    const run = this.runs.get(id);
    if (!run || (run.owner !== owner && !isAdmin)) return false;
    if (run.status !== 'awaiting_approval') return false;
    run.status = 'running';
    this.persist(run);
    this.milestone(run, 'approved', { step: run.currentStep });
    return true; // the paused execute() loop polls status via waiters
  }

  retry(id: string, owner: string, isAdmin: boolean): Promise<AgentRunRecord | null> {
    const run = this.runs.get(id);
    if (!run || (run.owner !== owner && !isAdmin)) return Promise.resolve(null);
    if (!['failed', 'cancelled'].includes(run.status)) return Promise.resolve(null);
    const def = this.kinds.get(run.kind);
    if (!def) return Promise.resolve(null);
    const fresh: AgentRunRecord = {
      ...run, id: 'ar' + (++this.seq).toString(36) + Date.now().toString(36),
      status: 'queued', error: undefined, finishedAt: undefined, startedAt: Date.now(),
    };
    this.remember(fresh);
    void this.persist(fresh);
    return this.execute(def, fresh).then(() => fresh).catch(() => fresh);
  }

  /** Resume runs persisted as queued/running (call on boot when a store exists). */
  async resumePending(app: string): Promise<number> {
    if (!this.opts.store) return 0;
    let resumed = 0;
    try {
      const pending = (await this.opts.store.list('*', app, 200)).filter((r) => r.status === 'queued' || r.status === 'running' || r.status === 'awaiting_approval');
      for (const run of pending) {
        const def = this.kinds.get(run.kind);
        if (!def) continue;
        run.status = run.status === 'awaiting_approval' ? 'awaiting_approval' : 'running';
        this.remember(run);
        if (run.status === 'running') void this.execute(def, run, true).catch(() => undefined);
        resumed++;
      }
    } catch { /* store unreachable — honest skip */ }
    return resumed;
  }

  // ── internals ──

  private async execute(def: AgentKindDef, run: AgentRunRecord, resumed = false): Promise<void> {
    run.status = 'running';
    await this.persist(run);
    this.milestone(run, 'started', { kind: def.kind, resumed });
    try {
      for (const step of def.steps) {
        if ((run.status as string) === 'cancelled') return;
        if (run.stepsDone.includes(step.name)) continue; // checkpoint skip on resume
        run.currentStep = step.name;
        this.milestone(run, 'step', { step: step.name });
        // human-in-the-loop checkpoint
        if (def.checkpoints?.includes(step.name)) {
          run.status = 'awaiting_approval';
          await this.persist(run);
          this.milestone(run, 'awaiting_approval', { step: step.name });
          const ok = await this.waitApproval(run, def.checkpointTimeoutMs ?? 24 * 3600_000);
          if (!ok) { run.status = 'cancelled'; run.error = 'checkpoint timeout'; run.finishedAt = Date.now(); await this.persist(run); this.milestone(run, 'cancelled', { reason: 'checkpoint_timeout' }); return; }
          run.status = 'running';
        }
        const out = await this.runStep(step, this.stepCtx(def, run), def.stepTimeoutMs ?? 300_000);
        run.artifacts[step.name] = this.bounded(out);
        run.stepsDone.push(step.name);
        await this.persist(run);
        this.milestone(run, 'step_done', { step: step.name, keys: Object.keys(out ?? {}).slice(0, 12) });
        if (run.signalAborted) break;
      }
      run.status = (run.status as string) === 'cancelled' ? 'cancelled' : 'done';
      run.finishedAt = Date.now();
      if (run.status === 'done' && def.persistSummary !== false) {
        const summary = `Run ${def.title} completed: ${run.stepsDone.join(' → ')}; keys: ${Object.keys(run.artifacts).join(',')}`;
        try { await this.opts.memory.save(run.scope, { kind: 'summary', text: summary.slice(0, 2000), at: Date.now(), by: `agent:${def.kind}` }); } catch { /* honest skip */ }
      }
      await this.persist(run);
      this.milestone(run, run.status, { steps: run.stepsDone.length, tokensUsed: run.tokensUsed });
    } catch (e) {
      run.status = 'failed';
      run.error = e instanceof Error ? e.message : String(e);
      run.finishedAt = Date.now();
      await this.persist(run);
      this.milestone(run, 'failed', { error: run.error.slice(0, 300) });
    }
  }

  /** Run one step under a wall-clock budget: the step's abort signal fires at the
   * deadline so AI calls and data-plane calls unwind; the run fails honestly. */
  private async runStep(step: AgentStepDef, ctx: AgentStepContext, budgetMs: number): Promise<unknown> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error(`step ${step.name} exceeded ${Math.round(budgetMs / 1000)}s budget`)), Math.max(1_000, budgetMs));
    // bridge: budget abort OR run-cancel both unwind the step
    const onCancel = () => controller.abort(new Error('run cancelled'));
    ctx.signal.addEventListener('abort', onCancel, { once: true });
    try {
      const bridged: AgentStepContext = { ...ctx, signal: controller.signal };
      return await step.run(bridged);
    } finally {
      clearTimeout(timer);
      ctx.signal.removeEventListener('abort', onCancel);
    }
  }

  private stepCtx(def: AgentKindDef, run: AgentRunRecord): AgentStepContext {
    const controller = new AbortController();
    const signal = controller.signal;
    run.signalAborted = false;
    const cancelHook = () => { run.signalAborted = true; controller.abort(new Error('run cancelled')); };
    this.cancelHooks.set(run.id, cancelHook);
    const self = this;
    return {
      run, input: run.input, artifacts: run.artifacts, signal,
      memory: {
        load: async (limit = 50) => this.opts.memory.load(run.scope, limit),
        save: async (kind: string, text: string) => {
          await this.opts.memory.save(run.scope, { kind, text: String(text).slice(0, 2000), at: Date.now(), by: `agent:${def.kind}` });
        },
      },
      complete: async (prompt, o = {}) => {
        if (signal.aborted) throw new Error('run cancelled');
        if (run.tokensUsed >= (def.maxTokensPerRun ?? 50_000)) {
          throw Object.assign(new Error('run token ceiling reached'), { statusCode: 402, code: 'SPEND_GUARD' });
        }
        const res = await self.opts.aiComplete(prompt, { ...o, caller: run.owner, app: run.app, signal });
        run.tokensUsed += res.tokens;
        return res.text;
      },
      emit: (step, milestone, data) => this.milestone(run, milestone, { step, ...(data as Record<string, unknown> | undefined) }),
    };
  }

  private cancelHooks = new Map<string, () => void>();

  private async waitApproval(run: AgentRunRecord, timeoutMs: number): Promise<boolean> {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      if (run.status === 'running') return true;
      if (run.status === 'cancelled') return false;
      await new Promise((r) => setTimeout(r, 500));
    }
    return false;
  }

  private milestone(run: AgentRunRecord, event: string, data: unknown): void {
    try { this.opts.hub.publish(`agent:${run.id}`, event, JSON.stringify(data ?? null)); } catch { /* honest skip */ }
  }

  private async persist(run: AgentRunRecord): Promise<void> {
    if (!this.opts.store) return;
    try { await this.opts.store.save(run); } catch { /* honest skip — ring still has it */ }
  }

  private remember(run: AgentRunRecord): void {
    this.runs.set(run.id, run);
    if (this.runs.size > this.maxRuns) {
      const oldest = this.runs.keys().next().value;
      if (oldest !== undefined) this.runs.delete(oldest);
    }
  }

  /** Bounded clone (artifact bus): strings capped generously (in-memory step-to-step
   * pipeline must preserve document drafts), arrays/objects capped — ALWAYS valid JSON.
   * (The old JSON-string-slice produced invalid JSON and silently dropped artifacts.) */
  private bounded(value: unknown): Record<string, unknown> {
    const capStr = 32_000;
    const cap = (v: unknown, d: number): unknown => {
      if (v === null || v === undefined) return null;
      const t = typeof v;
      if (t === 'string') return (v as string).length > capStr ? (v as string).slice(0, capStr) + '…' : v;
      if (t === 'number' || t === 'boolean') return v;
      if (d > 8) return null;
      if (Array.isArray(v)) return v.slice(0, 100).map((x) => cap(x, d + 1));
      if (t === 'object') {
        const o: Record<string, unknown> = {};
        for (const [k, val] of Object.entries(v as Record<string, unknown>).slice(0, 100)) o[k] = cap(val, d + 1);
        return o;
      }
      return null;
    };
    try {
      const out = cap(value, 0);
      return out && typeof out === 'object' && !Array.isArray(out) ? (out as Record<string, unknown>) : { value: out };
    } catch {
      return { note: 'unserializable artifact dropped' };
    }
  }
}
