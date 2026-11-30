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
export interface AgentMemoryEntry {
    kind: string;
    text: string;
    at: number;
    by?: string;
}
export interface AgentMemoryScope {
    userId: string;
    projectId?: string;
    itemId?: string;
}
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
    complete(prompt: string, opts?: {
        maxTokens?: number;
        system?: string;
    }): Promise<string>;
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
    aiComplete(prompt: string, opts: {
        maxTokens?: number;
        system?: string;
        caller: string;
        app: string;
        signal?: AbortSignal;
    }): Promise<{
        text: string;
        tokens: number;
    }>;
    hub: RealtimeHub;
    log: Logger;
    maxRunsInMemory?: number;
    perUserDailyRuns?: number;
}
export declare class AgentRuntime {
    private opts;
    private kinds;
    private runs;
    private seq;
    private daily;
    private readonly maxRuns;
    private readonly dailyCap;
    constructor(opts: AgentRuntimeOptions);
    register(def: AgentKindDef): void;
    kindsFor(app: string): Array<{
        kind: string;
        title: string;
        steps: string[];
        checkpoints: string[];
    }>;
    get(id: string): AgentRunRecord | null;
    listRuns(owner: string, app: string, limit?: number): Promise<AgentRunRecord[]>;
    stats(): {
        kinds: number;
        runsInMemory: number;
    };
    /** Enqueue a run. Throws (4xx-ish codes as Error) on validation/quota issues. */
    start(app: string, kind: string, owner: string, input: Record<string, unknown>, scope: AgentMemoryScope): Promise<AgentRunRecord>;
    cancel(id: string, owner: string, isAdmin: boolean): boolean;
    approve(id: string, owner: string, isAdmin: boolean): boolean;
    retry(id: string, owner: string, isAdmin: boolean): Promise<AgentRunRecord | null>;
    /** Resume runs persisted as queued/running (call on boot when a store exists). */
    resumePending(app: string): Promise<number>;
    private execute;
    /** Run one step under a wall-clock budget: the step's abort signal fires at the
     * deadline so AI calls and data-plane calls unwind; the run fails honestly. */
    private runStep;
    private stepCtx;
    private cancelHooks;
    private waitApproval;
    private milestone;
    private persist;
    private remember;
    /** Bounded clone (artifact bus): strings capped generously (in-memory step-to-step
     * pipeline must preserve document drafts), arrays/objects capped — ALWAYS valid JSON.
     * (The old JSON-string-slice produced invalid JSON and silently dropped artifacts.) */
    private bounded;
}
//# sourceMappingURL=agent.d.ts.map