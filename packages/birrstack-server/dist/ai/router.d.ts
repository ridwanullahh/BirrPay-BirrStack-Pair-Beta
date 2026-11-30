/**
 * birrstack-server — AI combo router (ai/router).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * OpenAI-compatible multi-provider COMBO routing (never single-provider, per
 * owner directive): ordered fallback chains + weighted combos per model alias,
 * circuit breakers, streaming SSE passthrough, per-app usage accounting
 * (bounded), SANDBOX mode for battle tests (deterministic, zero real spend).
 */
export interface AiProvider {
    name: string;
    baseUrl: string;
    apiKey: string;
    models: string[];
    weight?: number;
    maxBytes?: number;
    timeoutMs?: number;
}
export interface AiCombo {
    /** alias app code requests, e.g. 'chat', 'research', 'embed' */
    alias: string;
    /** provider+model chain in strict order, e.g. ['agnes:gpt-4o-mini', 'nvidia:meta/llama-3.1-8b-instruct'] */
    chain: string[];
}
export interface AiChatMessage {
    role: 'system' | 'user' | 'assistant' | 'tool';
    content: string;
}
export interface AiChatOptions {
    messages: AiChatMessage[];
    temperature?: number;
    maxTokens?: number;
    signal?: AbortSignal;
    stream?: boolean;
    caller?: string;
    /** Per-leg fetch timeout the caller may EXTEND beyond the provider default
     *  (combo health, live 2026-11-30: 60s provider default starved healthy legs
     *  mid-generation; the actual fetch uses max(opts.timeoutMs, provider cap)). */
    timeoutMs?: number;
}
export interface AiUsage {
    calls: number;
    failures: number;
    tokensIn: number;
    tokensOut: number;
}
export interface AiChatResult {
    content: string;
    model: string;
    provider: string;
    usage: {
        prompt_tokens?: number;
        completion_tokens?: number;
    };
    sandbox?: boolean;
}
export declare class AiRouter {
    sandbox: boolean;
    private providers;
    private combos;
    private breakers;
    private usage;
    private usageByKey;
    private callerBudgets;
    private maxUsageEntries;
    constructor(sandbox?: boolean);
    addProvider(p: AiProvider): this;
    addCombo(alias: string, chain: string[]): this;
    /** Resolve an alias or a raw provider:model reference. Unknown aliases fall back to the 'chat' combo (combo doctrine: never single-provider). */
    private resolveChain;
    private breakerKey;
    private breakerOpen;
    private recordFailure;
    private recordSuccess;
    private account;
    usageFor(app: string): AiUsage;
    usagePerProvider(): Record<string, AiUsage>;
    /** per-caller rolling budget (SPEC feature 30): 429 + Retry-After semantics */
    private checkBudget;
    /** Weighted ordering: healthy providers with higher weight go first, failover keeps chain order otherwise. */
    private orderedChain;
    /** Resolve provider+model from `provider:model` */
    private parseRef;
    /** Non-streaming chat with weighted combo failover + transient-retry.
     *  Combo robustness (owner directive): transient provider windows (5xx like
     *  nvidia's content-safety screening, 429 rate-limit bursts) recover within
     *  seconds — each provider gets ONE quick in-place retry on transient codes
     *  before the chain falls to the next provider, so a blip no longer burns a
     *  whole chain leg. Empty provider content is a leg failure too (see
     *  providerChat): the chain continues to the next leg, and after the chain is
     *  exhausted the FIRST leg gets one last-chance retry with a slightly higher
     *  maxTokens before the call honestly fails. */
    private static isTransientAiError;
    /** First parseable chain leg (provider known) — used by the last-chance retry. */
    private firstLeg;
    /** Non-streaming chat with weighted combo failover. */
    chat(aliasOrModel: string, opts: AiChatOptions, app?: string): Promise<AiChatResult>;
    /** Streaming chat: returns the raw SSE Response passthrough from the first healthy provider. */
    chatStream(aliasOrModel: string, opts: AiChatOptions, app?: string): Promise<Response>;
    /** Embeddings passthrough via combo failover (SPEC feature 29). */
    embeddings(aliasOrModel: string, input: string | string[], opts?: {
        signal?: AbortSignal;
        caller?: string;
    }, app?: string): Promise<{
        embeddings: number[][];
        model: string;
        provider: string;
    }>;
    private providerChat;
    /** Deterministic sandbox chat — NO provider call, NO real spend (BirrRecharge-style safety). */
    private sandboxChat;
    listProviders(): Array<{
        name: string;
        baseUrl: string;
        models: string[];
    }>;
    listCombos(): string[];
    breakerStatus(): Array<{
        ref: string;
        open: boolean;
        failures: number;
    }>;
}
/** Build an AiRouter from runtime env. Env shapes (all optional):
 *  BIRR_AI_PROVIDERS='[{"name":"agnes","baseUrl":"…","apiKey":"…","models":["…"]},…]'
 *  BIRR_AI_COMBOS='{"chat":["agnes:model-a","nvidia:model-b"],"research":[…]}'
 *  BIRR_AI_SANDBOX=1
 */
export declare function aiRouterFromEnv(): AiRouter;
//# sourceMappingURL=router.d.ts.map