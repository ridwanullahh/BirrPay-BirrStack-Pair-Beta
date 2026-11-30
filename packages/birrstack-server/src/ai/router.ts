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

import { safeFetch, type SafeFetchOptions } from '../security/ssrf.js';
import { log } from '../obs/log.js';

export interface AiProvider {
  name: string;
  baseUrl: string;         // e.g. https://apihub.agnes-ai.com/v1
  apiKey: string;
  models: string[];        // model ids this provider serves
  weight?: number;         // for weighted combos (default 1)
  maxBytes?: number;
  timeoutMs?: number;
}

export interface AiCombo {
  /** alias app code requests, e.g. 'chat', 'research', 'embed' */
  alias: string;
  /** provider+model chain in strict order, e.g. ['agnes:gpt-4o-mini', 'nvidia:meta/llama-3.1-8b-instruct'] */
  chain: string[];
}

export interface AiChatMessage { role: 'system' | 'user' | 'assistant' | 'tool'; content: string; }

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

const CALLER_BUDGET_PER_MIN = Number(process.env.BIRR_AI_CALLS_PER_MIN ?? 60);

interface CallerBudget { minute: number; count: number }

export interface AiChatResult {
  content: string;
  model: string;
  provider: string;
  usage: { prompt_tokens?: number; completion_tokens?: number };
  sandbox?: boolean;
}

const CB_THRESHOLD = 3;
const CB_COOLDOWN_MS = 30_000;

/** bounded error-body read (never uncapped res.text() — SPEC §5.7) */
async function readCappedText(res: Response, maxBytes = 64 * 1024): Promise<string> {
  try {
    const capped = (res as Response & { cappedBody?: () => Promise<Buffer> }).cappedBody;
    if (capped) return (await capped()).toString('utf8').slice(0, maxBytes);
    const reader = res.body?.getReader();
    if (!reader) return '';
    let out = '';
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      total += value.byteLength;
      out += new TextDecoder().decode(value);
      if (total >= maxBytes) { try { await reader.cancel(); } catch { /* ignore */ } break; }
    }
    return out.slice(0, maxBytes);
  } catch { return ''; }
}

interface Breaker { failures: number; openedAt: number | null; }

export class AiRouter {
  private providers = new Map<string, AiProvider>();
  private combos = new Map<string, AiCombo>();
  private breakers = new Map<string, Breaker>();
  private usage = new Map<string, AiUsage>();
  private usageByKey = new Map<string, AiUsage>();
  private callerBudgets = new Map<string, CallerBudget>();
  private maxUsageEntries = 1000;

  constructor(public sandbox = process.env.BIRR_AI_SANDBOX === '1') {}

  addProvider(p: AiProvider): this {
    this.providers.set(p.name, p);
    return this;
  }

  addCombo(alias: string, chain: string[]): this {
    this.combos.set(alias, { alias, chain });
    return this;
  }

  /** Resolve an alias or a raw provider:model reference. Unknown aliases fall back to the 'chat' combo (combo doctrine: never single-provider). */
  private resolveChain(aliasOrModel: string): string[] {
    const combo = this.combos.get(aliasOrModel);
    if (combo) return combo.chain;
    if (!aliasOrModel.includes(':')) {
      const chat = this.combos.get('chat');
      if (chat) return chat.chain;
    }
    return [aliasOrModel];
  }

  private breakerKey(providerModel: string): string {
    return providerModel;
  }

  private breakerOpen(key: string): boolean {
    const b = this.breakers.get(key);
    if (!b || b.openedAt === null) return false;
    if (Date.now() - b.openedAt > CB_COOLDOWN_MS) {
      b.openedAt = null;
      b.failures = 0;
      return false;
    }
    return true;
  }

  private recordFailure(key: string): void {
    const b = this.breakers.get(key) ?? { failures: 0, openedAt: null };
    b.failures++;
    if (b.failures >= CB_THRESHOLD) b.openedAt = Date.now();
    this.breakers.set(key, b);
  }

  private recordSuccess(key: string): void {
    const b = this.breakers.get(key);
    if (b) { b.failures = 0; b.openedAt = null; }
  }

  private account(app: string, field: keyof AiUsage, n = 1, provider?: string): void {
    const key = app || 'default';
    let u = this.usage.get(key);
    if (!u) {
      if (this.usage.size >= this.maxUsageEntries) this.usage.clear(); // bounded: wipe coarse stats rather than grow
      u = { calls: 0, failures: 0, tokensIn: 0, tokensOut: 0 };
      this.usage.set(key, u);
    }
    u[field] += n;
    if (provider) {
      let k = this.usageByKey.get(provider);
      if (!k) {
        if (this.usageByKey.size >= this.maxUsageEntries) this.usageByKey.clear();
        k = { calls: 0, failures: 0, tokensIn: 0, tokensOut: 0 };
        this.usageByKey.set(provider, k);
      }
      k[field] += n;
    }
  }

  usageFor(app: string): AiUsage {
    return this.usage.get(app) ?? { calls: 0, failures: 0, tokensIn: 0, tokensOut: 0 };
  }

  usagePerProvider(): Record<string, AiUsage> {
    const out: Record<string, AiUsage> = {};
    for (const [k, v] of this.usageByKey) out[k] = v;
    return out;
  }

  /** per-caller rolling budget (SPEC feature 30): 429 + Retry-After semantics */
  private checkBudget(caller?: string): void {
    if (!caller) return;
    const minute = Math.floor(Date.now() / 60_000);
    let b = this.callerBudgets.get(caller);
    if (!b || b.minute !== minute) {
      if (this.callerBudgets.size > 10_000) this.callerBudgets.clear();
      b = { minute, count: 0 };
      this.callerBudgets.set(caller, b);
    }
    b.count++;
    if (b.count > CALLER_BUDGET_PER_MIN) {
      throw Object.assign(new Error('ai budget exceeded for this minute'), { statusCode: 429, code: 'AI_RATE_LIMITED', retryAfterSec: 60 - (Math.floor(Date.now() / 1000) % 60) });
    }
  }

  /** Weighted ordering: healthy providers with higher weight go first, failover keeps chain order otherwise. */
  private orderedChain(chain: string[]): string[] {
    return chain
      .map((ref, idx) => {
        const providerName = ref.includes(':') ? ref.slice(0, ref.indexOf(':')) : '';
        const w = providerName ? this.providers.get(providerName)?.weight ?? 1 : 1;
        return { ref, idx, w };
      })
      .sort((a, b) => b.w - a.w || a.idx - b.idx)
      .map((x) => x.ref);
  }

  /** Resolve provider+model from `provider:model` */
  private parseRef(ref: string): { provider: AiProvider; model: string } | null {
    const idx = ref.indexOf(':');
    if (idx === -1) {
      // model-only: find first provider offering it
      for (const p of this.providers.values()) {
        if (p.models.includes(ref)) return { provider: p, model: ref };
      }
      return null;
    }
    const provider = this.providers.get(ref.slice(0, idx));
    if (!provider) return null;
    return { provider, model: ref.slice(idx + 1) };
  }

  /** Non-streaming chat with weighted combo failover + transient-retry.
   *  Combo robustness (owner directive): transient provider windows (5xx like
   *  nvidia's content-safety screening, 429 rate-limit bursts) recover within
   *  seconds — each provider gets ONE quick in-place retry on transient codes
   *  before the chain falls to the next provider, so a blip no longer burns a
   *  whole chain leg. Empty provider content is a leg failure too (see
   *  providerChat): the chain continues to the next leg, and after the chain is
   *  exhausted the FIRST leg gets one last-chance retry with a slightly higher
   *  maxTokens before the call honestly fails. */
  private static isTransientAiError(e: unknown): boolean {
    const msg = e instanceof Error ? e.message : String(e);
    return /provider \S+ → (429|500|502|503|504):/.test(msg);
  }

  /** First parseable chain leg (provider known) — used by the last-chance retry. */
  private firstLeg(chain: string[]): { ref: string; provider: AiProvider; model: string } | null {
    for (const ref of chain) {
      const parsed = this.parseRef(ref);
      if (parsed) return { ref, provider: parsed.provider, model: parsed.model };
    }
    return null;
  }

  /** Non-streaming chat with weighted combo failover. */
  async chat(aliasOrModel: string, opts: AiChatOptions, app = 'default'): Promise<AiChatResult> {
    this.checkBudget(opts.caller);
    if (this.sandbox) return this.sandboxChat(aliasOrModel, opts, app);
    const chain = this.orderedChain(this.resolveChain(aliasOrModel));
    let lastErr: unknown = null;
    for (const ref of chain) {
      const parsed = this.parseRef(ref);
      if (!parsed) { lastErr = new Error(`unknown provider/model: ${ref}`); continue; }
      const key = this.breakerKey(ref);
      if (this.breakerOpen(key)) continue;
      this.account(app, 'calls', 1, parsed.provider.name);
      try {
        let result: AiChatResult;
        try {
          result = await this.providerChat(parsed.provider, parsed.model, opts);
        } catch (first) {
          if (!AiRouter.isTransientAiError(first) || opts.signal?.aborted) throw first;
          await new Promise((r) => setTimeout(r, 900));
          result = await this.providerChat(parsed.provider, parsed.model, opts); // one in-place retry on transient
        }
        this.recordSuccess(key);
        return result;
      } catch (e) {
        lastErr = e;
        this.recordFailure(key);
        this.account(app, 'failures', 1, parsed.provider.name);
        log.warn('ai provider failure — falling to next in combo', { provider: parsed.provider.name, model: parsed.model, error: e instanceof Error ? e.message : String(e) });
      }
    }
    // Last-chance retry (live-verified flakiness fix): reasoning-style models
    // sometimes answer HTTP 200 with EMPTY content when the token budget burns
    // out on reasoning — an entire chain of such legs then fails the call even
    // though a slightly larger ceiling would have produced real text. Retry the
    // FIRST leg once with a slightly higher maxTokens. Results stay honest: the
    // retry either returns real provider content or the original error stands.
    const first = this.firstLeg(chain);
    const bump = Math.min((opts.maxTokens ?? 1024) + 512, 8192);
    if (first && !opts.signal?.aborted && bump > (opts.maxTokens ?? 1024) && !this.breakerOpen(this.breakerKey(first.ref))) {
      this.account(app, 'calls', 1, first.provider.name);
      try {
        const result = await this.providerChat(first.provider, first.model, { ...opts, maxTokens: bump });
        this.recordSuccess(this.breakerKey(first.ref));
        log.info('ai first-leg retry recovered after combo exhaustion', { provider: first.provider.name, model: first.model, maxTokens: bump });
        return result;
      } catch (e) {
        lastErr = e;
        this.recordFailure(this.breakerKey(first.ref));
        this.account(app, 'failures', 1, first.provider.name);
        log.warn('ai first-leg retry failed — combo exhausted', { provider: first.provider.name, model: first.model, maxTokens: bump, error: e instanceof Error ? e.message : String(e) });
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error('ai combo exhausted');
  }

  /** Streaming chat: returns the raw SSE Response passthrough from the first healthy provider. */
  async chatStream(aliasOrModel: string, opts: AiChatOptions, app = 'default'): Promise<Response> {
    if (this.sandbox) {
      const result = await this.sandboxChat(aliasOrModel, opts, app);
      const encoder = new TextEncoder();
      const sse = new ReadableStream<Uint8Array>({
        start(controller) {
          const chunks = result.content.match(/[\s\S]{1,24}/g) ?? [];
          controller.enqueue(encoder.encode(`data: ${JSON.stringify({ id: 'sandbox', model: result.model, sandbox: true, choices: [{ delta: { role: 'assistant' } }] })}\n\n`));
          for (const c of chunks) {
            controller.enqueue(encoder.encode(`data: ${JSON.stringify({ id: 'sandbox', sandbox: true, choices: [{ delta: { content: c } }] })}\n\n`));
          }
          controller.enqueue(encoder.encode('data: [DONE]\n\n'));
          controller.close();
        },
      });
      return new Response(sse, { status: 200, headers: { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' } });
    }
    const chain = this.orderedChain(this.resolveChain(aliasOrModel));
    let lastErr: unknown = null;
    for (const ref of chain) {
      const parsed = this.parseRef(ref);
      if (!parsed) { lastErr = new Error(`unknown provider/model: ${ref}`); continue; }
      const key = this.breakerKey(ref);
      if (this.breakerOpen(key)) continue;
      this.account(app, 'calls', 1, parsed.provider.name);
      try {
        const body = {
          model: parsed.model,
          messages: opts.messages,
          temperature: opts.temperature ?? 0.7,
          max_tokens: opts.maxTokens ?? 1024,
          stream: true,
        };
        const fetchOpts: SafeFetchOptions = {
          method: 'POST',
          headers: { Authorization: `Bearer ${parsed.provider.apiKey}`, 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
          timeoutMs: parsed.provider.timeoutMs ?? 120_000,
          maxBytes: parsed.provider.maxBytes ?? 32 * 1024 * 1024,
          signal: opts.signal,
        };
        const res = await safeFetch(parsed.provider.baseUrl.replace(/\/$/, '') + '/chat/completions', fetchOpts);
        if (!res.ok) {
          const errText = await readCappedText(res);
          throw new Error(`provider ${parsed.provider.name} → ${res.status}: ${errText.slice(0, 200)}`);
        }
        this.recordSuccess(key);
        const headers: Record<string, string> = {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
          'X-Birr-Provider': parsed.provider.name,
          'X-Birr-Model': parsed.model,
        };
        return new Response(res.body, { status: 200, headers });
      } catch (e) {
        lastErr = e;
        this.recordFailure(key);
        this.account(app, 'failures', 1, parsed.provider.name);
        log.warn('ai stream failure — falling to next in combo', { provider: parsed.provider.name, model: parsed.model, error: e instanceof Error ? e.message : String(e) });
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error('ai combo exhausted');
  }

  /** Embeddings passthrough via combo failover (SPEC feature 29). */
  async embeddings(aliasOrModel: string, input: string | string[], opts: { signal?: AbortSignal; caller?: string } = {}, app = 'default'): Promise<{ embeddings: number[][]; model: string; provider: string }> {
    this.checkBudget(opts.caller);
    if (this.sandbox) {
      const inputs = Array.isArray(input) ? input : [input];
      const fake = inputs.map((s) => Array.from({ length: 16 }, (_, i) => ((s.length + i) % 13) / 13));
      return { embeddings: fake, model: 'sandbox-embed', provider: 'sandbox' };
    }
    const chain = this.orderedChain(this.resolveChain(aliasOrModel));
    let lastErr: unknown = null;
    for (const ref of chain) {
      const parsed = this.parseRef(ref);
      if (!parsed) { lastErr = new Error(`unknown provider/model: ${ref}`); continue; }
      const key = this.breakerKey(ref);
      if (this.breakerOpen(key)) continue;
      this.account(app, 'calls', 1, parsed.provider.name);
      try {
        const res = await safeFetch(parsed.provider.baseUrl.replace(/\/$/, '') + '/embeddings', {
          method: 'POST',
          headers: { Authorization: `Bearer ${parsed.provider.apiKey}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ model: parsed.model, input }),
          timeoutMs: parsed.provider.timeoutMs ?? 60_000,
          maxBytes: parsed.provider.maxBytes ?? 8 * 1024 * 1024,
          signal: opts.signal,
        });
        if (!res.ok) {
          const errText = await readCappedText(res);
          throw new Error(`provider ${parsed.provider.name} → ${res.status}: ${errText.slice(0, 200)}`);
        }
        const buf = (res as Response & { cappedBody?: () => Promise<Buffer> }).cappedBody
          ? await (res as Response & { cappedBody: () => Promise<Buffer> }).cappedBody()
          : Buffer.from(await res.arrayBuffer());
        const json = JSON.parse(buf.toString('utf8')) as { data?: Array<{ embedding: number[] }>; model?: string };
        this.recordSuccess(key);
        return { embeddings: (json.data ?? []).map((d) => d.embedding), model: json.model ?? parsed.model, provider: parsed.provider.name };
      } catch (e) {
        lastErr = e;
        this.recordFailure(key);
        this.account(app, 'failures', 1, parsed.provider.name);
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error('ai combo exhausted');
  }

  private async providerChat(provider: AiProvider, model: string, opts: AiChatOptions): Promise<AiChatResult> {
    const body = {
      model,
      messages: opts.messages,
      temperature: opts.temperature ?? 0.7,
      max_tokens: opts.maxTokens ?? 1024,
      stream: false,
    };
    const fetchOpts: SafeFetchOptions = {
      method: 'POST',
      headers: { Authorization: `Bearer ${provider.apiKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      // BismiLLAH (combo leg timeout, live 2026-11-30): the caller (app) may
      // EXTEND the per-leg fetch beyond the provider default — the PL course
      // chain passes 240s legs because the 60s default starved healthy legs
      // mid-generation (live logs: every leg "safeFetch timeout" at exactly
      // 60s). max() keeps provider caps as the floor, never lowers them.
      timeoutMs: Math.max(opts.timeoutMs ?? 0, provider.timeoutMs ?? 60_000),
      maxBytes: provider.maxBytes ?? 8 * 1024 * 1024,
      signal: opts.signal,
    };
    const res = await safeFetch(provider.baseUrl.replace(/\/$/, '') + '/chat/completions', fetchOpts);
    if (!res.ok) {
      const errText = await readCappedText(res);
      throw new Error(`provider ${provider.name} → ${res.status}: ${errText.slice(0, 200)}`);
    }
    const capped = (res as Response & { cappedBody?: () => Promise<Buffer> }).cappedBody;
    const buf = capped ? await capped() : Buffer.from(await res.arrayBuffer());
    const json = JSON.parse(buf.toString('utf8')) as {
      choices?: Array<{ message?: { content?: string } }>;
      model?: string;
      usage?: { prompt_tokens?: number; completion_tokens?: number };
    };
    const content = json.choices?.[0]?.message?.content ?? '';
    // Combo robustness (owner directive: fix issues, make it more robust):
    // some broken/stale provider models answer HTTP 200 with EMPTY content
    // (measured 2026-11-13: agnes-2.5-flash / agnes-2.5-pro / nemotron-70b).
    // An empty answer is NOT a success — treat it as a provider failure so the
    // combo chain fails over to the next healthy provider instead of returning
    // fluff/nothing to the app.
    if (!content.trim()) {
      throw new Error(`provider ${provider.name} → empty content (model ${model} answered 200 with no text — stale or reasoning-only model)`);
    }
    return {
      content,
      model: json.model ?? model,
      provider: provider.name,
      usage: { prompt_tokens: json.usage?.prompt_tokens, completion_tokens: json.usage?.completion_tokens },
    };
  }

  /** Deterministic sandbox chat — NO provider call, NO real spend (BirrRecharge-style safety). */
  private async sandboxChat(aliasOrModel: string, opts: AiChatOptions, app: string): Promise<AiChatResult> {
    this.account(app, 'calls');
    const chain = this.resolveChain(aliasOrModel);
    const last = chain[chain.length - 1] ?? aliasOrModel;
    const model = last.includes(':') ? last.slice(last.indexOf(':') + 1) : last;
    const userText = opts.messages.filter((m) => m.role === 'user').at(-1)?.content ?? '';
    const reply = `[sandbox:${model}] BismiLLAH — deterministic sandbox response. Received ${opts.messages.length} message(s); last user message: ${userText.slice(0, 120)}`;
    return {
      content: reply,
      model,
      provider: 'sandbox',
      usage: { prompt_tokens: Math.ceil(userText.length / 4), completion_tokens: Math.ceil(reply.length / 4) },
      sandbox: true,
    };
  }

  listProviders(): Array<{ name: string; baseUrl: string; models: string[] }> {
    return [...this.providers.values()].map((p) => ({ name: p.name, baseUrl: p.baseUrl, models: p.models }));
  }

  listCombos(): string[] {
    return [...this.combos.keys()];
  }

  breakerStatus(): Array<{ ref: string; open: boolean; failures: number }> {
    return [...this.breakers.entries()].map(([ref, b]) => ({ ref, open: b.openedAt !== null && Date.now() - b.openedAt <= CB_COOLDOWN_MS, failures: b.failures }));
  }
}

/** Build an AiRouter from runtime env. Env shapes (all optional):
 *  BIRR_AI_PROVIDERS='[{"name":"agnes","baseUrl":"…","apiKey":"…","models":["…"]},…]'
 *  BIRR_AI_COMBOS='{"chat":["agnes:model-a","nvidia:model-b"],"research":[…]}'
 *  BIRR_AI_SANDBOX=1
 */
export function aiRouterFromEnv(): AiRouter {
  const router = new AiRouter();
  const rawProviders = process.env.BIRR_AI_PROVIDERS;
  if (rawProviders) {
    try {
      const list = JSON.parse(rawProviders) as AiProvider[];
      for (const p of list) router.addProvider(p);
    } catch (e) {
      log.warn('BIRR_AI_PROVIDERS parse failed', { error: e instanceof Error ? e.message : String(e) });
    }
  }
  const rawCombos = process.env.BIRR_AI_COMBOS;
  if (rawCombos) {
    try {
      const map = JSON.parse(rawCombos) as Record<string, string[]>;
      for (const [alias, chain] of Object.entries(map)) router.addCombo(alias, chain);
    } catch (e) {
      log.warn('BIRR_AI_COMBOS parse failed', { error: e instanceof Error ? e.message : String(e) });
    }
  }
  return router;
}
