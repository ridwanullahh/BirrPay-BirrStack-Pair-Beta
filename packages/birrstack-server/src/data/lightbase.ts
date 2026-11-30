/**
 * birrstack-server — Lightbase data adapter (data/lightbase).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * LIVE access to the Lightbase BaaS data plane — realtime, zero baking (SPEC P7):
 * - `apikey` + `x-lightbase-project` headers on every call
 * - keep-alive agent, timeout budget, bounded retries with backoff
 * - collections CRUD + query + aggregate + bulk + auth token exchange
 * - credentials arrive ONLY from runtime env (vault-openable), never from builds
 *
 * Endpoint contract — BETALIGHT (Rust) edition, with legacy auto-fallback:
 *   BETALIGHT (docs/05-DATA-API.md of Lightbase-Betalight1):
 *     POST   /api/v1/projects/:pid/collections/:col/docs          (insert)
 *     GET    /api/v1/projects/:pid/collections/:col/docs/:docId   (get)
 *     PATCH  /api/v1/projects/:pid/collections/:col/docs/:docId   (update)
 *     DELETE /api/v1/projects/:pid/collections/:col/docs/:docId   (soft delete)
 *     POST   /api/v1/projects/:pid/collections/:col/docs          (query — filter/sort/cursor)
 *     POST   /api/v1/email/send                                   (email; SMTP configured instance/project level)
 *   LEGACY (lightbase edition the fleet originally shipped against):
 *     POST   /api/v1/projects/:pid/collections/:col               (insert)
 *     GET/PATCH/DELETE /api/v1/projects/:pid/collections/:col/:id
 *     POST   /api/v1/projects/:pid/notifications                  (email)
 *   SHARED: POST /api/v1/projects/:pid/collections (create) · /api/v1/sql
 *   (SELECT subset) · /api/v1/projects/:pid/bulk · /api/v1/auth/{signup,login,me,refresh,logout}.
 *
 * Betalight compat notes (audited live 2026-11-13, see docs/LIGHTBASE-BETALIGHT-COMPAT.md):
 *   - doc ops moved under /docs/; the collection path now serves collection CRUD only
 *     (POST /collections/:col → 405).
 *   - SQL: identifiers must be UNQUOTED (double quotes 404 the collection);
 *     boolean literals must be lowercase (true/false) — uppercase FALSE misparses;
 *     booleans compare as JSON booleans (_deleted = 0 matches nothing).
 *   - insert body: bare doc preferred (the {document:…} wrapper persists as a literal
 *     "document" field); stored docs are flattened with engine fields id/_created_at/
 *     _updated_at/_revision/_deleted/_checksum at top level.
 *   - delete is SOFT by default (?hard=true removes). Queries exclude _deleted rows
 *     (both the SQL WHERE _deleted = false clause and the query engine default).
 *
 * The adapter self-tunes: a route-level 404/405 on the betalight path transparently
 * retries the legacy path ONCE and pins the edition for the client's lifetime.
 */

import { safeFetch, type SafeFetchOptions } from '../security/ssrf.js';

export interface LightbaseConfig {
  baseUrl: string;
  projectId: string;
  apiKey: string;
  timeoutMs?: number;
  maxRetries?: number;
  allowPrivate?: boolean;
  /** Data-plane edition: 'betalight' (Rust — default) or 'legacy' (pre-betalight).
   *  'betalight' clients that hit a route-level 404/405 auto-pin to 'legacy'. */
  edition?: 'betalight' | 'legacy';
}

export interface LbQuery {
  filter?: unknown;
  sort?: string;
  limit?: number;
  cursor?: unknown;
  select?: string;
  /** run one bounded COUNT(*) for a true total (pagination UIs) */
  withCount?: boolean;
}

export interface LbQueryResult<T = Record<string, unknown>> {
  data: T[];
  total?: number;
  hasMore?: boolean;
  nextCursor?: unknown;
}

export interface LbFilter {
  field: string;
  op: 'eq' | 'neq' | 'lt' | 'lte' | 'gt' | 'gte' | 'in' | 'nin' | 'like' | 'ilike' | 'regex' | 'startsWith' | 'endsWith' | 'is' | 'isnot' | 'between' | 'contains' | 'search' | string;
  value: unknown;
}

export function eq(field: string, value: unknown): LbFilter { return { field, op: 'eq', value }; }
export function andOf(...filters: Array<LbFilter | { and: LbFilter[] } | { or: LbFilter[] } | null | undefined | false>): LbFilter | { and: unknown[] } | { or: unknown[] } | undefined {
  const parts = filters.filter(Boolean) as Array<LbFilter | { and: LbFilter[] } | { or: LbFilter[] }>;
  if (parts.length === 0) return undefined; // no constraints -> no WHERE clause (betalight chokes on empty parens)
  if (parts.length === 1) return parts[0]; // single constraint -> bare filter (avoids needless parens)
  return { and: parts };
}
export function orOf(...filters: Array<LbFilter | null | undefined | false>): LbFilter | { or: unknown[] } | undefined {
  const parts = filters.filter(Boolean) as LbFilter[];
  if (parts.length === 0) return undefined;
  if (parts.length === 1) return parts[0];
  return { or: parts };
}

export interface LbAuthResponse {
  accessToken: string;
  refreshToken?: string;
  tokenType?: string;
  expiresIn?: number;
  user?: {
    id: string;
    email?: string;
    name?: string;
    role?: string;
    status?: string;
    [k: string]: unknown;
  };
}

/** Escape LIKE wildcards in user input; anchor with % as requested (SQLite dialect). */
function likeEscape(input: string, left: boolean, right: boolean): string {
  const esc = input.replace(/([\\%_])/g, '\\$1');
  return (left ? '%' : '') + esc + (right ? '%' : '');
}

export class LightbaseError extends Error {
  constructor(public status: number, message: string, public code = 'LIGHTBASE_ERROR') {
    super(message);
    this.name = 'LightbaseError';
  }
}

export class Lightbase {
  private cfg: Required<Pick<LightbaseConfig, 'baseUrl' | 'projectId' | 'apiKey'>> & LightbaseConfig;
  private edition: 'betalight' | 'legacy';

  constructor(cfg: LightbaseConfig) {
    this.cfg = { timeoutMs: 15_000, maxRetries: 2, allowPrivate: true, ...cfg };
    this.edition = cfg.edition ?? 'betalight';
  }

  /** Route-level mismatch (not a data-level miss): 405, or 404 whose body is the
   *  router's "Route not found" — a missing COLLECTION also 404s but with a
   *  different message and must NEVER flip the edition. */
  private static isRouteMismatch(e: unknown): boolean {
    if (!(e instanceof LightbaseError)) return false;
    if (e.status === 405) return true;
    return e.status === 404 && /route not found/i.test(e.message);
  }

  /** Document-op request with betalight↔legacy adaptive routing. docSeg is
   *  '' (insert) or '/:id' (+ optional sub-path). */
  private async docRequest<T>(method: string, collection: string, docSeg: string, body?: unknown, opts: { retries?: number; signal?: AbortSignal; headers?: Record<string, string> } = {}): Promise<T> {
    const col = encodeURIComponent(collection);
    const base = `/api/v1/projects/${this.cfg.projectId}/collections/${col}`;
    const betalightPath = `${base}/docs${docSeg}`;
    const legacyPath = `${base}${docSeg}`;
    if (this.edition === 'legacy') {
      try {
        return await this.request<T>(method, legacyPath, body, opts);
      } catch (e) {
        if (!Lightbase.isRouteMismatch(e)) throw e;
        this.edition = 'betalight';
        return this.request<T>(method, betalightPath, body, opts);
      }
    }
    try {
      return await this.request<T>(method, betalightPath, body, opts);
    } catch (e) {
      if (!Lightbase.isRouteMismatch(e)) throw e;
      this.edition = 'legacy';
      return this.request<T>(method, legacyPath, body, opts);
    }
  }

  private headers(extra?: Record<string, string>): Record<string, string> {
    return {
      apikey: this.cfg.apiKey,
      'x-lightbase-project': this.cfg.projectId,
      'Content-Type': 'application/json',
      ...extra,
    };
  }

  private url(path: string): string {
    return this.cfg.baseUrl.replace(/\/$/, '') + path;
  }

  /** One live request with bounded retry. Never caches (realtime doctrine). */
  private async request<T>(method: string, path: string, body?: unknown, opts: { retries?: number; signal?: AbortSignal; headers?: Record<string, string> } = {}): Promise<T> {
    const maxRetries = opts.retries ?? this.cfg.maxRetries!;
    const fetchOpts: SafeFetchOptions = {
      method,
      headers: { ...this.headers(), ...(opts.headers ?? {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
      timeoutMs: this.cfg.timeoutMs,
      allowPrivate: this.cfg.allowPrivate,
      signal: opts.signal,
    };
    let lastErr: unknown = null;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      try {
        const res = await safeFetch(this.url(path), fetchOpts);
        if (res.status === 429 || res.status >= 500) {
          if (attempt < maxRetries) {
            const delay = Math.min(2000, 200 * 2 ** attempt) + Math.floor(Math.random() * 120);
            await new Promise((r) => setTimeout(r, delay));
            continue;
          }
          throw new LightbaseError(res.status, `lightbase ${method} ${path} → ${res.status}`);
        }
        const text = await (res as Response & { cappedBody?: () => Promise<Buffer> }).cappedBody?.() ?? Buffer.alloc(0);
        if (res.status >= 400) {
          let msg = `lightbase ${method} ${path} → ${res.status}`;
          let code = 'LIGHTBASE_ERROR';
          try {
            const j = JSON.parse(text.toString('utf8')) as { message?: string; error?: string | { code?: string; message?: string }; code?: string };
            const em = typeof j.error === 'object' && j.error ? j.error.message : (j.message ?? (typeof j.error === 'string' ? j.error : undefined));
            if (em) msg = em;
            else if (j.message) msg = j.message;
            const ec = typeof j.error === 'object' && j.error?.code ? j.error.code : j.code;
            if (ec) code = ec;
          } catch { /* non-JSON error body */ }
          throw new LightbaseError(res.status, msg, code);
        }
        if (!text.length) return undefined as T;
        return JSON.parse(text.toString('utf8')) as T;
      } catch (e) {
        lastErr = e;
        if (e instanceof LightbaseError && e.status < 500 && e.status !== 429) throw e; // client errors don't retry
        if (attempt >= maxRetries) break;
        const delay = Math.min(2000, 200 * 2 ** attempt) + Math.floor(Math.random() * 120);
        await new Promise((r) => setTimeout(r, delay));
      }
    }
    throw lastErr instanceof Error ? lastErr : new LightbaseError(0, String(lastErr));
  }

  // ── documents ──
  col(name: string): LightbaseCollection {
    return new LightbaseCollection(this, name);
  }

  async insert<T = Record<string, unknown>>(collection: string, doc: Record<string, unknown>, signal?: AbortSignal): Promise<{ document: T } | T> {
    // betalight: POST …/docs (bare doc — the {document:…} wrapper would persist as a literal field)
    const row = await this.docRequest<T>('POST', collection, '', doc, { signal });
    // betalight NEVER honors client-provided ids — the engine mints its own row id
    // (live-probed 2026-11-14: POST /docs, POST /docs/{id}=405, PUT-create=404, bulk=ignored).
    // Legacy lightbase honored the provided id AND returned a {document} wrapper; mounts
    // commonly read `out?.document ?? localDoc` or `docOf(out)` and then cross-reference
    // that id in child rows and API responses. To keep every mount bound to the TRUE
    // engine identity, the stored row is always surfaced under the {document} envelope:
    // betalight's raw row gets wrapped; a legacy {document} wrapper passes through as-is.
    if (row === undefined || row === null) return row as unknown as { document: T } | T;
    if (typeof row === 'object' && row !== null && 'document' in (row as Record<string, unknown>) && typeof (row as Record<string, unknown>).document === 'object') {
      return row as unknown as { document: T }; // legacy wrapper — already carries the stored row
    }
    return { document: row } as unknown as { document: T };
  }

  async get<T = Record<string, unknown>>(collection: string, id: string, signal?: AbortSignal): Promise<T> {
    return this.docRequest('GET', collection, `/${encodeURIComponent(id)}`, undefined, { signal });
  }

  async update(collection: string, id: string, patch: Record<string, unknown>, ifMatch?: number, signal?: AbortSignal): Promise<{ document: Record<string, unknown> } | Record<string, unknown>> {
    const extra: Record<string, string> = {};
    if (ifMatch !== undefined) extra['If-Match'] = String(ifMatch); // CAS actually enforced (SPEC feature 20)
    return this.docRequest('PATCH', collection, `/${encodeURIComponent(id)}`, patch, { signal, headers: extra });
  }

  async delete(collection: string, id: string, signal?: AbortSignal): Promise<void> {
    // betalight deletes are SOFT by default; ?hard=true physically removes.
    // The engine id is the row identity (uid is a logical field, NOT the id) —
    // callers always pass the id surfaced by insert/query responses.
    return this.docRequest('DELETE', collection, `/${encodeURIComponent(id)}`, undefined, { signal });
  }

  async query<T = Record<string, unknown>>(collection: string, q: LbQuery = {}, signal?: AbortSignal): Promise<LbQueryResult<T>> {
    // Live Lightbase data plane queries via SQL (POST /api/v1/sql). This builder is
    // strict: identifiers validated, values escaped — no raw caller SQL ever reaches it.
    const ident = (name: string): string => {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) throw new LightbaseError(400, `invalid identifier: ${name}`, 'BAD_IDENTIFIER');
      // betalight SQL: UNQUOTED identifiers — double quotes are parsed as string
      // literals and 404 the collection ("alhaneef_flags" ≠ alhaneef_flags).
      return name;
    };
    const lit = (v: unknown): string => {
      if (v === null || v === undefined) return 'NULL';
      if (typeof v === 'number' && Number.isFinite(v)) return String(v);
      // betalight: boolean literals MUST be lowercase — `FALSE` misparses and
      // booleans are JSON booleans (=_ 0 matches nothing). Legacy accepts both.
      if (typeof v === 'boolean') return v ? 'true' : 'false';
      if (typeof v === 'string') return `'${v.replace(/'/g, "''")}'`;
      if (Array.isArray(v)) return `(${v.map(lit).join(', ')})`;
      throw new LightbaseError(400, 'unsupported filter value type', 'BAD_FILTER');
    };
    const buildWhere = (f: unknown): string => {
      if (!f || typeof f !== 'object') return '';
      const fo = f as Record<string, unknown>;
      // empty/fieldless filter objects are a no-op (client-side tolerance for {} filters)
      if (!fo.and && !fo.or && !fo.field) return '';
      if (Array.isArray(fo.and)) {
        const parts = fo.and.map((x) => buildWhere(x)).filter(Boolean);
        if (parts.length === 0) return ''; // empty AND is a no-op, never emit '()' (betalight: WHERE unexpected end)
        return parts.length === 1 ? parts[0] : '(' + parts.join(' AND ') + ')';
      }
      if (Array.isArray(fo.or)) {
        const parts = fo.or.map((x) => buildWhere(x)).filter(Boolean);
        if (parts.length === 0) return '';
        return parts.length === 1 ? parts[0] : '(' + parts.join(' OR ') + ')';
      }
      const field = String(fo.field ?? '');
      const op = String(fo.op ?? 'eq');
      const col = ident(field);
      const value = fo.value;
      switch (op) {
        case 'eq': return `${col} = ${lit(value)}`;
        case 'neq': return `${col} != ${lit(value)}`;
        case 'lt': return `${col} < ${lit(value)}`;
        case 'lte': return `${col} <= ${lit(value)}`;
        case 'gt': return `${col} > ${lit(value)}`;
        case 'gte': return `${col} >= ${lit(value)}`;
        case 'in': return Array.isArray(value) ? `${col} IN ${lit(value)}` : `${col} = ${lit(value)}`;
        case 'nin': return Array.isArray(value) ? `${col} NOT IN ${lit(value)}` : `${col} != ${lit(value)}`;
        case 'like': return `${col} LIKE ${lit(likeEscape(String(value), false, false))}`;
        case 'ilike': { const bare = String(value).replace(/^%+/, '').replace(/%+$/, ''); const pat = lit(likeEscape(bare, true, true)); return `(${col} LIKE ${pat} OR LOWER(${col}) LIKE LOWER(${pat}))`; } // case-insensitive substring: caller wildcards trimmed then self-anchored (works bare AND legacy %wrapped% shapes); betalight has no LOWER so the OR branch covers engines that do
        case 'startsWith': return `${col} LIKE ${lit(likeEscape(String(value), true, false))}`;
        case 'endsWith': return `${col} LIKE ${lit(likeEscape(String(value), false, true))}`;
        // BismiLLAH (2026-11-28 battle-fix B1): 'search'/'contains' emitted
        // CAST(col AS TEXT) LIKE '%q%' — the Lightbase SQL engine does NOT
        // support CAST (documented dialect: =,!=,<>,<,<=,>,>=,LIKE,ILIKE,IN,
        // IS NULL,IS NOT NULL,AND,OR,NOT — see Lightbase API Docs §SQL), so
        // every search silently matched ZERO rows fleet-wide (birrbooks books
        // search + /api/search cross-collection returned empty with 200s).
        // ILIKE is natively supported AND case-insensitive — use it directly.
        case 'search': return `${col} ILIKE ${lit(likeEscape(String(value), true, true))}`;
        case 'is': return value === null ? `${col} IS NULL` : `${col} = ${lit(value)}`;
        case 'isnot': return value === null ? `${col} IS NOT NULL` : `${col} != ${lit(value)}`;
        case 'between': return Array.isArray(value) && value.length === 2 ? `${col} BETWEEN ${lit(value[0])} AND ${lit(value[1])}` : `${col} = ${lit(value)}`;
        case 'contains': return `${col} ILIKE ${lit(likeEscape(String(value), true, true))}`;
        default: throw new LightbaseError(400, `unsupported filter op: ${op}`, 'BAD_FILTER');
      }
    };
    const whereClauses = ['_deleted = false'];
    const where = buildWhere(q.filter);
    if (where) whereClauses.push(where);
    const sort = typeof q.sort === 'string' && q.sort
      ? ' ORDER BY ' + q.sort.split(',').map((part) => {
          const [f, dir] = part.split(':');
          const col = ident(f!.trim());
          return `${col} ${dir?.trim().toLowerCase() === 'desc' ? 'DESC' : 'ASC'}`;
        }).join(', ')
      : '';
    const limit = Math.min(Math.max(Number(q.limit ?? 50) || 50, 1), 1000);
    const cursor = (q.cursor ?? {}) as { offset?: number };
    const offset = Math.max(Number(cursor.offset ?? 0) || 0, 0);
    const select = q.select
      ? q.select.split(',').map((c) => ident(c.trim())).join(', ')
      : '*';
    const sql = `SELECT ${select} FROM ${ident(collection)} WHERE ${whereClauses.join(' AND ')}${sort} LIMIT ${limit} OFFSET ${offset}`;
    const out = await this.sql<{ data?: T[]; rows?: T[]; count?: number }>(sql, signal);
    // betalight SQL answers {count, rows}; legacy answers {data}. Accept both.
    const data = (out?.data ?? out?.rows ?? []) as T[];
    // real totals (SPEC feature 19): withCount runs one bounded COUNT query
    let total: number | undefined;
    if (q.withCount) {
      try {
        const c = await this.sql<{ data?: Array<{ n?: number }>; rows?: Array<{ n?: number }> }>(`SELECT COUNT(*) AS n FROM ${ident(collection)} WHERE ${whereClauses.join(' AND ')}`, signal);
        const crow = c?.data?.[0] ?? c?.rows?.[0];
        total = Number(crow?.n ?? data.length);
      } catch { total = undefined; }
    }
    return { data, total: total ?? data.length, hasMore: data.length === limit, nextCursor: { offset: offset + limit } };
  }

  /** Raw (read-only guarded) SQL against the project's data plane. */
  async sql<T = { data: Record<string, unknown>[] }>(sqlText: string, signal?: AbortSignal): Promise<T> {
    if (/\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM)\b/i.test(sqlText)) {
      throw new LightbaseError(400, 'sql() is read-only; use the document APIs for writes', 'SQL_WRITE_BLOCKED');
    }
    return this.request('POST', '/api/v1/sql', { sql: sqlText }, { signal });
  }

  async aggregate(_collection: string, pipeline: unknown, signal?: AbortSignal): Promise<unknown> {
    // SQL-backed aggregate: accepts either raw SQL (string) or a minimal pipeline shape.
    if (typeof pipeline === 'string') return this.sql(pipeline, signal);
    throw new LightbaseError(400, 'aggregate accepts SQL strings on the live data plane (use lb.sql)', 'BAD_AGGREGATE');
  }

  async bulk(ops: unknown[], signal?: AbortSignal): Promise<unknown> {
    return this.request('POST', `/api/v1/projects/${this.cfg.projectId}/bulk`, ops, { signal });
  }

  // ── collections schema ──
  /** Idempotent create. `fields` may be an object ({name:type}) — converted to Lightbase's array format. */
  async ensureCollection(name: string, fields: Record<string, string> = {}, signal?: AbortSignal): Promise<{ created: boolean }> {
    const fieldsArray = Object.entries(fields).map(([fname, type]) => ({ name: fname, type }));
    try {
      await this.request('POST', `/api/v1/projects/${this.cfg.projectId}/collections`, { name, fields: fieldsArray }, { retries: 0, signal });
      return { created: true };
    } catch (e) {
      if (e instanceof LightbaseError && (e.status === 409 || e.status === 400)) {
        // 400 with 'already exists'/validation on duplicate → treat as existing (idempotent)
        return { created: false };
      }
      throw e;
    }
  }

  // ── auth token exchange (service JWT) ──
  async serviceToken(ttlSeconds = 3600, scopes: string[] = ['read', 'write'], signal?: AbortSignal): Promise<{ accessToken: string; expiresIn: number }> {
    return this.request('POST', '/api/v1/auth/token', { ttlSeconds, scopes }, { signal });
  }

  // ── user auth pass-through (Lightbase built-in auth; project-scoped via header) ──
  async userSignup(payload: { email: string; password: string; name?: string }, signal?: AbortSignal): Promise<LbAuthResponse> {
    return this.request('POST', '/api/v1/auth/signup', payload, { signal });
  }

  async userLogin(payload: { email: string; password: string }, signal?: AbortSignal): Promise<LbAuthResponse> {
    return this.request('POST', '/api/v1/auth/login', payload, { signal });
  }

  async userMe(jwt: string, signal?: AbortSignal): Promise<unknown> {
    return this.request('GET', '/api/v1/auth/me', undefined, { signal, headers: { Authorization: `Bearer ${jwt}` } });
  }

  /** Refresh token exchange (Lightbase auth) — returns the same shape as login. */
  async userRefresh(refreshToken: string, signal?: AbortSignal): Promise<LbAuthResponse> {
    return this.request('POST', '/api/v1/auth/refresh', { refreshToken }, { signal });
  }

  async userLogout(refreshToken: string, signal?: AbortSignal): Promise<void> {
    await this.request('POST', '/api/v1/auth/logout', { refreshToken }, { signal }).catch(() => undefined);
  }

  /**
   * Generic auth-plane action passthrough (OTP send/verify, forgot/reset,
   * change-password). Server-side ONLY by doctrine — the browser never talks
   * to the plane (betalight removed query-string auth and requires the
   * apikey header, so the legacy client bridge is dead anyway). Live-probed
   * betalight shapes 2026-11-15 (birr-teachers-beta plane):
   *   POST /api/v1/auth/otp/send          {email}                  → {ok:true}
   *   POST /api/v1/auth/otp/verify        {email, code}            → tokens | 401 "Invalid OTP code."
   *   POST /api/v1/auth/forgot-password   {email}                  → {ok:true}
   *   POST /api/v1/auth/reset-password    {token, password}        → {ok:true}
   *   POST /api/v1/auth/change-password   {currentPassword, newPassword} (Bearer member JWT)
   * `jwt` (optional) rides the Authorization header for authed actions.
   */
  async userAuthAction(path: string, payload: Record<string, unknown>, opts: { jwt?: string; signal?: AbortSignal } = {}): Promise<unknown> {
    const headers: Record<string, string> = {};
    if (opts.jwt) headers.Authorization = `Bearer ${opts.jwt}`;
    return this.request('POST', `/api/v1/auth/${String(path).replace(/^\/+/, '')}`, payload, { headers, signal: opts.signal });
  }

  // ── email/notifications ──
  async sendEmail(payload: { to: string; subject: string; html?: string; text?: string }, signal?: AbortSignal): Promise<unknown> {
    // betalight: POST /api/v1/email/send (project-scoped via x-lightbase-project).
    // legacy: POST /api/v1/projects/:pid/notifications (alert-channel shaped).
    try {
      return await this.request('POST', '/api/v1/email/send', {
        to: payload.to, subject: payload.subject, html: payload.html, text: payload.text,
      }, { signal });
    } catch (e) {
      if (!Lightbase.isRouteMismatch(e)) throw e;
      return this.request('POST', `/api/v1/projects/${this.cfg.projectId}/notifications`, {
        channel: 'email', level: 'info', events: ['custom'], emailTo: payload.to, subject: payload.subject, html: payload.html, text: payload.text,
      }, { signal });
    }
  }

  async health(signal?: AbortSignal): Promise<boolean> {
    try {
      await this.request('GET', `/api/v1/projects/${this.cfg.projectId}/collections?limit=1`, undefined, { retries: 0, signal });
      return true;
    } catch {
      return false;
    }
  }
}

export class LightbaseCollection {
  constructor(private lb: Lightbase, private name: string) {}

  insert<T = Record<string, unknown>>(doc: Record<string, unknown>, signal?: AbortSignal) { return this.lb.insert<T>(this.name, doc, signal); }
  get<T = Record<string, unknown>>(id: string, signal?: AbortSignal) { return this.lb.get<T>(this.name, id, signal); }
  update(id: string, patch: Record<string, unknown>, ifMatch?: number, signal?: AbortSignal) { return this.lb.update(this.name, id, patch, ifMatch, signal); }
  delete(id: string, signal?: AbortSignal) { return this.lb.delete(this.name, id, signal); }
  query<T = Record<string, unknown>>(q?: LbQuery, signal?: AbortSignal) { return this.lb.query<T>(this.name, q, signal); }
  aggregate(pipeline: unknown, signal?: AbortSignal) { return this.lb.aggregate(this.name, pipeline, signal); }
}

/** Build a Lightbase client from runtime env with per-app prefix (e.g. IQROH_*). */
export function lightbaseFromEnv(prefix: string, vault: { open(v: string): string }): Lightbase | null {
  const baseUrl = process.env[`${prefix}_LIGHTBASE_BASE_URL`] ?? process.env.LIGHTBASE_BASE_URL ?? process.env.BIRR_LIGHTBASE_BASE_URL;
  const projectId = process.env[`${prefix}_LIGHTBASE_PROJECT_ID`] ?? process.env.LIGHTBASE_PROJECT_ID;
  const rawKey = process.env[`${prefix}_LIGHTBASE_API_KEY`] ?? process.env.LIGHTBASE_API_KEY;
  if (!baseUrl || !projectId || !rawKey) return null;
  return new Lightbase({ baseUrl, projectId, apiKey: vault.open(rawKey) });
}
