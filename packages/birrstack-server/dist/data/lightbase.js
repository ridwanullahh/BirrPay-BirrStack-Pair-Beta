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
import { safeFetch } from '../security/ssrf.js';
export function eq(field, value) { return { field, op: 'eq', value }; }
export function andOf(...filters) {
    const parts = filters.filter(Boolean);
    if (parts.length === 0)
        return undefined; // no constraints -> no WHERE clause (betalight chokes on empty parens)
    if (parts.length === 1)
        return parts[0]; // single constraint -> bare filter (avoids needless parens)
    return { and: parts };
}
export function orOf(...filters) {
    const parts = filters.filter(Boolean);
    if (parts.length === 0)
        return undefined;
    if (parts.length === 1)
        return parts[0];
    return { or: parts };
}
/** Escape LIKE wildcards in user input; anchor with % as requested (SQLite dialect). */
function likeEscape(input, left, right) {
    const esc = input.replace(/([\\%_])/g, '\\$1');
    return (left ? '%' : '') + esc + (right ? '%' : '');
}
export class LightbaseError extends Error {
    status;
    code;
    constructor(status, message, code = 'LIGHTBASE_ERROR') {
        super(message);
        this.status = status;
        this.code = code;
        this.name = 'LightbaseError';
    }
}
export class Lightbase {
    cfg;
    edition;
    constructor(cfg) {
        this.cfg = { timeoutMs: 15_000, maxRetries: 2, allowPrivate: true, ...cfg };
        this.edition = cfg.edition ?? 'betalight';
    }
    /** Route-level mismatch (not a data-level miss): 405, or 404 whose body is the
     *  router's "Route not found" — a missing COLLECTION also 404s but with a
     *  different message and must NEVER flip the edition. */
    static isRouteMismatch(e) {
        if (!(e instanceof LightbaseError))
            return false;
        if (e.status === 405)
            return true;
        return e.status === 404 && /route not found/i.test(e.message);
    }
    /** Document-op request with betalight↔legacy adaptive routing. docSeg is
     *  '' (insert) or '/:id' (+ optional sub-path). */
    async docRequest(method, collection, docSeg, body, opts = {}) {
        const col = encodeURIComponent(collection);
        const base = `/api/v1/projects/${this.cfg.projectId}/collections/${col}`;
        const betalightPath = `${base}/docs${docSeg}`;
        const legacyPath = `${base}${docSeg}`;
        if (this.edition === 'legacy') {
            try {
                return await this.request(method, legacyPath, body, opts);
            }
            catch (e) {
                if (!Lightbase.isRouteMismatch(e))
                    throw e;
                this.edition = 'betalight';
                return this.request(method, betalightPath, body, opts);
            }
        }
        try {
            return await this.request(method, betalightPath, body, opts);
        }
        catch (e) {
            if (!Lightbase.isRouteMismatch(e))
                throw e;
            this.edition = 'legacy';
            return this.request(method, legacyPath, body, opts);
        }
    }
    headers(extra) {
        return {
            apikey: this.cfg.apiKey,
            'x-lightbase-project': this.cfg.projectId,
            'Content-Type': 'application/json',
            ...extra,
        };
    }
    url(path) {
        return this.cfg.baseUrl.replace(/\/$/, '') + path;
    }
    /** One live request with bounded retry. Never caches (realtime doctrine). */
    async request(method, path, body, opts = {}) {
        const maxRetries = opts.retries ?? this.cfg.maxRetries;
        const fetchOpts = {
            method,
            headers: { ...this.headers(), ...(opts.headers ?? {}) },
            body: body === undefined ? undefined : JSON.stringify(body),
            timeoutMs: this.cfg.timeoutMs,
            allowPrivate: this.cfg.allowPrivate,
            signal: opts.signal,
        };
        let lastErr = null;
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
                const text = await res.cappedBody?.() ?? Buffer.alloc(0);
                if (res.status >= 400) {
                    let msg = `lightbase ${method} ${path} → ${res.status}`;
                    let code = 'LIGHTBASE_ERROR';
                    try {
                        const j = JSON.parse(text.toString('utf8'));
                        const em = typeof j.error === 'object' && j.error ? j.error.message : (j.message ?? (typeof j.error === 'string' ? j.error : undefined));
                        if (em)
                            msg = em;
                        else if (j.message)
                            msg = j.message;
                        const ec = typeof j.error === 'object' && j.error?.code ? j.error.code : j.code;
                        if (ec)
                            code = ec;
                    }
                    catch { /* non-JSON error body */ }
                    throw new LightbaseError(res.status, msg, code);
                }
                if (!text.length)
                    return undefined;
                return JSON.parse(text.toString('utf8'));
            }
            catch (e) {
                lastErr = e;
                if (e instanceof LightbaseError && e.status < 500 && e.status !== 429)
                    throw e; // client errors don't retry
                if (attempt >= maxRetries)
                    break;
                const delay = Math.min(2000, 200 * 2 ** attempt) + Math.floor(Math.random() * 120);
                await new Promise((r) => setTimeout(r, delay));
            }
        }
        throw lastErr instanceof Error ? lastErr : new LightbaseError(0, String(lastErr));
    }
    // ── documents ──
    col(name) {
        return new LightbaseCollection(this, name);
    }
    async insert(collection, doc, signal) {
        // betalight: POST …/docs (bare doc — the {document:…} wrapper would persist as a literal field)
        const row = await this.docRequest('POST', collection, '', doc, { signal });
        // betalight NEVER honors client-provided ids — the engine mints its own row id
        // (live-probed 2026-11-14: POST /docs, POST /docs/{id}=405, PUT-create=404, bulk=ignored).
        // Legacy lightbase honored the provided id AND returned a {document} wrapper; mounts
        // commonly read `out?.document ?? localDoc` or `docOf(out)` and then cross-reference
        // that id in child rows and API responses. To keep every mount bound to the TRUE
        // engine identity, the stored row is always surfaced under the {document} envelope:
        // betalight's raw row gets wrapped; a legacy {document} wrapper passes through as-is.
        if (row === undefined || row === null)
            return row;
        if (typeof row === 'object' && row !== null && 'document' in row && typeof row.document === 'object') {
            return row; // legacy wrapper — already carries the stored row
        }
        return { document: row };
    }
    async get(collection, id, signal) {
        return this.docRequest('GET', collection, `/${encodeURIComponent(id)}`, undefined, { signal });
    }
    async update(collection, id, patch, ifMatch, signal) {
        const extra = {};
        if (ifMatch !== undefined)
            extra['If-Match'] = String(ifMatch); // CAS actually enforced (SPEC feature 20)
        return this.docRequest('PATCH', collection, `/${encodeURIComponent(id)}`, patch, { signal, headers: extra });
    }
    async delete(collection, id, signal) {
        // betalight deletes are SOFT by default; ?hard=true physically removes.
        // The engine id is the row identity (uid is a logical field, NOT the id) —
        // callers always pass the id surfaced by insert/query responses.
        return this.docRequest('DELETE', collection, `/${encodeURIComponent(id)}`, undefined, { signal });
    }
    async query(collection, q = {}, signal) {
        // Live Lightbase data plane queries via SQL (POST /api/v1/sql). This builder is
        // strict: identifiers validated, values escaped — no raw caller SQL ever reaches it.
        const ident = (name) => {
            if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name))
                throw new LightbaseError(400, `invalid identifier: ${name}`, 'BAD_IDENTIFIER');
            // betalight SQL: UNQUOTED identifiers — double quotes are parsed as string
            // literals and 404 the collection ("alhaneef_flags" ≠ alhaneef_flags).
            return name;
        };
        const lit = (v) => {
            if (v === null || v === undefined)
                return 'NULL';
            if (typeof v === 'number' && Number.isFinite(v))
                return String(v);
            // betalight: boolean literals MUST be lowercase — `FALSE` misparses and
            // booleans are JSON booleans (=_ 0 matches nothing). Legacy accepts both.
            if (typeof v === 'boolean')
                return v ? 'true' : 'false';
            if (typeof v === 'string')
                return `'${v.replace(/'/g, "''")}'`;
            if (Array.isArray(v))
                return `(${v.map(lit).join(', ')})`;
            throw new LightbaseError(400, 'unsupported filter value type', 'BAD_FILTER');
        };
        const buildWhere = (f) => {
            if (!f || typeof f !== 'object')
                return '';
            const fo = f;
            // empty/fieldless filter objects are a no-op (client-side tolerance for {} filters)
            if (!fo.and && !fo.or && !fo.field)
                return '';
            if (Array.isArray(fo.and)) {
                const parts = fo.and.map((x) => buildWhere(x)).filter(Boolean);
                if (parts.length === 0)
                    return ''; // empty AND is a no-op, never emit '()' (betalight: WHERE unexpected end)
                return parts.length === 1 ? parts[0] : '(' + parts.join(' AND ') + ')';
            }
            if (Array.isArray(fo.or)) {
                const parts = fo.or.map((x) => buildWhere(x)).filter(Boolean);
                if (parts.length === 0)
                    return '';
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
                case 'ilike': {
                    const bare = String(value).replace(/^%+/, '').replace(/%+$/, '');
                    const pat = lit(likeEscape(bare, true, true));
                    return `(${col} LIKE ${pat} OR LOWER(${col}) LIKE LOWER(${pat}))`;
                } // case-insensitive substring: caller wildcards trimmed then self-anchored (works bare AND legacy %wrapped% shapes); betalight has no LOWER so the OR branch covers engines that do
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
        if (where)
            whereClauses.push(where);
        const sort = typeof q.sort === 'string' && q.sort
            ? ' ORDER BY ' + q.sort.split(',').map((part) => {
                const [f, dir] = part.split(':');
                const col = ident(f.trim());
                return `${col} ${dir?.trim().toLowerCase() === 'desc' ? 'DESC' : 'ASC'}`;
            }).join(', ')
            : '';
        const limit = Math.min(Math.max(Number(q.limit ?? 50) || 50, 1), 1000);
        const cursor = (q.cursor ?? {});
        const offset = Math.max(Number(cursor.offset ?? 0) || 0, 0);
        const select = q.select
            ? q.select.split(',').map((c) => ident(c.trim())).join(', ')
            : '*';
        const sql = `SELECT ${select} FROM ${ident(collection)} WHERE ${whereClauses.join(' AND ')}${sort} LIMIT ${limit} OFFSET ${offset}`;
        const out = await this.sql(sql, signal);
        // betalight SQL answers {count, rows}; legacy answers {data}. Accept both.
        const data = (out?.data ?? out?.rows ?? []);
        // real totals (SPEC feature 19): withCount runs one bounded COUNT query
        let total;
        if (q.withCount) {
            try {
                const c = await this.sql(`SELECT COUNT(*) AS n FROM ${ident(collection)} WHERE ${whereClauses.join(' AND ')}`, signal);
                const crow = c?.data?.[0] ?? c?.rows?.[0];
                total = Number(crow?.n ?? data.length);
            }
            catch {
                total = undefined;
            }
        }
        return { data, total: total ?? data.length, hasMore: data.length === limit, nextCursor: { offset: offset + limit } };
    }
    /** Raw (read-only guarded) SQL against the project's data plane. */
    async sql(sqlText, signal) {
        if (/\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM)\b/i.test(sqlText)) {
            throw new LightbaseError(400, 'sql() is read-only; use the document APIs for writes', 'SQL_WRITE_BLOCKED');
        }
        return this.request('POST', '/api/v1/sql', { sql: sqlText }, { signal });
    }
    async aggregate(_collection, pipeline, signal) {
        // SQL-backed aggregate: accepts either raw SQL (string) or a minimal pipeline shape.
        if (typeof pipeline === 'string')
            return this.sql(pipeline, signal);
        throw new LightbaseError(400, 'aggregate accepts SQL strings on the live data plane (use lb.sql)', 'BAD_AGGREGATE');
    }
    async bulk(ops, signal) {
        return this.request('POST', `/api/v1/projects/${this.cfg.projectId}/bulk`, ops, { signal });
    }
    // ── collections schema ──
    /** Idempotent create. `fields` may be an object ({name:type}) — converted to Lightbase's array format. */
    async ensureCollection(name, fields = {}, signal) {
        const fieldsArray = Object.entries(fields).map(([fname, type]) => ({ name: fname, type }));
        try {
            await this.request('POST', `/api/v1/projects/${this.cfg.projectId}/collections`, { name, fields: fieldsArray }, { retries: 0, signal });
            return { created: true };
        }
        catch (e) {
            if (e instanceof LightbaseError && (e.status === 409 || e.status === 400)) {
                // 400 with 'already exists'/validation on duplicate → treat as existing (idempotent)
                return { created: false };
            }
            throw e;
        }
    }
    // ── auth token exchange (service JWT) ──
    async serviceToken(ttlSeconds = 3600, scopes = ['read', 'write'], signal) {
        return this.request('POST', '/api/v1/auth/token', { ttlSeconds, scopes }, { signal });
    }
    // ── user auth pass-through (Lightbase built-in auth; project-scoped via header) ──
    async userSignup(payload, signal) {
        return this.request('POST', '/api/v1/auth/signup', payload, { signal });
    }
    async userLogin(payload, signal) {
        return this.request('POST', '/api/v1/auth/login', payload, { signal });
    }
    async userMe(jwt, signal) {
        return this.request('GET', '/api/v1/auth/me', undefined, { signal, headers: { Authorization: `Bearer ${jwt}` } });
    }
    /** Refresh token exchange (Lightbase auth) — returns the same shape as login. */
    async userRefresh(refreshToken, signal) {
        return this.request('POST', '/api/v1/auth/refresh', { refreshToken }, { signal });
    }
    async userLogout(refreshToken, signal) {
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
    async userAuthAction(path, payload, opts = {}) {
        const headers = {};
        if (opts.jwt)
            headers.Authorization = `Bearer ${opts.jwt}`;
        return this.request('POST', `/api/v1/auth/${String(path).replace(/^\/+/, '')}`, payload, { headers, signal: opts.signal });
    }
    // ── email/notifications ──
    async sendEmail(payload, signal) {
        // betalight: POST /api/v1/email/send (project-scoped via x-lightbase-project).
        // legacy: POST /api/v1/projects/:pid/notifications (alert-channel shaped).
        try {
            return await this.request('POST', '/api/v1/email/send', {
                to: payload.to, subject: payload.subject, html: payload.html, text: payload.text,
            }, { signal });
        }
        catch (e) {
            if (!Lightbase.isRouteMismatch(e))
                throw e;
            return this.request('POST', `/api/v1/projects/${this.cfg.projectId}/notifications`, {
                channel: 'email', level: 'info', events: ['custom'], emailTo: payload.to, subject: payload.subject, html: payload.html, text: payload.text,
            }, { signal });
        }
    }
    async health(signal) {
        try {
            await this.request('GET', `/api/v1/projects/${this.cfg.projectId}/collections?limit=1`, undefined, { retries: 0, signal });
            return true;
        }
        catch {
            return false;
        }
    }
}
export class LightbaseCollection {
    lb;
    name;
    constructor(lb, name) {
        this.lb = lb;
        this.name = name;
    }
    insert(doc, signal) { return this.lb.insert(this.name, doc, signal); }
    get(id, signal) { return this.lb.get(this.name, id, signal); }
    update(id, patch, ifMatch, signal) { return this.lb.update(this.name, id, patch, ifMatch, signal); }
    delete(id, signal) { return this.lb.delete(this.name, id, signal); }
    query(q, signal) { return this.lb.query(this.name, q, signal); }
    aggregate(pipeline, signal) { return this.lb.aggregate(this.name, pipeline, signal); }
}
/** Build a Lightbase client from runtime env with per-app prefix (e.g. IQROH_*). */
export function lightbaseFromEnv(prefix, vault) {
    const baseUrl = process.env[`${prefix}_LIGHTBASE_BASE_URL`] ?? process.env.LIGHTBASE_BASE_URL ?? process.env.BIRR_LIGHTBASE_BASE_URL;
    const projectId = process.env[`${prefix}_LIGHTBASE_PROJECT_ID`] ?? process.env.LIGHTBASE_PROJECT_ID;
    const rawKey = process.env[`${prefix}_LIGHTBASE_API_KEY`] ?? process.env.LIGHTBASE_API_KEY;
    if (!baseUrl || !projectId || !rawKey)
        return null;
    return new Lightbase({ baseUrl, projectId, apiKey: vault.open(rawKey) });
}
//# sourceMappingURL=lightbase.js.map