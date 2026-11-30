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
export declare function eq(field: string, value: unknown): LbFilter;
export declare function andOf(...filters: Array<LbFilter | {
    and: LbFilter[];
} | {
    or: LbFilter[];
} | null | undefined | false>): LbFilter | {
    and: unknown[];
} | {
    or: unknown[];
} | undefined;
export declare function orOf(...filters: Array<LbFilter | null | undefined | false>): LbFilter | {
    or: unknown[];
} | undefined;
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
export declare class LightbaseError extends Error {
    status: number;
    code: string;
    constructor(status: number, message: string, code?: string);
}
export declare class Lightbase {
    private cfg;
    private edition;
    constructor(cfg: LightbaseConfig);
    /** Route-level mismatch (not a data-level miss): 405, or 404 whose body is the
     *  router's "Route not found" — a missing COLLECTION also 404s but with a
     *  different message and must NEVER flip the edition. */
    private static isRouteMismatch;
    /** Document-op request with betalight↔legacy adaptive routing. docSeg is
     *  '' (insert) or '/:id' (+ optional sub-path). */
    private docRequest;
    private headers;
    private url;
    /** One live request with bounded retry. Never caches (realtime doctrine). */
    private request;
    col(name: string): LightbaseCollection;
    insert<T = Record<string, unknown>>(collection: string, doc: Record<string, unknown>, signal?: AbortSignal): Promise<{
        document: T;
    } | T>;
    get<T = Record<string, unknown>>(collection: string, id: string, signal?: AbortSignal): Promise<T>;
    update(collection: string, id: string, patch: Record<string, unknown>, ifMatch?: number, signal?: AbortSignal): Promise<{
        document: Record<string, unknown>;
    } | Record<string, unknown>>;
    delete(collection: string, id: string, signal?: AbortSignal): Promise<void>;
    query<T = Record<string, unknown>>(collection: string, q?: LbQuery, signal?: AbortSignal): Promise<LbQueryResult<T>>;
    /** Raw (read-only guarded) SQL against the project's data plane. */
    sql<T = {
        data: Record<string, unknown>[];
    }>(sqlText: string, signal?: AbortSignal): Promise<T>;
    aggregate(_collection: string, pipeline: unknown, signal?: AbortSignal): Promise<unknown>;
    bulk(ops: unknown[], signal?: AbortSignal): Promise<unknown>;
    /** Idempotent create. `fields` may be an object ({name:type}) — converted to Lightbase's array format. */
    ensureCollection(name: string, fields?: Record<string, string>, signal?: AbortSignal): Promise<{
        created: boolean;
    }>;
    serviceToken(ttlSeconds?: number, scopes?: string[], signal?: AbortSignal): Promise<{
        accessToken: string;
        expiresIn: number;
    }>;
    userSignup(payload: {
        email: string;
        password: string;
        name?: string;
    }, signal?: AbortSignal): Promise<LbAuthResponse>;
    userLogin(payload: {
        email: string;
        password: string;
    }, signal?: AbortSignal): Promise<LbAuthResponse>;
    userMe(jwt: string, signal?: AbortSignal): Promise<unknown>;
    /** Refresh token exchange (Lightbase auth) — returns the same shape as login. */
    userRefresh(refreshToken: string, signal?: AbortSignal): Promise<LbAuthResponse>;
    userLogout(refreshToken: string, signal?: AbortSignal): Promise<void>;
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
    userAuthAction(path: string, payload: Record<string, unknown>, opts?: {
        jwt?: string;
        signal?: AbortSignal;
    }): Promise<unknown>;
    sendEmail(payload: {
        to: string;
        subject: string;
        html?: string;
        text?: string;
    }, signal?: AbortSignal): Promise<unknown>;
    health(signal?: AbortSignal): Promise<boolean>;
}
export declare class LightbaseCollection {
    private lb;
    private name;
    constructor(lb: Lightbase, name: string);
    insert<T = Record<string, unknown>>(doc: Record<string, unknown>, signal?: AbortSignal): Promise<T | {
        document: T;
    }>;
    get<T = Record<string, unknown>>(id: string, signal?: AbortSignal): Promise<T>;
    update(id: string, patch: Record<string, unknown>, ifMatch?: number, signal?: AbortSignal): Promise<Record<string, unknown> | {
        document: Record<string, unknown>;
    }>;
    delete(id: string, signal?: AbortSignal): Promise<void>;
    query<T = Record<string, unknown>>(q?: LbQuery, signal?: AbortSignal): Promise<LbQueryResult<T>>;
    aggregate(pipeline: unknown, signal?: AbortSignal): Promise<unknown>;
}
/** Build a Lightbase client from runtime env with per-app prefix (e.g. IQROH_*). */
export declare function lightbaseFromEnv(prefix: string, vault: {
    open(v: string): string;
}): Lightbase | null;
//# sourceMappingURL=lightbase.d.ts.map