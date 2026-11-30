/**
 * birrstack-server — kernel (kernel.ts).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 * Hasbiyallaahu laa ilaaha illaa Huwa, 'alayhi tawakkaltu wa Huwa Rabbul-'Arshil-'Azeem.
 *
 * The server heart: hardened node:http server, app mounts, request pipeline
 * (request-id → metrics → hardening → CORS → route → rate-limit → auth → RBAC →
 * validation → handler → containment → compression → write), fleet endpoints
 * (/health /ready /metrics /openapi.json), realtime (SSE + WS), graceful drain.
 * Memory discipline throughout (SPEC §6). Zero dependencies.
 */
import http from 'node:http';
import os from 'node:os';
import nodeCrypto from 'node:crypto';
import { Router } from './http/router.js';
import { createContext } from './http/context.js';
import { securityHeaders, corsHeaders, isPreflight, hstsHeader, originAllowed } from './security/headers.js';
import { RateLimiter } from './security/ratelimit.js';
import { validate } from './security/validate.js';
import { Vault, secretFromEnv } from './security/vault.js';
import { ReplayGuard } from './security/replay.js';
import { log as rootLog } from './obs/log.js';
import { Metrics } from './obs/metrics.js';
import { defaultRbac, ApiKeyStore } from './auth/rbac.js';
import { SessionStore } from './auth/sessions.js';
import { jwtVerify, principalFromClaims } from './auth/jwt.js';
import { ByteCache, etagFor } from './data/cache.js';
import { RealtimeHub } from './realtime/hub.js';
import { acceptUpgrade } from './realtime/ws.js';
import { JobQueue } from './jobs/queue.js';
import { Cron } from './jobs/cron.js';
import { defineApp, auditEnv } from './app.js';
import { pickEncoding, compressBuffer } from './http/compress.js';
import { schemaToOpenApi } from './openapi.js';
import { AuditTrail } from './obs/audit.js';
import { OutgoingWebhooks } from './obs/outweb.js';
import { resolveStatic, streamFile } from './http/static.js';
import { safeFetch } from './security/ssrf.js';
export class AppError extends Error {
    statusCode;
    code;
    details;
    constructor(statusCode, message, code = 'ERROR', details) {
        super(message);
        this.statusCode = statusCode;
        this.code = code;
        this.details = details;
        this.name = 'AppError';
    }
}
const FLEET_PATHS = new Set(['/health', '/ready', '/metrics', '/openapi.json']);
export function createBirrServer(config, apps) {
    const cfg = {
        port: config.port ?? Number(process.env.PORT ?? 8080),
        host: config.host ?? process.env.HOST ?? '0.0.0.0',
        ...config,
    };
    const vault = new Vault(config.vaultKey);
    const log = rootLog.child('server');
    const metrics = new Metrics();
    const sessions = new SessionStore();
    const apiKeys = new ApiKeyStore();
    const rbac = defaultRbac();
    const jobs = new JobQueue(config.jobConcurrency ?? 8);
    const cron = new Cron();
    const hub = new RealtimeHub();
    const cache = new ByteCache(config.cacheBytes ?? 8 * 1024 * 1024);
    const limiter = new RateLimiter();
    const replay = new ReplayGuard();
    const webhooks = new OutgoingWebhooks(log);
    const mounts = new Map();
    const fleetServices = {
        hub: { publish: (ch, ev, data) => hub.publish(ch, ev, data), stats: () => hub.stats() },
        audit: { record: (app, event, fields) => audit.record(app, event, fields) },
        jobs,
        webhooks,
        vault,
    };
    const startedAt = Date.now();
    // CORS mode engine (FEATURES-50X-V2 D1.1): env-driven, never baked. An explicit
    // FLEET_ALLOWED_ORIGINS list flips the fleet to strict mode; without one the v1.1
    // legacy posture keeps preflight-hostile upstreams (Appsail ZGS) working.
    const envOrigins = String(process.env.FLEET_ALLOWED_ORIGINS ?? '')
        .split(',').map((s) => s.trim()).filter((s) => /^https?:\/\//.test(s) || s === '*');
    const corsMode = process.env.FLEET_CORS_MODE === 'legacy'
        ? 'legacy'
        : (process.env.FLEET_CORS_MODE === 'strict' || envOrigins.length > 0 ? 'strict' : 'legacy');
    const corsCfg = {
        ...(cfg.cors ?? { origins: [] }),
        origins: [...new Set([...(cfg.cors?.origins ?? []), ...envOrigins])],
        mode: corsMode,
    };
    let shuttingDown = false;
    const audit = new AuditTrail(Number(process.env.BIRR_AUDIT_RING ?? 2000));
    // Idempotency-Key replay ring (FEATURES-50X-V2 D2.7): bounded, self-evicting, 10-min TTL
    const IDEM_CAP = 5000;
    const IDEM_TTL = 10 * 60 * 1000;
    const idemRing = new Map();
    function idemComputeKey(key, path, who) {
        return nodeCrypto.createHash('sha256').update(`${who}|${path}|${key}`).digest('base64url');
    }
    function idempotencyReplay(key, path, who) {
        const k = idemComputeKey(key, path, who);
        const hit = idemRing.get(k);
        if (!hit)
            return null;
        if (Date.now() - hit.at > IDEM_TTL) {
            idemRing.delete(k);
            return null;
        }
        return hit;
    }
    function idempotencyStore(key, path, who, result) {
        if (!result)
            return;
        if (result.__birr === 'json') {
            idemPut(key, path, who, result.status ?? 200, 'application/json; charset=utf-8', Buffer.from(JSON.stringify(result.value ?? null), 'utf8'));
        }
        else if (result.__birr === 'bytes') {
            const b = result;
            idemPut(key, path, who, b.status ?? 200, b.contentType ?? 'application/octet-stream', typeof b.buffer === 'string' ? Buffer.from(b.buffer) : b.buffer);
        }
    }
    function idemPut(key, path, who, status, contentType, body) {
        const k = idemComputeKey(key, path, who);
        if (idemRing.size >= IDEM_CAP) { // drop-oldest
            const first = idemRing.keys().next().value;
            if (first !== undefined)
                idemRing.delete(first);
        }
        idemRing.set(k, { at: Date.now(), status, contentType, body });
    }
    function randomSecret() {
        return nodeCrypto.randomBytes(32).toString('base64url');
    }
    // caller-owned job records (bounded FIFO; SPEC §6)
    const jobRecords = new Map();
    const JOB_RECORD_CAP = config.jobRecords ?? 5000;
    // ── JWT keys: global config or derived from env BIRR_JWT_SECRET (base64) ──
    let jwtKeys = config.jwtKeys ?? { keys: new Map(), activeKid: 'k1' };
    if (!config.jwtKeys) {
        const secret = secretFromEnv(vault, 'BIRR_JWT_SECRET');
        if (secret)
            jwtKeys.keys.set('k1', Buffer.from(secret).toString('base64'));
    }
    // ── mount apps ──
    for (const appDef of apps) {
        const app = defineApp(appDef);
        const appLog = rootLog.child(app.name);
        const audit = auditEnv(app, vault);
        const router = new Router();
        for (const spec of app.routes) {
            const def = spec.raw;
            def.summary = def.summary ?? spec.openapi?.summary;
            def.spec = spec;
            router.add(def);
        }
        // BismiLLAH (2026-11-26): pass the app's OWN JWT keyset (if it registered one
        // via defineApp config) into the mount so resolveToken verifies app-issued
        // JWTs at kernel gates — external-stack pair mounts sign their own tokens.
        const appKeyset = appDef.appKeyset;
        const mount = { app, log: appLog, router, envValues: audit.values, envMissing: audit.missing, booted: false, ...(appKeyset ? { appKeyset } : {}) };
        mounts.set(app.mount.replace(/\/$/, ''), mount);
    }
    // ── built-in realtime + contract + jobs + admin routes on every mount (SPEC §4) ──
    for (const [prefix, m] of mounts) {
        m.router.add({
            method: 'GET', path: '/openapi.json', auth: { kind: 'public' },
            summary: 'OpenAPI 3.1 contract for this mount (request schemas included)',
            handler: () => ({ __birr: 'json', status: 200, value: mountOpenApi(prefix.slice(1), m) }),
        });
        // ── jobs HTTP surface (SPEC §4: POST /jobs → {jobId}; GET status; DELETE cancel) ──
        m.router.add({
            method: 'POST', path: '/jobs', auth: { kind: 'any' }, rate: 'expensive',
            summary: 'Enqueue a declared background job',
            handler: async (c) => {
                const ctx = c;
                if (!ctx.principal)
                    throw new AppError(401, 'authentication required', 'UNAUTHENTICATED');
                const body = (await ctx.readJson());
                if (!body.type || !/^[a-z0-9._-]{1,64}$/i.test(body.type))
                    throw new AppError(400, 'job type required', 'VALIDATION');
                const declared = (m.app.jobs ?? []).find((j) => j.type === body.type);
                if (!declared)
                    throw new AppError(400, `job type not declared by ${m.app.name}`, 'VALIDATION');
                if (!jobs.hasWorker(body.type))
                    throw new AppError(503, 'job worker not ready', 'JOBS_NOT_READY');
                if (body.webhookUrl && !/^https:\/\//.test(body.webhookUrl))
                    throw new AppError(400, 'webhookUrl must be https', 'VALIDATION');
                const jobId = 'j' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
                // flat payload contract: workers read userId/… at top level regardless of entry path
                const payload = { ...(typeof body.payload === 'object' && body.payload ? body.payload : {}), jobId, app: m.app.name, userId: ctx.principal.sub };
                const onDone = body.webhookUrl
                    ? (result) => { void safeFetch(body.webhookUrl, { method: 'POST', headers: { 'content-type': 'application/json', 'x-birr-event': 'job.completed' }, body: JSON.stringify({ jobId: id2, type: body.type, ok: true, result }), maxBytes: 64 * 1024 }).catch(() => undefined); }
                    : undefined;
                const job = jobs.enqueue(body.type, payload, { dedupeKey: body.dedupeKey ? `${ctx.principal.sub}:${body.dedupeKey}` : undefined, maxAttempts: Math.min(body.maxAttempts ?? 3, 8), onDone });
                if (!job)
                    throw new AppError(429, 'job queue is full', 'RATE_LIMITED');
                const id2 = job.id;
                rememberJob(id2, ctx.principal.sub, m.app.name, body.type);
                audit.record(m.app.name, 'job_enqueued', { jobId: id2, type: body.type, sub: ctx.principal.sub });
                hub.publish(`${prefix.slice(1)}:job:${id2}`, 'queued', JSON.stringify({ jobId: id2, type: body.type }));
                return { jobId: id2, type: body.type };
            },
        });
        m.router.add({
            method: 'GET', path: '/jobs', auth: { kind: 'any' }, rate: 'public',
            summary: 'List own background jobs (newest first)',
            handler: (c) => {
                const ctx = c;
                const out = [];
                for (const [id, rec] of jobRecords) {
                    if (rec.owner !== ctx.principal?.sub || rec.app !== m.app.name)
                        continue;
                    const j = jobs.get(id);
                    out.push({ jobId: id, type: rec.type, status: j?.status ?? 'unknown', attempts: j?.attempts, error: j?.error, result: j?.result, enqueuedAt: rec.enqueuedAt });
                    if (out.length >= 100)
                        break;
                }
                return { jobs: out };
            },
        });
        m.router.add({
            method: 'GET', path: '/jobs/:id', auth: { kind: 'any' }, rate: 'public',
            summary: 'Job status/result',
            handler: (c) => {
                const ctx = c;
                const rec = jobRecords.get(ctx.params.id);
                if (!rec || rec.owner !== ctx.principal?.sub)
                    throw new AppError(404, 'job not found', 'NOT_FOUND');
                const j = jobs.get(ctx.params.id);
                return { jobId: ctx.params.id, type: rec.type, status: j?.status ?? 'unknown', attempts: j?.attempts ?? 0, error: j?.error, result: j?.result };
            },
        });
        m.router.add({
            method: 'DELETE', path: '/jobs/:id', auth: { kind: 'any' }, rate: 'public',
            summary: 'Cancel a queued/running job',
            handler: (c) => {
                const ctx = c;
                const rec = jobRecords.get(ctx.params.id);
                if (!rec || rec.owner !== ctx.principal?.sub)
                    throw new AppError(404, 'job not found', 'NOT_FOUND');
                const ok = jobs.cancel(ctx.params.id);
                audit.record(m.app.name, 'job_cancelled', { jobId: ctx.params.id, sub: ctx.principal?.sub });
                return { jobId: ctx.params.id, cancelled: ok };
            },
        });
        // audit access (admin only, SPEC §5.9)
        m.router.add({
            method: 'GET', path: '/admin/audit', auth: { kind: 'roles', roles: ['admin'] }, rate: 'public',
            summary: 'Audit trail (bounded ring)',
            handler: (c) => {
                const ctx = c;
                const limit = Math.min(Number(ctx.query.get('limit') ?? 100) || 100, 500);
                return { events: audit.recent(limit, m.app.name) };
            },
        });
        m.router.add({
            method: 'GET', path: '/rt/sse', auth: { kind: 'any' }, rate: 'burst',
            summary: 'Server-Sent Events stream (channels=a,b — namespaced to this app)',
            handler: (ctx) => sseResponse(ctx, (channels) => {
                const names = channels.length ? channels : ['default'];
                return names.map((c) => `${prefix.slice(1)}:${c}`);
            }),
        });
        m.router.add({
            method: 'POST', path: '/rt/publish', auth: { kind: 'any' }, rate: 'public',
            summary: 'Publish to a realtime channel (namespaced to this app)',
            handler: async (ctx) => {
                const c = ctx;
                const body = (await c.readJson());
                if (!body.channel || !body.event)
                    throw new AppError(400, 'channel and event are required', 'VALIDATION');
                if (!/^[a-z0-9:_-]{1,64}$/i.test(body.channel) || !/^[a-z0-9:_-]{1,64}$/i.test(body.event))
                    throw new AppError(400, 'invalid channel/event', 'VALIDATION');
                const ch = body.channel.includes(':') ? body.channel : `${prefix.slice(1)}:${body.channel}`;
                const delivered = hub.publish(ch, body.event, JSON.stringify(body.data ?? null));
                return { delivered, channel: ch };
            },
        });
        m.router.add({
            method: 'GET', path: '/rt/who', auth: { kind: 'any' }, rate: 'public',
            summary: 'Realtime presence — current occupants of channels (namespaced to this app)',
            handler: (ctx) => {
                const c = ctx;
                const names = (c.query.get('channels') ?? 'default').split(',').map((s) => s.trim()).filter((s) => /^[a-z0-9:_-]{1,64}$/i.test(s)).slice(0, 16);
                const out = {};
                for (const n of names)
                    out[n] = hub.who(`${prefix.slice(1)}:${n}`);
                return out;
            },
        });
    }
    function resolvePrincipal(ctx, mount) {
        // strict mode: query-token auth is rejected (Authorization header only — D1.1)
        const viaQuery = corsMode === 'legacy' && !ctx.bearer() && !!ctx.query.get('access_token');
        const bearer = ctx.bearer()
            // access_token query param: legacy mode only (EventSource + preflight-hostile clients)
            ?? (corsMode === 'legacy' ? (ctx.query.get('access_token') || null) : null)
            ?? (typeof ctx.headers['x-birr-session'] === 'string' ? ctx.headers['x-birr-session'] : null)
            ?? cookieToken(ctx.headers.cookie);
        if (!bearer)
            return null;
        const p = resolveToken(bearer, mount);
        if (p && viaQuery && mount)
            audit.record(mount.app.name, 'query_auth', { sub: p.sub });
        return p;
    }
    function resolveToken(token, mount) {
        if (!token)
            return null;
        // 1. session store
        const session = sessions.get(token);
        if (session)
            return session.principal;
        // 2. JWT (global keyset or app keyset)
        const keyset = mount?.appKeyset ?? (jwtKeys.keys.size ? jwtKeys : undefined);
        if (keyset && keyset.keys.size) {
            const v = jwtVerify(token, keyset);
            if (v.ok && v.claims)
                return principalFromClaims(v.claims, mount?.app.name ?? 'fleet');
        }
        // 3. api key
        const key = apiKeys.verify(token);
        if (key) {
            return { sub: key.id, kind: 'apikey', roles: key.roles, perms: key.perms, iss: mount?.app.name ?? 'fleet', name: key.name };
        }
        return null;
    }
    function cookieToken(cookie) {
        if (!cookie || typeof cookie !== 'string')
            return null;
        const m = /(?:^|;\s*)birr_session=([^;]+)/.exec(cookie);
        return m ? decodeURIComponent(m[1]) : null;
    }
    /** Platform-admin email list for a mount (cached — env is stable per boot). */
    const adminEmailCache = new Map();
    function platformAdminEmails(appName) {
        const cacheKey = appName ?? '__fleet__';
        const cached = adminEmailCache.get(cacheKey);
        if (cached)
            return cached;
        const prefix = appName ? appName.toUpperCase() + '_' : '';
        const list = String(process.env[prefix + 'PLATFORM_ADMIN_EMAILS'] ?? process.env.FLEET_PLATFORM_ADMIN_EMAILS ?? '')
            .toLowerCase()
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean);
        adminEmailCache.set(cacheKey, list);
        return list;
    }
    function routeSpec(def) {
        return def.spec;
    }
    async function dispatch(ctx) {
        // fleet routes
        const fleetPath = ctx.path;
        if (ctx.method === 'GET' && FLEET_PATHS.has(fleetPath)) {
            return { result: fleetRoute(ctx), pattern: fleetPath };
        }
        // fleet admin: key rotation (D2.6) + origin registry (D1.3) — global principal (no mount)
        if (fleetPath === '/admin/security/rotate' && ctx.method === 'POST') {
            const principal = ctx.principal ?? resolvePrincipal(ctx, mounts.values().next().value);
            if (!principal || !principal.roles.includes('admin')) {
                audit.record('fleet', 'authz_denied', { requestId: ctx.id, path: fleetPath, why: 'rotate' });
                throw new AppError(403, 'admin required', 'FORBIDDEN');
            }
            const destroyed = sessions.destroyAll();
            jwtKeys.keys.delete(jwtKeys.activeKid);
            const newKid = 'k' + Date.now().toString(36);
            const secret = randomSecret();
            jwtKeys.keys.set(newKid, Buffer.from(secret).toString('base64'));
            jwtKeys.activeKid = newKid;
            audit.record('fleet', 'security_rotate', { sub: principal.sub, newKid, destroyedSessions: destroyed });
            return { result: { __birr: 'json', status: 200, value: { ok: true, rotatedAt: new Date().toISOString(), activeKid: newKid, destroyedSessions: destroyed } }, pattern: '/admin/security/rotate' };
        }
        if (fleetPath === '/admin/origins' && (ctx.method === 'GET' || ctx.method === 'PUT')) {
            const principal = ctx.principal ?? resolvePrincipal(ctx, mounts.values().next().value);
            if (!principal || !principal.roles.includes('admin'))
                throw new AppError(403, 'admin required', 'FORBIDDEN');
            if (ctx.method === 'PUT') {
                const body = await ctx.readJson();
                const list = Array.isArray(body.origins) ? body.origins.map((o) => String(o).trim()).filter((o) => /^https?:\/\//.test(o) || o === '*').slice(0, 64) : null;
                if (!list)
                    throw new AppError(400, 'origins must be an array of https URLs', 'VALIDATION');
                corsCfg.origins = [...new Set([...envOrigins, ...list])];
                audit.record('fleet', 'origins_updated', { sub: principal.sub, count: corsCfg.origins.length });
            }
            return { result: { __birr: 'json', status: 200, value: { mode: corsMode, origins: corsCfg.origins } }, pattern: '/admin/origins' };
        }
        // find mount (longest prefix)
        let mount;
        let subPath = '';
        let bestLen = -1;
        let prefix = '';
        for (const [pfx, m] of mounts) {
            if (fleetPath === pfx || fleetPath.startsWith(pfx + '/')) {
                if (pfx.length > bestLen) {
                    bestLen = pfx.length;
                    mount = m;
                    prefix = pfx;
                    subPath = fleetPath.slice(pfx.length) || '/';
                }
            }
        }
        if (!mount)
            throw new AppError(404, 'not found', 'NOT_FOUND');
        const match = mount.router.match(ctx.method === 'HEAD' ? 'GET' : ctx.method, subPath);
        if (!match)
            throw new AppError(404, 'route not found', 'NOT_FOUND');
        ctx.params = match.params;
        ctx.app = mount.app.name;
        ctx.replay = replay;
        ctx.services = fleetServices;
        ctx.services = fleetServices;
        const metricPattern = (prefix + match.route.path).slice(0, 80); // pattern, never raw (SPEC §6)
        // rate limit (identity: principal-or-ip; class: route.rate)
        const routeRate = match.route.rate ?? 'public';
        // auth BEFORE rate identity if needed: resolve principal now
        const auth = match.route.auth ?? { kind: 'any' };
        let principal = resolvePrincipal(ctx, mount);
        // ROLE-HEAL (owner directive: "the platform refused this read" 403 loop on
        // the admin console — relogin fixes it, then it comes back): a verified-JWT
        // user principal minted BEFORE the operator's email landed in the
        // platform-admin env carries roles ["user"] for its whole TTL — every
        // admin read then refuses while the session itself stays alive, and the
        // client-side one-shot heal cannot help when no refresh token is stored.
        // The mount's auth routes already re-resolve role authority from the SAME
        // signed env on every login/refresh; this applies the identical rule
        // per-request at the gate: when the mount's app declares platform-admin
        // emails (${APP}_PLATFORM_ADMIN_EMAILS / FLEET_PLATFORM_ADMIN_EMAILS) and
        // the resolved principal's email matches, upgrade the roles for this
        // request. Honest authority — env-signed, never client-asserted; a
        // genuinely non-admin caller is untouched.
        if (principal && principal.kind === 'user' && !principal.roles.includes('admin') && principal.email) {
            const email = String(principal.email).toLowerCase();
            const adminList = platformAdminEmails(mount ? mount.app.name : null);
            if (adminList.includes(email)) {
                principal = { ...principal, roles: [...principal.roles, 'admin'] };
                try {
                    audit.record(ctx.app, 'principal_role_heal', { sub: principal.sub, email, path: metricPattern });
                }
                catch { /* observability best-effort */ }
            }
        }
        ctx.principal = principal;
        const identity = principal?.sub ?? ctx.rateIp();
        // bucket per (identity, ip, class): classes have different budgets so they must
        // not share a bucket; per-key-per-IP is standard; hard-capped tables hold memory
        const decision = limiter.take(`${ctx.app}:${identity}@${ctx.rateIp()}@${routeRate}`, routeRate);
        metrics.incCounter('birr_ratelimit_checked_total', { class: routeRate });
        if (!decision.allowed) {
            metrics.incCounter('birr_ratelimited_total', { class: routeRate });
            throw Object.assign(new AppError(429, 'rate limit exceeded', 'RATE_LIMITED'), { retryAfter: decision.retryAfterSec });
        }
        // auth gate
        if (auth.kind !== 'public') {
            if (!principal) {
                audit.record(ctx.app, 'auth_fail', { requestId: ctx.id, path: metricPattern });
                throw new AppError(401, 'authentication required', 'UNAUTHENTICATED');
            }
            if (auth.denyAll) {
                // deny-by-default: undeclared auth is NEVER public (SPEC §5.1) — no bypass, even admin
                audit.record(ctx.app, 'authz_denied', { requestId: ctx.id, path: metricPattern, why: 'undeclared' });
                throw new AppError(403, 'insufficient permissions', 'FORBIDDEN');
            }
            if (auth.kind === 'roles') {
                const granted = rbac.expand(principal.roles, principal.perms);
                let ok = true;
                if (auth.roles && auth.roles.length) {
                    // declared roles gate: any-of; admin/service principals may act unless route is stricter
                    ok = auth.roles.some((r) => principal.roles.includes(r)) || principal.roles.includes('admin');
                }
                if (ok && auth.perms && auth.perms.length) {
                    ok = granted.has('*') || auth.perms.every((p) => granted.has(p));
                }
                if (ok && (!auth.roles || !auth.roles.length) && (!auth.perms || !auth.perms.length)) {
                    ok = granted.size > 0;
                }
                if (!ok) {
                    metrics.incCounter('birr_authz_denied_total', { app: ctx.app });
                    audit.record(ctx.app, 'authz_denied', { requestId: ctx.id, path: metricPattern, sub: principal.sub });
                    throw new AppError(403, 'insufficient permissions', 'FORBIDDEN');
                }
            }
        }
        // response cache (GET, public-only, route-declared policy — SPEC feature 3)
        const cacheTtl = match.route.cache;
        const cacheKey = cacheTtl && ctx.method === 'GET' && !principal
            ? `${ctx.app}|${subPath}|${ctx.query.toString()}` : null;
        if (cacheKey) {
            const hit = cache.get(cacheKey);
            if (hit) {
                metrics.incCounter('birr_cache_hits_total', { app: ctx.app });
                return { result: { __birr: 'bytes', buffer: hit, contentType: 'application/json; charset=utf-8', status: 200, headers: { 'X-Cache': 'hit', ETag: etagFor(hit) } }, pattern: metricPattern };
            }
        }
        // validation
        const spec = routeSpec(match.route);
        if (spec) {
            if (spec.querySchema && ['GET', 'DELETE', 'HEAD'].includes(ctx.method)) {
                const qObj = {};
                for (const [k, v] of ctx.query)
                    qObj[k] = v;
                const v = validate(spec.querySchema, qObj);
                if (!v.ok)
                    throw new AppError(400, 'invalid query: ' + (v.errors ?? []).map((e) => `${e.path || 'query'} ${e.message}`).join('; '), 'VALIDATION');
            }
            if (spec.schema && ['POST', 'PUT', 'PATCH'].includes(ctx.method)) {
                const body = await ctx.readJson();
                const v = validate(spec.schema, body);
                if (!v.ok)
                    throw new AppError(400, 'invalid body: ' + (v.errors ?? []).map((e) => `${e.path || 'body'} ${e.message}`).join('; '), 'VALIDATION');
                ctx.body = { kind: 'json', value: v.value };
            }
        }
        // dispatch
        const out = await match.handler(ctx);
        const result = normalizeResult(out);
        if (cacheKey && result && result.__birr === 'json' && (result.status ?? 200) === 200) {
            try {
                cache.set(cacheKey, Buffer.from(JSON.stringify(result.value ?? null), 'utf8'), cacheTtl * 1000);
            }
            catch { /* cache full — honest skip */ }
        }
        return { result, pattern: metricPattern };
    }
    function normalizeResult(out) {
        if (out === undefined || out === null)
            return undefined;
        const r = out;
        if (r && r.__birr)
            return r;
        // provider Response (AI SSE passthrough) → stream result (never JSON-serialize a Response)
        if (typeof Response !== 'undefined' && out instanceof Response) {
            if (!out.body)
                return { __birr: 'json', value: null, status: out.status };
            return { __birr: 'stream', stream: out.body, contentType: out.headers.get('content-type') ?? 'application/octet-stream', status: out.status };
        }
        // plain object → JSON 200 (ergonomics)
        if (typeof out === 'object' || typeof out === 'string' || typeof out === 'number' || typeof out === 'boolean') {
            return { __birr: 'json', value: out, status: 200 };
        }
        return undefined;
    }
    function fleetRoute(ctx) {
        const uptimeMs = Date.now() - startedAt;
        const mem = process.memoryUsage();
        if (ctx.path === '/health') {
            const appHealth = {};
            for (const [prefix, m] of mounts) {
                appHealth[prefix.slice(1)] = {
                    booted: m.booted,
                    routes: m.router.count(),
                    envMissing: m.envMissing,
                    ...(m.app.health?.() ?? {}),
                };
            }
            return {
                __birr: 'json', status: shuttingDown ? 503 : 200,
                value: {
                    status: shuttingDown ? 'draining' : 'ok',
                    uptimeSec: Math.floor(uptimeMs / 1000),
                    node: process.version,
                    corsMode,
                    webhooks: webhooks.stats(),
                    memory: { rssMb: +(mem.rss / 1048576).toFixed(1), heapUsedMb: +(mem.heapUsed / 1048576).toFixed(1), heapTotalMb: +(mem.heapTotal / 1048576).toFixed(1) },
                    jobs: jobs.stats(),
                    sse: hub.stats(),
                    mounts: appHealth,
                },
            };
        }
        if (ctx.path === '/ready')
            return { __birr: 'json', status: shuttingDown ? 503 : 200, value: { ready: !shuttingDown } };
        if (ctx.path === '/metrics') {
            memGauges();
            return { __birr: 'bytes', buffer: metrics.render(), contentType: 'text/plain; version=0.0.4', status: 200 };
        }
        // /openapi.json — aggregate all mounts (request schemas included)
        const pathsObj = {};
        for (const [prefix, m] of mounts) {
            const doc = mountOpenApi(prefix.slice(1), m);
            for (const [p, item] of Object.entries(doc.paths)) {
                pathsObj[p] = item; // per-mount paths already carry the mount prefix
            }
        }
        return {
            __birr: 'json',
            value: {
                openapi: '3.1.0',
                info: { title: cfg.title ?? 'BirrStack Server', version: '1.0.0', description: 'Fleet API — BirrStack Server. BismiLLAH.' },
                servers: [{ url: '/' }],
                components: { securitySchemes: { bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' } } },
                paths: pathsObj,
            },
            status: 200,
        };
    }
    function memGauges() {
        const mem = process.memoryUsage();
        metrics.setGauge('birr_memory_rss_bytes', mem.rss, 'Resident set size');
        metrics.setGauge('birr_memory_heap_used_bytes', mem.heapUsed);
        metrics.setGauge('birr_uptime_seconds', Math.floor((Date.now() - startedAt) / 1000));
        metrics.setGauge('birr_sessions_active', sessions.count());
        const sseStats = hub.stats();
        metrics.setGauge('birr_sse_subscribers', sseStats.subscribers);
        const limiterSize = limiter.size();
        metrics.setGauge('birr_ratelimit_identities', limiterSize);
    }
    // ── HTTP server ──
    const httpServer = http.createServer({
        // slowloris discipline (SPEC §5.8)
        headersTimeout: 10_000,
        requestTimeout: 120_000,
        keepAliveTimeout: 15_000,
        maxHeaderSize: 16 * 1024,
    }, (req, res) => {
        void handle(req, res).catch((e) => {
            log.error('unhandled request error', { error: e instanceof Error ? e.message : String(e) });
            if (!res.headersSent) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: { code: 'INTERNAL', message: 'internal error', requestId: 'unknown' } }));
            }
            else {
                try {
                    res.destroy();
                }
                catch { /* ignore */ }
            }
        });
    });
    httpServer.on('upgrade', (req, socket, _head) => {
        if (config.realtimeEnabled === false) {
            socket.destroy();
            return;
        }
        const url = new URL(req.url ?? '/', 'http://internal');
        // auth-gate (SPEC §4/§5): resolve the principal from query token / bearer / cookie
        let wsMount;
        for (const [p, m] of mounts) {
            if (url.pathname === p + '/rt/ws' || url.pathname === p + '/rt/ws/' || url.pathname.startsWith(p + '/')) {
                wsMount = m;
                break;
            }
        }
        const bearerMatch = /^Bearer\s+(.+)$/i.exec(String(req.headers.authorization ?? ''));
        const wsToken = url.searchParams.get('access_token')
            ?? (bearerMatch ? bearerMatch[1] : null)
            ?? cookieToken(req.headers.cookie);
        const wsPrincipal = wsToken ? resolveToken(wsToken, wsMount) : null;
        if (!wsPrincipal) {
            socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
            audit.record(wsMount?.app.name ?? 'fleet', 'ws_auth_fail', { path: url.pathname });
            socket.destroy();
            return;
        }
        const ok = acceptUpgrade(req, socket, {
            maxConnections: config.maxWsConnections ?? 5000,
            onOpen: (conn, wsReq) => {
                metrics.incCounter('birr_ws_connections_total');
                const wsUrl = new URL(wsReq.url ?? '/', 'http://internal');
                const rawChannels = (wsUrl.searchParams.get('channels') ?? '').split(',').map((c) => c.trim()).filter((c) => /^[a-z0-9:_-]{1,64}$/i.test(c)).slice(0, 16);
                const appPrefix = wsMount ? wsMount.app.mount.slice(1) : '';
                const channels = rawChannels.length ? rawChannels : ['default'];
                // bridge: hub channel events → WS JSON frames; WS close → unsubscribe
                const sub = hub.subscribe(channels.map((c) => (appPrefix ? `${appPrefix}:${c}` : c)), (channel, event, data) => {
                    return conn.sendText(JSON.stringify({ channel: channel.split(':').slice(1).join(':') || channel, event, data }));
                }, () => { for (const c of channels)
                    hub.depart(`${appPrefix ? `${appPrefix}:${c}` : c}`, wsPrincipal.sub); try {
                    conn.close(1000);
                }
                catch { /* ignore */ } }, 'ws');
                for (const c of channels)
                    hub.arrive(`${appPrefix ? `${appPrefix}:${c}` : c}`, wsPrincipal.sub);
                if (sub) {
                    conn.sendText(JSON.stringify({ event: 'open', channels, sub: sub.id }));
                }
            },
            onMessage: (conn, data, isText) => {
                if (!isText)
                    return;
                try {
                    const msg = JSON.parse(data.toString('utf8'));
                    if (msg.action === 'ping') {
                        conn.sendText(JSON.stringify({ pong: Date.now() }));
                        return;
                    }
                    if (msg.channel && /^[a-z0-9:_-]{1,64}$/i.test(msg.channel) && msg.event) {
                        const appPrefix = wsMount ? wsMount.app.mount.slice(1) : '';
                        const ch = msg.channel.includes(':') ? msg.channel : (appPrefix ? `${appPrefix}:${msg.channel}` : msg.channel);
                        hub.publish(ch, String(msg.event).slice(0, 64), JSON.stringify(msg.data ?? null));
                        metrics.incCounter('birr_ws_messages_total', { direction: 'in' });
                    }
                }
                catch { /* malformed frame — ignored honestly */ }
            },
            onClose: () => metrics.incCounter('birr_ws_disconnections_total'),
        });
        if (!ok) {
            try {
                socket.destroy();
            }
            catch { /* ignore */ }
        }
    });
    httpServer.on('clientError', (_err, socket) => {
        if (socket.writable) {
            socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
        }
    });
    // connection registry (SPEC §3/§10): bounded by nature (open sockets only)
    const liveSockets = new Set();
    httpServer.on('connection', (sock) => {
        liveSockets.add(sock);
        sock.on('close', () => liveSockets.delete(sock));
    });
    async function handle(req, res) {
        const start = process.hrtime.bigint();
        const url = new URL(req.url ?? '/', 'http://internal');
        let path = url.pathname;
        // trailing-slash canonicalization
        if (path.length > 1 && path.endsWith('/'))
            path = path.slice(0, -1) || '/';
        const method = (req.method ?? 'GET').toUpperCase();
        const ctx = createContext({ req, res, app: 'fleet', path, params: {}, trustProxy: cfg.trustProxy === true });
        // CORS-simple method override (preflight-hostile gateways): POST ?_method=DELETE|PATCH|PUT
        // legacy mode only — strict mode rejects query-string mutation rewrites outright (D1.1)
        const override = corsMode === 'legacy' ? ctx.query.get('_method') : null;
        if (ctx.method === 'POST' && override) {
            const up = override.toUpperCase();
            if (up === 'PATCH' || up === 'DELETE' || up === 'PUT') {
                ctx.method = up;
                ctx.query.delete('_method');
                audit.record('fleet', 'method_override', { requestId: ctx.id, path, to: up });
            }
        }
        // strict mode: text/plain JSON (simple-request CORS bypass) is not accepted (D1.1)
        if (corsMode === 'strict' && ['POST', 'PUT', 'PATCH'].includes(method)) {
            const ct = String(ctx.headers['content-type'] ?? 'application/json');
            if (!/application\/(json|x-www-form-urlencoded)|multipart\//.test(ct)) {
                res.writeHead(415, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: { code: 'UNSUPPORTED_MEDIA_TYPE', message: 'strict mode: use application/json with a preflighted request', requestId: ctx.id } }));
                metrics.incCounter('birr_http_responses_total', { status: '415' });
                return;
            }
        }
        // request id + echo
        res.setHeader('X-Request-Id', ctx.id);
        metrics.incCounter('birr_http_requests_total', { method });
        // hardening headers
        for (const [k, v] of Object.entries(securityHeaders()))
            res.setHeader(k, v);
        const hsts = hstsHeader(cfg.behindHttps ?? false);
        if (hsts)
            res.setHeader('Strict-Transport-Security', hsts);
        res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'"); // real header name (was 'CSP')
        res.setHeader('Server', 'BirrStack');
        // OPTIONS preflight (CORS)
        if (isPreflight(method)) {
            if (corsMode === 'strict' && req.headers.origin !== undefined && !originAllowed(corsCfg, req.headers.origin)) {
                audit.record('fleet', 'cors_denied', { origin: String(req.headers.origin).slice(0, 120) });
                res.writeHead(403, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: { code: 'FORBIDDEN_ORIGIN', message: 'origin not allowed', requestId: ctx.id } }));
                metrics.incCounter('birr_http_responses_total', { status: '403' });
                return;
            }
            const cors = corsHeaders(corsCfg, req.headers.origin, true);
            for (const [k, v] of Object.entries(cors))
                res.setHeader(k, v);
            res.writeHead(204);
            res.end();
            metrics.incCounter('birr_http_responses_total', { status: '204' });
            return;
        }
        // strict mode: non-preflight cross-origin requests from disallowed origins are 403
        if (corsMode === 'strict' && req.headers.origin !== undefined && !originAllowed(corsCfg, req.headers.origin)) {
            audit.record('fleet', 'cors_denied', { origin: String(req.headers.origin).slice(0, 120) });
            res.writeHead(403, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: { code: 'FORBIDDEN_ORIGIN', message: 'origin not allowed', requestId: ctx.id } }));
            metrics.incCounter('birr_http_responses_total', { status: '403' });
            return;
        }
        // Idempotency-Key middleware (FEATURES-50X-V2 D2.7): bounded 10-min replay ring
        const idemKey = ['POST', 'PUT', 'PATCH'].includes(method)
            ? String(req.headers['idempotency-key'] ?? '').slice(0, 128) : '';
        if (idemKey) {
            const replayed = idempotencyReplay(idemKey, path, ctx.principal?.sub ?? ctx.ip());
            if (replayed) {
                res.setHeader('X-Idempotent-Replay', 'true');
                res.writeHead(replayed.status, { 'Content-Type': replayed.contentType });
                res.end(replayed.body);
                metrics.incCounter('birr_idempotent_replays_total');
                return;
            }
        }
        let status = 500;
        let reqPattern = 'unmatched';
        try {
            // static/SPA fallback for unmatched paths when configured (full-backend topology, SPEC §8.3)
            if (cfg.staticDir && (method === 'GET' || method === 'HEAD') && !FLEET_PATHS.has(path) && ![...mounts.keys()].some((p) => path === p || path.startsWith(p + '/'))) {
                const st = resolveStatic({ root: cfg.staticDir }, url.pathname);
                if (st) {
                    const cors0 = corsHeaders(corsCfg, req.headers.origin, false);
                    for (const [k, v] of Object.entries(cors0))
                        res.setHeader(k, v);
                    streamFile(res, st, typeof ctx.headers['if-none-match'] === 'string' ? ctx.headers['if-none-match'] : undefined);
                    metrics.incCounter('birr_static_served_total');
                    return;
                }
            }
            const d = await dispatch(ctx);
            reqPattern = d.pattern;
            const result = d.result;
            if (idemKey && result && (result.__birr === 'json' || result.__birr === 'bytes') && (result.status ?? 200) < 500) {
                idempotencyStore(idemKey, path, ctx.principal?.sub ?? ctx.ip(), result);
            }
            // route-level headers (cache hits carry X-Cache/ETag)
            if (result && result.headers) {
                for (const [k, v] of Object.entries(result.headers))
                    res.setHeader(k, v);
            }
            const cors = corsHeaders(corsCfg, req.headers.origin, false);
            for (const [k, v] of Object.entries(cors))
                res.setHeader(k, v);
            if (result === undefined) {
                status = 204;
                res.writeHead(204);
                res.end();
            }
            else if (result.__birr === 'json') {
                status = result.status ?? 200;
                writeJson(ctx, res, result, status);
            }
            else if (result.__birr === 'bytes') {
                status = result.status ?? 200;
                writeBytes(ctx, res, result, status);
            }
            else if (result.__birr === 'stream') {
                status = result.status ?? 200;
                writeStream(res, result, status);
            }
        }
        catch (e) {
            const err = e;
            status = err.statusCode ?? err.status ?? 500;
            const code = err.code ?? (status < 500 ? 'ERROR' : 'INTERNAL');
            // CORS on error responses too (browsers must read 4xx bodies cross-origin)
            const errCors = corsHeaders(corsCfg, req.headers.origin, false);
            for (const [k, v] of Object.entries(errCors))
                res.setHeader(k, v);
            if (status < 500) {
                const body = JSON.stringify({ error: { code, message: err.message, requestId: ctx.id, ...(err.retryAfter ? { retryAfterSec: err.retryAfter } : {}) } });
                res.writeHead(status, { 'Content-Type': 'application/json', ...(err.retryAfter ? { 'Retry-After': String(err.retryAfter) } : {}) });
                res.end(body);
            }
            else if (err instanceof AppError) {
                // Operational honesty (owner directive: no lying failure modes): a
                // deliberate AppError (DATA_PLANE_UNREACHABLE / AUTH_DISABLED / …) is a
                // KNOWN condition the app chose to surface — render its honest message
                // and code even in the 5xx band. Unexpected exceptions (plain Errors)
                // stay masked as INTERNAL so internals never leak.
                log.error('request failed', { requestId: ctx.id, path, method, error: err.message });
                const body = JSON.stringify({ error: { code, message: err.message, requestId: ctx.id } });
                res.writeHead(status, { 'Content-Type': 'application/json' });
                res.end(body);
            }
            else {
                log.error('request failed', { requestId: ctx.id, path, method, error: err.message, stack: err.stack?.split('\n').slice(0, 4).join(' | ') });
                const body = JSON.stringify({ error: { code: 'INTERNAL', message: 'internal error', requestId: ctx.id } });
                res.writeHead(status, { 'Content-Type': 'application/json' });
                res.end(body);
            }
            metrics.incCounter('birr_http_errors_total', { code });
        }
        const durationMs = Number(process.hrtime.bigint() - start) / 1e6;
        metrics.observe('birr_http_request_duration_ms', { route: reqPattern }, Math.round(durationMs));
        metrics.incCounter('birr_http_responses_total', { status: String(status).slice(0, 3) });
        // audit admin mutations (SPEC §5.9)
        if (status < 400 && ctx.principal?.roles.includes('admin') && !['GET', 'HEAD', 'OPTIONS'].includes(method)) {
            audit.record(ctx.app, 'admin_mutation', { sub: ctx.principal.sub, method, path: path.slice(0, 80), requestId: ctx.id });
        }
    }
    function writeJson(ctx, res, result, status) {
        const body = Buffer.from(JSON.stringify(result.value ?? null), 'utf8');
        const etag = etagFor(body);
        const inm = ctx.headers['if-none-match'];
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('ETag', etag);
        if (typeof inm === 'string' && inm === etag) {
            res.writeHead(304);
            res.end();
            return;
        }
        const enc = pickEncoding(ctx.headers['accept-encoding'], body.length, 'application/json');
        if (enc) {
            const compressed = compressBuffer(body, enc);
            if (compressed) {
                res.writeHead(status, { 'Content-Encoding': compressed.encoding, 'Content-Length': compressed.data.length, Vary: 'Accept-Encoding' });
                res.end(compressed.data);
                return;
            }
        }
        res.writeHead(status, { 'Content-Length': body.length });
        res.end(body);
    }
    function writeBytes(ctx, res, result, status) {
        const body = Buffer.isBuffer(result.buffer) ? result.buffer : Buffer.from(result.buffer, 'utf8');
        res.setHeader('Content-Type', result.contentType ?? 'application/octet-stream');
        const etag = etagFor(body);
        res.setHeader('ETag', etag);
        const inm = ctx.headers['if-none-match'];
        if (typeof inm === 'string' && inm === etag) {
            res.writeHead(304);
            res.end();
            return;
        }
        const enc = pickEncoding(ctx.headers['accept-encoding'], body.length, result.contentType ?? '');
        if (enc) {
            const compressed = compressBuffer(body, enc);
            if (compressed) {
                res.writeHead(status, { 'Content-Encoding': compressed.encoding, 'Content-Length': compressed.data.length, Vary: 'Accept-Encoding' });
                res.end(compressed.data);
                return;
            }
        }
        res.writeHead(status, { 'Content-Length': body.length });
        res.end(body);
    }
    function writeStream(res, result, status) {
        res.writeHead(status, {
            'Content-Type': result.contentType ?? 'application/octet-stream',
            'Cache-Control': 'no-cache',
        });
        const reader = result.stream.getReader();
        void pump();
        async function pump() {
            try {
                for (;;) {
                    const { done, value } = await reader.read();
                    if (done)
                        break;
                    if (!res.write(value)) {
                        await new Promise((resolve) => res.once('drain', () => resolve()));
                    }
                }
                res.end();
            }
            catch {
                try {
                    res.destroy();
                }
                catch { /* ignore */ }
            }
        }
    }
    // ── SSE endpoint helper (apps get this via kernel-exposed hub) ──
    function sseResponse(ctx, allowedChannels) {
        const channelsParam = (ctx.query.get('channels') ?? '').split(',').map((c) => c.trim()).filter((c) => /^[a-z0-9:_-]{1,64}$/i.test(c)).slice(0, 16);
        const channels = allowedChannels(channelsParam);
        const encoder = new TextEncoder();
        let closed = false;
        const lastEventId = typeof ctx.headers['last-event-id'] === 'string' ? ctx.headers['last-event-id'] : null;
        const stream = new ReadableStream({
            start(controller) {
                let overflow = 0;
                let sub = null;
                const who = ctx.principal?.sub ?? `ip:${ctx.ip()}`;
                for (const ch of channels)
                    hub.arrive(ch, who);
                const send = (_channel, event, data, id) => {
                    if (closed)
                        return false;
                    if (event === 'ping') {
                        for (const ch of channels)
                            hub.arrive(ch, who);
                    } // keep presence fresh
                    // bounded queue discipline (SPEC §6): a stalled reader must never buffer forever.
                    const desired = controller.desiredSize ?? 1;
                    if (desired <= 0) {
                        if (++overflow > 64) {
                            // slow consumer: drop the subscriber — realtime semantics, never OOM
                            sub?.close();
                            return false;
                        }
                        return true; // transient backpressure — small queue tolerable
                    }
                    overflow = 0;
                    try {
                        controller.enqueue(encoder.encode(`${id ? `id: ${id}\n` : ''}event: ${event}\ndata: ${data}\n\n`));
                        return true;
                    }
                    catch {
                        return false;
                    }
                };
                sub = hub.subscribe(channels, send, () => { closed = true; for (const ch of channels)
                    hub.depart(ch, who); try {
                    controller.close();
                }
                catch { /* ignore */ } }, ctx.app);
                if (!sub) {
                    controller.enqueue(encoder.encode('event: error\ndata: "hub full"\n\n'));
                    closed = true;
                    try {
                        controller.close();
                    }
                    catch { /* ignore */ }
                    return;
                }
                send('', 'open', JSON.stringify({ channels, subscriberId: sub.id }));
                // resume: replay bounded history after Last-Event-ID (SPEC feature 6)
                if (lastEventId) {
                    const replayEvents = hub.replayAfter(channels, lastEventId);
                    for (const ev of replayEvents)
                        send(ev.channel, ev.event, ev.data, String(ev.id));
                }
                ctx.signal.addEventListener('abort', () => { if (!closed)
                    sub.close(); }, { once: true });
            },
        });
        return ctx.stream(stream, 'text/event-stream', { headers: { 'Cache-Control': 'no-cache', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' } });
    }
    // ── per-mount OpenAPI 3.1 contract (route table = single source of truth) ──
    function mountOpenApi(appName, m) {
        const paths = {};
        for (const r of m.router.routes()) {
            const methods = Array.isArray(r.method) ? r.method : [r.method];
            const openApiPath = '/' + appName + (r.path === '/' ? '' : r.path.replace(/:([A-Za-z0-9_]+)/g, '{$1}'));
            const pathItem = (paths[openApiPath] ?? {});
            const spec = routeSpec(r);
            for (const method of methods) {
                if (method === 'OPTIONS' || method === 'HEAD')
                    continue;
                const op = {
                    operationId: `${appName}${method.toLowerCase()}${openApiPath.replace(/[^A-Za-z0-9]+/g, '_')}`,
                    summary: r.summary ?? `${method} ${openApiPath}`,
                    tags: [appName],
                    security: r.auth && r.auth.kind !== 'public' ? [{ bearerAuth: [] }] : undefined,
                    responses: {
                        '200': { description: 'Success', content: { 'application/json': { schema: {} } } },
                        '401': { description: 'Unauthorized' },
                        '403': { description: 'Forbidden' },
                        '429': { description: 'Rate limited' },
                    },
                };
                if (spec?.schema && ['post', 'put', 'patch'].includes(method.toLowerCase())) {
                    op.requestBody = { required: true, content: { 'application/json': { schema: schemaToOpenApi(spec.schema) } } };
                }
                if (spec?.querySchema && ['get', 'delete'].includes(method.toLowerCase())) {
                    op.parameters = Object.entries(spec.querySchema.fields).map(([name, f]) => ({ name, in: 'query', required: !!f.required, schema: { type: f.type ?? 'string' } }));
                }
                pathItem[method.toLowerCase()] = op;
            }
            if (Object.keys(pathItem).length)
                paths[openApiPath] = pathItem;
        }
        return {
            openapi: '3.1.0',
            info: { title: `${m.app.name} API`, version: m.app.version ?? '1.0.0', description: `BirrStack mount ${appName} — contract from the route table. BismiLLAH.` },
            servers: [{ url: '/' }],
            components: { securitySchemes: { bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' } } },
            paths,
        };
    }
    function rememberJob(id, owner, app, type) {
        jobRecords.set(id, { owner, app, type, enqueuedAt: Date.now() });
        while (jobRecords.size > JOB_RECORD_CAP) {
            const oldest = jobRecords.keys().next().value;
            if (oldest === undefined)
                break;
            jobRecords.delete(oldest);
        }
    }
    // ── boot all apps ──
    async function boot() {
        for (const [prefix, m] of mounts) {
            try {
                if (m.app.onBoot) {
                    await m.app.onBoot({
                        env: (name) => {
                            if (!m.app.env.includes(name))
                                throw new Error(`app ${m.app.name} tried to read undeclared env ${name}`);
                            return m.envValues.get(name);
                        },
                        log: { info: (msg, f) => m.log.info(msg, f), warn: (msg, f) => m.log.warn(msg, f), error: (msg, f) => m.log.error(msg, f) },
                    });
                }
                for (const job of m.app.jobs ?? []) {
                    if (!jobs.hasWorker(job.type)) {
                        m.log.warn('declared job has no registered worker', { type: job.type });
                    }
                }
                for (const c of m.app.cron ?? [])
                    cron.add(`${prefix.slice(1)}:${c.name}`, c.spec, c.run);
                m.booted = true;
                m.log.info('app booted', { mount: prefix, routes: m.router.count(), envMissing: m.envMissing });
            }
            catch (e) {
                m.log.error('app boot failed — mount degraded', { error: e instanceof Error ? e.message : String(e) });
            }
        }
        log.info('birrstack server booted', {
            mounts: [...mounts.keys()],
            routes: [...mounts.values()].reduce((n, m) => n + m.router.count(), 0),
            node: process.version,
            platform: `${os.platform()}/${os.arch()}`,
        });
    }
    async function listen() {
        await boot();
        return new Promise((resolve, reject) => {
            httpServer.once('error', reject);
            httpServer.listen(cfg.port, cfg.host, () => {
                const addr = httpServer.address();
                const actualPort = typeof addr === 'object' && addr ? addr.port : cfg.port;
                const actualHost = typeof addr === 'object' && addr ? addr.address : cfg.host;
                cfg.port = actualPort;
                cfg.host = actualHost;
                log.info('listening', { host: actualHost, port: actualPort });
                resolve({ port: actualPort, host: actualHost });
            });
        });
    }
    /** In-process dispatch for tests/battle scripts — no socket. */
    async function inject(method, path, opts = {}) {
        const lowerHeaders = {};
        for (const [k, v] of Object.entries(opts.headers ?? {}))
            lowerHeaders[k.toLowerCase()] = v;
        const fakeReq = {
            method,
            url: path,
            headers: lowerHeaders,
            socket: { remoteAddress: opts.remoteIp ?? '127.0.0.1' },
            on: () => undefined,
            [Symbol.asyncIterator]: function* () { if (opts.body !== undefined)
                yield Buffer.from(JSON.stringify(opts.body)); },
        };
        const captured = { status: 0, headers: {}, chunks: [], headersSent: false, writableEnded: false };
        const fakeRes = {
            headersSent: false,
            writableEnded: false,
            setHeader(k, v) { captured.headers[k] = v; },
            writeHead(s, h) { captured.status = s; captured.headersSent = true; if (h)
                Object.assign(captured.headers, h); fakeRes.headersSent = true; },
            end(b) { if (b)
                captured.chunks.push(Buffer.isBuffer(b) ? b : Buffer.from(b)); fakeRes.writableEnded = true; },
            write(b) { captured.chunks.push(Buffer.isBuffer(b) ? b : Buffer.from(b)); return true; },
            on() { return fakeRes; },
            once() { return fakeRes; },
            destroy() { },
        };
        // re-use the pipeline by calling handle with fakes
        const url = new URL(path, 'http://internal');
        let p = url.pathname;
        if (p.length > 1 && p.endsWith('/'))
            p = p.slice(0, -1) || '/';
        const ctx = createContext({ req: fakeReq, res: fakeRes, app: 'fleet', path: p, params: {}, preBody: opts.body });
        for (const [k, v] of Object.entries(securityHeaders()))
            captured.headers[k] = v;
        let status = 500;
        try {
            const { result } = await dispatch(ctx);
            const cors = corsHeaders(corsCfg, opts.headers?.origin, false);
            Object.assign(captured.headers, cors);
            if (result === undefined) {
                status = 204;
            }
            else if (result.__birr === 'json') {
                status = result.status ?? 200;
                const body = Buffer.from(JSON.stringify(result.value ?? null), 'utf8');
                captured.headers['Content-Type'] = 'application/json; charset=utf-8';
                captured.chunks.push(body);
            }
            else if (result.__birr === 'bytes') {
                status = result.status ?? 200;
                captured.headers['Content-Type'] = result.contentType ?? 'application/octet-stream';
                captured.chunks.push(Buffer.isBuffer(result.buffer) ? result.buffer : Buffer.from(result.buffer));
            }
            else if (result.__birr === 'stream') {
                status = result.status ?? 200;
                captured.headers['Content-Type'] = result.contentType ?? 'application/octet-stream';
                const reader = result.stream.getReader();
                for (;;) {
                    const { done, value } = await reader.read();
                    if (done)
                        break;
                    if (value)
                        captured.chunks.push(Buffer.from(value));
                }
            }
        }
        catch (e) {
            const err = e;
            status = err.statusCode ?? 500;
            const code = err.code ?? (status < 500 ? 'ERROR' : 'INTERNAL');
            captured.headers['Content-Type'] = 'application/json';
            // test-capture mirror of the live path: deliberate AppErrors stay honest
            const message = status < 500 || err instanceof AppError ? err.message : 'internal error';
            captured.chunks.push(Buffer.from(JSON.stringify({ error: { code, message, requestId: ctx.id } })));
            if (err.retryAfter)
                captured.headers['Retry-After'] = String(err.retryAfter);
        }
        const body = Buffer.concat(captured.chunks);
        return {
            status,
            headers: captured.headers,
            body,
            json: () => JSON.parse(body.toString('utf8') || 'null'),
        };
    }
    async function close() {
        shuttingDown = true;
        log.info('draining…');
        // stop accepting + drop idle keep-alive sockets so exit stays < 10s (SPEC §9.5)
        await new Promise((resolve) => {
            let done = false;
            const finish = () => { if (!done) {
                done = true;
                resolve();
            } };
            httpServer.close(() => finish());
            setTimeout(finish, 8000).unref?.(); // hard bound
            try {
                httpServer.closeIdleConnections?.();
            }
            catch { /* node <18.2 */ }
            setTimeout(() => {
                try {
                    httpServer.closeAllConnections?.();
                }
                catch { /* ignore */ }
                for (const s of liveSockets) {
                    try {
                        s.destroy();
                    }
                    catch { /* ignore */ }
                }
            }, 3000).unref?.();
        });
        // app hooks
        for (const m of mounts.values()) {
            try {
                await m.app.onDrain?.();
            }
            catch { /* honest continue */ }
        }
        cron.stop();
        jobs.stop();
        hub.stop();
        sessions.stop();
        limiter.stop();
        replay.stop();
        cache.stop();
        audit.stop();
        vault.zeroize();
        log.info('shutdown complete');
    }
    return {
        config: cfg,
        vault, metrics, log, sessions, apiKeys, rbac, jobs, cron, hub, cache, limiter, replay, mounts, audit,
        listen, inject, close, httpServer,
        // expose sse helper for mounted apps (attached non-enumerably to keep surface clean)
        ...{ sseResponse },
    };
}
//# sourceMappingURL=kernel.js.map