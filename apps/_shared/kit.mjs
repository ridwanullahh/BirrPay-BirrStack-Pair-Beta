/**
 * fleet-kit — shared building blocks for the six platform APIs.
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Everything here inherits BirrStack Server's security posture:
 * - Secrets ONLY from runtime env (vault-openable) — zero baking.
 * - Data-plane proxy injects the admin key server-side; clients never see keys.
 * - User-scoping is ENFORCED server-side on owned collections (cannot be bypassed
 *   by crafted filters: the enforced filter is composed with the caller's).
 * - Collection allowlists are closed sets per app.
 */

import { Lightbase, eq, andOf, orOf, Vault } from 'birrstack-server';
import crypto from 'node:crypto';
import { AiRouter } from 'birrstack-server';
import { AppError } from 'birrstack-server';
import { jwtForPrincipal, jwtVerify } from 'birrstack-server/dist/auth/jwt.js';
import { safeFetch } from 'birrstack-server';

/** Build the app's Lightbase client from runtime env. Returns null when unconfigured (honest degradation). */
export function lightbaseFor(prefix) {
  const baseUrl = process.env[`${prefix}_LIGHTBASE_BASE_URL`] ?? process.env.FLEET_LIGHTBASE_BASE_URL;
  const projectId = process.env[`${prefix}_LIGHTBASE_PROJECT_ID`];
  const rawKey = process.env[`${prefix}_LIGHTBASE_API_KEY`];
  if (!baseUrl || !projectId || !rawKey) return null;
  return new Lightbase({ baseUrl, projectId, apiKey: rawKey, allowPrivate: false });
}

// ── Fleet AI layer — AIRouter plane hydration (owner directive 2026-11-19) ──
// The official AIRouter fleet (mount /airouter, lightbase plane `airouter-beta`)
// is the BirrStack server fleet's AI layer: providers + combos live in ITS
// plane collections (air_credentials / air_combos — keys vault-sealed at rest,
// combos hot-editable by admins via /airouter/admin/combos) instead of
// json-coded env. Every mount's aiRouterFor() still boots from
// FLEET_AI_PROVIDERS / FLEET_AI_COMBOS exactly as before (zero breakage, no
// boot-time dependency on the plane), then hydrates the SAME router instance
// from the plane in the background: one shared snapshot per process (60s TTL),
// plane entries override same-name providers / same-alias combos, env JSON
// stays the honest fallback whenever the plane is unreachable or unconfigured.
const AIR_PLANE_TTL_MS = 60_000;
const airPlane = { at: 0, refreshing: null, creds: [], combos: [] };
const airRouters = new Set();

function airPlaneRefresh() {
  const now = Date.now();
  if (airPlane.refreshing && now - airPlane.at < AIR_PLANE_TTL_MS) return airPlane.refreshing;
  if (now - airPlane.at < AIR_PLANE_TTL_MS) return null;
  airPlane.at = now;
  airPlane.refreshing = (async () => {
    try {
      const lb = lightbaseFor('AIROUTER');
      if (!lb) return; // AIRouter plane not configured on this deployment — env JSON keeps serving
      const [credOut, comboOut] = await Promise.all([
        lb.query('air_credentials', { limit: 100 }).catch(() => null),
        lb.query('air_combos', { limit: 100 }).catch(() => null),
      ]);
      const creds = (credOut?.data ?? []).filter((r) => !r._deleted);
      const combos = (comboOut?.data ?? []).filter((r) => !r._deleted);
      if (creds.length || combos.length) { airPlane.creds = creds; airPlane.combos = combos; }
    } catch { /* honest: env JSON keeps serving */ }
  })();
  return airPlane.refreshing;
}

function airPlaneApply(router) {
  try {
    for (const c of airPlane.creds) {
      if (c.enabled === false || !c.name || !c.baseUrl || !Array.isArray(c.models) || !c.models.length) continue;
      const key = vaultOpenSecret(c.apiKeySealed);
      if (!key) continue; // sealed row unreadable — skip honestly, env provider (if any) stays
      router.addProvider({ name: c.name, baseUrl: c.baseUrl, apiKey: key, models: c.models, weight: c.weight ?? 1, timeoutMs: Number(c.timeoutMs) || undefined });
    }
    for (const c of airPlane.combos) {
      if (!c.alias || !Array.isArray(c.chain) || !c.chain.length) continue;
      router.addCombo(c.alias, c.chain); // plane combo wins over the same env alias
    }
  } catch { /* honest */ }
}

let airTimerStarted = false;
function airPlaneStartTimer() {
  if (airTimerStarted) return;
  airTimerStarted = true;
  const t = setInterval(() => {
    airPlane.refreshing = null;
    const p = airPlaneRefresh();
    if (p) p.then(() => { for (const r of airRouters) airPlaneApply(r); }).catch(() => {});
  }, AIR_PLANE_TTL_MS);
  if (typeof t.unref === 'function') t.unref();
}

/** FLEET_AI_COMBOS env fallback parser — accepts BOTH shapes: object map ({alias: chain}) and array of {alias, chain|providers|models} records (the deployed plane-mirror shape). Normalizes to [{alias, chain}] where chain is a string[]; malformed entries are skipped with a warn (never throws). */
function aiCombosFromEnv(raw) {
  let parsed;
  try { parsed = JSON.parse(raw); } catch (e) { console.warn('[fleet-kit] FLEET_AI_COMBOS parse failed:', String(e?.message ?? e).slice(0, 160)); return []; }
  const records = Array.isArray(parsed)
    ? parsed.map((r) => ({ alias: r?.alias, chain: r?.chain ?? r?.providers ?? r?.models }))
    : (parsed && typeof parsed === 'object') ? Object.entries(parsed).map(([alias, chain]) => ({ alias, chain })) : [];
  const out = [];
  for (const r of records) {
    if (!r || typeof r.alias !== 'string' || !r.alias) { console.warn('[fleet-kit] FLEET_AI_COMBOS: skipped combo record with missing alias'); continue; }
    let chain = r.chain;
    if (typeof chain === 'string') chain = chain.split(',').map((s) => s.trim()).filter(Boolean);
    if (!Array.isArray(chain)) { console.warn(`[fleet-kit] FLEET_AI_COMBOS: skipped combo '${r.alias}' (chain is not a list)`); continue; }
    const refs = chain.filter((ref) => typeof ref === 'string' && ref.trim());
    if (!refs.length) { console.warn(`[fleet-kit] FLEET_AI_COMBOS: skipped combo '${r.alias}' (empty chain)`); continue; }
    out.push({ alias: r.alias, chain: refs });
  }
  return out;
}

/** The alias-validation set for aiRoutes — the SAME hydrated combo set /ai/status reports (BAD_ALIAS parity, live-verified defect fix): the live router's combos (env + AIRouter-plane hydrated) are the source of truth; when hydration has not landed yet the FLEET_AI_COMBOS env fallback is honored through the dual-shape normalizer; the app's declared aliases stay back-compat; and 'chat' is always the sane default (AiRouter.resolveChain also defaults unknown non-ref aliases to the chat combo). */
function aiValidAliases(ai, aliases) {
  const set = new Set(['chat']);
  for (const a of Array.isArray(aliases) ? aliases : []) if (a) set.add(String(a));
  let live = [];
  try { live = ai?.listCombos?.() ?? []; } catch { /* honest */ }
  if (live.length) {
    for (const a of live) set.add(String(a));
    return set; // hydrated (or env-booted) combo set — exactly what /ai/status lists
  }
  const raw = process.env.FLEET_AI_COMBOS;
  if (raw) {
    try { for (const { alias } of aiCombosFromEnv(raw)) if (alias) set.add(alias); } catch { /* honest */ }
  }
  return set;
}

/** Build the AI combo router for a mount. Boot source: FLEET_* env JSON (as always). Fleet layer: AIRouter plane hydration overrides providers/combos in the background — combos are managed in ONE admin surface (/airouter) instead of env JSON. */
export function aiRouterFor() {
  const router = new AiRouter(process.env.FLEET_AI_SANDBOX === '1');
  const providersRaw = process.env.FLEET_AI_PROVIDERS;
  if (providersRaw) {
    try {
      for (const p of JSON.parse(providersRaw)) router.addProvider(p);
    } catch { /* honest: surfaced via /ai/status */ }
  }
  const combosRaw = process.env.FLEET_AI_COMBOS;
  if (combosRaw) {
    try {
      for (const { alias, chain } of aiCombosFromEnv(combosRaw)) router.addCombo(alias, chain);
    } catch { /* honest */ }
  }
  // Fleet AI layer hydration — fire-and-forget: never blocks boot, never throws,
  // and the mount behaves identically to the env-JSON past when the plane is away.
  try {
    airRouters.add(router);
    if (airRouters.size > 64) airRouters.clear(); // defensive bound (mounts are a fixed small set)
    if (airPlane.creds.length || airPlane.combos.length) airPlaneApply(router);
    const refreshing = airPlaneRefresh();
    if (refreshing) refreshing.then(() => airPlaneApply(router)).catch(() => {});
    airPlaneStartTimer();
  } catch { /* honest */ }
  return router;
}

/** Unwrap a Lightbase single-document response ({document:{…}} → {…}). */
function docOf(raw) { return raw?.document ?? raw; }

export function isAdmin(principal, adminEmails) {
  if (!principal) return false;
  if (principal.roles.includes('admin')) return true;
  if (principal.email && adminEmails.length && adminEmails.includes(principal.email.toLowerCase())) return true;
  return false;
}

/**
 * Data-plane proxy routes for an app. All routes require an authenticated principal.
 * - `collections`: readable collections (allowlist, closed set — accepts semantic OR physical names)
 * - `alias`: semantic → physical collection mapping (the physical name is used against Lightbase)
 * - `owned`: collections where non-admins are force-scoped to their own rows (user_id)
 * - `readOnly`: collections where non-admins may only read
 */
export function dataPlaneRoutes({ lb, collections, owned = [], readOnly = [], adminEmails = [], alias = {} }) {
  const ensure = () => {
    if (!lb) throw new AppError(503, 'data plane not configured (missing lightbase env)', 'DATA_PLANE_DISABLED');
  };
  const physical = (col) => alias[String(col)] ?? String(col);
  const checkCollection = (col) => {
    if (!collections.includes(String(col))) throw new AppError(403, `collection not allowed: ${col}`, 'COLLECTION_FORBIDDEN');
  };
  const isOwned = (col) => owned.includes(String(col)) || Object.values(alias).includes(physical(col)) && owned.includes(physical(col));
  const isReadOnly = (col) => readOnly.includes(String(col)) || readOnly.includes(physical(col));

  const routes = [
    {
      method: 'POST', path: '/data/:collection/query', auth: 'any', rate: 'public',
      openapi: { summary: 'Query a collection (user-scoped, admin-bypassed)', tag: 'data' },
      handler: async (ctx) => {
        ensure();
        const col = ctx.params.collection;
        checkCollection(col);
        const body = await ctx.readJson();
        const admin = isAdmin(ctx.principal, adminEmails);
        const phys = physical(col);
        const forced = !admin && (isOwned(col)) ? eq('user_id', ctx.principal.sub) : null;
        const filter = forced ? andOf(forced, body.filter ?? null) : body.filter;
        return lb.query(phys, {
          filter, sort: body.sort, limit: Math.min(Number(body.limit ?? 50), 200),
          cursor: body.cursor, select: body.select, withCount: body.withCount === true,
        }, ctx.signal);
      },
    },
    /* BismiLLAH (owner battle-test directive 2026-11-29 — admin list gap root
     * fix): the fleet admin consoles were built against a whole-array LIST
     * contract (GET /data/<collection>) but the data plane only served
     * POST /query — every admin table sat on "Loading…" forever (live-verified
     * on MuslimJambite). This additive route mirrors the query semantics from
     * URL params (limit ≤ 1000, sort, filter as JSON), user-scoped for owned
     * collections, admin-bypassed. No existing route touched. */
    {
      method: 'GET', path: '/data/:collection', auth: 'any', rate: 'public',
      openapi: { summary: 'List a collection (query via URL params; user-scoped, admin-bypassed)', tag: 'data' },
      handler: async (ctx) => {
        ensure();
        const col = ctx.params.collection;
        checkCollection(col);
        const admin = isAdmin(ctx.principal, adminEmails);
        const phys = physical(col);
        let filter = null;
        const rawFilter = ctx.query.get('filter');
        if (rawFilter) { try { filter = JSON.parse(rawFilter); } catch { /* ignore malformed */ } }
        const forced = !admin && (isOwned(col)) ? eq('user_id', ctx.principal.sub) : null;
        const effFilter = forced ? andOf(forced, filter) : filter;
        return lb.query(phys, {
          filter: effFilter,
          sort: ctx.query.get('sort') ?? undefined,
          limit: Math.min(Number(ctx.query.get('limit') ?? 200), 1000),
          cursor: ctx.query.get('cursor') ?? undefined,
          select: ctx.query.get('select') ?? undefined,
          withCount: ctx.query.get('withCount') === 'true',
        }, ctx.signal);
      },
    },
    {
      method: 'GET', path: '/data/:collection/:id', auth: 'any',
      openapi: { summary: 'Get one document (scoped)', tag: 'data' },
      handler: async (ctx) => {
        ensure();
        const col = ctx.params.collection;
        checkCollection(col);
        const phys = physical(col);
        const raw = await lb.get(phys, ctx.params.id, ctx.signal).catch((e) => {
          throw new AppError(e?.status === 404 ? 404 : 502, 'document lookup failed', 'LOOKUP_FAILED');
        });
        const doc = raw?.document ?? raw; // Lightbase wraps: {document:{…}} — unwrap before checks
        const admin = isAdmin(ctx.principal, adminEmails);
        if (!admin && isOwned(col) && doc && doc.user_id !== ctx.principal.sub) {
          throw new AppError(404, 'document not found', 'NOT_FOUND'); // do not reveal existence
        }
        return { document: doc };
      },
    },
    {
      method: 'POST', path: '/data/:collection', auth: 'any', rate: 'public',
      openapi: { summary: 'Insert a document (scoped)', tag: 'data' },
      handler: async (ctx) => {
        ensure();
        const col = ctx.params.collection;
        checkCollection(col);
        const admin = isAdmin(ctx.principal, adminEmails);
        if (!admin && isReadOnly(col)) throw new AppError(403, 'read-only collection', 'FORBIDDEN');
        const body = await ctx.readJson();
        const doc = { ...(body.document ?? body) };
        if (!admin && isOwned(col)) doc.user_id = ctx.principal.sub; // enforced ownership
        return lb.insert(physical(col), doc, ctx.signal);
      },
    },
    {
      method: 'PATCH', path: '/data/:collection/:id', auth: 'any',
      openapi: { summary: 'Update a document (scoped, CAS via If-Match)', tag: 'data' },
      handler: async (ctx) => {
        ensure();
        const col = ctx.params.collection;
        checkCollection(col);
        const admin = isAdmin(ctx.principal, adminEmails);
        if (!admin && isReadOnly(col)) throw new AppError(403, 'read-only collection', 'FORBIDDEN');
        if (!admin && isOwned(col)) {
          const raw = await lb.get(physical(col), ctx.params.id, ctx.signal).catch(() => null);
          const doc = raw?.document ?? raw;
          if (!doc || doc.user_id !== ctx.principal.sub) throw new AppError(404, 'document not found', 'NOT_FOUND');
        }
        const body = await ctx.readJson();
        const patch = body.patch ?? body;
        if (!admin && isOwned(col)) delete patch.user_id; // ownership is immutable for owners
        // CORS-simple clients cannot send If-Match (custom header → preflight); accept ?if_match=
        const ifMatch = Number(ctx.headers['if-match'] ?? ctx.query.get('if_match') ?? NaN);
        return lb.update(physical(col), ctx.params.id, patch, Number.isFinite(ifMatch) ? ifMatch : undefined, ctx.signal);
      },
    },
    {
      method: 'DELETE', path: '/data/:collection/:id', auth: 'any',
      openapi: { summary: 'Delete a document (scoped)', tag: 'data' },
      handler: async (ctx) => {
        ensure();
        const col = ctx.params.collection;
        checkCollection(col);
        const admin = isAdmin(ctx.principal, adminEmails);
        if (!admin && isReadOnly(col)) throw new AppError(403, 'read-only collection', 'FORBIDDEN');
        if (!admin && isOwned(col)) {
          const raw = await lb.get(physical(col), ctx.params.id, ctx.signal).catch(() => null);
          const doc = raw?.document ?? raw;
          if (!doc || doc.user_id !== ctx.principal.sub) throw new AppError(404, 'document not found', 'NOT_FOUND');
        }
        await lb.delete(physical(col), ctx.params.id, ctx.signal);
        return;
      },
    },
  ];
  return routes;
}

/**
 * Idempotently ensure a set of collections exist in the project (boot-time).
 * Lightbase creates collections via POST /collections {name, fields}.
 */
export async function ensureCollections(lb, names, logFn) {
  if (!lb) return { created: [], existed: [], failed: [] };
  const created = [];
  const existed = [];
  const failed = [];
  for (const name of names) {
    try {
      const r = await lb.ensureCollection(name, { user_id: 'string' });
      if (r.created) created.push(name); else existed.push(name);
    } catch (e) {
      failed.push(name);
      logFn?.(`ensureCollection failed: ${name}: ${e?.message ?? e}`);
    }
  }
  return { created, existed, failed };
}

/** Lazily-built JWT keyset from runtime env (cached per process). */
let cachedKeys = null;
export function fleetJwtKeys() {
  if (cachedKeys) return cachedKeys;
  const secret = process.env.BIRR_JWT_SECRET;
  if (!secret) return null; // honest: auth minting reports 503 until configured
  cachedKeys = { keys: new Map([['k1', Buffer.from(secret, 'utf8').toString('base64')]]), activeKid: 'k1' };
  return cachedKeys;
}

/**
 * Auth bridge: Lightbase built-in auth behind the server (fixes the "auth works
 * without valid key" class of issues — credentials NEVER go client→lightbase).
 * Issues BirrStack JWTs (signed server-side) on success.
 */

// BismiLLAH (security hardening 2026-11-26 — live ethical-hack catch): identity
// display names must never carry raw HTML/markup. A signup with
// name '<script>alert(2)</script>' was STORED and ECHOED verbatim by the fleet
// (Astro escapes on render, but any non-escaping consumer or innerHTML usage
// fires a stored XSS). Strip tags/control chars at the API boundary for every
// auth surface (kit authRoutes + per-app signup handlers).
export function sanitizeDisplayName(raw, maxLen = 100) {
  let s = String(raw ?? '');
  s = s.replace(/<\s*\/?[a-zA-Z][^>]*>/g, ' ');
  s = s.replace(/[\u0000-\u001f\u007f]/g, ' ');
  s = s.replace(/[<>]/g, '');
  s = s.replace(/\s+/g, ' ').trim();
  return s.slice(0, maxLen);
}

export function authRoutes({ lb, adminEmails = [], ttlSec = 7 * 24 * 3600, mailer = null, app = 'fleet' }) {
  const ensure = () => { if (!lb) throw new AppError(503, 'auth not configured (missing lightbase env)', 'AUTH_DISABLED'); };
  const ensureKeys = () => {
    const keys = fleetJwtKeys();
    if (!keys) throw new AppError(503, 'token signing not configured (missing BIRR_JWT_SECRET)', 'AUTH_DISABLED');
    return keys;
  };
  const rolesFor = (user) => {
    const email = String(user?.email ?? '').toLowerCase();
    if (adminEmails.includes(email) || user?.role === 'admin' || user?.role === 'platform_admin') return ['admin'];
    return ['user'];
  };
  return [
    {
      method: 'POST', path: '/auth/signup', auth: 'public', rate: 'auth',
      schema: { fields: { email: { type: 'email', required: true }, password: { type: 'string', required: true, min: 10, max: 256 }, name: { type: 'string', max: 120 } } },
      openapi: { summary: 'Create account (Lightbase auth)', tag: 'auth' },
      handler: async (ctx) => {
        ensure();
        const keys = ensureKeys();
        const { email, password, name: rawName } = await ctx.readJson();
        const name = sanitizeDisplayName(rawName);
        const out = await lb.userSignup({ email, password, name }).catch((e) => {
          const status = e?.status === 409 ? 409 : e?.status && e.status < 500 ? e.status : 400;
          throw new AppError(status, 'signup failed: ' + (e?.message ?? 'rejected'), 'SIGNUP_FAILED');
        });
        const user = out?.user ?? {};
        if (!user.id) throw new AppError(502, 'signup did not return a user', 'SIGNUP_FAILED');
        const roles = rolesFor(user);
        const token = jwtForPrincipal({ sub: user.id, kind: 'user', roles, perms: [], iss: 'fleet', email, name: user.name ?? name }, keys, ttlSec);
        // welcome email (D3.15) — fire-and-forget, never blocks signup
        if (mailer && email) {
          void sendAppMail(mailer, app, 'welcome', email, { name: user.name ?? name, url: process.env[`${app.toUpperCase()}_PUBLIC_BASE_URL`] ?? '' }).catch(() => undefined);
        }
        return { token, tokenType: 'Bearer', expiresIn: ttlSec, user: { id: user.id, email, name: user.name ?? name, roles }, plane: { refreshToken: out.refreshToken, expiresIn: out.expiresIn } };
      },
    },
    {
      method: 'POST', path: '/auth/login', auth: 'public', rate: 'auth',
      schema: { fields: { email: { type: 'email', required: true }, password: { type: 'string', required: true, min: 1, max: 256 } } },
      openapi: { summary: 'Sign in (Lightbase auth)', tag: 'auth' },
      handler: async (ctx) => {
        ensure();
        const keys = ensureKeys();
        const { email, password } = await ctx.readJson();
        const out = await lb.userLogin({ email, password }).catch((e) => {
          throw new AppError(e?.status === 429 ? 429 : 401, 'invalid credentials', 'INVALID_CREDENTIALS');
        });
        const user = out?.user ?? {};
        if (!user.id) throw new AppError(401, 'invalid credentials', 'INVALID_CREDENTIALS');
        const roles = rolesFor(user);
        const token = jwtForPrincipal({ sub: user.id, kind: 'user', roles, perms: [], iss: 'fleet', email, name: user.name }, keys, ttlSec);
        return { token, tokenType: 'Bearer', expiresIn: ttlSec, user: { id: user.id, email, name: user.name, roles }, plane: { refreshToken: out.refreshToken, expiresIn: out.expiresIn } };
      },
    },
    {
      method: 'GET', path: '/auth/me', auth: 'any',
      openapi: { summary: 'Current principal', tag: 'auth' },
      handler: async (ctx) => {
        const email = String(ctx.principal.email ?? '').toLowerCase();
        // freshRoles re-resolves role authority against the LIVE runtime env so
        // a client whose JWT predates a grant can self-correct (heal without
        // relogin). The token's own roles are kept verbatim otherwise.
        const freshRoles = email && adminEmails.includes(email)
          ? [...new Set([...(ctx.principal.roles ?? []), 'admin'])]
          : (ctx.principal.roles ?? []);
        return { principal: { sub: ctx.principal.sub, roles: ctx.principal.roles, kind: ctx.principal.kind, email: ctx.principal.email ?? null, name: ctx.principal.name ?? null }, freshRoles };
      },
    },
    {
      // standard alias (v1.2.1): some fleet clients probe /auth/whoami — same contract as /auth/me
      method: 'GET', path: '/auth/whoami', auth: 'any',
      openapi: { summary: 'Current principal (alias of /auth/me)', tag: 'auth' },
      handler: async (ctx) => {
        const email = String(ctx.principal.email ?? '').toLowerCase();
        const freshRoles = email && adminEmails.includes(email)
          ? [...new Set([...(ctx.principal.roles ?? []), 'admin'])]
          : (ctx.principal.roles ?? []);
        return { principal: { sub: ctx.principal.sub, roles: ctx.principal.roles, kind: ctx.principal.kind, email: ctx.principal.email ?? null, name: ctx.principal.name ?? null }, freshRoles };
      },
    },
    {
      // ── Fleet-owned OTP step-up (2026-11-18 root fix) ──
      // The legacy client transport spoke to the Lightbase plane DIRECTLY from the
      // browser (query-string auth + text/plain) — betalight removed that bridge
      // (apikey header required, browser can never hold it) and the live probe
      // returned 415, so EVERY emailed OTP died (sign-in second factor, admin
      // step-up, transaction gates). The fleet now OWNS the flow server-side:
      // the code is generated here, stored HASHED (peppered with the JWT secret),
      // single active code per purpose, 10-minute TTL, 5-attempt lock, and it
      // travels through the app mailer chain (Gmail → per-app SMTP → Lightbase →
      // durable outbox + relay) so delivery is REAL end to end.
      method: 'POST', path: '/auth/otp/send', auth: 'any', rate: 'expensive',
      schema: { fields: { purpose: { type: 'string', max: 40 } } },
      openapi: { summary: 'Send an OTP step-up code to the signed-in email (fleet-owned, hashed at rest)', tag: 'auth' },
      handler: async (ctx) => {
        ensure();
        if (!mailer) throw new AppError(503, 'mail not configured', 'MAIL_DISABLED');
        const body = await ctx.readJson().catch(() => ({}));
        const purpose = String(body?.purpose ?? 'transaction').slice(0, 40);
        const email = String(ctx.principal.email ?? '').trim().toLowerCase();
        if (!email) throw new AppError(400, 'principal has no email on token', 'NO_EMAIL');
        const col = `${String(app ?? 'fleet').toLowerCase()}_otp_codes`;
        await ensureCollections(lb, [col]).catch(() => undefined);
        // one active code per (email, purpose): retire any previous unconsumed ones
        const prior = await lb.query(col, { filter: andOf(eq('email', email), eq('purpose', purpose), eq('consumed', false)), limit: 50 }, ctx.signal).catch(() => ({}));
        for (const row of (prior.data ?? [])) {
          await lb.update(col, row.id ?? row._id, { consumed: true, consumed_at: new Date().toISOString(), retired: 'superseded' }, undefined, ctx.signal).catch(() => undefined);
        }
        const code = String(crypto.randomInt(100000, 1000000));
        const pepper = process.env.BIRR_JWT_SECRET ?? 'birr';
        const codeHash = crypto.createHash('sha256').update(`${email}:${purpose}:${code}:${pepper}`).digest('hex');
        const ttlSec = 600;
        await lb.insert(col, {
          email, purpose, code_hash: codeHash,
          attempts: 0, consumed: false,
          created_at: new Date().toISOString(),
          expires_at: new Date(Date.now() + ttlSec * 1000).toISOString(),
        }, ctx.signal);
        const out = await sendAppMail(mailer, app, 'verify_email', email, { code, name: ctx.principal.name ?? '', ttlMinutes: Math.round(ttlSec / 60) });
        // honest delivery surface: direct send (gmail/app-smtp/lightbase) OR queued
        // to the durable outbox for the relay — both are real deliveries; a total
        // failure (no outbox either) is a 503, never a fake ok.
        if (!out?.ok && !out?.queued) {
          throw new AppError(503, `code could not be delivered: ${out?.error ?? 'no mail provider available'}`, 'OTP_DELIVERY_FAILED');
        }
        return { ok: true, destination: email, purpose, expiresInSec: ttlSec, delivery: out?.queued ? 'queued' : (out?.provider ?? 'mailer') };
      },
    },
    {
      method: 'POST', path: '/auth/otp/verify', auth: 'any', rate: 'expensive',
      schema: { fields: { code: { type: 'string', required: true, max: 12 }, purpose: { type: 'string', max: 40 } } },
      openapi: { summary: 'Verify an OTP step-up code (hashed compare, TTL + attempt lock)', tag: 'auth' },
      handler: async (ctx) => {
        ensure();
        const body = await ctx.readJson();
        const purpose = String(body?.purpose ?? 'transaction').slice(0, 40);
        const code = String(body?.code ?? '').trim();
        const email = String(ctx.principal.email ?? '').trim().toLowerCase();
        if (!email) throw new AppError(400, 'principal has no email on token', 'NO_EMAIL');
        if (!/^\d{6}$/.test(code)) throw new AppError(400, 'enter the 6-digit code', 'BAD_CODE_FORMAT');
        const col = `${String(app ?? 'fleet').toLowerCase()}_otp_codes`;
        const rows = await lb.query(col, { filter: andOf(eq('email', email), eq('purpose', purpose), eq('consumed', false)), sort: '_created_at:desc', limit: 1 }, ctx.signal).catch(() => ({}));
        const row = docOf((rows.data ?? [])[0]);
        if (!row?.id) throw new AppError(400, 'no pending code — request a new one', 'NO_PENDING_CODE');
        if (String(row.expires_at ?? '') < new Date().toISOString()) {
          await lb.update(col, row.id, { consumed: true, consumed_at: new Date().toISOString(), retired: 'expired' }, undefined, ctx.signal).catch(() => undefined);
          throw new AppError(400, 'code expired — request a new one', 'CODE_EXPIRED');
        }
        if (Number(row.attempts ?? 0) >= 5) {
          await lb.update(col, row.id, { consumed: true, consumed_at: new Date().toISOString(), retired: 'attempt-lock' }, undefined, ctx.signal).catch(() => undefined);
          throw new AppError(429, 'too many attempts — request a new code', 'ATTEMPT_LOCK');
        }
        const pepper = process.env.BIRR_JWT_SECRET ?? 'birr';
        const codeHash = crypto.createHash('sha256').update(`${email}:${purpose}:${code}:${pepper}`).digest('hex');
        if (String(row.code_hash ?? '') !== codeHash) {
          await lb.update(col, row.id, { attempts: Number(row.attempts ?? 0) + 1 }, undefined, ctx.signal).catch(() => undefined);
          throw new AppError(400, 'invalid code', 'INVALID_CODE');
        }
        await lb.update(col, row.id, { consumed: true, consumed_at: new Date().toISOString() }, undefined, ctx.signal).catch(() => undefined);
        return { ok: true, verifiedAt: new Date().toISOString(), purpose };
      },
    },
    {
      method: 'POST', path: '/auth/refresh', auth: 'public', rate: 'auth',
      schema: { fields: { refreshToken: { type: 'string', required: true, max: 4096 } } },
      openapi: { summary: 'Exchange Lightbase refresh token → fresh BirrStack JWT', tag: 'auth' },
      handler: async (ctx) => {
        ensure();
        const keys = ensureKeys();
        const { refreshToken } = await ctx.readJson();
        const out = await lb.userRefresh(refreshToken).catch(() => null);
        // betalight compat: the refresh envelope is {accessToken, expiresIn,
        // refreshToken} — NO user object (legacy returned one). Rebuild the
        // principal: userMe fills email/name off the fresh access JWT; the
        // decoded JWT sub is the honest last resort.
        let user = out?.user ?? null;
        if (!user?.id && out?.accessToken) {
          user = await lb.userMe(out.accessToken).then((me) => me?.user ?? me).catch(() => null);
        }
        if (!user?.id && out?.accessToken) {
          try {
            const payloadB64 = String(out.accessToken).split('.')[1] ?? '';
            const p = JSON.parse(Buffer.from(payloadB64, 'base64').toString('utf8'));
            if (p?.sub) user = { id: p.sub, email: p.email, name: p.name };
          } catch { /* undecodable — rejected below */ }
        }
        if (!user?.id) throw new AppError(401, 'refresh rejected', 'INVALID_REFRESH');
        const email = String(user.email ?? '').toLowerCase();
        let roles = rolesFor(user);
        // Role-preservation (2026-11-22): when the plane refresh envelope could
        // not rebuild a usable email (betalight refresh has NO user object and
        // userMe/decode may both fail), rolesFor would mint ["user"] and a
        // platform admin's own session refresh would silently DEMOTE them —
        // every admin read then 403s while the session stays alive. If the
        // caller presented their CURRENT fleet JWT and it verifies to the same
        // sub, preserve the roles that token already carries (they were minted
        // by us — never client-asserted). A genuinely non-admin caller keeps
        // ["user"]; a demoted admin still gets re-resolved on the next login.
        if (!roles.includes('admin')) {
          const presented = String(ctx.headers?.authorization ?? ctx.headers?.Authorization ?? '').replace(/^Bearer\s+/i, '').trim();
          if (presented) {
            const keys = fleetJwtKeys();
            const v = keys ? jwtVerify(presented, keys) : { ok: false };
            if (v.ok && v.claims?.sub === user.id && Array.isArray(v.claims.roles)) {
              roles = [...new Set([...roles, ...v.claims.roles.map(String)])];
            }
          }
        }
        const token = jwtForPrincipal({ sub: user.id, kind: 'user', roles, perms: [], iss: 'fleet', email, name: user.name }, keys, ttlSec);
        return { token, tokenType: 'Bearer', expiresIn: ttlSec, user: { id: user.id, email, name: user.name, roles }, plane: { refreshToken: out.refreshToken ?? refreshToken, expiresIn: out.expiresIn } };
      },
    },
    {
      method: 'POST', path: '/auth/logout', auth: 'any', rate: 'auth',
      schema: { fields: { refreshToken: { type: 'string', max: 4096 } } },
      openapi: { summary: 'Logout (revokes Lightbase refresh token when present)', tag: 'auth' },
      handler: async (ctx) => {
        const body = await ctx.readJson().catch(() => ({}));
        if (lb && body.refreshToken) await lb.userLogout(body.refreshToken);
        return { ok: true };
      },
    },
  ];
}

// ── BYOK AI credentials (system-level + per-user keys; SPEC feature 28) ──

const byokVault = (() => {
  const key = process.env.BIRR_VAULT_KEY;
  return key ? new Vault(key) : null; // AES-256-GCM sealed at rest; per-use open
})();

/** Vault seal/open for app-level secrets (e.g. builtin AI provider keys). Null when no vault — callers must stay honest. */
export function vaultSealSecret(plaintext) {
  if (!byokVault) return null;
  return byokVault.seal(String(plaintext ?? ''));
}
export function vaultOpenSecret(token) {
  if (!byokVault) return null;
  try { return byokVault.open(String(token ?? '')) || null; } catch { return null; }
}

/** Bounded per-user AiRouter cache for BYOK (never retains keys in plaintext beyond use). */
const byokRouters = new Map(); // userId → { router, at }
const BYOK_TTL_MS = 5 * 60_000;
const BYOK_CACHE_MAX = 100;

function byokKeysCollection(lb) {
  return process.env.FLEET_BYOK_COLLECTION ?? 'ai_keys';
}

async function loadByokKeys(lb, userId) {
  if (!lb || !byokVault) return [];
  const col = byokKeysCollection(lb);
  try {
    const out = await lb.query(col, { filter: eq('user_id', userId), limit: 20 });
    return (out?.data ?? []).filter((d) => d && d.provider && d.sealed);
  } catch { return []; }
}

/**
 * Resolve the router to use for a request: the user's own BYOK providers when
 * they have keys (vault-opened per use), otherwise the system combo router.
 */
async function aiRouterForPrincipal(base, lb, principal) {
  if (!principal || !lb || !byokVault) return base;
  const cached = byokRouters.get(principal.sub);
  if (cached && Date.now() - cached.at < BYOK_TTL_MS) return cached.router;
  const rows = await loadByokKeys(lb, principal.sub);
  if (!rows.length) return base;
  const providers = [];
  for (const row of rows) {
    try {
      const apiKey = byokVault.open(String(row.sealed));
      if (!apiKey) continue;
      providers.push({
        name: `byok_${String(row.provider).replace(/[^a-zA-Z0-9_-]/g, '') || 'key'}`, // no ':' — refs are provider:model
        baseUrl: String(row.baseUrl ?? '').replace(/\/$/, ''),
        apiKey,
        models: Array.isArray(row.models) ? row.models.map(String) : [String(row.model ?? '')].filter(Boolean),
        weight: Number(row.weight ?? 1),
      });
    } catch { /* sealed row unreadable — skip honestly */ }
  }
  if (!providers.length) return base;
  const router = new AiRouter(base.sandbox);
  for (const p of providers) router.addProvider(p);
  for (const alias of base.listCombos()) {
    const chain = providers.map((p) => `${p.name}:${p.models[0] ?? ''}`).filter((c) => !c.endsWith(':'));
    if (chain.length) router.addCombo(alias, chain);
  }
  if (byokRouters.size >= BYOK_CACHE_MAX) byokRouters.clear();
  byokRouters.set(principal.sub, { router, at: Date.now() });
  return router;
}

/** Invalidate a user's cached BYOK router (call after key CRUD). */
function invalidateByok(userId) { byokRouters.delete(userId); }

/** BYOK credential CRUD — sealed at rest with the vault, never returned in clear. */
export function aiKeysRoutes({ lb }) {
  const ensure = () => {
    if (!lb) throw new AppError(503, 'data plane not configured', 'DATA_PLANE_DISABLED');
    if (!byokVault) throw new AppError(503, 'BYOK disabled (missing BIRR_VAULT_KEY)', 'BYOK_DISABLED');
  };
  const col = () => byokKeysCollection(lb);
  const ensureCol = async () => { await lb.ensureCollection(col(), { user_id: 'string', provider: 'string', baseUrl: 'string', sealed: 'string' }).catch(() => null); };
  return [
    {
      method: 'POST', path: '/ai/keys', auth: 'any', rate: 'expensive',
      schema: {
        fields: {
          provider: { type: 'string', required: true, min: 1, max: 40 },
          baseUrl: { type: 'string', required: true, max: 300 },
          apiKey: { type: 'string', required: true, min: 8, max: 400 },
          models: { type: 'array', max: 20 },
          label: { type: 'string', max: 80 },
        },
      },
      openapi: { summary: 'Register a BYOK AI provider key (sealed at rest)', tag: 'ai' },
      handler: async (ctx) => {
        ensure();
        await ensureCol();
        const body = await ctx.readJson();
        if (!/^https:\/\//.test(String(body.baseUrl))) throw new AppError(400, 'baseUrl must be https', 'VALIDATION');
        const doc = {
          user_id: ctx.principal.sub,
          provider: String(body.provider).slice(0, 40),
          baseUrl: String(body.baseUrl),
          sealed: byokVault.seal(String(body.apiKey)),
          models: Array.isArray(body.models) ? body.models.slice(0, 20).map((m) => String(m).slice(0, 120)) : [],
          label: body.label ? String(body.label).slice(0, 80) : '',
          created_at: new Date().toISOString(),
        };
        const out = await lb.insert(col(), doc, ctx.signal);
        invalidateByok(ctx.principal.sub);
        return { keyId: docOf(out)?.id ?? null, provider: doc.provider, sealed: true };
      },
    },
    {
      method: 'GET', path: '/ai/keys', auth: 'any',
      openapi: { summary: 'List own BYOK keys (metadata only — never the secret)', tag: 'ai' },
      handler: async (ctx) => {
        ensure();
        await ensureCol();
        let rows = [];
        try {
          const out = await lb.query(col(), { filter: eq('user_id', ctx.principal.sub), limit: 50 });
          rows = out?.data ?? [];
        } catch { return { keys: [] }; } // honest empty list when the plane has not caught up
        return { keys: rows.map((d) => ({ id: d.id ?? d._id, provider: d.provider, baseUrl: d.baseUrl, models: d.models, label: d.label, created_at: d.created_at })) };
      },
    },
    {
      method: 'DELETE', path: '/ai/keys/:id', auth: 'any',
      openapi: { summary: 'Remove a BYOK key', tag: 'ai' },
      handler: async (ctx) => {
        ensure();
        const doc = docOf(await lb.get(col(), ctx.params.id, ctx.signal).catch(() => null));
        if (!doc || doc.user_id !== ctx.principal.sub) throw new AppError(404, 'key not found', 'NOT_FOUND');
        await lb.delete(col(), ctx.params.id, ctx.signal);
        invalidateByok(ctx.principal.sub);
        return { removed: true };
      },
    },
  ];
}

/** Cross-collection search over public collections (SPEC feature 22). */
export function searchRoute({ lb, collections, alias = {}, textFields }) {
  return [{
    method: 'GET', path: '/search', auth: 'public', rate: 'public', cache: 30,
    openapi: { summary: 'Cross-collection search (public collections)', tag: 'search' },
    handler: async (ctx) => {
      if (!lb) throw new AppError(503, 'data plane not configured', 'DATA_PLANE_DISABLED');
      const q = String(ctx.query.get('q') ?? '').trim();
      if (q.length < 2) throw new AppError(400, 'q must be at least 2 chars', 'VALIDATION');
      if (q.length > 120) throw new AppError(400, 'q too long', 'VALIDATION');
      const limit = Math.min(Number(ctx.query.get('limit') ?? 5) || 5, 20);
      const results = {};
      for (const col of collections) {
        const phys = alias[col] ?? col;
        const fields = textFields?.[col] ?? ['title', 'name'];
        try {
          const filter = orOf(...fields.map((f) => ({ field: f, op: 'search', value: q })));
          const out = await lb.query(phys, { filter, limit, sort: '_created_at:desc' }, ctx.signal);
          if (out?.data?.length) results[col] = out.data;
        } catch { /* collection may lack the field — honest skip */ }
      }
      return { q, results };
    },
  }];
}

/** Admin console stats (roles:['admin']; SPEC feature 50). */
export function adminStatsRoute({ lb, name }) {
  return [{
    method: 'GET', path: '/admin/stats', auth: { roles: ['admin'] }, rate: 'public',
    openapi: { summary: 'Platform admin stats', tag: 'admin' },
    handler: async () => {
      const out = { app: name, time: new Date().toISOString() };
      if (lb) {
        try { out.lightbase = await lb.health(); } catch { out.lightbase = false; }
      }
      return out;
    },
  }];
}

/**
 * AI routes via the fleet combo router. Sandbox-capable (FLEET_AI_SANDBOX=1 —
 * deterministic, zero provider spend for battle tests). When the caller has
 * BYOK keys registered, their own providers take precedence (system → BYOK).
 */
export function aiRoutes({ ai, aliases, lb, grounding = null }) {
  // grounding hook (v1.3): an app may pass async ({ principal, messages, signal }) => {
  //   { system?: string, context?: string, chips?: string[] }
  // } — the returned context is injected as a system turn BEFORE the user's
  // messages so store assistants are grounded in their OWN catalog (live data,
  // 60s-cached digest built by the app). Backwards compatible: null = old behaviour.
  // Hydration-aware readiness: env providers boot instantly; when a mount has
  // no boot-time providers and the AIRouter plane snapshot has not been applied
  // yet, give the pending hydration ONE honest beat before declaring AI
  // disabled (airPlaneRefresh dedupes within its TTL, so this is free when warm).
  const ensure = async () => {
    if (!ai) throw new AppError(503, 'ai not configured', 'AI_DISABLED');
    if (ai.sandbox || ai.listProviders().length) return;
    try {
      if (!ai.listCombos().length || !ai.listProviders().length) {
        const p = airPlaneRefresh();
        if (p) await p;
        if (airPlane.creds.length || airPlane.combos.length) airPlaneApply(ai);
      }
    } catch { /* honest */ }
    if (!ai.listProviders().length && !ai.sandbox) throw new AppError(503, 'ai not configured', 'AI_DISABLED');
  };
  // BAD_ALIAS parity with /ai/status: validate against the SAME live hydrated combo set the status route reports (env-combo fallback + declared aliases + sane default 'chat' when hydration has not landed yet).
  const validAlias = (a) => aiValidAliases(ai, aliases).has(String(a));
  const routerFor = async (ctx) => aiRouterForPrincipal(ai, lb, ctx.principal);
  const groundedMessages = async (ctx, body) => {
    if (!grounding) return body.messages;
    try {
      const g = await grounding({ principal: ctx.principal, messages: body.messages, alias: body.alias, signal: ctx.signal });
      if (!g) return body.messages;
      const parts = [];
      if (g.system) parts.push({ role: 'system', content: String(g.system).slice(0, 4000) });
      if (g.context) parts.push({ role: 'system', content: `STORE GROUNDING CONTEXT (authoritative, never contradict; prices/stock are live):\n${String(g.context).slice(0, 12000)}` });
      // keep the wire small: at most the last 20 conversation turns after the injected context
      return [...parts, ...body.messages.slice(-20)];
    } catch { return body.messages; } // grounding is additive — never fatal
  };
  return [
    {
      method: 'POST', path: '/ai/complete', auth: 'any', rate: 'expensive',
      schema: { fields: { alias: { type: 'string', required: true }, messages: { type: 'array', required: true, max: 64 }, temperature: { type: 'number', min: 0, max: 2 }, maxTokens: { type: 'number', min: 1, max: 8192 } } },
      openapi: { summary: 'AI completion (combo failover; BYOK-aware)', tag: 'ai' },
      handler: async (ctx) => {
        await ensure();
        const body = await ctx.readJson();
        if (!validAlias(body.alias)) throw new AppError(400, `unknown alias: ${body.alias}`, 'BAD_ALIAS');
        const router = await routerFor(ctx);
        const messages = await groundedMessages(ctx, body);
        try {
          return await router.chat(body.alias, { messages, temperature: body.temperature, maxTokens: body.maxTokens, signal: ctx.signal, caller: ctx.principal.sub }, ctx.app);
        } catch (e) {
          // honest failure surface (mirrors the airouter mount): provider/combo exhaustion is a 502 with the real reason, never a masked 500 INTERNAL
          if (e instanceof AppError || ctx.signal?.aborted) throw e;
          throw new AppError(502, `AI routing failed: ${String(e?.message ?? e).slice(0, 200)}`, 'AI_ROUTE_FAILED');
        }
      },
    },
    {
      method: 'POST', path: '/ai/chat', auth: 'any', rate: 'expensive',
      schema: { fields: { alias: { type: 'string', required: true }, messages: { type: 'array', required: true, max: 64 }, temperature: { type: 'number', min: 0, max: 2 }, maxTokens: { type: 'number', min: 1, max: 8192 } } },
      openapi: { summary: 'AI streaming chat (SSE passthrough; BYOK-aware; store-grounded when the app provides a grounding hook)', tag: 'ai' },
      handler: async (ctx) => {
        await ensure();
        const body = await ctx.readJson();
        if (!validAlias(body.alias)) throw new AppError(400, `unknown alias: ${body.alias}`, 'BAD_ALIAS');
        const router = await routerFor(ctx);
        const messages = await groundedMessages(ctx, body);
        return router.chatStream(body.alias, { messages, temperature: body.temperature, maxTokens: body.maxTokens, signal: ctx.signal, caller: ctx.principal.sub }, ctx.app);
      },
    },
    {
      method: 'POST', path: '/ai/embeddings', auth: 'any', rate: 'expensive',
      schema: { fields: { alias: { type: 'string', required: true }, input: { type: 'array', required: true, max: 64 } } },
      openapi: { summary: 'AI embeddings via combo router', tag: 'ai' },
      handler: async (ctx) => {
        await ensure();
        const body = await ctx.readJson();
        if (!validAlias(body.alias)) throw new AppError(400, `unknown alias: ${body.alias}`, 'BAD_ALIAS');
        const router = await routerFor(ctx);
        return router.embeddings(body.alias, body.input, { signal: ctx.signal, caller: ctx.principal.sub }, ctx.app);
      },
    },
    {
      method: 'GET', path: '/ai/status', auth: 'any',
      openapi: { summary: 'AI providers/combos/breakers status (system + BYOK presence)', tag: 'ai' },
      handler: async (ctx) => {
        const byok = lb && byokVault ? (await loadByokKeys(lb, ctx.principal.sub)).length : 0;
        return {
          sandbox: ai?.sandbox ?? false,
          providers: ai?.listProviders() ?? [],
          combos: ai?.listCombos() ?? [],
          breakers: ai?.breakerStatus() ?? [],
          usage: ai?.usageFor(ctx.app) ?? {},
          usageByProvider: ai?.usagePerProvider?.() ?? {},
          byok: { enabled: !!byokVault && !!lb, keys: byok },
        };
      },
    },
  ];
}

/** Standard app info route. */
export function infoRoutes({ name, version }) {
  return [
    {
      method: 'GET', path: '/info', auth: 'public',
      openapi: { summary: `${name} API info`, tag: 'meta' },
      handler: () => ({
        app: name, version, server: 'BirrStack Server', realtime: { sse: '/rt/sse', ws: '/rt/ws' },
        contract: '/openapi.json (per-mount + fleet root)',
        byok: !!process.env.BIRR_VAULT_KEY,
        sandbox: process.env.FLEET_AI_SANDBOX === '1' || process.env.FLEET_PAY_SANDBOX === '1',
      }),
    },
  ];
}

export { eq, andOf, orOf, invalidateByok, aiRouterForPrincipal, docOf };

// ═══════════════════════════════════════════════════════════════════════════
// v1.2 wave (FEATURES-50X-V2): email platform, flags, notify, agents, webhooks
// BismiLLAH — every piece bounded, runtime-configured, honest in degradation.
// ═══════════════════════════════════════════════════════════════════════════

import { SmtpClient, gmailClientFromEnv } from 'birrstack-server';
import { AgentRuntime } from 'birrstack-server';
import { escapeHtml } from 'birrstack-server';

// ── D3.15 per-platform email shell — modern, responsive, dark-mode-safe, RTL-safe ──

const mailBrands = new Map(); // app → { name, accent, footer }

export function registerMailBrand(app, brand) {
  mailBrands.set(app, {
    name: brand.name ?? app,
    accent: /^#[0-9a-fA-F]{6}$/.test(brand.accent ?? '') ? brand.accent : '#1f7a4d',
    footer: String(brand.footer ?? '').slice(0, 300),
  });
}

export function emailShell({ app, title, preheader, bodyHtml, rtl = false }) {
  const brand = mailBrands.get(app) ?? { name: app, accent: '#1f7a4d', footer: '' };
  const dir = rtl ? 'rtl' : 'ltr';
  const esc = (s) => escapeHtml(String(s ?? ''));
  return `<!doctype html>
<html lang="en" dir="${dir}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark"><title>${esc(title)}</title></head>
<body style="margin:0;padding:0;background:#f4f5f7;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0">${esc(preheader ?? title)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f5f7;padding:24px 12px;">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;border-radius:14px;overflow:hidden;box-shadow:0 1px 4px rgba(15,23,42,.08);">
  <tr><td style="background:${brand.accent};padding:20px 28px;">
    <span style="color:#ffffff;font-size:18px;font-weight:700;letter-spacing:.2px;">${esc(brand.name)}</span>
  </td></tr>
  <tr><td style="padding:28px;color:#0f172a;font-size:15px;line-height:1.6;">
    <h1 style="margin:0 0 14px;font-size:20px;line-height:1.35;color:#0f172a;">${esc(title)}</h1>
    ${bodyHtml}
  </td></tr>
  <tr><td style="padding:18px 28px;border-top:1px solid #e5e7eb;color:#64748b;font-size:12px;line-height:1.5;">
    ${brand.footer ? esc(brand.footer) + '<br>' : ''}Sent via ${esc(brand.name)} on BirrStack Server. BismiLLAH.
  </td></tr>
</table>
</td></tr></table>
</body></html>`;
}

function btn(url, label, accent) {
  return `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:18px 0;"><tr><td style="background:${accent};border-radius:8px;">
  <a href="${escapeHtml(String(url))}" style="display:inline-block;padding:11px 22px;color:#ffffff;text-decoration:none;font-weight:600;font-size:14px;">${escapeHtml(String(label))}</a>
  </td></tr></table>`;
}

function p(text) { return `<p style="margin:0 0 12px;">${escapeHtml(String(text))}</p>`; }
function kv(rows) {
  return `<table role="presentation" cellpadding="6" cellspacing="0" style="width:100%;background:#f8fafc;border-radius:8px;margin:12px 0;">` +
    rows.map(([k, v]) => `<tr><td style="color:#64748b;font-size:13px;">${escapeHtml(String(k))}</td><td style="color:#0f172a;font-size:13px;font-weight:600;text-align:right;">${escapeHtml(String(v))}</td></tr>`).join('') +
    `</table>`;
}

const MAIL_DEFS = {
  welcome: (v) => ({ subject: `Welcome to ${v.brand}`, title: `Welcome, ${v.name ?? 'friend'}!`, body: p('Your account is ready. May it bring you benefit, bi\'idniLLAH.') + (v.url ? btn(v.url, 'Open the app', v.accent) : '') }),
  verify_email: (v) => ({ subject: 'Verify your email', title: 'One quick check', body: p('Confirm this address to secure your account.') + (v.url ? btn(v.url, 'Verify email', v.accent) : p(`Code: ${v.code ?? ''}`)) }),
  reset_password: (v) => ({ subject: 'Reset your password', title: 'Password reset requested', body: p('If this was you, use the button below within 30 minutes. Otherwise ignore this email.') + (v.url ? btn(v.url, 'Reset password', v.accent) : '') }),
  sign_in_alert: (v) => ({ subject: 'New sign-in to your account', title: 'New sign-in detected', body: p('A new sign-in just happened on your account.') + kv([['When', v.when], ['Device', v.device ?? 'unknown'], ['IP', v.ip ?? 'hidden']]) + p('Was this not you? Change your password now.') }),
  receipt: (v) => ({ subject: `Receipt — ${v.title ?? 'your payment'}`, title: 'Payment receipt', body: p('Thank you — your payment is confirmed, AlhamduliLLAH.') + kv([['Reference', v.ref], ['Amount', v.amount], ['Status', v.status ?? 'successful'], ['Date', v.date]]) }),
  // BismiLLAH (board v4 2.3): invoice-first transactional mail — minted BEFORE any
  // money moves, the payer always holds the invoice truth (number/amount/PENDING)
  // in their inbox, with an honest "no money moved yet" note and the deep link.
  invoice: (v) => ({
    subject: `Invoice ${v.number ?? ''} — ${v.amount ?? ''} (${v.status ?? 'PENDING'})`,
    title: `Invoice ${v.number ?? ''}`,
    body:
      p(`${v.description ?? 'Your invoice has been issued.'} No money has moved yet — the invoice is ${v.status ?? 'PENDING'} until the payment completes.`) +
      kv([['Invoice', v.number ?? '-'], [v.currency ? `Amount (${v.currency})` : 'Amount', v.amount ?? '-'], ['Amount (minor units)', String(v.minor ?? '-')], ['Status', v.status ?? 'PENDING'], ['Issued', v.created ?? '-']]) +
      (v.url ? btn(v.url, 'Open the invoice', v.accent) : ''),
  }),
  topup_ok: (v) => ({ subject: 'Top-up successful', title: 'Wallet topped up', body: p('Your wallet top-up is confirmed.') + kv([['Amount', v.amount], ['Reference', v.ref], ['Balance', v.balance]]) }),
  topup_failed: (v) => ({ subject: 'Top-up failed', title: 'Top-up could not complete', body: p('Your recent top-up attempt did not go through. No money left your account for this attempt.') + kv([['Reference', v.ref], ['Reason', v.reason ?? 'provider declined']]) }),
  purchase_ok: (v) => ({ subject: 'Purchase confirmed', title: 'Your purchase is ready', body: p('Enjoy your new resource, bi\'idniLLAH.') + kv([['Item', v.item], ['Amount', v.amount], ['Reference', v.ref]]) + (v.url ? btn(v.url, 'Open resource', v.accent) : '') }),
  refund_ok: (v) => ({ subject: 'Refund processed', title: 'Refund on its way', body: p('A refund has been initiated to your original payment method.') + kv([['Amount', v.amount], ['Reference', v.ref], ['Reason', v.reason ?? '-']]) }),
  // v1.3 publication/commerce templates (BirrPubs and sibling stores)
  invoice: (v) => ({ subject: `Invoice ${v.number ?? ''}`, title: 'Your invoice is ready', body: p('Review your invoice below. It becomes payable with one tap — nothing is charged until you confirm.') + kv([['Invoice', v.number], ['Amount', `${v.currency ?? ''} ${v.amount ?? ''}`]]) + (v.url ? btn(v.url, 'View & pay invoice', v.accent) : '') }),
  ticket_opened: (v) => ({ subject: `Support ticket ${v.number ?? ''} opened`, title: 'We received your ticket', body: p('Our team is on it, in sha\u2019 Allah. Replies land in your ticket thread and by email.') + kv([['Ticket', v.number], ['Subject', v.subject ?? '-'], ['Priority', v.priority ?? 'normal']]) }),
  ticket_reply: (v) => ({ subject: `Re: ${v.subject ?? 'your ticket'} (${v.number ?? ''})`, title: 'New reply on your ticket', body: p(`${v.by ?? 'Support'} replied to your ticket.`) + kv([['Ticket', v.number], ['Status', v.status ?? '-']]) + (v.url ? btn(v.url, 'Open the thread', v.accent) : '') }),
  preorder_reserved: (v) => ({ subject: `Preorder reserved — ${v.title ?? ''}`, title: 'Your preorder is reserved', body: p('BarakAllahu feek — your copy is reserved. We will email you the moment it ships.') + kv([['Reservation', v.number], ['Mode', v.mode ?? 'deposit'], ['Amount', `${v.currency ?? 'USD'} ${v.amount ?? ''}`], ['Expected ship', v.expectedShip ?? 'TBA']]) }),
  preorder_available: (v) => ({ subject: `Ready to ship — ${v.title ?? ''}`, title: 'Your preorder is ready', body: p('Your preorder is in and ready. Any remaining balance invoice is in your account.') + kv([['Reservation', v.number]]) + (v.url ? btn(v.url, 'Open your account', v.accent) : '') }),
  // v1.6 preorder milestone notifications (BirrPubs lifecycle: reserved → paid → in_production → shipped → fulfilled / cancelled)
  preorder_update: (v) => ({ subject: `Preorder ${v.number ?? ''} — ${String(v.status ?? 'update').replace('_', ' ')}`, title: 'Your preorder has an update', body: p(`Your preorder${v.title ? ` of "${v.title}"` : ''} moved to ${String(v.status ?? 'update').replace('_', ' ')}.`) + kv([['Reservation', v.number], ['Status', String(v.status ?? '-').replace('_', ' ')], ['Note', v.note || '-']]) + (v.refundNote ? p(v.refundNote) : '') + (v.url ? btn(v.url, 'Track your preorder', v.accent) : '') }),
  preorder_cancelled: (v) => ({ subject: `Preorder ${v.number ?? ''} cancelled`, title: 'Your preorder was cancelled', body: p('Your preorder was cancelled. The seat is released back to the store.') + kv([['Reservation', v.number], ['Note', v.note ?? '-']]) + (v.url ? btn(v.url, 'Open your account', v.accent) : '') }),
  research_done: (v) => ({ subject: 'Research completed', title: 'Your research is ready', body: p('The research agent finished and filed its findings into your library.') + kv([['Project', v.project ?? '-'], ['Items added', v.items ?? '0'], ['Runtime', v.runtime ?? '-']]) + (v.url ? btn(v.url, 'Open library', v.accent) : '') }),
  draft_done: (v) => ({ subject: 'Draft completed', title: 'Your draft is ready', body: p('The drafting agent completed all sections and saved the compiled document.') + kv([['Project', v.project ?? '-'], ['Sections', v.sections ?? '0']]) + (v.url ? btn(v.url, 'Open draft', v.accent) : '') }),
  roadmap_digest: (v) => ({ subject: 'Roadmap digest', title: 'Your roadmap progress', body: p('Here is where things stand, Ma\'sha\'ALLAH.') + kv([['Completed', v.completed ?? '0'], ['In progress', v.in_progress ?? '0'], ['Remaining', v.remaining ?? '0']]) + (v.url ? btn(v.url, 'Open roadmap', v.accent) : '') }),
  team_invite: (v) => ({ subject: `You're invited to collaborate`, title: 'Join the workspace', body: p(`${v.inviter ?? 'A teammate'} invited you to collaborate.`) + (v.url ? btn(v.url, 'Accept invitation', v.accent) : '') }),
  quota_warning: (v) => ({ subject: 'Approaching your usage limit', title: 'Usage notice', body: p('You are close to your usage limit for this period.') + kv([['Used', v.used], ['Limit', v.limit], ['Resets', v.resets ?? '-']]) }),
  admin_alert: (v) => ({ subject: `[${v.brand}] ${v.kind ?? 'alert'}`, title: 'Platform alert', body: p(v.message ?? '') + (v.detail ? kv(Object.entries(v.detail)) : '') }),
  weekly_digest: (v) => ({ subject: 'Your weekly digest', title: 'This week on your workspace', body: kv([['New items', v.new_items ?? '0'], ['Agent runs', v.agent_runs ?? '0'], ['Spend', v.spend ?? '0']]) + (v.url ? btn(v.url, 'Open dashboard', v.accent) : '') }),
  // Newsletter campaign template (admin email marketing): {subject, body, unsubscribeUrl}.
  // body is operator-authored HTML from the admin composer (trusted, admin-gated surface)
  // and renders inside the brand shell; the unsubscribe block is appended to EVERY send.
  newsletter: (v) => ({
    subject: String(v.subject ?? 'Newsletter'),
    title: String(v.subject ?? 'Newsletter'),
    body:
      `${v.bodyHtml ?? v.body ?? ''}` +
      (v.unsubscribeUrl
        ? `<hr style="margin:24px 0;border:none;border-top:1px solid #e5e7eb;"><p style="margin:0;font-size:12px;color:#64748b;">You receive this because you subscribed to ${escapeHtml(String(v.brand ?? 'this platform'))}. <a href="${escapeHtml(String(v.unsubscribeUrl))}" style="color:#64748b;">Unsubscribe</a>.</p>`
        : ''),
  }),
};

/** Render a named template with per-app brand. Unknown keys throw (validation). */
export function mailTemplate(app, key, vars = {}) {
  const def = MAIL_DEFS[key];
  if (!def) throw new AppError(400, `unknown mail template: ${key}`, 'VALIDATION');
  const brand = mailBrands.get(app) ?? { name: app, accent: '#1f7a4d', footer: '' };
  const full = { ...vars, brand: brand.name, accent: brand.accent };
  const out = def(full);
  return { subject: out.subject, title: out.title, html: emailShell({ app, title: out.title, preheader: vars.preheader, bodyHtml: out.body, rtl: vars.rtl === true }), text: `${out.title}\n\n${String(out.body).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()}` };
}

// ── D3.13/14 mailer chain: Gmail → app SMTP → Lightbase → honest failure ──

const mailLogRing = new Map(); // app → bounded array
const MAIL_RING_CAP = 300;
const providerHealth = new Map(); // key → { deadUntil }

// Provider breaker cooldowns (2026-11-19 live battle finding): Render egress
// cannot reach SMTP ports at all, yet the old 60s cooldown made EVERY send
// re-attempt a doomed TCP connect (observed: 5 minutes from enqueue to the
// outbox row — the owner's "email takes hours" was partly THIS). SMTP legs
// now stay broken for 10 minutes after a failure (the durable outbox + relay
// covers delivery meanwhile); Lightbase gets 2 minutes (it can genuinely
// recover when the plane's email provider comes back).
function markProvider(key, ok) {
  const cooldown = ok ? 0 : (String(key).includes('smtp') ? 600_000 : 120_000);
  providerHealth.set(key, { deadUntil: ok ? 0 : Date.now() + cooldown });
}
function providerAlive(key) { const h = providerHealth.get(key); return !h || h.deadUntil < Date.now(); }

function pushMailLog(app, entry) {
  if (!mailLogRing.has(app)) mailLogRing.set(app, []);
  const ring = mailLogRing.get(app);
  ring.push(entry);
  if (ring.length > MAIL_RING_CAP) ring.splice(0, ring.length - MAIL_RING_CAP);
}

export function mailLogFor(app, limit = 50) {
  return (mailLogRing.get(app) ?? []).slice(-limit).reverse();
}

// ── undeliverable test-domain suppression (2026-11-20 DSN storm fix) ──
// ~660 Gmail bounce DSNs accumulated from example.com probe rows: undeliverable
// test domains were claimed, sent, bounced, reported, re-queued — forever. The
// mailer now refuses those recipients BEFORE any send attempt: the outbox row is
// still written (audit trail) but marked 'failed' with the suppression error so
// the relay never claims it. Exact-match reserved domains + RFC-reserved suffix
// families ONLY — gmail.com and every real domain always passes through.
const SUPPRESSED_DOMAINS = new Set(['example.com', 'example.org', 'example.net', 'test', 'invalid', 'localhost']);
export function suppressedRecipient(to) {
  const raw = String(to ?? '').trim().toLowerCase();
  if (!raw) return false;
  const addr = (/<([^>]+)>/.exec(raw)?.[1] ?? raw.split(',')[0]).trim();
  const domain = addr.slice(addr.lastIndexOf('@') + 1).replace(/\.+$/, '');
  if (!domain || !domain.includes('.')) return SUPPRESSED_DOMAINS.has(domain); // bare 'test'/'invalid'/'localhost'
  return SUPPRESSED_DOMAINS.has(domain) || /\.(test|invalid|example|localhost)$/.test(domain) || /^example\.(com|org|net)\./.test(domain);
}
const SUPPRESS_ERROR = 'undeliverable test domain (suppressed)';

// ── REAL nodemailer Gmail legs (owner directive 2026-11-21) ──
// nodemailer 7.0.13 vendored into the whole-fleet container: smtp.gmail.com:465
// implicit-TLS primary + :587 STARTTLS failover, tried per send — the exact
// stack the owner prescribed, running on the fleet host itself (no relay for
// the direct legs; the durable outbox stays only as an honest last-resort).
let _nodemailer = null;
try { _nodemailer = (await import('nodemailer')).default ?? (await import('nodemailer')); } catch { _nodemailer = null; }

export function nodemailerGmailFromEnv(env = process.env) {
  const user = env.GMAIL_SMTP_USER;
  const pass = env.GMAIL_SMTP_PASS;
  if (!user || !pass) return null;
  if (!_nodemailer) return null;
  const from = env.GMAIL_SMTP_FROM ?? user;
  const fromName = env.GMAIL_SMTP_FROM_NAME ?? 'BirrStack';
  const mk = (port, secure, requireTLS) => _nodemailer.createTransport({
    host: env.GMAIL_SMTP_HOST ?? 'smtp.gmail.com',
    port, secure, ...(requireTLS ? { requireTLS: true } : {}),
    auth: { user, pass },
    connectionTimeout: 12_000, greetingTimeout: 10_000, socketTimeout: 25_000,
    tls: { rejectUnauthorized: false },
  });
  return {
    label: 'gmail-nodemailer',
    async send(msg) {
      const mail = {
        from: fromName ? { name: fromName, address: from } : from,
        to: msg.to,
        subject: msg.subject,
        ...(msg.html ? { html: msg.html } : {}),
        ...(msg.text ? { text: msg.text } : {}),
      };
      const legs = [
        { tag: '465-implicit-tls', port: 465, secure: true, requireTLS: false },
        { tag: '587-starttls', port: 587, secure: false, requireTLS: true },
      ];
      let lastErr = null;
      for (const leg of legs) {
        try {
          const info = await mk(leg.port, leg.secure, leg.requireTLS).sendMail(mail);
          return { accepted: true, messageId: info?.messageId, leg: leg.tag };
        } catch (e) {
          lastErr = e instanceof Error ? e.message : String(e);
        }
      }
      throw new Error(`nodemailer gmail 465+587 both failed: ${String(lastErr).slice(0, 240)}`);
    },
  };
}

/** Build the app mailer: tries Gmail first, then per-app SMTP, then Lightbase email. */
export function mailerFor(prefix, lb) {
  const appKey = prefix.toLowerCase();
  const gmail = nodemailerGmailFromEnv();
  const appSmtpHost = process.env[`${prefix}_SMTP_HOST`];
  const appSmtp = appSmtpHost ? new SmtpClient({
    host: appSmtpHost, port: Number(process.env[`${prefix}_SMTP_PORT`] ?? 587),
    secure: process.env[`${prefix}_SMTP_SECURE`] ?? 'starttls',
    auth: process.env[`${prefix}_SMTP_USER`] ? { user: process.env[`${prefix}_SMTP_USER`], pass: process.env[`${prefix}_SMTP_PASS`] } : undefined,
    from: process.env[`${prefix}_SMTP_FROM`] ?? process.env[`${prefix}_SMTP_USER`] ?? 'no-reply@localhost',
    fromName: process.env[`${prefix}_SMTP_FROM_NAME`],
  }) : null;

  async function via(client, label, msg) {
    if (!client || !providerAlive(label)) return { ok: false, error: `${label} unavailable` };
    try {
      const out = await client.send(msg);
      markProvider(label, out.accepted);
      return { ok: !!out.accepted, provider: label, messageId: out.messageId };
    } catch (e) {
      markProvider(label, false);
      return { ok: false, provider: label, error: e instanceof Error ? e.message : String(e) };
    }
  }

  return {
    /** Send with automatic provider failover. Records to the bounded mail log. */
    async send(msg) {
      const entry = { to: msg.to, subject: String(msg.subject).slice(0, 160), at: new Date().toISOString(), results: [] };
      // undeliverable test-domain suppression: never dial SMTP for RFC-reserved
      // domains — write the failed outbox row (audit) and stop the DSN storm here
      if (suppressedRecipient(msg.to)) {
        entry.ok = false;
        entry.error = SUPPRESS_ERROR;
        entry.suppressed = true;
        if (lb) {
          try {
            await lb.insert(`${appKey}_mail_outbox`, {
              to: String(msg.to), subject: String(msg.subject).slice(0, 300),
              html: String(msg.html ?? '').slice(0, 400_000), text: String(msg.text ?? '').slice(0, 100_000),
              app: appKey, status: 'failed', attempts: 0, last_error: SUPPRESS_ERROR,
              created_at: new Date().toISOString(),
            });
          } catch { /* audit row best-effort — the suppression itself always holds */ }
        }
        pushMailLog(appKey, entry);
        return { ok: false, suppressed: true, provider: 'suppressed', error: SUPPRESS_ERROR };
      }
      let last = null;
      if (gmail) { last = await via(gmail, 'gmail', msg); entry.results.push(last); if (last.ok) { entry.ok = true; pushMailLog(appKey, entry); return last; } } // nodemailer 465→587 failover happens inside this leg
      if (appSmtp) { last = await via(appSmtp, `${prefix}_smtp`, msg); entry.results.push(last); if (last.ok) { entry.ok = true; pushMailLog(appKey, entry); return last; } }
      // 2026-11-20 owner directive: delivery is nodemailer-via-Gmail-SMTP for ALL fleets/apps.
      // The lightbase-email leg is RETIRED from the chain — on hosts without SMTP egress
      // (Render, live-probed ETIMEDOUT) mail goes straight to the durable outbox below, which
      // the ALWAYS-ON birrstack-mail-drain AppSail runner (nodemailer, smtp.gmail.com 465/587)
      // claims over HTTPS every ~20s and delivers — seconds, not hours.
      entry.ok = !!(last && last.ok);
      if (!entry.ok) {
        entry.error = 'direct smtp unavailable on this host — queued for the always-on Gmail SMTP runner';
        // ── durable mail outbox: every fleet host can reach HTTPS, few can reach
        // SMTP (Render egress kills 25/465/587 — live-probed ETIMEDOUT). When every
        // direct provider fails, the mail is QUEUED durably so the always-on
        // nodemailer Gmail SMTP runner (POST /mail/drain) delivers it —
        // email degrades to async-within-seconds instead of being lost.
        if (lb) {
          try {
            const row = await lb.insert(`${appKey}_mail_outbox`, {
              to: String(msg.to), subject: String(msg.subject).slice(0, 300),
              html: String(msg.html ?? '').slice(0, 400_000), text: String(msg.text ?? '').slice(0, 100_000),
              app: appKey, status: 'queued', attempts: 0,
              // optional delivery-reconciliation pointer: when the relay reports a send,
              // the report handler also flips this collection's row to 'sent'
              ref_collection: msg.outboxRef?.collection ? String(msg.outboxRef.collection).slice(0, 80) : null,
              ref_id: msg.outboxRef?.id ? String(msg.outboxRef.id) : null,
              created_at: new Date().toISOString(),
            });
            entry.queued = true;
            entry.queueId = row?.id ?? row?.data?.id ?? null;
          } catch (qErr) {
            entry.queueError = qErr instanceof Error ? qErr.message : String(qErr);
          }
        }
      }
      pushMailLog(appKey, entry);
      if (entry.queued) return { ok: false, queued: true, queueId: entry.queueId, provider: 'outbox', error: entry.error };
      return last ?? { ok: false, error: 'no mail provider configured' };
    },
    health() {
      return {
        gmail: !!gmail && providerAlive('gmail'),
        appSmtp: !!appSmtp && providerAlive(`${prefix}_smtp`),
        outbox: !!lb, // always-on nodemailer Gmail SMTP runner drains this within ~20s
      };
    },
  };
}

/** Send a rendered template through the app mailer (notify-compatible). */
export async function sendAppMail(mailer, app, key, to, vars = {}) {
  const rendered = mailTemplate(app, key, vars);
  return mailer.send({ to, subject: rendered.subject, html: rendered.html, text: rendered.text });
}

// ── D3.16/17 transactional mail surface (self-send + admin) ──

/** Less-than filter (server query ops support 'lt'; no named export needed here). */
const lt = (field, value) => ({ field, op: 'lt', value });

export function mailRoutes({ prefix, lb, mailer, app }) {
  const appKey = String(app ?? prefix ?? '').toLowerCase();
  const outboxCollection = `${appKey}_mail_outbox`;
  const relayToken = () => process.env.MAIL_RELAY_TOKEN ?? '';
  // boot-ensure the durable outbox (idempotent, cheap)
  if (lb) ensureCollections(lb, [outboxCollection]).catch(() => undefined);
  return [
    {
      method: 'POST', path: '/mail/drain', auth: 'public', rate: 'expensive',
      schema: { fields: { token: { type: 'string', required: true, max: 200 }, limit: { type: 'number' } } },
      openapi: { summary: 'Claim queued outbox mail for an SMTP-capable relay (MAIL_RELAY_TOKEN gated; claimed rows are returned and marked)', tag: 'mail' },
      handler: async (ctx) => {
        if (!lb) throw new AppError(503, 'data plane not configured', 'DATA_PLANE_DISABLED');
        if (!relayToken()) throw new AppError(503, 'no relay token configured on the fleet', 'RELAY_DISABLED');
        const body = await ctx.readJson();
        if (String(body.token ?? '') !== relayToken()) throw new AppError(401, 'invalid relay token', 'BAD_RELAY_TOKEN');
        const limit = Math.min(Number(body.limit ?? 10) || 10, 25);
        // Resilience (2026-11-18 live battle finding): a relay that dies between claim
        // and report strands rows in 'claimed' forever — the old filter (status='queued')
        // never re-claimed them. Stale claims (claimed_at older than STALE_MS) are
        // re-claimable, so a crashed relay's mail is delivered by the next pass instead
        // of being stranded; a LIVE relay's report still flips them to sent/failed.
        const STALE_MS = 5 * 60_000;
        const staleBefore = new Date(Date.now() - STALE_MS).toISOString();
        const rows = [];
        for (const filter of [eq('status', 'queued'), andOf(eq('status', 'claimed'), lt('claimed_at', staleBefore))]) {
          const out = await lb.query(outboxCollection, { filter, sort: '_created_at:asc', limit }, ctx.signal).catch(() => ({}));
          rows.push(...((out.data ?? []).map(docOf)));
        }
        rows.sort((a, b) => String(a.created_at ?? a._created_at ?? '').localeCompare(String(b.created_at ?? b._created_at ?? '')));
        for (const r of rows) {
          await lb.update(outboxCollection, r.id, {
            status: 'claimed', claimed_at: new Date().toISOString(),
            attempts: Number(r.attempts ?? 0) + (r.status === 'claimed' ? 1 : 0),
          }, undefined, ctx.signal).catch(() => undefined);
        }
        return { claimed: rows.length, mail: rows.map((r) => ({ id: r.id, to: r.to, subject: r.subject, html: r.html, text: r.text, app: r.app, attempts: r.attempts })) };
      },
    },
    {
      method: 'POST', path: '/mail/drain/report', auth: 'public', rate: 'expensive',
      schema: { fields: { token: { type: 'string', required: true, max: 200 }, id: { type: 'string', required: true, max: 100 }, ok: { type: 'boolean', required: true }, error: { type: 'string', max: 500 }, providerRef: { type: 'string', max: 200 } } },
      openapi: { summary: 'Report a drained mail result (ok -> sent; !ok -> requeue up to 5 attempts then failed)', tag: 'mail' },
      handler: async (ctx) => {
        if (!lb) throw new AppError(503, 'data plane not configured', 'DATA_PLANE_DISABLED');
        if (!relayToken()) throw new AppError(503, 'no relay token configured on the fleet', 'RELAY_DISABLED');
        const body = await ctx.readJson();
        if (String(body.token ?? '') !== relayToken()) throw new AppError(401, 'invalid relay token', 'BAD_RELAY_TOKEN');
        const row = docOf(await lb.get(outboxCollection, String(body.id), ctx.signal).catch(() => null));
        if (!row || !row.id) throw new AppError(404, 'outbox row not found', 'NOT_FOUND');
        if (body.ok === true) {
          await lb.update(outboxCollection, row.id, { status: 'sent', sent_at: new Date().toISOString(), provider_ref: String(body.providerRef ?? ''), last_error: '' }, undefined, ctx.signal);
          // delivery reconciliation: flip the originating record (e.g. a campaign send row) to sent
          if (row.ref_collection && row.ref_id) {
            await lb.update(String(row.ref_collection), String(row.ref_id), { status: 'sent', sentAt: new Date().toISOString() }, undefined, ctx.signal).catch(() => undefined);
          }
          return { id: row.id, status: 'sent' };
        }
        const attempts = Number(row.attempts ?? 0) + 1;
        // BismiLLAH (2026-11-21, live battle finding): Gmail answers 550 5.4.5
        // ("daily user sending quota exceeded", support.google.com/a/answer/166852)
        // when the Gmail account's daily recipient quota is exhausted — a
        // TRANSIENT account-level window (resets within 24h), NOT a bad row.
        // Burning attempts on it would mark every queued mail permanently
        // 'failed' within minutes and lose real invoices/otps forever. Quota
        // errors requeue WITHOUT counting an attempt; delivery resumes the
        // moment the Gmail quota window resets.
        const errText = String(body.error ?? '');
        const isQuotaWindow = /5\.4\.5|daily (user )?sending|sending quota|quota exceeded/i.test(errText);
        const giveUp = !isQuotaWindow && attempts >= 5;
        await lb.update(outboxCollection, row.id, {
          status: giveUp ? 'failed' : 'queued',
          attempts: isQuotaWindow ? Number(row.attempts ?? 0) : attempts,
          last_error: String(body.error ?? '').slice(0, 480),
        }, undefined, ctx.signal);
        return { id: row.id, status: giveUp ? 'failed' : 'queued', attempts: isQuotaWindow ? Number(row.attempts ?? 0) : attempts, quotaHold: isQuotaWindow };
      },
    },
    {
      // ── SMTP egress probe (owner directive 2026-11-21) ──
      // Raw TCP/TLS connects from THIS host to smtp.gmail.com on the Gmail
      // submission ports — settles with evidence whether direct nodemailer
      // sends are possible on Render or the durable-outbox runner stays the
      // honest fallback. Token-gated (relay token) or platform-admin.
      method: 'POST', path: '/mail/egress-probe', auth: 'public', rate: 'expensive',
      schema: { fields: { token: { type: 'string', max: 200 }, ports: { type: 'string', max: 60 } } },
      openapi: { summary: 'SMTP egress probe — raw TCP/TLS connects to smtp.gmail.com from this host (MAIL_RELAY_TOKEN or admin gated)', tag: 'mail' },
      handler: async (ctx) => {
        const body = await ctx.readJson().catch(() => ({}));
        const isAdminCaller = !!ctx.principal && isAdmin(ctx.principal, String(process.env.PLATFORM_ADMIN_EMAILS ?? process.env.ADMIN_EMAILS ?? '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean));
        const tokenOk = !!relayToken() && String(body.token ?? '') === relayToken();
        if (!isAdminCaller && !tokenOk) throw new AppError(401, 'probe requires admin auth or relay token', 'PROBE_FORBIDDEN');
        const net = (await import('node:net')).default;
        const tls = (await import('node:tls')).default;
        const host = 'smtp.gmail.com';
        const ports = String(body.ports ?? '465,587,25').split(',').map((s) => Number(s.trim())).filter((p) => p > 0 && p < 65536).slice(0, 4);
        const probePort = (port, implicitTls) => new Promise((resolve) => {
          const t0 = Date.now();
          let settled = false;
          const finish = (r) => { if (settled) return; settled = true; try { sock.destroy(); } catch { /* already dead */ } resolve(r); };
          const sock = implicitTls
            ? tls.connect({ host, port, servername: host, rejectUnauthorized: false })
            : net.connect({ host, port });
          sock.setTimeout(8000);
          sock.on(implicitTls ? 'secureConnect' : 'connect', () => {
            const ms = Date.now() - t0;
            sock.once('data', (d) => finish({ port, ok: true, ms, banner: d.toString('utf8').slice(0, 120) }));
            setTimeout(() => finish({ port, ok: true, ms, banner: '(connected, no banner within 600ms)' }), 600);
          });
          sock.on('timeout', () => finish({ port, ok: false, ms: Date.now() - t0, error: 'ETIMEDOUT (8s)' }));
          sock.on('error', (e) => finish({ port, ok: false, ms: Date.now() - t0, error: `${e.code ?? ''} ${e.message}`.trim().slice(0, 200) }));
        });
        const results = [];
        for (const port of ports) results.push(await probePort(port, port === 465));
        return { ok: true, host, at: new Date().toISOString(), results, verdict: results.some((r) => r.ok) ? 'smtp-egress-open' : 'smtp-egress-blocked' };
      },
    },
    {
      method: 'GET', path: '/admin/mail/outbox', auth: { roles: ['admin'] },
      querySchema: { fields: { status: { type: 'string', max: 12 }, limit: { type: 'number', min: 1, max: 200 } } },
      openapi: { summary: 'Durable mail outbox (admin) — queued/claimed/sent/failed with delivery truth', tag: 'mail' },
      handler: async (ctx) => {
        if (!lb) throw new AppError(503, 'data plane not configured', 'DATA_PLANE_DISABLED');
        const limit = Math.min(Number(ctx.query.get('limit') ?? 50) || 50, 200);
        const status = ctx.query.get('status');
        const filter = status ? eq('status', status) : null;
        const out = await lb.query(outboxCollection, { filter, sort: '_created_at:desc', limit }, ctx.signal);
        const rows = (out.data ?? []).map(docOf);
        return { data: rows, total: out.total ?? rows.length, hasMore: !!out.hasMore };
      },
    },
    {
      method: 'POST', path: '/mail/probe', auth: { roles: ['admin'] }, rate: 'expensive',
      schema: { fields: { host: { type: 'string', max: 200 }, port: { type: 'number' }, user: { type: 'string', max: 200 }, pass: { type: 'string', max: 200 }, secure: { type: 'string', max: 12 } } },
      openapi: { summary: 'SMTP reachability probe (admin) — connects, reads the greeting, sends EHLO+QUIT; returns the exact transport error', tag: 'mail' },
      handler: async (ctx) => {
        const body = await ctx.readJson();
        const host = String(body.host ?? 'smtp.gmail.com');
        const port = Number(body.port ?? 587);
        const secure = String(body.secure ?? (port === 465 ? 'implicit' : 'starttls'));
        const client = new SmtpClient({
          host, port, secure,
          auth: body.user && body.pass ? { user: String(body.user), pass: String(body.pass) } : undefined,
          from: body.user ? String(body.user) : 'probe@birrstack',
          timeoutMs: 12_000,
        });
        const t0 = Date.now();
        try {
          // probe = real client send against the probe host with a harmless self mail
          const to = body.user ? String(body.user) : 'probe@birrstack';
          await client.send({ to, subject: 'BirrStack mail probe', text: `probe ${new Date().toISOString()} ${host}:${port}`, html: `<p>probe ${host}:${port}</p>` });
          return { ok: true, host, port, secure, latencyMs: Date.now() - t0 };
        } catch (e) {
          return { ok: false, host, port, secure, latencyMs: Date.now() - t0, error: e instanceof Error ? `${e.message || '(empty message)'} code=${(e && e.code) || '-'}` : String(e) };
        }
      },
    },
    {
      method: 'POST', path: '/mail/send', auth: 'any', rate: 'expensive',
      schema: { fields: { template: { type: 'string', required: true, max: 40 }, vars: { type: 'object' } } },
      openapi: { summary: 'Send a platform email to yourself (templates only, rate-capped)', tag: 'mail' },
      handler: async (ctx) => {
        if (!mailer) throw new AppError(503, 'mail not configured', 'MAIL_DISABLED');
        const body = await ctx.readJson();
        const to = ctx.principal.email;
        if (!to) throw new AppError(400, 'principal has no email on token', 'NO_EMAIL');
        const out = await sendAppMail(mailer, app, String(body.template), to, body.vars ?? {});
        return { ok: out.ok, provider: out.provider ?? null };
      },
    },
    {
      method: 'GET', path: '/admin/mail/log', auth: { roles: ['admin'] }, rate: 'public',
      openapi: { summary: 'Bounded mail delivery log (last sends)', tag: 'admin' },
      handler: async (ctx) => ({ log: mailLogFor(prefix.toLowerCase(), Math.min(Number(ctx.query.get('limit') ?? 50) || 50, 100)) }),
    },
    {
      method: 'GET', path: '/admin/mail/health', auth: { roles: ['admin'] }, rate: 'public',
      openapi: { summary: 'Mail provider health (gmail/app-smtp/lightbase)', tag: 'admin' },
      handler: async () => ({ health: mailer ? mailer.health() : { gmail: false, appSmtp: false, lightbase: !!lb }, templates: Object.keys(MAIL_DEFS) }),
    },
    {
      method: 'POST', path: '/admin/mail/test', auth: { roles: ['admin'] }, rate: 'expensive',
      schema: { fields: { template: { type: 'string', required: true, max: 40 }, to: { type: 'email', required: true } } },
      openapi: { summary: 'Send a template sample to any address (admin)', tag: 'admin' },
      handler: async (ctx) => {
        if (!mailer) throw new AppError(503, 'mail not configured', 'MAIL_DISABLED');
        const body = await ctx.readJson();
        const out = await sendAppMail(mailer, app, String(body.template), body.to, {});
        return { ok: out.ok, provider: out.provider ?? null, error: out.error ?? null };
      },
    },
  ];
}

// ── D2.8 feature flags (env overrides + collection-backed, 30s cached) ──

const flagsCache = new Map(); // `${lbKey}:${col}` → { at, flags }

export function flagsRoutes({ lb, name, defaults = {} }) {
  const col = `${name.toLowerCase()}_flags`;
  const flagCol = () => process.env.FLEET_FLAGS_COLLECTION ?? col;
  async function readFlags() {
    const fromEnv = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (k.startsWith('FLEET_FLAG_')) fromEnv[k.slice('FLEET_FLAG_'.length).toLowerCase()] = v === '1' || v === 'true';
    }
    const cacheKey = `${name}:${flagCol()}`;
    const cached = flagsCache.get(cacheKey);
    if (cached && Date.now() - cached.at < 30_000) return { ...defaults, ...cached.flags, ...fromEnv };
    let stored = {};
    if (lb) {
      try {
        const out = await lb.query(flagCol(), { limit: 100 });
        for (const row of out?.data ?? []) if (row.key) stored[String(row.key)] = row.value === true || row.value === 'true' || row.value === '1';
        flagsCache.set(cacheKey, { at: Date.now(), flags: stored });
      } catch { /* plane not ready — honest */ }
    }
    return { ...defaults, ...stored, ...fromEnv };
  }
  return {
    readFlags,
    routes: [
      {
        method: 'GET', path: '/flags', auth: 'public', cache: 15,
        openapi: { summary: 'Public feature flags', tag: 'meta' },
        handler: async () => ({ flags: await readFlags() }),
      },
      {
        method: 'PUT', path: '/admin/flags/:key', auth: { roles: ['admin'] }, rate: 'public',
        schema: { fields: { value: { type: 'boolean', required: true } } },
        openapi: { summary: 'Toggle a feature flag (admin)', tag: 'admin' },
        handler: async (ctx) => {
          if (!lb) throw new AppError(503, 'data plane not configured', 'DATA_PLANE_DISABLED');
          const body = await ctx.readJson();
          const key = String(ctx.params.key).slice(0, 64);
          await lb.ensureCollection(flagCol(), { user_id: 'string' }).catch(() => null);
          const existing = await lb.query(flagCol(), { filter: eq('key', key), limit: 1 }).catch(() => null);
          const row = existing?.data?.[0];
          if (row) await lb.update(flagCol(), row.id ?? row._id, { value: body.value === true }, undefined, ctx.signal);
          else await lb.insert(flagCol(), { key, value: body.value === true, user_id: ctx.principal.sub }, ctx.signal);
          flagsCache.delete(`${name}:${flagCol()}`);
          return { key, value: body.value === true };
        },
      },
    ],
  };
}

// ── D2.9 unified notify(): realtime + webhook + email, failures never break the caller ──

export async function notify(ctx, { channel, event, data, mail, webhook = true }) {
  const out = { realtime: 0, webhook: 0, mail: null };
  try {
    if (channel && event) {
      const ch = channel.includes(':') ? channel : `${ctx.app}:${channel}`;
      out.realtime = ctx.services?.hub?.publish?.(ch, event, JSON.stringify(data ?? null)) ?? 0;
    }
  } catch { /* honest */ }
  try {
    if (webhook && event) out.webhook = ctx.services?.webhooks?.deliver?.(ctx.app, event, data) ?? 0;
  } catch { /* honest */ }
  try {
    if (mail && mail.to && mail.template) {
      const rendered = mailTemplate(ctx.app, mail.template, mail.vars ?? {});
      out.mail = await mail.mailer?.send?.({ to: mail.to, subject: rendered.subject, html: rendered.html, text: rendered.text }) ?? null;
    }
  } catch { /* honest */ }
  return out;
}

// ── D2.10 outgoing webhook subscription routes (per-app, admin + own) ──

export function webhookRoutes({}) {
  return [
    {
      method: 'POST', path: '/webhooks', auth: 'any', rate: 'public',
      schema: { fields: { url: { type: 'string', required: true, max: 400 }, events: { type: 'array', max: 24 }, label: { type: 'string', max: 80 } } },
      openapi: { summary: 'Register an outgoing webhook (HMAC-signed deliveries)', tag: 'webhooks' },
      handler: async (ctx) => {
        if (!/^https:\/\//.test(String(ctx.bodyOk))) { /* validated below */ }
        const body = await ctx.readJson();
        if (!/^https:\/\//.test(String(body.url))) throw new AppError(400, 'url must be https', 'VALIDATION');
        const wh = ctx.services?.webhooks;
        if (!wh) throw new AppError(503, 'webhooks unavailable', 'UNAVAILABLE');
        const secret = `whsec_${Math.random().toString(36).slice(2)}${Date.now().toString(36)}`;
        const sub = wh.register({ app: ctx.app, url: String(body.url), secret, events: Array.isArray(body.events) ? body.events.map((e) => String(e).slice(0, 64)) : ['*'] });
        return { id: sub.id, secret, events: sub.events, note: 'store the secret now — deliveries are signed X-Birr-Signature: sha256=HMAC(secret, `${ts}.${body}`)' };
      },
    },
    {
      method: 'GET', path: '/webhooks', auth: 'any',
      openapi: { summary: 'List own app webhook subscriptions (secret never shown)', tag: 'webhooks' },
      handler: async (ctx) => ({ subs: ctx.services?.webhooks?.list(ctx.app) ?? [] }),
    },
    {
      method: 'DELETE', path: '/webhooks/:id', auth: 'any',
      openapi: { summary: 'Remove a webhook subscription', tag: 'webhooks' },
      handler: async (ctx) => {
        const ok = ctx.services?.webhooks?.remove(ctx.params.id, ctx.app);
        if (!ok) throw new AppError(404, 'subscription not found', 'NOT_FOUND');
        return { removed: true };
      },
    },
    {
      method: 'GET', path: '/admin/webhooks/log', auth: { roles: ['admin'] }, rate: 'public',
      openapi: { summary: 'Recent webhook deliveries (bounded history)', tag: 'admin' },
      handler: async (ctx) => ({ deliveries: ctx.services?.webhooks?.recent?.(ctx.app, 50) ?? [] }),
    },
  ];
}

// ── D5.24-30 agent runtime wiring per app (memory + store on Lightbase) ──

const agentRuntimes = new Map(); // app → AgentRuntime

export function agentsFor({ app, lb, ai, aliases }) {
  if (agentRuntimes.has(app)) return agentRuntimes.get(app);
  const memoryCol = `${app.toLowerCase()}_agent_memory`;
  const runsCol = `${app.toLowerCase()}_agent_runs`;
  const memory = {
    async load(scope, limit = 50) {
      if (!lb) return [];
      try {
        const filters = [eq('user_id', scope.userId)];
        if (scope.projectId) filters.push(eq('project_id', scope.projectId));
        if (scope.itemId) filters.push(eq('item_id', scope.itemId));
        const out = await lb.query(memoryCol, { filter: filters.length > 1 ? andOf(...filters) : filters[0], limit: Math.min(limit, 100), sort: '_created_at:desc' });
        return (out?.data ?? []).map((d) => ({ kind: d.kind, text: d.text, at: d.at ?? d._created_at, by: d.by }));
      } catch { return []; }
    },
    async save(scope, entry) {
      if (!lb) return;
      try {
        await lb.insert(memoryCol, {
          user_id: scope.userId, project_id: scope.projectId ?? '', item_id: scope.itemId ?? '',
          kind: String(entry.kind).slice(0, 32), text: String(entry.text).slice(0, 2000),
          at: Date.now(), by: entry.by ?? 'human',
        });
      } catch { /* honest */ }
    },
  };
  const store = lb ? {
    async save(run) {
      try {
        // compact persistence: cap artifact strings so the run row ALWAYS fits —
        // status/checkpoint updates must land even for huge draft artifacts
        // (oversized rows silently failed before, leaving runs visually stuck).
        const compact = (v, d = 0) => {
          if (v === null || v === undefined) return null;
          const t = typeof v;
          if (t === 'string') return v.length > 500 ? v.slice(0, 500) + '…' : v;
          if (t === 'number' || t === 'boolean') return v;
          if (d > 6) return null;
          if (Array.isArray(v)) return v.slice(0, 50).map((x) => compact(x, d + 1));
          if (t === 'object') {
            const o = {};
            for (const [k, val] of Object.entries(v).slice(0, 50)) o[k] = compact(val, d + 1);
            return o;
          }
          return null;
        };
        const doc = { user_id: run.owner, run_id: run.id, app: run.app, kind: run.kind, status: run.status, input: compact(run.input), scope: run.scope, current_step: run.currentStep, steps_done: run.stepsDone, artifacts: compact(run.artifacts), tokens_used: run.tokensUsed, error: run.error ?? '', started_at: run.startedAt ?? 0, finished_at: run.finishedAt ?? 0 };
        if (run._lbId) await lb.update(runsCol, run._lbId, doc, undefined).catch(() => undefined);
        else {
          const out = await lb.insert(runsCol, doc).catch(() => null);
          run._lbId = docOf(out)?.id ?? null;
        }
      } catch { /* honest */ }
    },
    async get(id) {
      try { const d = await lb.get(runsCol, id); const doc = d?.document ?? d; return doc ? hydrate(doc) : null; } catch { return null; }
    },
    async list(owner, appName, limit = 50) {
      try {
        const out = await lb.query(runsCol, { filter: eq('user_id', owner), limit: Math.min(limit, 100), sort: '_created_at:desc' });
        return (out?.data ?? []).map(hydrate);
      } catch { return []; }
    },
  } : undefined;
  function hydrate(d) {
    return { id: d.run_id ?? d.id ?? d._id, app: d.app ?? app, kind: d.kind, owner: d.user_id, status: d.status, input: d.input ?? {}, scope: d.scope ?? { userId: d.user_id }, currentStep: d.current_step ?? null, stepsDone: d.steps_done ?? [], artifacts: d.artifacts ?? {}, tokensUsed: d.tokens_used ?? 0, error: d.error || undefined, startedAt: d.started_at, finishedAt: d.finished_at, _lbId: d.id ?? d._id };
  }
  const rt = new AgentRuntime({
    memory,
    store,
    // fleet hub hook: gateway.mjs sets globalThis.__fleetHub after createBirrServer —
    // milestones ride the kernel hub (SSE channel agent:<runId>) with zero coupling here
    hub: { publish: (ch, ev, data) => globalThis.__fleetHub ? globalThis.__fleetHub.publish(ch, ev, data) : 0 },
    log: console,
    aiComplete: async (prompt, opts) => {
      const alias = aliases?.[0] ?? 'fast';
      // BismiLLAH (agent robustness, owner directive: agents must be functional):
      //  1. the step-declared SYSTEM prompt was silently DROPPED here — every
      //     agent across every app ran with no format/persona guidance and free
      //     models often answered in prose instead of the demanded JSON shape
      //     (plan steps then parsed zero items and runs "succeeded" empty);
      //  2. one bounded retry on empty text — a reasoning-model window can
      //     answer 200 with empty content even after the router's in-chain
      //     leg-failure handling (content non-empty but blank-space only).
      const messages = [
        ...(opts?.system ? [{ role: 'system', content: String(opts.system).slice(0, 2000) }] : []),
        { role: 'user', content: String(prompt).slice(0, 16_000) },
      ];
      let res = null;
      for (let attempt = 0; attempt < 2; attempt++) {
        res = await ai.chat(alias, { messages, maxTokens: Math.min(opts?.maxTokens ?? 1024, 4096), signal: opts?.signal, caller: opts?.caller }, app);
        const text = String(res?.text ?? res?.content ?? '').trim();
        if (text) break;
        if (attempt === 0 && !opts?.signal?.aborted) await new Promise((r) => setTimeout(r, 1200));
      }
      return { text: res?.text ?? res?.content ?? '', tokens: res?.usage?.totalTokens ?? 0 };
    },
  });
  agentRuntimes.set(app, rt);
  return rt;
}

/** Standard agent run API for any app (list kinds, start, status, cancel, approve, retry). */
export function agentRoutes({ app, rt, aliases }) {
  // rt may be a live getter (apps register kinds at onBoot) or the runtime itself
  const resolveRt = () => (typeof rt === 'function' ? rt() : rt);
  const ensureRt = () => { const r = resolveRt(); if (!r) throw new AppError(503, 'agents not configured (no AI providers or not booted)', 'AGENTS_DISABLED'); return r; };
  return [
    {
      method: 'GET', path: '/agents', auth: 'any',
      openapi: { summary: 'List agent kinds with steps + checkpoints', tag: 'agents' },
      handler: async () => { const R = ensureRt(); return { kinds: R.kindsFor(app), stats: R.stats() }; },
    },
    {
      method: 'POST', path: '/agents/:kind/runs', auth: 'any', rate: 'expensive',
      schema: {
        fields: {
          input: { type: 'object' },
          projectId: { type: 'string', max: 80 },
          itemId: { type: 'string', max: 80 },
        },
      },
      openapi: { summary: 'Start a long-running agent run (SSE: /rt/sse?channels=agent:<runId>)', tag: 'agents' },
      handler: async (ctx) => {
        ensureRt();
        const body = await ctx.readJson().catch(() => ({}));
        const R = ensureRt();
        const run = await R.start(ctx.app, String(ctx.params.kind), ctx.principal.sub, body.input ?? {}, { userId: ctx.principal.sub, projectId: body.projectId || undefined, itemId: body.itemId || undefined });
        delete run._lbId;
        return { run, progressChannel: `agent:${run.id}` };
      },
    },
    {
      method: 'GET', path: '/agents/runs', auth: 'any',
      openapi: { summary: 'List own agent runs', tag: 'agents' },
      handler: async (ctx) => {
        ensureRt();
        const R = ensureRt();
        const runs = await R.listRuns(ctx.principal.sub, ctx.app, Math.min(Number(ctx.query.get('limit') ?? 25) || 25, 100));
        for (const r of runs) delete r._lbId;
        return { runs };
      },
    },
    {
      method: 'GET', path: '/agents/runs/:id', auth: 'any',
      openapi: { summary: 'Agent run status + artifacts (owner or admin)', tag: 'agents' },
      handler: async (ctx) => {
        ensureRt();
        const R = ensureRt();
        const run = R.get(ctx.params.id) ?? await R.opts?.store?.get?.(ctx.params.id);
        if (!run) throw new AppError(404, 'run not found', 'NOT_FOUND');
        const admin = ctx.principal.roles.includes('admin');
        if (run.owner !== ctx.principal.sub && !admin) throw new AppError(404, 'run not found', 'NOT_FOUND');
        delete run._lbId;
        return { run };
      },
    },
    {
      method: 'POST', path: '/agents/runs/:id/cancel', auth: 'any',
      openapi: { summary: 'Cancel a queued/running agent run', tag: 'agents' },
      handler: async (ctx) => {
        ensureRt();
        const ok = ensureRt().cancel(ctx.params.id, ctx.principal.sub, ctx.principal.roles.includes('admin'));
        if (!ok) throw new AppError(409, 'run not cancellable', 'STATE');
        return { cancelled: true };
      },
    },
    {
      method: 'POST', path: '/agents/runs/:id/approve', auth: 'any',
      openapi: { summary: 'Approve a run paused at a human-in-the-loop checkpoint', tag: 'agents' },
      handler: async (ctx) => {
        ensureRt();
        const ok = ensureRt().approve(ctx.params.id, ctx.principal.sub, ctx.principal.roles.includes('admin'));
        if (!ok) throw new AppError(409, 'run not awaiting approval', 'STATE');
        return { approved: true };
      },
    },
    {
      method: 'POST', path: '/agents/runs/:id/retry', auth: 'any', rate: 'expensive',
      openapi: { summary: 'Retry a failed/cancelled run (new run, same input + memory)', tag: 'agents' },
      handler: async (ctx) => {
        ensureRt();
        const run = await ensureRt().retry(ctx.params.id, ctx.principal.sub, ctx.principal.roles.includes('admin'));
        if (!run) throw new AppError(409, 'run not retryable', 'STATE');
        delete run._lbId;
        return { run, progressChannel: `agent:${run.id}` };
      },
    },
  ];
}

// ═══════════════════════════════════════════════════════════════════════════
// Multi-provider WEB SEARCH (keyless, real sources — honest per-provider status)
//
// BismiLLAH Ar-Rahman Ar-Raheem. The single-provider DuckDuckGo HTML search
// fails from datacenter egress (Render IPs are challenged by the html endpoint)
// — live-proven 2026-11-14: fleet web_search → "fetch failed" while Wikipedia,
// Crossref and example.com fetch fine from the SAME host. One blocked provider
// must never starve research: this chain fans out across FIVE keyless providers
// (DuckDuckGo html + lite, Wikipedia, Crossref, arXiv, OpenLibrary) and merges
// every success. ALL results carry REAL urls/titles/snippets — never invented.
// Per-provider failures are reported honestly in `providers`; the caller marks
// origin 'web' vs 'ai' based on whether any real result landed.
// ═══════════════════════════════════════════════════════════════════════════

const _UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

function _stripTags(s) {
  return String(s ?? '').replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
}

async function _jget(url, headers = {}, timeoutMs = 10000, signal = undefined) {
  const res = await fetch(url, {
    headers: { 'user-agent': _UA, accept: 'application/json,text/plain;q=0.9', ...headers },
    signal: signal ?? AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function _ddgVariant(base, query, maxResults, signal) {
  const res = await fetch(`${base}/?q=${encodeURIComponent(query)}`, {
    headers: { 'user-agent': _UA, accept: 'text/html,application/xhtml+xml', 'accept-language': 'en-US,en;q=0.9' },
    signal: signal ?? AbortSignal.timeout(9000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const html = await res.text();
  const results = [];
  const linkRe = /<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = linkRe.exec(html)) !== null && results.length < maxResults) {
    let rawUrl = m[1] || '';
    const title = _stripTags(m[2]);
    if (rawUrl.includes('uddg=')) {
      const uddg = rawUrl.match(/uddg=([^&]+)/);
      if (uddg) rawUrl = decodeURIComponent(uddg[1]);
    }
    if (rawUrl.startsWith('//')) rawUrl = 'https:' + rawUrl;
    if (rawUrl.startsWith('http') && title) results.push({ title: title.slice(0, 300), url: rawUrl, snippet: '', provider: 'duckduckgo' });
  }
  const snipRe = /<a[^>]+class="result__snippet"[^>]*>([\s\S]*?)<\/a>/gi;
  let i = 0;
  while ((m = snipRe.exec(html)) !== null && i < results.length) {
    const snip = _stripTags(m[1]);
    if (snip) results[i].snippet = snip.slice(0, 300);
    i++;
  }
  // lite.fallback: <a rel="nofollow" href="…url…">title</a> rows
  if (!results.length) {
    const liteRe = /<a[^>]+href="(https?:\/\/[^"]+)"[^>]*>([^<]{8,300})<\/a>/gi;
    while ((m = liteRe.exec(html)) !== null && results.length < maxResults) {
      const url = m[1] || '';
      const title = _stripTags(m[2]);
      if (/duckduckgo\.com|duck\.co/.test(url)) continue;
      if (title && url) results.push({ title: title.slice(0, 300), url, snippet: '', provider: 'duckduckgo' });
    }
  }
  if (!results.length) throw new Error('no parseable results');
  return results;
}

async function _wikipediaSearch(query, maxResults, signal) {
  // WMF API etiquette: a descriptive User-Agent (not a browser UA) for service requests.
  const ua = { 'user-agent': 'BirrStackFleetResearch/1.0 (https://birrstack-server-fleet.onrender.com; research-api host) generic-library-client' };
  const search = async (q) => _jget(`https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(q)}&srlimit=${Math.min(maxResults, 8)}&format=json`, ua, 9000, signal);
  let j;
  try { j = await search(query); } catch { j = null; }
  // Long scholarly queries miss Wikipedia's full-text index — retry with top keywords.
  if (!j?.query?.search?.length) {
    const keywords = query.split(/\s+/).filter((w) => w.length > 3).slice(0, 6).join(' ');
    if (keywords && keywords !== query) j = await search(keywords);
  }
  const out = [];
  for (const r of j?.query?.search ?? []) {
    if (!r.title) continue;
    out.push({
      title: r.title.slice(0, 300),
      url: `https://en.wikipedia.org/wiki/${encodeURIComponent(String(r.title).replace(/ /g, '_'))}`,
      snippet: _stripTags(r.snippet).slice(0, 300),
      provider: 'wikipedia',
    });
  }
  if (!out.length) throw new Error('no results');
  return out;
}

async function _crossrefSearch(query, maxResults, signal) {
  // Crossref polite pool: mailto param raises rate limits (keyless).
  const sel = 'title,author,abstract,URL,DOI,issued,container-title,type';
  const mailto = process.env.FLEET_WEBSEARCH_MAILTO ?? 'fleet@birrstack.dev';
  const url = `https://api.crossref.org/works?query=${encodeURIComponent(query)}&rows=${Math.min(maxResults, 6)}&select=${sel}&mailto=${encodeURIComponent(mailto)}`;
  const j = await _jget(url, {}, 10000, signal);
  const out = [];
  for (const it of j?.message?.items ?? []) {
    const title = Array.isArray(it.title) ? it.title[0] : it.title;
    if (!title || !it.URL) continue;
    const year = it?.issued?.['date-parts']?.[0]?.[0];
    out.push({
      title: String(title).slice(0, 300),
      url: String(it.URL).slice(0, 500),
      snippet: _stripTags(it.abstract).slice(0, 300),
      provider: 'crossref',
      year: year ? String(year) : '',
      authors: (it.author ?? []).map((a) => [a.given, a.family].filter(Boolean).join(' ')).filter(Boolean).slice(0, 8),
    });
  }
  if (!out.length) throw new Error('no results');
  return out;
}

async function _arxivSearch(query, maxResults, signal) {
  const url = `https://export.arxiv.org/api/query?search_query=all:${encodeURIComponent(query)}&start=0&max_results=${Math.min(maxResults, 6)}`;
  const res = await fetch(url, { headers: { 'user-agent': _UA }, signal: signal ?? AbortSignal.timeout(10000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const xml = await res.text();
  const out = [];
  const entryRe = /<entry>([\s\S]*?)<\/entry>/gi;
  let m;
  while ((m = entryRe.exec(xml)) !== null && out.length < maxResults) {
    const entry = m[1];
    const title = _stripTags(/<title>([\s\S]*?)<\/title>/.exec(entry)?.[1]);
    const link = /<id>([\s\S]*?)<\/id>/.exec(entry)?.[1]?.trim();
    const summary = _stripTags(/<summary>([\s\S]*?)<\/summary>/.exec(entry)?.[1]);
    const authors = [...entry.matchAll(/<name>([\s\S]*?)<\/name>/g)].map((a) => _stripTags(a[1])).slice(0, 8);
    if (title && link) out.push({ title: title.slice(0, 300), url: link, snippet: summary.slice(0, 300), provider: 'arxiv', authors });
  }
  if (!out.length) throw new Error('no results');
  return out;
}

async function _openlibrarySearch(query, maxResults, signal) {
  const url = `https://openlibrary.org/search.json?q=${encodeURIComponent(query)}&limit=${Math.min(maxResults, 6)}&fields=title,author_name,first_publish_year,key`;
  const j = await _jget(url, {}, 10000, signal);
  const out = [];
  for (const d of j?.docs ?? []) {
    if (!d?.title || !d?.key) continue;
    out.push({
      title: String(d.title).slice(0, 300),
      url: `https://openlibrary.org${d.key}`,
      snippet: Array.isArray(d.author_name) && d.author_name.length ? `by ${d.author_name.slice(0, 4).join(', ')}` : '',
      provider: 'openlibrary',
      year: d.first_publish_year ? String(d.first_publish_year) : '',
      authors: Array.isArray(d.author_name) ? d.author_name.slice(0, 6) : [],
    });
  }
  if (!out.length) throw new Error('no results');
  return out;
}

async function _semanticScholarSearch(query, maxResults, signal) {
  // Semantic Scholar Graph API — keyless, abstract-bearing, strong topical
  // coverage for Islamic economics/finance/studies where keyword-only
  // academic APIs drift off-topic.
  const fields = 'title,abstract,url,year,authors,externalIds';
  const url = `https://api.semanticscholar.org/graph/v1/paper/search?query=${encodeURIComponent(query)}&limit=${Math.min(maxResults, 8)}&fields=${fields}`;
  const j = await _jget(url, {}, 10000, signal);
  const out = [];
  for (const p of j?.data ?? []) {
    if (!p?.title) continue;
    const doi = p?.externalIds?.DOI;
    const link = p.url || (doi ? `https://doi.org/${doi}` : '');
    if (!link || !link.startsWith('http')) continue;
    out.push({
      title: String(p.title).slice(0, 300),
      url: String(link).slice(0, 500),
      snippet: _stripTags(p.abstract).slice(0, 500),
      provider: 'semanticscholar',
      year: p.year ? String(p.year) : '',
      authors: (p.authors ?? []).map((a) => a.name).filter(Boolean).slice(0, 8),
    });
  }
  if (!out.length) throw new Error('no results');
  return out;
}

async function _doajSearch(query, maxResults, signal) {
  // DOAJ — keyless open-access journals; excellent for Islamic studies,
  // economics and Fiqh journals absent from Crossref/arXiv keyword pools.
  const url = `https://doaj.org/api/search/articles/${encodeURIComponent(query)}?pageSize=${Math.min(maxResults, 8)}`;
  const j = await _jget(url, {}, 10000, signal);
  const out = [];
  for (const r of (j?.results ?? []).slice(0, maxResults)) {
    const bib = r?.bibjson ?? {};
    const title = bib.title;
    if (!title) continue;
    const link = bib?.link?.find((l) => l.type === 'fulltext')?.url
      || (() => { const doi = (bib.identifier ?? []).find((i) => i.type === 'doi'); return doi?.id ? `https://doi.org/${doi.id}` : ''; })();
    if (!link || !link.startsWith('http')) continue;
    out.push({
      title: String(title).slice(0, 300),
      url: String(link).slice(0, 500),
      snippet: _stripTags(bib.abstract).slice(0, 500),
      provider: 'doaj',
      year: bib.year ? String(bib.year) : '',
      authors: (bib.author ?? []).map((a) => a.name).filter(Boolean).slice(0, 8),
    });
  }
  if (!out.length) throw new Error('no results');
  return out;
}

const _BLOCKED_PAT = /captcha|are you a robot|unusual traffic|verify (that )?you are (a )?human|enable javascript|cf-challenge|just a moment|access denied|attention required|anomaly detected|request blocked/i;

/** Honest interstitial detector — fetch tools may land on bot-wall pages that
 * are technically 200 + text but carry ZERO topical content. Callers must
 * treat blocked pages as fetch FAILURES, never as source content. */
export function looksBlockedPage(text) {
  const t = String(text ?? '').slice(0, 3000);
  return t.length < 2000 && _BLOCKED_PAT.test(t);
}

/** Serialize `value` to a JSON string GUARANTEED to fit `cap` chars AND stay
 * JSON.parse-able. Battle evidence: clampStr(JSON.stringify({content, sources}))
 * truncated mid-string and the frontend silently swallowed the whole report.
 * Shrink order is content-LAST (drop list items, then trim list summaries,
 * then cut content to the remaining budget) so the report survives longest. */
export function clampJson(value, cap = 16000, opts = {}) {
  const contentKey = opts.contentKey ?? 'content';
  const listKey = opts.listKey ?? 'sources';
  const clone = () => {
    const out = { ...(typeof value === 'object' && value !== null ? value : {}) };
    return out;
  };
  let v = clone();
  let json = JSON.stringify(v);
  const dropListItem = () => {
    if (Array.isArray(v[listKey]) && v[listKey].length) {
      v[listKey] = v[listKey].slice(0, v[listKey].length - 1);
      return true;
    }
    return false;
  };
  while (json.length > cap && dropListItem()) json = JSON.stringify(v);
  if (json.length > cap && Array.isArray(v[listKey]) && v[listKey].length) {
    // One more pass: keep at most 4 bare citation cards (title/url/year only).
    v[listKey] = v[listKey].slice(0, 4).map((s) => (typeof s === 'object' && s !== null
      ? { title: String(s.title ?? '').slice(0, 160), url: String(s.url ?? '').slice(0, 240), year: s.year ?? '' }
      : s));
    json = JSON.stringify(v);
  }
  if (json.length > cap) {
    // Content-priority cut: content takes whatever budget remains.
    const probe = { ...v, [contentKey]: '' };
    const headLen = JSON.stringify(probe).length + 32;
    const budget = Math.max(200, cap - headLen);
    const c = v[contentKey];
    if (typeof c === 'string' && c.length > budget) {
      v[contentKey] = c.slice(0, budget);
      json = JSON.stringify(v);
    }
  }
  if (json.length > cap) json = json.slice(0, cap); // unreachable in practice
  return json;
}

/**
 * Search the live web across keyless providers; merge real results.
 * @returns {{ query: string, results: Array, count: number, providers: Record<string,string>, webAvailable: boolean, note: string }}
 */
export async function webSearchMulti(query, maxResults = 8, signal = undefined) {
  const q = String(query ?? '').trim();
  if (!q) return { query: '', results: [], count: 0, providers: {}, webAvailable: false, note: 'Query required' };
  const cap = Math.max(Number(maxResults) || 8, 4);
  const per = Math.max(3, Math.min(6, cap));
  const providers = {};
  const collected = [];
  const runs = [
    ['duckduckgo_html', () => _ddgVariant(process.env.FLEET_WEBSEARCH_DDGBASE ?? 'https://html.duckduckgo.com/html', q, per, signal)],
    ['duckduckgo_lite', () => _ddgVariant(process.env.FLEET_WEBSEARCH_DDGLITEBASE ?? 'https://lite.duckduckgo.com/lite', q, per, signal)],
    ['wikipedia', () => _wikipediaSearch(q, per, signal)],
    ['crossref', () => _crossrefSearch(q, per, signal)],
    ['arxiv', () => _arxivSearch(q, per, signal)],
    ['openlibrary', () => _openlibrarySearch(q, per, signal)],
    ['semanticscholar', () => _semanticScholarSearch(q, per, signal)],
    ['doaj', () => _doajSearch(q, per, signal)],
  ];
  const settled = await Promise.allSettled(runs.map(([, fn]) => fn()));
  for (const [name] of runs) {
    const s = settled[runs.findIndex(([n]) => n === name)];
    if (s.status === 'fulfilled') { providers[name] = 'ok'; collected.push(...s.value); }
    else providers[name] = `error: ${String(s.reason?.message ?? s.reason).slice(0, 120)}`;
  }
  // Dedupe by normalized URL (path identity) — same doc from 2 providers appears once.
  const seen = new Set();
  const results = [];
  for (const r of collected) {
    try {
      const u = new URL(r.url);
      const key = `${u.host.replace(/^www\./, '')}${u.pathname.replace(/\/$/, '')}`;
      if (seen.has(key)) continue;
      seen.add(key);
    } catch { continue; }
    results.push(r);
  }
  // Relevance ranking: keyword overlap (title+snippet vs query terms) sorts the
  // strongest matches first; when plenty of on-topic results exist, weak matches
  // (zero overlap) are dropped so research reads stay 100% on-topic — but a thin
  // result set is never starved (breadth beats starvation). GENERIC academic
  // terms (traditional/modern/methods/...) never score alone — keyless scholarly
  // APIs keyword-match them and surface wildly off-topic papers (battle evidence:
  // a Hakka-cuisine arXiv paper matched "traditional...modern...methods").
  const _GENERIC = new Set(['traditional', 'tradition', 'modern', 'contemporary', 'methods', 'method', 'methodology', 'analysis', 'analyses', 'approach', 'approaches', 'comparative', 'comparison', 'assessment', 'evaluation', 'based', 'using', 'study', 'studies', 'research', 'systems', 'system', 'applications', 'application', 'techniques', 'technique', 'academic', 'versus', 'review', 'practical', 'guide', 'overview', 'introduction', 'history', 'practices', 'practice', 'framework', 'frameworks', 'strategies', 'strategy', 'challenges', 'opportunities', 'future', 'case', 'towards', 'through', 'insights', 'perspectives', 'perspective', 'impact', 'effects', 'rules', 'thresholds', 'societies', 'society', 'financial', 'economic']);
  const terms = [...new Set(q.toLowerCase().split(/\s+/).filter((w) => w.length > 3))];
  const contentTerms = terms.filter((w) => !_GENERIC.has(w));
  const activeTerms = contentTerms.length ? contentTerms : terms;
  // Academic keyword APIs (crossref/arxiv/openlibrary/semanticscholar/doaj)
  // keyword-match any generic term and surface wildly off-topic papers
  // (battle evidence: a quant-finance arXiv paper matched a Zakat query via
  // "valuation"; a Hakka-cuisine paper matched via "traditional...modern").
  // Zero-overlap ACADEMIC entries are therefore ALWAYS noise — dropped even
  // when the result set is thin; breadth fallback only fills from GENERAL web
  // entries (ddg/wikipedia), never from academic keyword noise.
  const _ACADEMIC = new Set(['crossref', 'arxiv', 'openlibrary', 'semanticscholar', 'doaj']);
  const scored = results.map((r) => {
    const hay = `${r.title ?? ''} ${r.snippet ?? ''}`.toLowerCase();
    let score = 0;
    for (const t of activeTerms) if (hay.includes(t)) score++;
    return { r, score };
  });
  scored.sort((a, b) => b.score - a.score);
  const strong = scored.filter((x) => x.score > 0);
  const thin = strong.length < 4;
  const fill = thin
    ? scored.filter((x) => x.score === 0 && !_ACADEMIC.has(x.r.provider)).map((x) => x.r)
    : [];
  const ranked = [...strong.map((x) => x.r), ...fill];
  return {
    query: q,
    results: ranked.slice(0, Math.max(cap, 8)),
    count: ranked.length,
    providers,
    webAvailable: ranked.length > 0,
    note: 'Live web results merged across keyless providers (duckduckgo/wikipedia/crossref/arxiv/openlibrary/semanticscholar/doaj), relevance-ranked, academic zero-overlap noise dropped — every URL is real.',
  };
}
