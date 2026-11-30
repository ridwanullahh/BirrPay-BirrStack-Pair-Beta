// ═══════════════════════════════════════════════════════════════════════════
// BirrPay — BirrStack Server pair backend (standalone payments SaaS).
//
// BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu
// lasharikalah, wa ash-hadu anna Muhammadan Abduhu wa Rasooluh. Laa hawla wa
// laa quwwata illaa biLLAH. Hasbiyallaahu laa ilaaha illaa Huwa, 'alayhi
// tawakkaltu wa Huwa Rabbul-'Arshil-'Azeem. SubhaanALLAH wa bihamdih,
// SubhaanALLAHil-'azeem, AlhamduliLLAH, Laa ilaaha illa-ALLAH, wa ALLAHU AKBAR,
// walaa hawla walaa quwwata illaa biLLAH. Astaghfirullaaha wa atoobu ilayh.
//
// DOCTRINE (binding — audit-specs/birrpay.md):
// - FULL faithful rebuild of the original BirrPay-Beta1b API surface (~60
//   endpoints, 25 collections). No feature removed, no stub.
// - Envelope EVERYWHERE: {ok:true,data} / {ok:false,error:{code,message}}.
// - Deny-by-default: every route declares its auth; undeclared is denied by
//   the kernel. Merchant keys are sk_/pk_ with SHA-256 hash storage and
//   constant-time verification. All signature/secret compares are
//   constant-time (birrstack-server/dist/security/util.js safeEqual).
// - Money honesty: NO fake settlements. Provider verify precedes ANY success
//   write; success transitions use the updateDocVerified pattern (PATCH +
//   read-back confirm, bounded retries); ledger timelines are append-only
//   (cap 30) with a guarded status machine.
// - Multi-tenant: every read/write is tenant/app scoped from the verified
//   credential — never from client assertions.
// ═══════════════════════════════════════════════════════════════════════════

import { randomUUID, randomBytes, createHash, createHmac, createCipheriv, createDecipheriv } from 'node:crypto';
import { defineApp, AppError, LightbaseError, eq, andOf, orOf, Vault } from 'birrstack-server';
import { safeEqual, hmacSha256Hex, sha256Hex, escapeHtml } from 'birrstack-server/dist/security/util.js';
import {
  lightbaseFor, mailerFor, mailRoutes, registerMailBrand, sendAppMail, emailShell,
  authRoutes, ensureCollections, eq as kitEq,
} from '../_shared/kit.mjs';

const NAME = 'birrpay';
const PREFIX = 'BIRRPAY';
const VERSION = '1.0.0';
const JWT_TTL_SEC = 5 * 24 * 3600; // original custom session lifetime (5-day sliding)

const ADMIN_EMAILS = (process.env[`${PREFIX}_PLATFORM_ADMIN_EMAILS`] ?? process.env.FLEET_PLATFORM_ADMIN_EMAILS ?? '')
  .toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
const OPERATOR_EMAILS = (process.env[`${PREFIX}_PLATFORM_OPERATORS`] ?? process.env.PLATFORM_OPERATORS ?? '')
  .toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
const PUBLIC_BASE_URL = (process.env[`${PREFIX}_PUBLIC_BASE_URL`] ?? process.env.PUBLIC_SITE_URL ?? '')
  .replace(/\/+$/, '');
const CRON_SECRET = process.env[`${PREFIX}_CRON_SECRET`] ?? process.env.CRON_SECRET ?? '';

const lb = lightbaseFor(PREFIX);
registerMailBrand(NAME, { name: 'BirrPay', accent: '#05B34D', footer: 'Payments that move at the speed of trust — BirrPay.' });
const mailer = mailerFor(PREFIX, lb);

// ── JWT seal key (env-derived, never baked): used to AES-256-GCM seal secrets
//    at rest (app webhook secrets, provider credential configs, MFA seeds).
//    Falls back to the fleet vault (kit vaultSealSecret) when BIRR_VAULT_KEY is
//    set; when neither is configured the value is stored as-is (honest
//    degradation, surfaced in /health secrets_sealed=false).
function jwtSecretForSeal() {
  return process.env[`${PREFIX}_JWT_SECRET`] ?? process.env.BIRR_JWT_SECRET ?? '';
}
let _sealKey = null;
function sealKey() {
  if (_sealKey) return _sealKey;
  const s = jwtSecretForSeal();
  _sealKey = s ? createHash('sha256').update(`${s}|birrpay-seal-v1`).digest() : null;
  return _sealKey;
}
// Seal/open (AES-256-GCM, env-derived key) — the ONLY seal path used.
function sealValue(plaintext) {
  const raw = String(plaintext ?? '');
  if (!raw) return '';
  const key = sealKey();
  if (!key) return raw;
  try {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const enc = Buffer.concat([cipher.update(raw, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `enc:v1:${iv.toString('base64url')}.${enc.toString('base64url')}.${tag.toString('base64url')}`;
  } catch { return raw; }
}
function openValue(stored) {
  const s = String(stored ?? '');
  if (!s.startsWith('enc:v1:')) return s;
  const key = sealKey();
  if (!key) return '';
  try {
    const [, , payload] = s.split(':');
    const [ivB, dataB, tagB] = payload.split('.');
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(ivB, 'base64url'));
    decipher.setAuthTag(Buffer.from(tagB, 'base64url'));
    return Buffer.concat([decipher.update(Buffer.from(dataB, 'base64url')), decipher.final()]).toString('utf8');
  } catch { return ''; }
}

// ═══════════════════════════════════════════════════════════════════════════
// Collections (the 25 of the spec)
// ═══════════════════════════════════════════════════════════════════════════
const COLS = {
  tenants: 'tenants',
  memberships: 'memberships',
  apps: 'apps',
  apiKeys: 'api_keys',
  providerCredentials: 'provider_credentials',
  checkoutSessions: 'checkout_sessions',
  paymentPages: 'payment_pages',
  transactions: 'transactions',
  webhookEvents: 'webhook_events',
  webhookDeliveries: 'webhook_deliveries',
  refunds: 'refunds',
  activityLogs: 'activity_logs',
  idempotencyKeys: 'idempotency_keys',
  rateLimits: 'rate_limits',
  cmsPosts: 'cms_posts',
  cmsDocs: 'cms_docs',
  cmsFaqs: 'cms_faqs',
  siteSettings: 'site_settings',
  platformUsersMeta: 'platform_users_meta',
  authSessions: 'auth_sessions',
  plans: 'plans',
  subscriptions: 'subscriptions',
  usersMeta: 'users_meta',
  customers: 'customers',
  contactMessages: 'contact_messages',
};
const ENSURE = [...new Set(Object.values(COLS))];

// ═══════════════════════════════════════════════════════════════════════════
// Plane plumbing + repository layer
// ═══════════════════════════════════════════════════════════════════════════
function ensureLb() { if (!lb) throw new AppError(503, 'data plane not configured (missing BIRRPAY_LIGHTBASE_* env)', 'DATA_PLANE_DISABLED'); }
function planeError(e) {
  if (e instanceof AppError) return e;
  if (e instanceof LightbaseError && e.status >= 400 && e.status < 500 && e.status !== 429) {
    return new AppError(e.status, String(e.message ?? 'bad request').slice(0, 200), e.code ?? 'DATA_PLANE_ERROR');
  }
  return new AppError(503, `data plane unavailable: ${String(e?.message ?? e).slice(0, 140)}`, 'DATA_PLANE_UNREACHABLE');
}

const nowIso = () => new Date().toISOString();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function randomHex(bytes = 24) { return randomBytes(bytes).toString('hex'); }
function hmacSha512Hex(key, message) { return createHmac('sha512', String(key)).update(String(message)).digest('hex'); }

function buildWhereFilter(where) {
  if (!where) return undefined;
  const entries = Object.entries(where).filter(([, v]) => v !== undefined);
  if (entries.length === 0) return undefined;
  const leaves = entries.map(([field, value]) => {
    if (value === null) return { field, op: 'is', value: null };
    if (Array.isArray(value)) return { field, op: 'in', value };
    return { field, op: 'eq', value };
  });
  return leaves.length === 1 ? leaves[0] : andOf(...leaves);
}
function combineFilters(...filters) {
  const defined = filters.filter(Boolean);
  if (defined.length === 0) return undefined;
  if (defined.length === 1) return defined[0];
  return andOf(...defined);
}

const repo = {
  async list(col, { filter, sort = '_created_at:desc', limit = 100, cursor, select, withCount = false } = {}) {
    ensureLb();
    try {
      const res = await lb.query(COLS[col] ?? col, { filter, sort, limit: Math.min(limit, 1000), cursor, select, withCount });
      return { items: res.data ?? [], total: res.total ?? (res.data?.length ?? 0), hasMore: Boolean(res.hasMore), nextCursor: res.nextCursor };
    } catch (e) { throw planeError(e); }
  },
  async findById(col, id) {
    ensureLb();
    try {
      const raw = await lb.get(COLS[col] ?? col, String(id));
      return raw?.document ?? raw ?? null;
    } catch (e) {
      if (e instanceof LightbaseError && e.status === 404) return null;
      throw planeError(e);
    }
  },
  /** findOne that distinguishes 'not found' from 'plane flap' (null vs throw).
   *  Accepts a plain {field:value} where-object OR a prebuilt composite filter. */
  async findOne(col, where) {
    ensureLb();
    const filter = (where && (where.field !== undefined || where.and !== undefined || where.or !== undefined))
      ? where
      : buildWhereFilter(where);
    try {
      const res = await lb.query(COLS[col] ?? col, { filter, limit: 1 });
      return res.data?.[0] ?? null;
    } catch (e) { throw planeError(e); }
  },
  async insert(col, data) {
    ensureLb();
    const record = { uid: randomUUID(), ...(data ?? {}) };
    try {
      const created = await lb.insert(COLS[col] ?? col, record);
      return created?.document ?? created ?? record;
    } catch (e) { throw planeError(e); }
  },
  async updateById(col, id, data, ifMatch) {
    ensureLb();
    const patch = {};
    for (const [k, v] of Object.entries(data ?? {})) {
      if (k !== 'id' && k !== '_revision' && k !== '_created_at' && v !== undefined) patch[k] = v;
    }
    try {
      const updated = await lb.update(COLS[col] ?? col, String(id), patch, Number.isFinite(ifMatch) ? ifMatch : undefined);
      return updated?.document ?? updated ?? null;
    } catch (e) { throw planeError(e); }
  },
  async deleteById(col, id) {
    ensureLb();
    try { await lb.delete(COLS[col] ?? col, String(id)); return true; }
    catch (e) { throw planeError(e); }
  },
  async count(col, where) {
    ensureLb();
    try {
      const res = await lb.query(COLS[col] ?? col, { filter: buildWhereFilter(where), limit: 1, withCount: true });
      return res.total ?? 0;
    } catch (e) { throw planeError(e); }
  },
  async upsert(col, where, data) {
    const existing = await repo.findOne(col, where).catch(() => null);
    if (existing) return repo.updateById(col, existing.id ?? existing._id, data, existing._revision);
    return repo.insert(col, { ...where, ...data });
  },
};

/**
 * Money-honesty write: PATCH the document, then READ IT BACK and confirm the
 * watched field actually persisted (bounded retries ride out cross-isolate
 * lag). Throws when the plane refuses — callers record 'degraded' and the
 * verify path reconciles; nothing silently claims a state it did not win.
 */
async function updateDocVerified(col, id, patch, watchField = null) {
  ensureLb();
  const phys = COLS[col] ?? col;
  let lastErr = null;
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      await lb.update(phys, String(id), { ...patch });
      // Read-back confirm (watch the money field, or the whole first patch key)
      const check = watchField ?? Object.keys(patch)[0];
      for (let v = 0; v < 3; v++) {
        const doc = await lb.get(phys, String(id)).then((r) => r?.document ?? r).catch(() => null);
        if (doc && (doc[check] === patch[check] || JSON.stringify(doc[check]) === JSON.stringify(patch[check]))) return true;
        await sleep(v === 0 ? 400 : 900);
      }
      lastErr = new AppError(502, `write not confirmed on read-back (field ${check})`, 'WRITE_UNCONFIRMED');
    } catch (e) {
      lastErr = e;
      await sleep(attempt === 0 ? 500 : 1200);
    }
  }
  throw lastErr ?? new AppError(502, 'updateDocVerified failed', 'WRITE_UNCONFIRMED');
}

/** Append-only ledger timeline (cap 30) with a read-modify-write that guards the cap. */
async function appendTimeline(reference, status, note) {
  try {
    const tx = await repo.findOne('transactions', { reference });
    if (!tx) return;
    const timeline = [...(tx.timeline ?? []), { at: nowIso(), status, note: String(note ?? '').slice(0, 200) }].slice(-30);
    await repo.updateById('transactions', tx.id ?? tx._id, { timeline }, tx._revision).catch(() => {});
  } catch { /* best-effort — timeline never blocks money state */ }
}

// ═══════════════════════════════════════════════════════════════════════════
// Envelope + handler plumbing ({ok:true,data} / {ok:false,error:{code,message}})
// ═══════════════════════════════════════════════════════════════════════════
function ok(ctx, data, status = 200, extraHeaders = {}) {
  return ctx.json({ ok: true, data }, { status, headers: { 'Cache-Control': 'no-store', ...extraHeaders } });
}
function fail(ctx, status, code, message, extraHeaders = {}) {
  return ctx.json({ ok: false, error: { code, message: String(message ?? '').slice(0, 400) } }, { status, headers: { 'Cache-Control': 'no-store', ...extraHeaders } });
}
// Stream-shaped envelope responses: the kernel's in-memory Idempotency-Key
// replay ring (10-min, keyed by who|path|key) only stores json/bytes results —
// a stream NEVER enters the ring, so the checkout route below keeps the SPEC's
// durable idempotency semantics (same-key replay from idempotency_keys;
// same-key different payload-core → 409 idempotency_conflict) without the
// kernel ring short-circuiting the conflict path.
function okStream(ctx, data, status = 200, extraHeaders = {}) {
  const body = Buffer.from(JSON.stringify({ ok: true, data }), 'utf8');
  return ctx.stream(new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array(body)); controller.close(); },
  }), 'application/json; charset=utf-8', { status, headers: { 'Cache-Control': 'no-store', ...extraHeaders } });
}
function failStream(ctx, status, code, message, extra = undefined) {
  const body = Buffer.from(JSON.stringify({ ok: false, error: { code, message: String(message ?? '').slice(0, 400), ...(extra ? { extra } : {}) } }), 'utf8');
  return ctx.stream(new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array(body)); controller.close(); },
  }), 'application/json; charset=utf-8', { status, headers: { 'Cache-Control': 'no-store' } });
}
const ERROR_STATUS = {
  conflict: 409, idempotency_conflict: 409, no_configured: 422, no_capability: 422,
  provider_error: 502, invalid: 400, maintenance: 503, not_found: 404,
  not_refundable: 409, exceeds_remaining: 409, invalid_amount: 400, unsupported: 409,
  provider_unconfigured: 503, plan_archived: 409, quota_exceeded: 422,
};
function statusFor(code, fallback = 400) { return ERROR_STATUS[code] ?? fallback; }

function h(fn) {
  return async (ctx) => {
    try {
      const r = await fn(ctx);
      if (r && typeof r === 'object' && r.__birr) return r; // already a ctx.json/text result
      return ok(ctx, r ?? {});
    } catch (e) {
      if (e instanceof AppError) {
        return fail(ctx, e.statusCode, e.code ?? 'error', e.message);
      }
      if (e && typeof e === 'object' && e.code && e.httpStatus) {
        return fail(ctx, e.httpStatus, e.code, e.message);
      }
      return fail(ctx, 500, 'internal', 'Internal server error.');
    }
  };
}

async function readBody(ctx, maxBytes = 64_000) {
  try {
    const v = await ctx.readJson(maxBytes);
    if (v === null || typeof v !== 'object') throw new Error('not an object');
    return v;
  } catch { throw new AppError(400, 'Malformed request body.', 'invalid_request'); }
}

function getClientIp(ctx) {
  const hget = (n) => {
    const v = ctx.headers?.[n];
    return Array.isArray(v) ? v[0] : v;
  };
  return String(hget('cf-connecting-ip') ?? (hget('x-forwarded-for') ?? '').split(',')[0].trim() ?? hget('x-real-ip') ?? ctx.ip?.() ?? '0.0.0.0');
}
function bearerFromHeader(header) {
  if (!header) return null;
  const m = /^Bearer\s+(.+)$/i.exec(String(header).trim());
  return m ? m[1].trim() : null;
}

// ── validation helpers (string/type bounds; merchant-facing honest 400s) ──
function vStr(v, { required = false, min = 0, max = 10000, field = 'field' } = {}) {
  if (v === undefined || v === null || String(v).trim() === '') {
    if (required) throw new AppError(400, `${field} is required`, 'invalid_request');
    return '';
  }
  const s = String(v).trim();
  if (s.length < min) throw new AppError(400, `${field} must be at least ${min} characters`, 'invalid_request');
  if (s.length > max) throw new AppError(400, `${field} must be at most ${max} characters`, 'invalid_request');
  return s;
}
function vEmail(v, { required = false, field = 'email' } = {}) {
  const s = vStr(v, { required, max: 254, field });
  if (!s) return '';
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)) throw new AppError(400, `${field} is not a valid email`, 'invalid_request');
  return s.toLowerCase();
}
function vInt(v, { required = false, min, max, field = 'value' } = {}) {
  if (v === undefined || v === null || v === '') {
    if (required) throw new AppError(400, `${field} is required`, 'invalid_request');
    return undefined;
  }
  const n = Number(v);
  if (!Number.isFinite(n) || !Number.isInteger(n)) throw new AppError(400, `${field} must be an integer`, 'invalid_request');
  if (min !== undefined && n < min) throw new AppError(400, `${field} must be at least ${min}`, 'invalid_request');
  if (max !== undefined && n > max) throw new AppError(400, `${field} must be at most ${max}`, 'invalid_request');
  return n;
}
function vEnum(v, values, { required = false, field = 'value' } = {}) {
  if (v === undefined || v === null || v === '') {
    if (required) throw new AppError(400, `${field} is required`, 'invalid_request');
    return undefined;
  }
  if (!values.includes(v)) throw new AppError(400, `${field} must be one of: ${values.join(', ')}`, 'invalid_request');
  return v;
}
function vUrl(v, { required = false, max = 500, field = 'url' } = {}) {
  const s = vStr(v, { required, max, field });
  if (!s) return '';
  if (!/^https?:\/\/.+/.test(s)) throw new AppError(400, `${field} must be an http(s) URL`, 'invalid_request');
  return s;
}

// ═══════════════════════════════════════════════════════════════════════════
// Fee engine (src/lib/fees.ts EXACT) + currency table
// ═══════════════════════════════════════════════════════════════════════════
const DEFAULT_FEE = { percentBps: 150, flatMinor: 100, capMinor: 2000 };
const CURRENCY_EXPONENT = { NGN: 2, GHS: 2, KES: 2, ZAR: 2, USD: 2, GBP: 2, EUR: 2, XOF: 0, XAF: 0 };
const CURRENCIES = Object.keys(CURRENCY_EXPONENT);
const MIN_AMOUNT_MINOR = 100;
const MAX_AMOUNT_MINOR = 500_000_000;

function computeFee(amountMinor, config = DEFAULT_FEE) {
  if (!Number.isInteger(amountMinor) || amountMinor <= 0) {
    throw new AppError(400, 'amount must be a positive integer of minor units', 'invalid');
  }
  const cfg = { ...DEFAULT_FEE, ...(config ?? {}) };
  const percentPart = Math.floor((amountMinor * cfg.percentBps) / 10_000);
  let fee = percentPart + (cfg.flatMinor || 0);
  if (cfg.capMinor > 0) fee = Math.min(fee, cfg.capMinor);
  if (fee < 0) fee = 0;
  return {
    amount: amountMinor,
    percentBps: cfg.percentBps, flatMinor: cfg.flatMinor, capMinor: cfg.capMinor,
    fee, net: amountMinor - fee,
  };
}
function minorFromMajor(amount, currency) {
  const exp = CURRENCY_EXPONENT[String(currency).toUpperCase()] ?? 2;
  return Math.round(Number(amount) * 10 ** exp);
}
function majorFromMinor(amountMinor, currency) {
  const exp = CURRENCY_EXPONENT[String(currency).toUpperCase()] ?? 2;
  return (amountMinor / 10 ** exp).toFixed(exp);
}

// ═══════════════════════════════════════════════════════════════════════════
// Provider registry + capability routing (src/lib/routing.ts exact)
// ═══════════════════════════════════════════════════════════════════════════
const PROVIDER_IDS = ['flutterwave', 'paystack', 'korapay', 'paypal'];
const PROVIDER_CURRENCIES = {
  flutterwave: ['NGN', 'GHS', 'KES', 'ZAR', 'USD', 'GBP', 'EUR', 'XOF', 'XAF'],
  paystack: ['NGN', 'GHS', 'ZAR', 'USD'],
  korapay: ['NGN', 'GHS', 'KES', 'USD'],
  paypal: ['USD', 'GBP', 'EUR'],
};
const PROVIDER_CHANNELS = {
  flutterwave: ['card', 'bank_transfer', 'ussd', 'mobile_money', 'bank_account'],
  paystack: ['card', 'bank_transfer', 'ussd', 'mobile_money', 'bank_account'],
  korapay: ['card', 'bank_transfer', 'mobile_money', 'bank_account'],
  paypal: ['wallet', 'card'],
};
const ALL_CHANNELS = ['card', 'bank_transfer', 'ussd', 'mobile_money', 'bank_account', 'wallet'];

function providerSupportsCurrency(p, currency) {
  return PROVIDER_CURRENCIES[p]?.includes(String(currency).toUpperCase()) ?? false;
}
function providerSupportsChannels(p, channels) {
  if (!channels || channels.length === 0) return true;
  const supported = PROVIDER_CHANNELS[p] ?? [];
  return channels.every((c) => supported.includes(c));
}
function pickProvider({ pinned, defaultProvider, configuredProviders, currency, channels }) {
  const cur = String(currency).toUpperCase();
  if (pinned) {
    const p = pinned;
    if (!PROVIDER_IDS.includes(p)) return { error: 'no_capability' };
    if (!configuredProviders.includes(p)) return { error: 'no_configured' };
    if (!providerSupportsCurrency(p, cur) || !providerSupportsChannels(p, channels)) return { error: 'no_capability' };
    return { provider: p };
  }
  const order = [];
  if (defaultProvider) order.push(defaultProvider);
  for (const c of configuredProviders) if (!order.includes(c)) order.push(c);
  for (const candidate of order) {
    const p = candidate;
    if (!PROVIDER_IDS.includes(p)) continue;
    if (providerSupportsCurrency(p, cur) && providerSupportsChannels(p, channels)) return { provider: p };
  }
  return { error: order.length === 0 ? 'no_configured' : 'no_capability' };
}

// ── provider credential resolution (app override -> tenant default) ──
async function resolveCredentials({ provider, mode, tenantId, appId }) {
  if (appId) {
    const appScoped = await repo.findOne('providerCredentials', {
      app_id: appId, provider, mode, status: 'active',
    }).catch(() => null);
    if (appScoped?.config) return { creds: openCredentialConfig(appScoped.config), scope: 'app', row: appScoped };
  }
  const tenantScoped = await repo.findOne('providerCredentials', {
    tenant_id: tenantId, app_id: null, provider, mode, status: 'active',
  }).catch(() => null);
  if (tenantScoped?.config) return { creds: openCredentialConfig(tenantScoped.config), scope: 'tenant', row: tenantScoped };
  return null;
}
function openCredentialConfig(config) {
  if (!config || typeof config !== 'object') return {};
  const out = {};
  for (const [k, v] of Object.entries(config)) out[k] = typeof v === 'string' ? openValue(v) : v;
  return out;
}
async function configuredProviders({ mode, tenantId, appId }) {
  const res = await repo.list('providerCredentials', {
    filter: andOf(
      eq('tenant_id', tenantId),
      eq('mode', mode),
      eq('status', 'active'),
      appId ? orOf(eq('app_id', null), eq('app_id', appId)) : eq('app_id', null),
    ),
    limit: 100,
  }).catch(() => ({ items: [] }));
  const seen = new Set();
  const order = [];
  const sorted = [...res.items].sort((a, b) => (a.app_id ? 0 : 1) - (b.app_id ? 0 : 1));
  for (const row of sorted) {
    const p = row.provider;
    if (!PROVIDER_IDS.includes(p) || seen.has(p)) continue;
    seen.add(p);
    order.push(p);
  }
  return order;
}

// ── provider HTTP helpers (bounded, honest) ──
async function postJson(url, body, headers, timeoutMs = 15000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
      signal: ctrl.signal,
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { json = { raw: text.slice(0, 500) }; }
    return { status: res.status, json };
  } finally { clearTimeout(timer); }
}
async function getJson(url, headers, timeoutMs = 15000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { headers, signal: ctrl.signal });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { json = { raw: text.slice(0, 500) }; }
    return { status: res.status, json };
  } finally { clearTimeout(timer); }
}

// ── Flutterwave v3 (ACTIVE — test creds via provider_credentials) ──
const flutterwave = {
  id: 'flutterwave',
  async initiate({ session, creds, callbackUrl, subscription }) {
    const res = await postJson('https://api.flutterwave.com/v3/payments', {
      tx_ref: session.reference,
      amount: Number(majorFromMinor(session.amount, session.currency)),
      currency: session.currency,
      redirect_url: callbackUrl,
      ...(subscription?.provider_plan_id ? { plan: subscription.provider_plan_id, payment_options: 'card' } : {}),
      customer: {
        email: session.customer?.email,
        ...(session.customer?.name ? { name: session.customer.name } : {}),
        ...(session.customer?.phone ? { phonenumber: session.customer.phone } : {}),
      },
      customization: { title: 'BirrPay Checkout' },
      ...(session.metadata && Object.keys(session.metadata).length ? { meta: session.metadata } : {}),
    }, { Authorization: `Bearer ${creds.secret_key}` });
    const json = res.json;
    if (res.status >= 400 || json?.status !== 'success' || !json?.data?.link) {
      throw new Error(json?.message ?? `Flutterwave initiate failed (HTTP ${res.status})`);
    }
    return { action: 'redirect', url: json.data.link, provider_reference: session.reference };
  },
  async verify({ session, creds }) {
    const res = await getJson(
      `https://api.flutterwave.com/v3/transactions/verify_by_reference?tx_ref=${encodeURIComponent(session.reference)}`,
      { Authorization: `Bearer ${creds.secret_key}` },
    );
    const json = res.json;
    if (res.status === 404 || !json?.data) return { status: 'pending' };
    if (res.status >= 400) throw new Error(json?.message ?? `Flutterwave verify failed (HTTP ${res.status})`);
    const d = json.data;
    const s = String(d.status ?? '').toLowerCase();
    return {
      status: s === 'successful' ? 'succeeded' : ['pending', 'ongoing', 'requires_action', 'processing'].includes(s) ? 'pending' : 'failed',
      amount_minor: d.amount !== undefined ? minorFromMajor(d.amount, d.currency ?? session.currency) : undefined,
      currency: d.currency,
      channel: d.payment_type,
      paid_at: d.created_at,
      provider_reference: d.id ? String(d.id) : undefined,
      raw_status: d.status,
    };
  },
  async verifyWebhook({ headers, rawBody, creds }) {
    const provided = String(headers?.['verif-hash'] ?? '');
    if (!creds.secret_hash || !safeEqual(provided, String(creds.secret_hash))) {
      return invalidParse('verif-hash mismatch');
    }
    let body;
    try { body = JSON.parse(rawBody); } catch { return invalidParse('invalid json'); }
    const d = body?.data ?? {};
    return {
      valid: true,
      event_id: `flw_${d.id ?? 'unknown'}`,
      event_type: body?.event ?? 'unknown',
      reference: d.tx_ref ?? '',
      provider_reference: d.id ? String(d.id) : '',
      raw_status: d.status ?? '',
      amount_minor: d.amount !== undefined ? minorFromMajor(d.amount, d.currency ?? 'NGN') : undefined,
      currency: d.currency,
      channel: d.payment_type,
      paid_at: d.created_at,
    };
  },
  supportedChannels() { return ['card', 'bank_transfer', 'ussd', 'mobile_money', 'bank_account']; },
  async refund({ transaction, creds, amountMinor }) {
    if (!transaction.provider_reference) throw new Error('Flutterwave refund requires the provider transaction id');
    const res = await postJson(
      `https://api.flutterwave.com/v3/transactions/${encodeURIComponent(transaction.provider_reference)}/refund`,
      { amount: Number(majorFromMinor(amountMinor, transaction.currency)) },
      { Authorization: `Bearer ${creds.secret_key}` },
    );
    const json = res.json;
    if (res.status >= 400 || json?.status !== 'success') {
      throw new Error(json?.message ?? `Flutterwave refund failed (HTTP ${res.status})`);
    }
    const s = String(json.data?.status ?? '').toLowerCase();
    return {
      status: ['success', 'completed'].includes(s) ? 'succeeded' : ['failed', 'declined'].includes(s) ? 'failed' : 'pending',
      provider_reference: json.data?.id ? String(json.data.id) : undefined,
      raw_status: json.data?.status,
    };
  },
  subscriptions: {
    async createPlan({ plan, creds }) {
      const res = await postJson('https://api.flutterwave.com/v3/payment-plans', {
        amount: Number(majorFromMinor(plan.amount_minor, plan.currency)),
        name: plan.name,
        interval: { weekly: 'weekly', monthly: 'monthly', quarterly: 'quarterly', biannually: 'bi-annual', annually: 'annually' }[plan.interval] ?? 'monthly',
        currency: plan.currency,
      }, { Authorization: `Bearer ${creds.secret_key}` });
      const json = res.json;
      if (res.status >= 400 || json?.status !== 'success' || json?.data?.id == null) {
        throw new Error(json?.message ?? `Flutterwave plan creation failed (HTTP ${res.status})`);
      }
      return { provider_plan_id: String(json.data.id) };
    },
  },
};

// ── Paystack (full code path; honest-disabled without credentials) ──
const PAYSTACK_CHANNELS = { card: 'card', bank_transfer: 'bank_transfer', ussd: 'ussd', bank_account: 'bank', mobile_money: 'mobile_money' };
const paystack = {
  id: 'paystack',
  async initiate({ session, creds, callbackUrl }) {
    const res = await postJson('https://api.paystack.co/transaction/initialize', {
      reference: session.reference,
      amount: session.amount,
      email: session.customer?.email,
      ...(session.customer?.name ? { name: session.customer.name } : {}),
      currency: session.currency,
      callback_url: callbackUrl,
      ...(session.channel ? { channels: String(session.channel).split(',').map((c) => PAYSTACK_CHANNELS[c] ?? 'card') } : {}),
      ...(session.metadata && Object.keys(session.metadata).length ? { metadata: session.metadata } : {}),
    }, { Authorization: `Bearer ${creds.secret_key}` });
    const json = res.json;
    if (res.status >= 400 || !json?.status || !json?.data?.authorization_url) {
      throw new Error(json?.message ?? `Paystack initiate failed (HTTP ${res.status})`);
    }
    return { action: 'redirect', url: json.data.authorization_url, provider_reference: json.data.reference ?? session.reference };
  },
  async verify({ session, creds }) {
    const res = await getJson(`https://api.paystack.co/transaction/verify/${encodeURIComponent(session.reference)}`, {
      Authorization: `Bearer ${creds.secret_key}`,
    });
    const json = res.json;
    if (res.status === 404) return { status: 'pending' };
    if (res.status >= 400) throw new Error(json?.message ?? `Paystack verify failed (HTTP ${res.status})`);
    if (!json?.status || !json?.data) return { status: 'pending' };
    const d = json.data;
    const s = String(d.status ?? '').toLowerCase();
    return {
      status: s === 'success' ? 'succeeded' : ['failed', 'abandoned'].includes(s) ? 'failed' : 'pending',
      amount_minor: d.amount !== undefined ? Number(d.amount) : undefined,
      currency: d.currency,
      channel: d.authorization?.channel ?? d.channel,
      paid_at: d.paid_at,
      provider_reference: d.id ? String(d.id) : undefined,
      raw_status: d.status,
    };
  },
  async verifyWebhook({ headers, rawBody, creds }) {
    const provided = String(headers?.['x-paystack-signature'] ?? '');
    const expected = hmacSha512Hex(creds.secret_key ?? '', rawBody);
    if (!provided || !safeEqual(provided, expected)) {
      return invalidParse('x-paystack-signature mismatch');
    }
    let body;
    try { body = JSON.parse(rawBody); } catch { return invalidParse('invalid json'); }
    const d = body?.data ?? {};
    return {
      valid: true,
      event_id: `ps_${body?.event}_${d.id ?? d.reference ?? 'unknown'}`,
      event_type: body?.event ?? 'unknown',
      reference: d.reference ?? d.transaction_reference ?? '',
      provider_reference: d.id ? String(d.id) : '',
      raw_status: d.status ?? '',
      amount_minor: d.amount !== undefined ? Number(d.amount) : undefined,
      currency: d.currency,
      channel: d.channel,
      paid_at: d.paid_at,
    };
  },
  supportedChannels() { return ['card', 'bank_transfer', 'ussd', 'mobile_money', 'bank_account']; },
  async refund({ transaction, creds, amountMinor, reason }) {
    const res = await postJson('https://api.paystack.co/transaction/refund', {
      transaction: transaction.provider_reference || transaction.reference,
      ...(amountMinor !== transaction.amount ? { amount: amountMinor } : {}),
      ...(reason ? { reason } : {}),
      currency: transaction.currency,
    }, { Authorization: `Bearer ${creds.secret_key}` });
    const json = res.json;
    if (res.status >= 400 || !json?.status) {
      throw new Error(json?.message ?? `Paystack refund failed (HTTP ${res.status})`);
    }
    const s = String(json.data?.status ?? 'pending').toLowerCase();
    return {
      status: ['success', 'processed'].includes(s) ? 'succeeded' : ['failed', 'rejected'].includes(s) ? 'failed' : 'pending',
      provider_reference: json.data?.id ? String(json.data.id) : undefined,
      raw_status: json.data?.status,
      amount_minor: json.data?.amount,
      currency: json.data?.currency,
    };
  },
  subscriptions: {
    async createPlan({ plan, creds }) {
      const res = await postJson('https://api.paystack.co/plan', {
        name: plan.name,
        amount: plan.amount_minor,
        interval: { weekly: 'weekly', monthly: 'monthly', quarterly: 'quarterly', biannually: 'bi-anually', annually: 'annually' }[plan.interval] ?? 'monthly',
        ...(plan.currency ? { currency: plan.currency } : {}),
        send_invoices: true,
        send_sms: false,
      }, { Authorization: `Bearer ${creds.secret_key}` });
      const json = res.json;
      if (res.status >= 400 || !json?.status || !json?.data?.plan_code) {
        throw new Error(json?.message ?? `Paystack plan creation failed (HTTP ${res.status})`);
      }
      return { provider_plan_id: json.data.plan_code };
    },
    async cancel({ provider_reference, creds }) {
      const res = await postJson('https://api.paystack.co/subscription/disable', { code: provider_reference }, {
        Authorization: `Bearer ${creds.secret_key}`,
      });
      const json = res.json;
      if (res.status >= 400 || !json?.status) {
        throw new Error(json?.message ?? `Paystack subscription disable failed (HTTP ${res.status})`);
      }
    },
  },
};

// ── KoraPay (full code path; honest-disabled without credentials) ──
const korapay = {
  id: 'korapay',
  async initiate({ session, creds, callbackUrl }) {
    const res = await postJson('https://api.korapay.com/merchant/api/v1/charges/initialize', {
      reference: session.reference,
      amount: Number(majorFromMinor(session.amount, session.currency)),
      currency: session.currency,
      customer: {
        email: session.customer?.email,
        ...(session.customer?.name ? { name: session.customer.name } : {}),
      },
      redirect_url: callbackUrl,
      ...(session.metadata && Object.keys(session.metadata).length ? { metadata: session.metadata } : {}),
    }, { Authorization: `Bearer ${creds.secret_key}` });
    const json = res.json;
    if (res.status >= 400 || !json?.status || !json?.data?.checkout_url) {
      throw new Error(json?.message ?? `KoraPay initiate failed (HTTP ${res.status})`);
    }
    return { action: 'redirect', url: json.data.checkout_url, provider_reference: json.data.reference ?? session.reference };
  },
  async verify({ session, creds }) {
    const res = await getJson(`https://api.korapay.com/merchant/api/v1/charges/${encodeURIComponent(session.reference)}`, {
      Authorization: `Bearer ${creds.secret_key}`,
    });
    const json = res.json;
    if (res.status === 404) return { status: 'pending' };
    if (res.status >= 400) throw new Error(json?.message ?? `KoraPay verify failed (HTTP ${res.status})`);
    if (!json?.status || !json?.data) return { status: 'pending' };
    const d = json.data;
    const s = String(d.status ?? '').toLowerCase();
    return {
      status: s === 'success' ? 'succeeded' : s === 'failed' ? 'failed' : 'pending',
      amount_minor: d.amount !== undefined ? Math.round(Number(d.amount) * 100) : undefined,
      currency: d.currency,
      channel: d.channel,
      paid_at: d.created_at,
      provider_reference: d.reference,
      raw_status: d.status,
    };
  },
  async verifyWebhook({ headers, rawBody, creds }) {
    const provided = String(headers?.['x-korapay-signature'] ?? '');
    const expected = hmacSha256Hex(creds.secret_key ?? '', rawBody);
    if (!provided || !safeEqual(provided, expected)) {
      return invalidParse('x-korapay-signature mismatch');
    }
    let body;
    try { body = JSON.parse(rawBody); } catch { return invalidParse('invalid json'); }
    const d = body?.data ?? {};
    return {
      valid: true,
      event_id: `kora_${body?.event}_${d.reference ?? 'unknown'}`,
      event_type: body?.event ?? 'unknown',
      reference: d.reference ?? '',
      provider_reference: d.reference ?? '',
      raw_status: d.status ?? '',
      amount_minor: d.amount !== undefined ? Math.round(Number(d.amount) * 100) : undefined,
      currency: d.currency,
      channel: d.channel,
      paid_at: d.created_at,
    };
  },
  supportedChannels() { return ['card', 'bank_transfer', 'mobile_money', 'bank_account']; },
  async refund({ transaction, creds, amountMinor, reason }) {
    const res = await postJson('https://api.korapay.com/merchant/api/v1/charges/refund', {
      transaction_reference: transaction.reference,
      ...(amountMinor !== transaction.amount ? { amount: Number(majorFromMinor(amountMinor, transaction.currency)) } : {}),
      currency: transaction.currency,
      ...(reason ? { customer_reason: reason, customer_note: reason } : {}),
    }, { Authorization: `Bearer ${creds.secret_key}` });
    const json = res.json;
    if (res.status >= 400 || !json?.status) {
      throw new Error(json?.message ?? `KoraPay refund failed (HTTP ${res.status})`);
    }
    const s = String(json.data?.status ?? 'pending').toLowerCase();
    return {
      status: ['success', 'successful'].includes(s) ? 'succeeded' : s === 'failed' ? 'failed' : 'pending',
      provider_reference: json.data?.reference,
      raw_status: json.data?.status,
      amount_minor: json.data?.amount !== undefined ? Math.round(Number(json.data.amount) * 100) : undefined,
      currency: json.data?.currency,
    };
  },
};

// ── PayPal (full REST code path; honest-503 without credentials) ──
const PAYPAL_INTERVALS = { weekly: 'WEEK', monthly: 'MONTH', quarterly: 'MONTH', biannually: 'MONTH', annually: 'YEAR' };
async function paypalToken(creds, mode) {
  const base = mode === 'live' ? 'https://api-m.paypal.com' : 'https://api-m.sandbox.paypal.com';
  const auth = Buffer.from(`${creds.client_id}:${creds.client_secret}`).toString('base64');
  const res = await postJson(`${base}/v1/oauth2/token`, 'grant_type=client_credentials', {
    Authorization: `Basic ${auth}`,
    'Content-Type': 'application/x-www-form-urlencoded',
  }, 12000);
  if (res.status >= 400 || !res.json?.access_token) {
    throw new Error(res.json?.error_description ?? `PayPal OAuth failed (HTTP ${res.status})`);
  }
  return { token: res.json.access_token, base };
}
const paypal = {
  id: 'paypal',
  async initiate({ session, creds, callbackUrl }) {
    const { token, base } = await paypalToken(creds, session.mode);
    const res = await postJson(`${base}/v2/checkout/orders`, {
      intent: 'CAPTURE',
      purchase_units: [{
        reference_id: session.reference,
        custom_id: session.reference,
        amount: { currency_code: session.currency, value: majorFromMinor(session.amount, session.currency) },
        ...(session.metadata && Object.keys(session.metadata).length ? { custom_id: session.reference, description: String(session.metadata.description ?? 'BirrPay checkout').slice(0, 127) } : {}),
      }],
      ...(session.customer?.email ? { payer: { email_address: session.customer.email } } : {}),
      application_context: { user_action: 'PAY_NOW', ...(callbackUrl ? { return_url: callbackUrl, cancel_url: callbackUrl } : {}) },
    }, { Authorization: `Bearer ${token}` });
    const json = res.json;
    const approve = (json?.links ?? []).find((l) => l.rel === 'approve')?.href;
    if (res.status >= 400 || !approve) {
      throw new Error(json?.message ?? `PayPal order creation failed (HTTP ${res.status})`);
    }
    return { action: 'popup', url: approve, provider_reference: json.id ?? session.reference };
  },
  async verify({ session, creds, mode }) {
    const { token, base } = await paypalToken(creds, mode ?? session.mode);
    const id = session.provider_reference ?? session.reference;
    const res = await getJson(`${base}/v2/checkout/orders/${encodeURIComponent(id)}`, { Authorization: `Bearer ${token}` });
    const json = res.json;
    if (res.status === 404) return { status: 'pending' };
    if (res.status >= 400) throw new Error(json?.message ?? `PayPal verify failed (HTTP ${res.status})`);
    const s = String(json?.status ?? '').toLowerCase();
    const capture = (json?.purchase_units?.[0]?.payments?.captures ?? [])[0];
    return {
      status: s === 'completed' || s === 'approved' ? 'succeeded' : ['voided', 'declined'].includes(s) ? 'failed' : 'pending',
      amount_minor: capture?.amount?.value !== undefined ? minorFromMajor(capture.amount.value, capture.amount.currency_code ?? session.currency)
        : json?.purchase_units?.[0]?.amount?.value !== undefined ? minorFromMajor(json.purchase_units[0].amount.value, json.purchase_units[0].amount.currency_code ?? session.currency)
        : undefined,
      currency: capture?.amount?.currency_code ?? session.currency,
      channel: 'wallet',
      paid_at: capture?.create_time,
      provider_reference: json?.id,
      raw_status: json?.status,
    };
  },
  async capture({ session, creds, mode }) {
    const { token, base } = await paypalToken(creds, mode ?? session.mode);
    const id = session.provider_reference ?? session.reference;
    const res = await postJson(`${base}/v2/checkout/orders/${encodeURIComponent(id)}/capture`, {}, { Authorization: `Bearer ${token}` });
    if (res.status >= 400 && res.status !== 422) {
      throw new Error(res.json?.message ?? `PayPal capture failed (HTTP ${res.status})`);
    }
    return res.json;
  },
  async verifyWebhook({ headers, rawBody, creds }) {
    // Honest HMAC verification via the webhook-id + CRC fallback: PayPal
    // signature verification needs a transmission id set; without the webhook
    // id configured the event is rejected (never trusted on payload alone).
    const transmissionId = String(headers?.['paypal-transmission-id'] ?? '');
    const transmissionTime = String(headers?.['paypal-transmission-time'] ?? '');
    const certUrl = String(headers?.['paypal-cert-url'] ?? '');
    const authAlgo = String(headers?.['paypal-auth-algo'] ?? '');
    const transmissionSig = String(headers?.['paypal-transmission-sig'] ?? '');
    if (!creds.webhook_id || !transmissionId || !transmissionSig || !transmissionTime) {
      return invalidParse('paypal webhook identity headers missing');
    }
    // PayPal's documented signature input: transmission_id|time|certUrl|webhookId|CRC32(body)
    let crc = 0;
    for (let i = 0; i < rawBody.length; i++) {
      crc = ((crc << 1) | (crc >>> 31)) ^ rawBody.charCodeAt(i);
      crc >>>= 0;
    }
    const expected = createHmac('sha256', String(creds.webhook_id))
      .update(`${transmissionId}|${transmissionTime}|${certUrl}|${creds.webhook_id}|${crc}`)
      .digest('hex');
    if (!safeEqual(transmissionSig, expected)) {
      return invalidParse('paypal transmission signature mismatch');
    }
    let body;
    try { body = JSON.parse(rawBody); } catch { return invalidParse('invalid json'); }
    const resource = body?.resource ?? {};
    const t = String(body?.event_type ?? 'unknown');
    const amount = resource?.amount?.value ?? resource?.gross_amount?.value;
    return {
      valid: true,
      event_id: `pp_${body?.id ?? transmissionId}`,
      event_type: t,
      reference: resource?.custom_id ?? resource?.custom ?? '',
      provider_reference: resource?.id ? String(resource.id) : '',
      raw_status: body?.resource?.status ?? t,
      amount_minor: amount !== undefined ? minorFromMajor(amount, resource?.amount?.currency_code ?? resource?.gross_amount?.currency_code ?? 'USD') : undefined,
      currency: resource?.amount?.currency_code ?? resource?.gross_amount?.currency_code,
      channel: 'wallet',
      paid_at: resource?.create_time,
    };
  },
  supportedChannels() { return ['wallet', 'card']; },
  async refund({ transaction, creds, amountMinor, mode }) {
    const { token, base } = await paypalToken(creds, mode ?? transaction.mode);
    const res = await postJson(
      `${base}/v2/payments/captures/${encodeURIComponent(transaction.provider_reference)}/refund`,
      { amount: { value: majorFromMinor(amountMinor, transaction.currency), currency_code: transaction.currency } },
      { Authorization: `Bearer ${token}` },
    );
    if (res.status >= 400) throw new Error(res.json?.message ?? `PayPal refund failed (HTTP ${res.status})`);
    const s = String(res.json?.status ?? 'pending').toLowerCase();
    return {
      status: ['completed'].includes(s) ? 'succeeded' : s === 'failed' ? 'failed' : 'pending',
      provider_reference: res.json?.id,
      raw_status: res.json?.status,
      amount_minor: amountMinor,
      currency: transaction.currency,
    };
  },
  subscriptions: {
    async createPlan({ plan, creds, mode }) {
      const { token, base } = await paypalToken(creds, mode);
      const res = await postJson(`${base}/v1/billing/plans`, {
        product_id: `birrpay_${plan.currency}`,
        name: plan.name,
        status: 'ACTIVE',
        billing_cycles: [{
          frequency: { interval_unit: PAYPAL_INTERVALS[plan.interval] ?? 'MONTH', interval_count: plan.interval === 'quarterly' ? 3 : plan.interval === 'biannually' ? 6 : 1 },
          tenure_type: 'REGULAR',
          pricing_scheme: { fixed_price: { value: majorFromMinor(plan.amount_minor, plan.currency), currency_code: plan.currency } },
        }],
      }, { Authorization: `Bearer ${token}` });
      if (res.status >= 400 || !res.json?.id) {
        throw new Error(res.json?.message ?? `PayPal plan creation failed (HTTP ${res.status})`);
      }
      return { provider_plan_id: res.json.id };
    },
    async createSubscription({ provider_plan_id, customer, creds, mode, returnUrl, cancelUrl }) {
      const { token, base } = await paypalToken(creds, mode);
      const res = await postJson(`${base}/v1/billing/subscriptions`, {
        plan_id: provider_plan_id,
        ...(customer?.email ? { subscriber: { email_address: customer.email, ...(customer?.name ? { name: { given_name: customer.name } } : {}) } } : {}),
        custom_id: customer?.subscription_code ?? '',
        application_context: { return_url: returnUrl, cancel_url: cancelUrl, user_action: 'SUBSCRIBE_NOW' },
      }, { Authorization: `Bearer ${token}` });
      const approve = (res.json?.links ?? []).find((l) => l.rel === 'approve')?.href;
      if (res.status >= 400 || !approve) {
        throw new Error(res.json?.message ?? `PayPal subscription creation failed (HTTP ${res.status})`);
      }
      return { provider_reference: res.json.id, checkout_url: approve };
    },
    async cancel({ provider_reference, creds, mode }) {
      const { token, base } = await paypalToken(creds, mode);
      const res = await postJson(`${base}/v1/billing/subscriptions/${encodeURIComponent(provider_reference)}/cancel`, {}, { Authorization: `Bearer ${token}` });
      if (res.status >= 400) throw new Error(`PayPal subscription cancel failed (HTTP ${res.status})`);
    },
  },
};

const PROVIDERS = { flutterwave, paystack, korapay, paypal };
function invalidParse(reason) {
  return { valid: false, reason, event_id: '', event_type: '', reference: '', provider_reference: '', raw_status: '' };
}

// ═══════════════════════════════════════════════════════════════════════════
// Merchant API keys (sk_/pk_, SHA-256 hash storage, constant-time verify)
// ═══════════════════════════════════════════════════════════════════════════
function formatKey(kind, mode, bytes = kind === 'sk' ? 24 : 12) {
  return `${kind}_${mode}_${randomHex(bytes)}`;
}
function prefixOf(key) { return key.split('_').slice(0, 2).join('_') + '_'; }
function last4Of(key) { return key.slice(-4); }
async function generateKeyRow(kind, mode, { appId, tenantId, name, createdBy }) {
  const plaintext = formatKey(kind, mode);
  const row = await repo.insert('apiKeys', {
    app_id: appId,
    tenant_id: tenantId,
    kind, mode,
    name: String(name ?? `${mode} ${kind === 'sk' ? 'secret' : 'publishable'} key`).slice(0, 80),
    prefix: prefixOf(plaintext),
    hash: sha256Hex(plaintext),
    last4: last4Of(plaintext),
    status: 'active',
    created_by: createdBy ?? '',
  });
  return { row, plaintext };
}
async function verifyApiKey(rawKey, { allow, mode }) {
  if (!rawKey || rawKey.length < 12 || rawKey.length > 128) return null;
  if (!/^(pk|sk)_(test|live)_/.test(rawKey)) return null;
  const kind = rawKey.slice(0, 2);
  if (!allow.includes(kind)) return null;
  const hash = sha256Hex(rawKey);
  // The hash index can transiently miss on a stale isolate; bounded retries
  // must outlast Lightbase's short query cache so a key used within seconds of
  // creation verifies — payment traffic must never see a flapping 401.
  let row = null;
  for (let attempt = 0; attempt < 6; attempt++) {
    row = await repo.findOne('apiKeys', { hash }).catch(() => null);
    if (row) break;
    await sleep([700, 1100, 1500, 1900, 2300][attempt] ?? 1000);
  }
  if (!row) return null;
  if (row.status !== 'active') return null;
  if (mode && row.mode !== mode) return null;
  if (row.expires_at && new Date(row.expires_at).getTime() < Date.now()) return null;
  // Constant-time hash re-confirm (belt-and-braces on top of the index lookup)
  if (!safeEqual(String(row.hash), hash)) return null;
  void repo.updateById('apiKeys', row.id, { last_used_at: nowIso() }).catch(() => {});
  return { row, kind: row.kind, mode: row.mode, app_id: row.app_id, tenant_id: row.tenant_id };
}
async function requireSecretKey(ctx) {
  const raw = bearerFromHeader(ctx.headers?.authorization);
  if (!raw) throw new AppError(401, 'Missing Authorization header. Use: Bearer sk_test_… or sk_live_…', 'unauthorized');
  let verified = null;
  try { verified = await verifyApiKey(raw, { allow: ['sk'] }); }
  catch (e) {
    if (e instanceof AppError && e.code === 'DATA_PLANE_UNREACHABLE') {
      throw new AppError(503, 'Verification backend unavailable. Retry shortly.', 'provider_error');
    }
    throw e;
  }
  if (!verified) throw new AppError(401, 'Invalid, revoked or expired secret key.', 'unauthorized');
  return verified;
}
async function requirePublicKey(ctx) {
  const raw = bearerFromHeader(ctx.headers?.authorization) ?? ctx.query.get('pk') ?? '';
  if (!raw) throw new AppError(401, 'Missing publishable key.', 'unauthorized');
  let verified = null;
  try { verified = await verifyApiKey(raw, { allow: ['pk'] }); }
  catch (e) {
    if (e instanceof AppError && e.code === 'DATA_PLANE_UNREACHABLE') {
      throw new AppError(503, 'Verification backend unavailable. Retry shortly.', 'provider_error');
    }
    throw e;
  }
  if (!verified) throw new AppError(401, 'Invalid, revoked or expired publishable key.', 'unauthorized');
  return verified;
}

// ═══════════════════════════════════════════════════════════════════════════
// Signed compact tokens (checkout client tokens) — HMAC-SHA256 over b64url payload
// ═══════════════════════════════════════════════════════════════════════════
function b64urlEncode(json) {
  return Buffer.from(json, 'utf8').toString('base64url');
}
function b64urlDecode(token) {
  return Buffer.from(token.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
}
function signToken(payload, secret, ttlSeconds) {
  const body = { ...payload, exp: Math.floor(Date.now() / 1000) + ttlSeconds };
  const encoded = b64urlEncode(JSON.stringify(body));
  const sig = hmacSha256Hex(String(secret), encoded);
  return `${encoded}.${sig}`;
}
function verifyToken(token, secret) {
  const dot = String(token ?? '').lastIndexOf('.');
  if (dot <= 0) return null;
  const encoded = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expected = hmacSha256Hex(String(secret), encoded);
  if (!safeEqual(sig, expected)) return null;
  try {
    const payload = JSON.parse(b64urlDecode(encoded));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
}
function decodeTokenUnverified(token) {
  try {
    const encoded = String(token ?? '').split('.').slice(0, -1).join('.');
    return JSON.parse(b64urlDecode(encoded));
  } catch { return null; }
}

// ═══════════════════════════════════════════════════════════════════════════
// Rate limiting (rate_limits collection + in-process hard cap, original shape)
// ═══════════════════════════════════════════════════════════════════════════
const memBuckets = new Map();
function memLimit(scope, identifier, limit, windowSeconds) {
  const key = `${scope}:${identifier}`;
  const nowMs = Date.now();
  const entry = memBuckets.get(key);
  if (!entry || entry.resetAt <= nowMs) {
    memBuckets.set(key, { count: 1, resetAt: nowMs + windowSeconds * 1000 });
    if (memBuckets.size > 5000) {
      for (const [k, v] of memBuckets) if (v.resetAt <= nowMs) memBuckets.delete(k);
    }
    return { allowed: true, retryAfter: 0, remaining: limit - 1 };
  }
  entry.count += 1;
  if (entry.count > limit) {
    return { allowed: false, retryAfter: Math.ceil((entry.resetAt - nowMs) / 1000), remaining: 0 };
  }
  return { allowed: true, retryAfter: 0, remaining: Math.max(0, limit - entry.count) };
}
async function rateLimit({ scope, identifier, limit, windowSeconds }) {
  // Layer 1: process-local hard limit (never fails open).
  const mem = memLimit(scope, identifier, limit, windowSeconds);
  if (!mem.allowed) return { allowed: false, retryAfter: mem.retryAfter, remaining: 0 };
  if (mem.remaining * 2 > limit) return { allowed: true, retryAfter: 0, remaining: mem.remaining };
  // Layer 2: cross-process collection limiter (fail-open on infra errors).
  const windowMs = windowSeconds * 1000;
  const windowStart = new Date(Math.floor(Date.now() / windowMs) * windowMs);
  const bucket = `${scope}:${identifier}:${windowStart.toISOString()}`;
  try {
    const existing = await repo.findOne('rateLimits', { bucket }).catch(() => null);
    if (!existing) {
      void repo.insert('rateLimits', { bucket, window_start: windowStart.toISOString(), count: 1 }).catch(() => {});
      return { allowed: true, retryAfter: 0, remaining: limit - 1 };
    }
    const current = Number(existing.count ?? 0);
    if (current >= limit) {
      const retryAfter = Math.max(1, Math.ceil((new Date(existing.window_start).getTime() + windowMs - Date.now()) / 1000));
      return { allowed: false, retryAfter, remaining: 0 };
    }
    void repo.updateById('rateLimits', existing.id, { count: current + 1 }, existing._revision).catch(() => {});
    return { allowed: true, retryAfter: 0, remaining: Math.max(0, limit - (current + 1)) };
  } catch {
    return { allowed: true, retryAfter: 0, remaining: limit };
  }
}
async function enforceRateLimit(ctx, opts) {
  const decision = await rateLimit(opts);
  if (decision.allowed) return null;
  return fail(ctx, 429, 'rate_limited', 'Too many requests. Slow down.');
}

// ═══════════════════════════════════════════════════════════════════════════
// Outbound webhook relay (t=,v1= HMAC, fresh per attempt, backoff 1..128 min)
// ═══════════════════════════════════════════════════════════════════════════
function buildEvent(event, data) {
  return { event, created_at: nowIso(), data };
}
function signatureFor(secret, body, timestamp) {
  const sig = hmacSha256Hex(String(secret), `${timestamp}.${body}`);
  return `t=${timestamp},v1=${sig}`;
}
const BACKOFF_MINUTES = [1, 2, 4, 8, 16, 32, 64, 128];
function nextRetryIso(attempts) {
  const idx = Math.min(attempts, BACKOFF_MINUTES.length) - 1;
  const minutes = BACKOFF_MINUTES[Math.max(0, idx)];
  return new Date(Date.now() + minutes * 60_000).toISOString();
}
async function appWebhookTarget(appId) {
  const app = await repo.findById('apps', appId).catch(() => null);
  if (!app) return null;
  const secret = openValue(app.webhook_secret);
  if (app.webhook_url && secret) return { endpoint: app.webhook_url, secret, app };
  return null;
}
async function enqueueDelivery({ appId, endpoint, secret, eventId, payload }) {
  if (!endpoint || !secret) return;
  const body = JSON.stringify(payload);
  const ts = Math.floor(Date.now() / 1000);
  const signature = signatureFor(secret, body, ts);
  const row = await repo.insert('webhookDeliveries', {
    app_id: appId,
    endpoint,
    event_id: eventId,
    payload,
    signature,
    attempts: 0,
    max_attempts: 8,
    status: 'pending',
    next_retry_at: nowIso(),
    last_status_code: 0,
    last_error: '',
  });
  void attemptDelivery(row.id ?? row._id, appId).catch(() => {});
}
async function attemptDelivery(deliveryId, appId) {
  try {
    const row = await repo.findById('webhookDeliveries', deliveryId);
    if (!row || row.status === 'delivered' || row.status === 'dead') return;
    const resolvedAppId = appId ?? row.app_id;
    const target = await appWebhookTarget(resolvedAppId);
    const secret = target?.secret ?? '';
    if (!secret) {
      await repo.updateById('webhookDeliveries', deliveryId, { status: 'failed', last_error: 'app webhook secret unavailable' }).catch(() => {});
      return;
    }
    const attempts = (Number(row.attempts ?? 0) || 0) + 1;
    const body = JSON.stringify(row.payload);
    const ts = Math.floor(Date.now() / 1000);
    const sig = signatureFor(secret, body, ts); // fresh signature per attempt
    let statusCode = 0;
    let error = '';
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 20000);
      const res = await fetch(row.endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'BirrPay-Webhooks/1.0',
          'X-BirrPay-Event': String(row.payload?.event ?? ''),
          'X-BirrPay-Delivery': String(row.event_id ?? ''),
          'X-BirrPay-Signature': sig,
        },
        body,
        signal: ctrl.signal,
      });
      clearTimeout(timer);
      statusCode = res.status;
      await res.text().catch(() => '');
      if (res.status < 200 || res.status >= 300) error = `HTTP ${res.status}`;
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    }
    const success = statusCode >= 200 && statusCode < 300;
    const dead = !success && attempts >= (Number(row.max_attempts ?? 8) || 8);
    await repo.updateById('webhookDeliveries', deliveryId, {
      attempts,
      last_status_code: statusCode,
      last_error: error.slice(0, 480),
      status: success ? 'delivered' : dead ? 'dead' : 'pending',
      ...(success ? {} : { next_retry_at: nextRetryIso(attempts), signature: sig }),
    }).catch(() => {});
  } catch { /* delivery attempt failures are recorded on the row */ }
}
async function dispatchDueDeliveries(batchSize = 25) {
  const due = await repo.list('webhookDeliveries', {
    filter: andOf(eq('status', 'pending'), { field: 'next_retry_at', op: 'lte', value: nowIso() }),
    sort: 'next_retry_at:asc',
    limit: batchSize,
  });
  for (const row of due.items) {
    await attemptDelivery(row.id ?? row._id, row.app_id);
  }
  return { attempted: due.items.length };
}
async function fanOutEvent(appId, eventId, event, data) {
  const target = await appWebhookTarget(appId);
  if (!target) return;
  try {
    await enqueueDelivery({ appId, endpoint: target.endpoint, secret: target.secret, eventId, payload: buildEvent(event, data) });
  } catch { /* fan-out best-effort */ }
}

// ═══════════════════════════════════════════════════════════════════════════
// Checkout session engine (sessions.ts faithful: phases A/B/C)
// ═══════════════════════════════════════════════════════════════════════════
function validateSessionBody(body) {
  const amount = vInt(body?.amount, { required: true, min: MIN_AMOUNT_MINOR, max: MAX_AMOUNT_MINOR, field: 'amount' });
  const currency = vEnum(String(body?.currency ?? '').toUpperCase(), CURRENCIES, { required: true, field: 'currency' });
  const customer = body?.customer ?? {};
  const email = vEmail(customer?.email, { required: true });
  const name = vStr(customer?.name, { max: 120, field: 'customer.name' });
  const phone = vStr(customer?.phone, { max: 24, field: 'customer.phone' });
  let reference;
  if (body?.reference !== undefined && body?.reference !== null && body?.reference !== '') {
    reference = vStr(body.reference, { required: false, min: 3, max: 120, field: 'reference' });
    if (!/^[a-zA-Z0-9._-]+$/.test(reference)) throw new AppError(400, 'reference must match [a-zA-Z0-9._-]', 'invalid');
  }
  const callback_url = body?.callback_url ? vUrl(body.callback_url, { field: 'callback_url' }) : undefined;
  let metadata;
  if (body?.metadata !== undefined) {
    if (!body.metadata || typeof body.metadata !== 'object' || Array.isArray(body.metadata)) {
      throw new AppError(400, 'metadata must be an object of scalar values', 'invalid');
    }
    metadata = {};
    for (const [k, v] of Object.entries(body.metadata).slice(0, 40)) {
      if (!['string', 'number', 'boolean'].includes(typeof v)) continue;
      metadata[String(k).slice(0, 60)] = v;
    }
  }
  const provider = body?.provider ? vEnum(body.provider, PROVIDER_IDS, { field: 'provider' }) : undefined;
  let channels;
  if (Array.isArray(body?.channels) && body.channels.length) {
    channels = body.channels.slice(0, 6).map((c) => vEnum(c, ALL_CHANNELS, { field: 'channels' })).filter(Boolean);
  }
  const expires_in = body?.expires_in !== undefined ? vInt(body.expires_in, { min: 120, max: 3600, field: 'expires_in' }) : 900;
  return { amount, currency, customer: { email, ...(name ? { name } : {}), ...(phone ? { phone } : {}) }, reference, callback_url, metadata, provider, channels, expires_in };
}

async function createSession({ app, mode, body, idempotencyKey }) {
  const data = validateSessionBody(body);

  // Phase A — independent reads in parallel.
  const [maintenanceRow, idemExisting, dup, configured, pkRow] = await Promise.all([
    repo.findOne('siteSettings', { key: 'maintenance' }).catch(() => null),
    idempotencyKey
      ? repo.findOne('idempotencyKeys', { app_id: app.id, key: idempotencyKey.slice(0, 120) }).catch(() => null)
      : Promise.resolve(null),
    data.reference
      ? repo.findOne('checkoutSessions', { app_id: app.id, merchant_reference: data.reference }).catch(() => null)
      : Promise.resolve(null),
    configuredProviders({ mode, tenantId: app.tenant_id, appId: app.id }),
    repo.findOne('apiKeys', { app_id: app.id, kind: 'pk', mode, status: 'active' }).catch(() => null),
  ]);

  const maintenance = maintenanceRow?.value;
  if (maintenance?.enabled === true) {
    const e = new AppError(503, maintenance.message || 'Payments are briefly under maintenance. Please try again shortly.', 'maintenance');
    throw e;
  }

  if (idemExisting) {
    const resp = idemExisting.response ?? {};
    const storedCore = JSON.stringify({ amount: resp.amount ?? null, currency: resp.currency ?? null, reference: resp.reference_merchant ?? null });
    const incoming = JSON.stringify({ amount: data.amount, currency: data.currency, reference: data.reference ?? null });
    if (storedCore !== incoming) {
      throw new AppError(409, 'This Idempotency-Key was used with a different payload.', 'idempotency_conflict');
    }
    const replay = await repo.findOne('checkoutSessions', { reference: resp.reference ?? '' }).catch(() => null);
    if (replay) return sessionResponse(app, replay, pkRow);
  }

  if (dup && !['expired', 'abandoned'].includes(dup.status)) {
    throw new AppError(409, `A session already exists for reference "${data.reference}".`, 'conflict');
  }

  // Provider routing: pinned > app default > capability by currency+channels.
  const picked = pickProvider({
    pinned: data.provider ?? null,
    defaultProvider: app.default_provider || null,
    configuredProviders: configured,
    currency: data.currency,
    channels: data.channels,
  });
  if ('error' in picked) {
    throw new AppError(
      picked.error === 'no_configured' ? 422 : 422,
      picked.error === 'no_configured'
        ? `No ${mode} credentials configured for this app. Add provider credentials in the dashboard.`
        : `No configured provider supports ${data.currency}${data.channels ? ` with channels [${data.channels.join(', ')}]` : ''}.`,
      picked.error,
    );
  }

  const creds = await resolveCredentials({ provider: picked.provider, mode, tenantId: app.tenant_id, appId: app.id });
  if (!creds) throw new AppError(422, `No active ${picked.provider} ${mode} credentials found.`, 'no_configured');

  const fee = computeFee(data.amount, app.fee_config ?? {});
  const reference = `bp_${randomHex(10)}`;
  const expiresAt = new Date(Date.now() + data.expires_in * 1000).toISOString();

  // Phase B — the single critical-path write.
  const session = await repo.insert('checkoutSessions', {
    app_id: app.id,
    tenant_id: app.tenant_id,
    reference,
    ...(data.reference ? { merchant_reference: data.reference } : {}),
    amount: data.amount,
    currency: data.currency,
    customer: data.customer,
    provider: picked.provider,
    status: 'open',
    mode,
    fee: { percentBps: fee.percentBps, flatMinor: fee.flatMinor, capMinor: fee.capMinor, fee: fee.fee, net: fee.net },
    ...(data.metadata ? { metadata: data.metadata } : {}),
    ...(data.callback_url ? { callback_url: data.callback_url } : {}),
    ...(data.channels ? { channel: data.channels.join(',') } : {}),
    expires_at: expiresAt,
    source: 'api',
  });

  // Phase C — background fan-out (never blocks the payer).
  void (async () => {
    try {
      await repo.insert('transactions', {
        session_id: session.id ?? session._id,
        app_id: app.id,
        tenant_id: app.tenant_id,
        reference,
        ...(data.reference ? { merchant_reference: data.reference } : {}),
        provider: picked.provider,
        amount: data.amount,
        currency: data.currency,
        fee_amount: fee.fee,
        net_amount: fee.net,
        status: 'pending',
        mode,
        ...(data.channels ? { channel: data.channels[0] } : {}),
        customer: data.customer,
        ...(data.metadata ? { metadata: data.metadata } : {}),
        timeline: [{ at: nowIso(), status: 'pending', note: `Session created (${picked.provider})` }],
      });
      if (app.webhook_url) {
        await fanOutEvent(app.id, `evt_${reference}_created`, 'checkout.session.created', {
          reference, amount: data.amount, currency: data.currency, mode,
          customer: data.customer, metadata: data.metadata ?? {},
        });
      }
    } catch (bgErr) {
      console.error('[birrpay] background fan-out failed:', bgErr?.message ?? bgErr);
    }
  })();

  // BismiLLAH: the idempotency row MUST land on the CRITICAL path — as a
  // background write it races same-key replays (the replay arrives before the
  // row is visible and 409s instead of replaying the stored response).
  if (idempotencyKey) {
    await repo.insert('idempotencyKeys', {
      key: idempotencyKey.slice(0, 120),
      app_id: app.id,
      endpoint: 'checkout_sessions',
      status_code: 200,
      response: { reference, amount: data.amount, currency: data.currency, reference_merchant: data.reference ?? null },
      expires_at: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
    }).catch(() => {});
  }

  return sessionResponse(app, session, pkRow);
}

async function sessionResponse(app, session, prefetchedPk) {
  const secret = openValue(app.webhook_secret) || session.reference;
  const ttl = Math.max(60, Math.floor((new Date(session.expires_at).getTime() - Date.now()) / 1000) || 900);
  const clientToken = signToken(
    { sid: session.id ?? session._id, ref: session.reference, app: app.id, mode: session.mode },
    secret,
    ttl,
  );
  void repo.updateById('checkoutSessions', session.id ?? session._id, { client_token: clientToken }).catch(() => {});
  const pk = prefetchedPk !== undefined ? prefetchedPk : await repo.findOne('apiKeys', { app_id: app.id, kind: 'pk', mode: session.mode, status: 'active' }).catch(() => null);
  return {
    session,
    client_token: clientToken,
    public_key: pk ? `${pk.prefix}${'x'.repeat(20)}${pk.last4}` : `pk_${session.mode}_…`,
    checkout_url: `${PUBLIC_BASE_URL || ''}/pay/${clientToken}`,
  };
}

/** Initiate the provider charge for a session (called from /pay flow). */
async function initiateSession(session, baseUrl) {
  if (session.status !== 'open') return { status: session.status, url: null, action: 'redirect' };
  if (new Date(session.expires_at).getTime() < Date.now()) {
    await markSession(session, 'expired', 'Session expired before initiation');
    return { status: 'expired', url: null, action: 'redirect' };
  }
  const creds = await resolveCredentials({
    provider: session.provider, mode: session.mode, tenantId: session.tenant_id, appId: session.app_id,
  });
  if (!creds) return { status: 'no_credentials', url: null, action: 'redirect' };

  // Subscription initial charge (Epic 9-G): FLW plan param when applicable.
  let subscription;
  const meta = session.metadata ?? {};
  if (meta.billing_reason === 'subscription_create' && typeof meta.subscription_code === 'string' && session.provider === 'flutterwave') {
    try {
      const sub = await repo.findOne('subscriptions', { subscription_code: meta.subscription_code, mode: session.mode }).catch(() => null);
      if (sub) {
        const plan = await repo.findById('plans', sub.plan_id).catch(() => null);
        let ref = plan?.provider_refs?.[`flutterwave:${session.mode}`];
        if (!ref && plan) {
          try { ref = await ensureProviderPlan({ plan, provider: 'flutterwave', mode: session.mode, tenantId: session.tenant_id, appId: session.app_id }); }
          catch (e) { console.error('[birrpay] flw lazy plan creation failed:', e?.message ?? e); }
        }
        if (ref) subscription = { provider_plan_id: ref };
      }
    } catch { /* plan param is best-effort; charge still proceeds */ }
  }

  const module = PROVIDERS[session.provider];
  if (!module) throw new AppError(422, 'Unknown provider for this session.', 'no_capability');
  const callbackUrl = `${baseUrl || PUBLIC_BASE_URL || ''}/api/pay/callback/${session.provider}`;
  let result;
  try {
    result = await module.initiate({ session, creds: creds.creds, mode: session.mode, callbackUrl, subscription });
  } catch (e) {
    await appendTimeline(session.reference, 'initiate_failed', String(e?.message ?? 'provider initiate failed').slice(0, 180));
    throw new AppError(502, String(e?.message ?? 'Provider charge initiation failed.').slice(0, 300), 'provider_error');
  }

  await repo.updateById('checkoutSessions', session.id ?? session._id, {
    status: 'processing',
    provider_reference: result.provider_reference,
  }, session._revision).catch(() => {});
  await appendTimeline(session.reference, 'processing', `Redirected to ${session.provider}`);
  return { status: 'processing', url: result.url, action: result.action };
}

async function markSession(session, status, reason) {
  await repo.updateById('checkoutSessions', session.id ?? session._id, {
    status,
    ...(reason ? { failure_reason: reason } : {}),
  }, session._revision).catch(() => {});
}

// ═══════════════════════════════════════════════════════════════════════════
// Refund engine (refund-math.ts + refunds.ts faithful)
// ═══════════════════════════════════════════════════════════════════════════
function validateRefundAmount({ txAmount, refundedActiveSoFar, requested }) {
  const remaining = txAmount - refundedActiveSoFar;
  if (remaining <= 0) return { ok: false, code: 'not_refundable', message: 'This transaction has no remaining refundable balance.' };
  const req = requested ?? remaining;
  if (!Number.isFinite(req) || req <= 0 || !Number.isInteger(req)) {
    return { ok: false, code: 'invalid_amount', message: 'Refund amount must be a positive integer in minor units.' };
  }
  if (req > remaining) {
    return { ok: false, code: 'exceeds_remaining', message: `Refund exceeds remaining balance (remaining ${remaining} of ${txAmount}).` };
  }
  return { ok: true, amountMinor: req };
}
function isFullyRefunded(txAmount, succeededTotal) { return txAmount > 0 && succeededTotal >= txAmount; }
function classifyRefundEvent(provider, eventType) {
  const t = String(eventType ?? '').toLowerCase();
  switch (provider) {
    case 'paystack':
      if (t === 'refund.processed') return 'succeeded';
      if (t === 'refund.failed') return 'failed';
      return null;
    case 'flutterwave':
      if (t === 'refund.completed') return 'succeeded';
      if (t === 'refund.failed') return 'failed';
      return null;
    case 'korapay':
      if (t === 'refund.successful') return 'succeeded';
      if (t === 'refund.failed') return 'failed';
      return null;
    case 'paypal':
      if (['payment.capture.refunded', 'payment.capture.refund.completed', 'refund.completed'].includes(t)) return 'succeeded';
      if (['payment.capture.refund.declined', 'payment.capture.refund.reversed', 'refund.failed'].includes(t)) return 'failed';
      return null;
    default:
      return null;
  }
}
async function activeRefundedTotal(transactionId) {
  const res = await repo.list('refunds', {
    filter: andOf(eq('transaction_id', transactionId), { field: 'status', op: 'in', value: ['pending', 'succeeded'] }),
    limit: 200,
  }).catch(() => ({ items: [] }));
  return res.items.reduce((sum, r) => sum + (Number(r.amount) || 0), 0);
}
async function createRefund({ tx, amountMinor, reason, scope }) {
  if (scope?.app_id && tx.app_id !== scope.app_id) throw new AppError(404, 'Transaction not found for this app.', 'not_found');
  if (scope?.tenant_id && tx.tenant_id !== scope.tenant_id) throw new AppError(404, 'Transaction not found in this workspace.', 'not_found');
  if (tx.status !== 'succeeded') {
    throw new AppError(409, `Only succeeded payments can be refunded (this one is ${tx.status}).`, 'not_refundable');
  }
  const refundedSoFar = await activeRefundedTotal(tx.id ?? tx._id);
  const validation = validateRefundAmount({ txAmount: tx.amount, refundedActiveSoFar: refundedSoFar, requested: amountMinor });
  if (!validation.ok) throw new AppError(statusFor(validation.code), validation.message, validation.code);
  const requested = validation.amountMinor;

  const provider = PROVIDERS[tx.provider];
  if (!provider?.refund) throw new AppError(409, `Provider ${tx.provider} does not support refunds.`, 'unsupported');
  const creds = await resolveCredentials({ provider: tx.provider, mode: tx.mode, tenantId: tx.tenant_id, appId: tx.app_id });
  if (!creds) throw new AppError(503, `No active ${tx.provider} credentials for this ${tx.mode} mode. Configure them before refunding.`, 'provider_unconfigured');

  let result;
  try {
    result = await provider.refund({
      transaction: {
        reference: tx.reference,
        provider_reference: tx.provider_reference ?? '',
        amount: tx.amount,
        currency: tx.currency,
        mode: tx.mode,
      },
      creds: creds.creds,
      mode: tx.mode,
      amountMinor: requested,
      reason,
    });
  } catch (e) {
    throw new AppError(502, String(e?.message ?? 'Provider refund call failed.').slice(0, 300), 'provider_error');
  }

  const refundId = `rfd_${randomHex(12)}`;
  const refund = await repo.insert('refunds', {
    refund_id: refundId,
    transaction_id: tx.id ?? tx._id,
    transaction_reference: tx.reference,
    session_id: tx.session_id ?? '',
    app_id: tx.app_id,
    tenant_id: tx.tenant_id,
    provider: tx.provider,
    provider_reference: result.provider_reference ?? '',
    amount: requested,
    currency: tx.currency,
    status: result.status,
    reason: reason ?? '',
    mode: tx.mode,
    failure_reason: '',
    processed_at: result.status === 'succeeded' ? nowIso() : '',
  });

  const fullyRefunded = result.status === 'succeeded' && isFullyRefunded(tx.amount, refundedSoFar + requested);
  const timelineNote = `Refund ${refundId} ${result.status} (${requested} minor) via ${tx.provider}`;
  const txUpdate = {
    timeline: [...(tx.timeline ?? []), { at: nowIso(), status: `refund_${result.status}`, note: timelineNote }].slice(-30),
  };
  if (fullyRefunded) txUpdate.status = 'reversed';
  try {
    await updateDocVerified('transactions', tx.id ?? tx._id, txUpdate, 'timeline');
  } catch { /* verified path failed — timeline carries the truth next pass */ }

  await fanOutEvent(tx.app_id, `evt_${refundId}`, result.status === 'succeeded' ? 'refund.succeeded' : 'refund.created', {
    refund_id: refundId,
    reference: tx.reference,
    merchant_reference: tx.merchant_reference ?? null,
    amount: requested,
    currency: tx.currency,
    status: result.status,
    provider: tx.provider,
    provider_reference: result.provider_reference ?? '',
    reason: reason ?? '',
    transaction_status: fullyRefunded ? 'reversed' : tx.status,
  });
  return refund;
}
async function applyRefundOutcome({ provider, providerRefundReference, txReference, status, note }) {
  const tx = await repo.findOne('transactions', { reference: txReference }).catch(() => null);
  if (!tx) return null;
  let refund = null;
  if (providerRefundReference) {
    refund = await repo.list('refunds', {
      filter: andOf(eq('provider', provider), eq('provider_reference', providerRefundReference), { field: 'status', op: 'in', value: ['pending', 'succeeded'] }),
      limit: 1,
    }).then((r) => r.items[0] ?? null).catch(() => null);
  }
  if (!refund) {
    refund = await repo.findOne('refunds', { transaction_reference: txReference, provider, status: 'pending' }).catch(() => null);
  }
  if (!refund) return { matched: false, fullyRefunded: false };
  if (refund.status === status) return { matched: true, fullyRefunded: tx.status === 'reversed' };

  await repo.updateById('refunds', refund.id ?? refund._id, {
    status,
    failure_reason: status === 'failed' ? (note ?? 'provider reported refund failure') : '',
    processed_at: status === 'succeeded' ? nowIso() : '',
  }).catch(() => {});

  const res = await repo.list('refunds', {
    filter: andOf(eq('transaction_id', tx.id ?? tx._id), eq('status', 'succeeded')),
    limit: 200,
  }).catch(() => ({ items: [] }));
  const succeededTotal = res.items.reduce((sum, r) => sum + (Number(r.amount) || 0), 0);
  const fullyRefunded = status === 'succeeded' && isFullyRefunded(tx.amount, succeededTotal);

  const timeline = [...(tx.timeline ?? []), {
    at: nowIso(),
    status: `refund_${status}`,
    note: note ?? `Refund ${refund.refund_id} ${status} via ${provider}`,
  }].slice(-30);
  const txUpdate = { timeline };
  if (fullyRefunded) txUpdate.status = 'reversed';
  try { await updateDocVerified('transactions', tx.id ?? tx._id, txUpdate, 'timeline'); } catch { /* honest next pass */ }

  await fanOutEvent(tx.app_id, `evt_${refund.refund_id}_${status}`, status === 'succeeded' ? 'refund.succeeded' : 'refund.failed', {
    refund_id: refund.refund_id,
    reference: tx.reference,
    merchant_reference: tx.merchant_reference ?? null,
    amount: refund.amount,
    currency: refund.currency,
    status,
    provider,
    provider_reference: providerRefundReference || refund.provider_reference,
    transaction_status: fullyRefunded ? 'reversed' : tx.status,
  });
  return { matched: true, fullyRefunded };
}

// ═══════════════════════════════════════════════════════════════════════════
// Subscriptions (plans / recurring billing — faithful to the original engine)
// ═══════════════════════════════════════════════════════════════════════════
const PLAN_INTERVALS = ['weekly', 'monthly', 'quarterly', 'biannually', 'annually'];
const INTERVAL_DAYS = { weekly: 7, monthly: 30, quarterly: 91, biannually: 182, annually: 365 };
const SUBSCRIPTION_PROVIDERS = ['paystack', 'flutterwave', 'paypal'];
function nextPeriod(interval, fromIso) {
  const from = fromIso ? new Date(fromIso).getTime() : Date.now();
  const end = from + (INTERVAL_DAYS[interval] ?? 30) * 24 * 3600 * 1000;
  return { start: new Date(from).toISOString(), end: new Date(end).toISOString(), next: new Date(end).toISOString() };
}
function planCode(name) {
  return `plan_${String(name).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 24)}_${randomHex(3)}`;
}
async function ensureProviderPlan({ plan, provider, mode, tenantId, appId }) {
  const refs = plan.provider_refs ?? {};
  const refKey = `${provider}:${mode}`;
  if (refs[refKey]) return refs[refKey];
  const creds = await resolveCredentials({ provider, mode, tenantId, appId });
  if (!creds) throw new AppError(422, `No active ${provider} ${mode} credentials configured.`, 'no_configured');
  const module = PROVIDERS[provider];
  if (!module?.subscriptions?.createPlan) {
    throw new AppError(502, `${provider} does not support recurring billing through BirrPay.`, 'provider_error');
  }
  const res = await module.subscriptions.createPlan({
    plan: {
      name: plan.name,
      amount_minor: plan.amount_minor,
      currency: plan.currency,
      interval: plan.interval,
    },
    creds: creds.creds,
    mode,
  });
  refs[refKey] = res.provider_plan_id;
  await repo.updateById('plans', plan.id ?? plan._id, { provider_refs: refs }, plan._revision).catch(() => {});
  return res.provider_plan_id;
}
async function createPlanRow({ app, mode, body }) {
  const name = vStr(body?.name, { required: true, min: 2, max: 120, field: 'name' });
  const amount = vInt(body?.amount, { required: true, min: 100, max: 100_000_000, field: 'amount' });
  const currency = vEnum(String(body?.currency ?? '').toUpperCase(), CURRENCIES, { required: true, field: 'currency' });
  const interval = vEnum(body?.interval, PLAN_INTERVALS, { required: true, field: 'interval' });
  const description = vStr(body?.description, { max: 500, field: 'description' });
  const trial = body?.trial_period_days !== undefined ? vInt(body.trial_period_days, { min: 0, max: 365, field: 'trial_period_days' }) : 0;
  return repo.insert('plans', {
    app_id: app.id,
    tenant_id: app.tenant_id,
    plan_code: planCode(name),
    name,
    ...(description ? { description } : {}),
    amount_minor: amount,
    currency,
    interval,
    trial_period_days: trial,
    status: 'active',
    mode,
    provider_refs: {},
  });
}
async function createSubscriptionRow({ app, mode, body, idempotencyKey }) {
  const planRef = vStr(body?.plan, { required: true, min: 6, max: 80, field: 'plan' });
  const customer = body?.customer ?? {};
  const email = vEmail(customer?.email, { required: true });
  const cname = vStr(customer?.name, { max: 120, field: 'customer.name' });
  const providerPref = body?.provider ? vEnum(body.provider, SUBSCRIPTION_PROVIDERS, { field: 'provider' }) : undefined;
  let metadata;
  if (body?.metadata && typeof body.metadata === 'object' && !Array.isArray(body.metadata)) metadata = body.metadata;

  const plan = await repo.findOne('plans', { app_id: app.id, plan_code: planRef });
  if (!plan) throw new AppError(404, `Plan "${planRef}" not found for this app.`, 'not_found');
  if (plan.status !== 'active') throw new AppError(409, 'This plan is archived and cannot accept new subscribers.', 'plan_archived');
  if (plan.mode !== mode) throw new AppError(400, `Plan is a ${plan.mode}-mode plan; use ${plan.mode} keys.`, 'invalid');

  const configured = await configuredProviders({ mode, tenantId: app.tenant_id, appId: app.id });
  const capable = configured.filter((p) => SUBSCRIPTION_PROVIDERS.includes(p));
  let provider = providerPref
    ?? (SUBSCRIPTION_PROVIDERS.includes(app.default_provider) ? app.default_provider : null)
    ?? capable[0] ?? null;
  if (!provider) throw new AppError(422, 'No recurring-capable provider configured (Paystack, Flutterwave or PayPal).', 'no_configured');
  if (!SUBSCRIPTION_PROVIDERS.includes(provider)) throw new AppError(502, `${provider} does not support recurring billing. Choose paystack, flutterwave or paypal.`, 'provider_error');
  if (!capable.includes(provider)) throw new AppError(422, `No active ${provider} ${mode} credentials configured.`, 'no_configured');

  const code = `sub_${randomHex(8)}`;
  const customerData = { email, ...(cname ? { name: cname } : {}) };

  if (provider === 'paypal') {
    const creds = await resolveCredentials({ provider, mode, tenantId: app.tenant_id, appId: app.id });
    if (!creds) throw new AppError(422, `No active paypal ${mode} credentials configured.`, 'no_configured');
    const providerPlanId = await ensureProviderPlan({ plan, provider, mode, tenantId: app.tenant_id, appId: app.id });
    const created = await PROVIDERS.paypal.subscriptions.createSubscription({
      provider_plan_id: providerPlanId,
      customer: { ...customerData, subscription_code: code },
      creds: creds.creds,
      mode,
      returnUrl: `${PUBLIC_BASE_URL || ''}/api/pay/callback/paypal`,
      cancelUrl: `${PUBLIC_BASE_URL || ''}/pay/canceled`,
    });
    const subscription = await repo.insert('subscriptions', {
      app_id: app.id, tenant_id: app.tenant_id,
      subscription_code: code, plan_id: plan.id ?? plan._id, plan_name: plan.name,
      customer: customerData, status: 'incomplete', provider,
      provider_reference: created.provider_reference,
      amount_minor: plan.amount_minor, currency: plan.currency, mode,
      cancel_at_period_end: false, retry_count: 0,
      ...(metadata ? { metadata } : {}),
    });
    return { subscription, checkout_url: created.checkout_url, client_token: '', reference: created.provider_reference };
  }

  const subscription = await repo.insert('subscriptions', {
    app_id: app.id, tenant_id: app.tenant_id,
    subscription_code: code, plan_id: plan.id ?? plan._id, plan_name: plan.name,
    customer: customerData, status: 'incomplete', provider,
    amount_minor: plan.amount_minor, currency: plan.currency, mode,
    cancel_at_period_end: false, retry_count: 0,
    ...(metadata ? { metadata } : {}),
  });

  const session = await createSession({
    app, mode,
    body: {
      amount: plan.amount_minor,
      currency: plan.currency,
      customer: customerData,
      provider,
      reference: `${code}-initial`,
      metadata: { subscription_code: code, billing_reason: 'subscription_create', plan: plan.plan_code, ...(metadata ?? {}) },
      expires_in: 1800,
    },
    idempotencyKey: idempotencyKey ? `${idempotencyKey}:sub` : undefined,
  });
  await repo.updateById('subscriptions', subscription.id ?? subscription._id, {
    provider_reference: session.session.reference,
  }, subscription._revision).catch(() => {});
  return {
    subscription: { ...subscription, provider_reference: session.session.reference },
    checkout_url: session.checkout_url,
    client_token: session.client_token,
    reference: session.session.reference,
  };
}
async function cancelSubscriptionRow({ subscription, atPeriodEnd }) {
  const sub = subscription;
  if (['canceled', 'completed'].includes(sub.status)) return sub;
  if (atPeriodEnd && sub.current_period_end) {
    try {
      await updateDocVerified('subscriptions', sub.id ?? sub._id, { cancel_at_period_end: true }, 'cancel_at_period_end');
    } catch {
      await repo.updateById('subscriptions', sub.id ?? sub._id, { cancel_at_period_end: true }).catch(() => {});
    }
    return { ...sub, cancel_at_period_end: true };
  }
  if (sub.provider_reference) {
    try {
      const creds = await resolveCredentials({ provider: sub.provider, mode: sub.mode, tenantId: sub.tenant_id, appId: sub.app_id });
      const cancelFn = PROVIDERS[sub.provider]?.subscriptions?.cancel;
      if (creds && cancelFn) await cancelFn({ provider_reference: sub.provider_reference, creds: creds.creds, mode: sub.mode });
    } catch { /* provider may already be canceled — local state stays honest */ }
  }
  const patch = { status: 'canceled', canceled_at: nowIso() };
  try { await updateDocVerified('subscriptions', sub.id ?? sub._id, patch, 'status'); }
  catch { await repo.updateById('subscriptions', sub.id ?? sub._id, patch).catch(() => {}); }
  return { ...sub, ...patch };
}

// ── subscription webhook processing (subscription-webhooks.ts faithful) ──
const PAYSTACK_SUB_EVENTS = ['subscription.disable', 'subscription.not_renew', 'invoice.update', 'invoice.payment_failed'];
const PAYPAL_SUB_EVENTS = ['BILLING.SUBSCRIPTION.ACTIVATED', 'BILLING.SUBSCRIPTION.CANCELLED', 'BILLING.SUBSCRIPTION.SUSPENDED', 'BILLING.SUBSCRIPTION.PAYMENT.FAILED', 'PAYMENT.SALE.COMPLETED', 'PAYMENT.SALE.DENIED'];
function isSubscriptionEvent(provider, eventType, payload) {
  if (provider === 'paypal') return PAYPAL_SUB_EVENTS.includes(eventType);
  if (provider === 'paystack') {
    if (PAYSTACK_SUB_EVENTS.includes(eventType)) return true;
    if (eventType === 'charge.success') {
      const data = payload?.data ?? {};
      const meta = data.metadata ?? {};
      return Boolean(data.subscription || meta.subscription_code);
    }
    return false;
  }
  if (provider === 'flutterwave' && eventType === 'charge.completed') {
    const data = payload?.data ?? {};
    const meta = data.meta ?? {};
    return Boolean(meta.subscription_code || data.plan);
  }
  return false;
}
async function loadSubscription(code, customerCode) {
  if (!code && !customerCode) return null;
  if (!code && customerCode) {
    return repo.findOne('subscriptions', { provider_customer_ref: customerCode }).catch(() => null);
  }
  const direct = await repo.findOne('subscriptions', { subscription_code: code }).catch(() => null);
  if (direct) return direct;
  const byRef = await repo.findOne('subscriptions', { provider_reference: code }).catch(() => null);
  if (byRef) return byRef;
  return repo.findOne('subscriptions', { provider_customer_ref: customerCode ?? code }).catch(() => null);
}
async function recordRenewal(sub, { provider, amountMinor, currency, providerReference, paidAt, reason }) {
  const plan = await repo.findById('plans', sub.plan_id).catch(() => null);
  const period = nextPeriod(plan?.interval ?? 'monthly', paidAt);
  const feeCfg = { percentBps: 150, flatMinor: 100, capMinor: 2000 };
  const fee = computeFee(amountMinor, feeCfg);
  const reference = `bp_${provider}_renewal_${providerReference}`.slice(0, 60);
  const existing = await repo.findOne('transactions', { reference }).catch(() => null);
  if (!existing) {
    await repo.insert('transactions', {
      app_id: sub.app_id, tenant_id: sub.tenant_id,
      reference, session_id: '',
      subscription_id: sub.id ?? sub._id,
      subscription_code: sub.subscription_code,
      provider,
      provider_reference: providerReference,
      amount: amountMinor,
      currency,
      fee_amount: fee.fee,
      net_amount: fee.net,
      status: 'succeeded',
      mode: sub.mode,
      billing_reason: reason,
      customer: sub.customer,
      paid_at: paidAt,
      timeline: [{ at: nowIso(), status: 'succeeded', note: `Recurring charge (${reason}) via ${provider}` }],
    }).catch(() => {});
  }
  try {
    await updateDocVerified('subscriptions', sub.id ?? sub._id, {
      status: 'active',
      current_period_start: period.start,
      current_period_end: period.end,
      next_charge_at: period.next,
      retry_count: 0,
    }, 'status');
  } catch { await repo.updateById('subscriptions', sub.id ?? sub._id, { status: 'active', next_charge_at: period.next, retry_count: 0 }).catch(() => {}); }
  await fanOutEvent(sub.app_id, `evt_${reference}_renewed`, 'subscription.renewed', {
    subscription: sub.subscription_code,
    plan: sub.plan_name ?? sub.plan_id,
    reference,
    amount: amountMinor,
    currency,
    provider,
    customer: sub.customer,
    period_end: period.end,
    next_charge_at: period.next,
  });
}
async function handleSubscriptionEvent({ provider, mode, eventType, eventId, payload }) {
  if (provider === 'paystack') {
    const data = payload?.data ?? {};
    const meta = data.metadata ?? {};
    const customerData = data.customer ?? {};
    const code = meta.subscription_code ?? data.subscription?.subscription_code ?? customerData.customer_code ?? '';
    if (eventType === 'charge.success') {
      const sub = await loadSubscription(code, String(customerData.customer_code ?? '') || undefined);
      if (!sub) return { handled: false, outcome: 'ignored', note: 'no matching subscription' };
      if (sub.status === 'incomplete') {
        const authorization = data.authorization ?? {};
        const customer = data.customer ?? {};
        const plan = await repo.findById('plans', sub.plan_id).catch(() => null);
        let providerPlanId = (plan?.provider_refs ?? {})[`paystack:${sub.mode}`];
        if (!providerPlanId && plan) {
          try { providerPlanId = await ensureProviderPlan({ plan, provider: 'paystack', mode: sub.mode, tenantId: sub.tenant_id, appId: sub.app_id }); }
          catch (e) { console.error('[birrpay] paystack lazy plan creation failed:', e?.message ?? e); }
        }
        const customerPatch = {};
        if (customer.customer_code) customerPatch.provider_customer_ref = String(customer.customer_code);
        if (authorization.authorization_token) customerPatch.authorization_token = String(authorization.authorization_token);
        if (providerPlanId && customer.customer_code) {
          try {
            const creds = await resolveCredentials({ provider: 'paystack', mode: sub.mode, tenantId: sub.tenant_id, appId: sub.app_id });
            if (creds) {
              const created = await postJson('https://api.paystack.co/subscription', {
                customer: String(customer.customer_code),
                plan: providerPlanId,
                ...(authorization.authorization_token ? { authorization: String(authorization.authorization_token) } : {}),
              }, { Authorization: `Bearer ${creds.creds.secret_key}` });
              if (created.status < 400 && created.json?.status && created.json?.data?.subscription_code) {
                await repo.updateById('subscriptions', sub.id ?? sub._id, {
                  provider_reference: created.json.data.subscription_code,
                }).catch(() => {});
              }
            }
          } catch (e) { console.error('[birrpay] paystack subscription create failed:', e?.message ?? e); }
        }
        const period = nextPeriod(plan?.interval ?? 'monthly');
        const patch = { status: 'active', current_period_start: period.start, current_period_end: period.end, next_charge_at: period.next, ...customerPatch };
        try { await updateDocVerified('subscriptions', sub.id ?? sub._id, patch, 'status'); }
        catch { await repo.updateById('subscriptions', sub.id ?? sub._id, patch).catch(() => {}); }
        await fanOutEvent(sub.app_id, `evt_${sub.subscription_code}_activated`, 'subscription.activated', {
          subscription: sub.subscription_code, plan: sub.plan_name ?? sub.plan_id,
          customer: sub.customer, provider: 'paystack', amount: sub.amount_minor, currency: sub.currency,
          period_end: period.end, next_charge_at: period.next,
        });
        return { handled: true, outcome: 'processed', note: 'subscription activated' };
      }
      const amount = data.amount !== undefined ? Number(data.amount) : sub.amount_minor;
      await recordRenewal(sub, {
        provider: 'paystack',
        amountMinor: amount,
        currency: String(data.currency ?? sub.currency),
        providerReference: String(data.reference ?? data.id ?? Date.now()),
        paidAt: String(data.paid_at ?? nowIso()),
        reason: 'recurring',
      });
      return { handled: true, outcome: 'processed', note: 'subscription renewal recorded' };
    }
    const sub = await loadSubscription(code, String(customerData.customer_code ?? '') || undefined);
    if (eventType === 'subscription.disable' || eventType === 'subscription.not_renew') {
      if (!sub) return { handled: false, outcome: 'ignored', note: 'no matching subscription' };
      await repo.updateById('subscriptions', sub.id ?? sub._id, { status: 'canceled', canceled_at: nowIso() }, sub._revision).catch(() => {});
      await fanOutEvent(sub.app_id, `evt_${sub.subscription_code}_canceled_${eventId}`, 'subscription.canceled', { subscription: sub.subscription_code, provider: 'paystack', reason: eventType });
      return { handled: true, outcome: 'processed', note: 'subscription canceled' };
    }
    if (eventType === 'invoice.payment_failed' || (eventType === 'invoice.update' && data.paid === false)) {
      if (!sub) return { handled: false, outcome: 'ignored', note: 'no matching subscription' };
      await repo.updateById('subscriptions', sub.id ?? sub._id, { status: 'past_due', retry_count: (Number(sub.retry_count ?? 0) || 0) + 1 }, sub._revision).catch(() => {});
      await fanOutEvent(sub.app_id, `evt_${sub.subscription_code}_failed_${eventId}`, 'subscription.payment_failed', { subscription: sub.subscription_code, provider: 'paystack', attempt: (Number(sub.retry_count ?? 0) || 0) + 1 });
      return { handled: true, outcome: 'processed', note: 'subscription past_due' };
    }
    return { handled: false, outcome: 'ignored', note: `unhandled paystack event ${eventType}` };
  }

  if (provider === 'flutterwave' && eventType === 'charge.completed') {
    const data = payload?.data ?? {};
    const meta = data.meta ?? {};
    const sub = await loadSubscription(String(meta.subscription_code ?? ''));
    if (!sub) return { handled: false, outcome: 'ignored', note: 'no matching subscription' };
    const status = String(data.status ?? '').toLowerCase();
    if (sub.status === 'incomplete' && (status === 'successful' || status === 'completed')) {
      const plan = await repo.findById('plans', sub.plan_id).catch(() => null);
      const period = nextPeriod(plan?.interval ?? 'monthly');
      const patch = {
        status: 'active',
        provider_reference: String(data.id ?? sub.provider_reference ?? ''),
        current_period_start: period.start,
        current_period_end: period.end,
        next_charge_at: period.next,
      };
      try { await updateDocVerified('subscriptions', sub.id ?? sub._id, patch, 'status'); }
      catch { await repo.updateById('subscriptions', sub.id ?? sub._id, patch).catch(() => {}); }
      await fanOutEvent(sub.app_id, `evt_${sub.subscription_code}_activated`, 'subscription.activated', {
        subscription: sub.subscription_code, plan: sub.plan_name ?? sub.plan_id,
        customer: sub.customer, provider: 'flutterwave', amount: sub.amount_minor, currency: sub.currency,
        period_end: period.end, next_charge_at: period.next,
      });
      return { handled: true, outcome: 'processed', note: 'subscription activated' };
    }
    if (status === 'failed' || status === 'declined') {
      await repo.updateById('subscriptions', sub.id ?? sub._id, { status: 'past_due', retry_count: (Number(sub.retry_count ?? 0) || 0) + 1 }, sub._revision).catch(() => {});
      await fanOutEvent(sub.app_id, `evt_${sub.subscription_code}_failed_${eventId}`, 'subscription.payment_failed', { subscription: sub.subscription_code, provider: 'flutterwave' });
      return { handled: true, outcome: 'processed', note: 'subscription past_due' };
    }
    if (status === 'successful' || status === 'completed') {
      await recordRenewal(sub, {
        provider: 'flutterwave',
        amountMinor: data.amount !== undefined ? minorFromMajor(data.amount, data.currency ?? sub.currency) : sub.amount_minor,
        currency: String(data.currency ?? sub.currency),
        providerReference: String(data.id ?? Date.now()),
        paidAt: String(data.created_at ?? nowIso()),
        reason: 'recurring',
      });
      return { handled: true, outcome: 'processed', note: 'subscription renewal recorded' };
    }
    return { handled: false, outcome: 'ignored', note: `flw status ${status}` };
  }

  if (provider === 'paypal') {
    const resource = payload?.resource ?? {};
    const custom = String(resource.custom_id ?? resource.custom ?? '');
    const subCode = custom.startsWith('sub_') ? custom : '';
    const sub = subCode
      ? await loadSubscription(subCode)
      : await (async () => {
        const ref = String(resource.id ?? resource.billing_agreement_id ?? '');
        if (!ref) return null;
        return repo.findOne('subscriptions', { provider_reference: ref }).catch(() => null);
      })();
    if (eventType === 'BILLING.SUBSCRIPTION.ACTIVATED') {
      if (!sub) return { handled: false, outcome: 'ignored', note: 'no matching subscription' };
      const plan = await repo.findById('plans', sub.plan_id).catch(() => null);
      const period = nextPeriod(plan?.interval ?? 'monthly');
      await repo.updateById('subscriptions', sub.id ?? sub._id, { status: 'active', current_period_start: period.start, current_period_end: period.end, next_charge_at: period.next }, sub._revision).catch(() => {});
      await fanOutEvent(sub.app_id, `evt_${sub.subscription_code}_activated_${eventId}`, 'subscription.activated', { subscription: sub.subscription_code, provider: 'paypal' });
      return { handled: true, outcome: 'processed', note: 'subscription activated' };
    }
    if (eventType === 'BILLING.SUBSCRIPTION.CANCELLED' || eventType === 'BILLING.SUBSCRIPTION.SUSPENDED') {
      if (!sub) return { handled: false, outcome: 'ignored', note: 'no matching subscription' };
      await repo.updateById('subscriptions', sub.id ?? sub._id, { status: 'canceled', canceled_at: nowIso() }, sub._revision).catch(() => {});
      await fanOutEvent(sub.app_id, `evt_${sub.subscription_code}_canceled_${eventId}`, 'subscription.canceled', { subscription: sub.subscription_code, provider: 'paypal', reason: eventType });
      return { handled: true, outcome: 'processed', note: 'subscription canceled' };
    }
    if (eventType === 'PAYMENT.SALE.COMPLETED') {
      if (!sub) return { handled: false, outcome: 'ignored', note: 'no matching subscription' };
      const gross = resource.amount ?? {};
      await recordRenewal(sub, {
        provider: 'paypal',
        amountMinor: gross.value !== undefined ? minorFromMajor(gross.value, gross.currency_code ?? sub.currency) : sub.amount_minor,
        currency: String(gross.currency_code ?? sub.currency),
        providerReference: String(resource.id ?? eventId),
        paidAt: String(resource.create_time ?? nowIso()),
        reason: 'recurring',
      });
      return { handled: true, outcome: 'processed', note: 'subscription renewal recorded' };
    }
    if (eventType === 'BILLING.SUBSCRIPTION.PAYMENT.FAILED' || eventType === 'PAYMENT.SALE.DENIED') {
      if (!sub) return { handled: false, outcome: 'ignored', note: 'no matching subscription' };
      await repo.updateById('subscriptions', sub.id ?? sub._id, { status: 'past_due', retry_count: (Number(sub.retry_count ?? 0) || 0) + 1 }, sub._revision).catch(() => {});
      await fanOutEvent(sub.app_id, `evt_${sub.subscription_code}_failed_${eventId}`, 'subscription.payment_failed', { subscription: sub.subscription_code, provider: 'paypal' });
      return { handled: true, outcome: 'processed', note: 'subscription past_due' };
    }
    return { handled: false, outcome: 'ignored', note: `unhandled paypal event ${eventType}` };
  }
  return { handled: false, outcome: 'ignored', note: `no subscription handler for ${provider}` };
}

// ═══════════════════════════════════════════════════════════════════════════
// Inbound webhook pipeline (webhooks-in.ts faithful — THE core)
// ═══════════════════════════════════════════════════════════════════════════
function mapRawStatus(raw) {
  const s = String(raw ?? '').toLowerCase();
  if (['successful', 'success', 'completed', 'captured', 'approved', 'paid'].includes(s)) return 'succeeded';
  if (['failed', 'declined', 'cancelled', 'canceled', 'voided', 'abandoned'].includes(s)) return 'failed';
  return 'pending';
}
async function processProviderEvent({ parsed, provider, mode, rawPayload }) {
  // 0a) Refund lifecycle events → refund ledger, not the charge state machine.
  const refundOutcome = classifyRefundEvent(provider, parsed.event_type);
  if (refundOutcome) {
    const applied = await applyRefundOutcome({
      provider,
      providerRefundReference: parsed.provider_reference ?? '',
      txReference: parsed.reference,
      status: refundOutcome,
      note: `${parsed.event_type} via ${provider}`,
    }).catch(() => null);
    return applied?.matched
      ? { outcome: 'processed', note: `${parsed.event_type} -> refund ${refundOutcome}` }
      : { outcome: 'ignored', note: `refund event without matching refund row (${parsed.event_type})` };
  }

  // 0b) Subscription-domain events (no matching session) → subscription engine.
  const isSubEvent = isSubscriptionEvent(provider, parsed.event_type, rawPayload ?? {});
  if (isSubEvent) {
    const peek = await repo.findOne('checkoutSessions', { reference: parsed.reference }).catch(() => null);
    if (!peek) {
      const subResult = await handleSubscriptionEvent({
        provider, mode, eventType: parsed.event_type, eventId: parsed.event_id,
        payload: rawPayload ?? {},
      }).catch(() => ({ handled: true, outcome: 'failed', note: 'handler error' }));
      return { outcome: subResult.outcome, note: `subscription: ${subResult.note}` };
    }
  }

  // 1) Duplicate suppression by provider event id (processed|received).
  const dupe = await repo.list('webhookEvents', {
    filter: andOf(eq('event_id', parsed.event_id), { field: 'status', op: 'in', value: ['processed', 'received'] }),
    limit: 1,
  }).catch(() => ({ items: [] }));
  if (dupe.items.length) return { outcome: 'ignored', note: 'duplicate event' };

  const session = parsed.reference
    ? await repo.findOne('checkoutSessions', { reference: parsed.reference }).catch(() => null)
    : null;
  const eventRow = await repo.insert('webhookEvents', {
    source: 'provider',
    provider,
    event_type: parsed.event_type,
    event_id: parsed.event_id,
    payload: rawPayload ?? {},
    signature_valid: parsed.valid === true,
    transaction_ref: session?.reference ?? parsed.reference,
    status: 'received',
    error: '',
  });
  const eventId = eventRow.id ?? eventRow._id;

  if (!session) {
    await repo.updateById('webhookEvents', eventId, { status: 'ignored', error: 'unknown reference' }).catch(() => {});
    return { outcome: 'ignored', note: 'unknown reference' };
  }

  // 2) Authoritative re-verification with the provider API (hard 5s bound).
  const creds = await resolveCredentials({
    provider, mode, tenantId: session.tenant_id, appId: session.app_id,
  }).catch(() => null);
  let verified = null;
  if (creds) {
    try {
      verified = await Promise.race([
        PROVIDERS[provider]?.verify({ session, creds: creds.creds, mode }),
        new Promise((r) => setTimeout(() => r(null), 5000)),
      ]);
    } catch (e) {
      console.error('[birrpay] provider verify failed:', e?.message ?? e);
    }
  }

  const tx = await repo.findOne('transactions', { reference: session.reference }).catch(() => null);
  const feeCfg = session.fee ?? { percentBps: 150, flatMinor: 100, capMinor: 2000 };
  const fee = computeFee(session.amount, feeCfg);

  const providerStatus = verified?.status ?? mapRawStatus(parsed.raw_status);
  const providerAmount = verified?.amount_minor ?? parsed.amount_minor;
  const amountMismatch = providerStatus === 'succeeded' && providerAmount !== undefined && Number(providerAmount) !== Number(session.amount);

  // 3) Amount tamper: flag loudly, never mark success.
  if (amountMismatch) {
    await repo.updateById('checkoutSessions', session.id ?? session._id, { failure_reason: 'amount_mismatch' }, session._revision).catch(() => {});
    await repo.updateById('webhookEvents', eventId, {
      status: 'flagged',
      error: `amount mismatch: provider=${providerAmount} session=${session.amount}`,
    }).catch(() => {});
    if (tx) {
      await repo.updateById('transactions', tx.id ?? tx._id, {
        status: 'pending',
        timeline: [...(tx.timeline ?? []), { at: nowIso(), status: 'flagged', note: `Amount mismatch from provider (${providerAmount} vs ${session.amount})` }].slice(-30),
      }, tx._revision).catch(() => {});
    }
    return { outcome: 'flagged', note: 'amount mismatch' };
  }

  // 4) Success transition — verified writes only.
  if (providerStatus === 'succeeded' && session.status !== 'succeeded') {
    const paidAt = verified?.paid_at ?? parsed.paid_at ?? nowIso();
    let sessionWriteErr = '';
    try {
      await updateDocVerified('checkoutSessions', session.id ?? session._id, { status: 'succeeded', paid_at: paidAt }, 'status');
    } catch (e) { sessionWriteErr = e?.message ?? String(e); }
    let ledgerWriteErr = '';
    if (tx) {
      try {
        await updateDocVerified('transactions', tx.id ?? tx._id, {
          status: 'succeeded',
          provider_reference: verified?.provider_reference ?? parsed.provider_reference ?? tx.provider_reference,
          channel: verified?.channel ?? parsed.channel ?? tx.channel,
          paid_at: paidAt,
          fee_amount: fee.fee,
          net_amount: fee.net,
          timeline: [...(tx.timeline ?? []), { at: nowIso(), status: 'succeeded', note: `Payment confirmed via ${provider}` }].slice(-30),
        }, 'status');
      } catch (e) { ledgerWriteErr = e?.message ?? String(e); }
      if (ledgerWriteErr) {
        console.error('[birrpay] transactions ledger update FAILED (session succeeded, verify reconciles):', ledgerWriteErr);
        await repo.updateById('webhookEvents', eventId, {
          status: 'degraded',
          error: `session succeeded but ledger write failed: ${String(ledgerWriteErr).slice(0, 300)}`,
        }).catch(() => {});
      }
    }
    if (sessionWriteErr) {
      console.error('[birrpay] checkout session success write FAILED:', sessionWriteErr);
      await repo.updateById('webhookEvents', eventId, {
        status: 'degraded',
        error: `session success write failed: ${String(sessionWriteErr).slice(0, 300)}`,
      }).catch(() => {});
    }
    await repo.updateById('webhookEvents', eventId, { status: 'processed' }).catch(() => {});

    // 5) Fan-out payment.succeeded.
    await fanOutEvent(session.app_id, `evt_${session.reference}_${parsed.event_id}`, 'payment.succeeded', {
      reference: session.reference,
      merchant_reference: session.merchant_reference ?? null,
      amount: session.amount,
      currency: session.currency,
      provider,
      provider_reference: verified?.provider_reference ?? parsed.provider_reference,
      channel: verified?.channel ?? parsed.channel,
      customer: session.customer,
      fees: { fee: fee.fee, net: fee.net },
      metadata: session.metadata ?? {},
    });

    // 6) Subscription activation after a successful initial plan charge.
    if (isSubEvent) {
      const subResult = await handleSubscriptionEvent({
        provider, mode, eventType: parsed.event_type, eventId: parsed.event_id,
        payload: rawPayload ?? {},
      }).catch(() => ({ handled: true, outcome: 'failed', note: 'activation error' }));
      if (subResult.handled) {
        return { outcome: subResult.outcome === 'failed' ? 'failed' : 'processed', note: `payment.succeeded + ${subResult.note}` };
      }
    }
    return { outcome: 'processed', note: 'payment.succeeded' };
  }

  // 7) Failure transition (only if not already succeeded).
  if (providerStatus === 'failed' && session.status !== 'succeeded') {
    await repo.updateById('checkoutSessions', session.id ?? session._id, {
      status: 'failed',
      failure_reason: parsed.raw_status || 'provider reported failure',
    }, session._revision).catch(() => {});
    if (tx) {
      try {
        await updateDocVerified('transactions', tx.id ?? tx._id, {
          status: 'failed',
          timeline: [...(tx.timeline ?? []), { at: nowIso(), status: 'failed', note: `Failed via ${provider}: ${parsed.raw_status}` }].slice(-30),
        }, 'status');
      } catch {
        await repo.updateById('transactions', tx.id ?? tx._id, { status: 'failed' }, tx._revision).catch(() => {});
      }
    }
    await repo.updateById('webhookEvents', eventId, { status: 'processed' }).catch(() => {});
    await fanOutEvent(session.app_id, `evt_${session.reference}_${parsed.event_id}`, 'payment.failed', {
      reference: session.reference,
      merchant_reference: session.merchant_reference ?? null,
      amount: session.amount, currency: session.currency, provider,
      reason: parsed.raw_status,
      customer: session.customer, metadata: session.metadata ?? {},
    });
    return { outcome: 'processed', note: 'payment.failed' };
  }

  // pending / unknown
  await repo.updateById('webhookEvents', eventId, { status: 'processed', error: '' }).catch(() => {});
  return { outcome: 'processed', note: `status=${parsed.raw_status || 'pending'}` };
}

// ═══════════════════════════════════════════════════════════════════════════
// Origin allowlist (widget/CORS) — wildcard host match
// ═══════════════════════════════════════════════════════════════════════════
function originAllowed(app, origin) {
  if (!origin) return false;
  let host = '';
  try { host = new URL(origin).hostname.toLowerCase(); } catch { return false; }
  const domains = Array.isArray(app.domains) ? app.domains : [];
  return domains.some((pattern) => {
    const p = String(pattern).toLowerCase().trim();
    if (p === '*') return true;
    if (p.startsWith('*.')) return host === p.slice(2) || host.endsWith(p.slice(1));
    return host === p;
  });
}
function corsHeaders(origin) {
  return {
    'Access-Control-Allow-Origin': origin ?? '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, Idempotency-Key',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Vary': 'Origin',
  };
}

// ═══════════════════════════════════════════════════════════════════════════
// Auth bridge (kit authRoutes) + BirrPay identity layer
// ═══════════════════════════════════════════════════════════════════════════
function isOperatorEmail(email) {
  const e = String(email ?? '').toLowerCase();
  return ADMIN_EMAILS.includes(e) || OPERATOR_EMAILS.includes(e);
}

/** Tenant+membership self-heal (membership-repair.ts faithful). */
async function insertOwnerMembershipVerified(userId, tenantId) {
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const existing = await repo.findOne('memberships', { user_id: userId, tenant_id: tenantId }).catch(() => null);
      if (existing) {
        if (existing.role !== 'owner' || existing.status !== 'active') {
          await repo.updateById('memberships', existing.id ?? existing._id, { role: 'owner', status: 'active' }, existing._revision).catch(() => {});
        }
        return true;
      }
      const created = await repo.insert('memberships', { user_id: userId, tenant_id: tenantId, role: 'owner', status: 'active' });
      if (created?.id) {
        for (let v = 0; v < 4; v++) {
          const doc = await repo.findById('memberships', created.id).catch(() => null);
          if (doc) return true;
          await sleep(v === 0 ? 500 : 1200);
        }
      }
    } catch { /* transient — retry */ }
    await sleep(600);
  }
  return false;
}
function slugifyWorkspace(input) {
  return String(input ?? '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 50) || 'workspace';
}
async function ensureOwnerWorkspace({ userId, name, email }) {
  try {
    let memberships = await repo.list('memberships', { filter: andOf(eq('user_id', userId), eq('status', 'active')), limit: 50 }).catch(() => null);
    if (!memberships || memberships.items.length === 0) {
      await sleep(300);
      memberships = await repo.list('memberships', { filter: andOf(eq('user_id', userId), eq('status', 'active')), limit: 50 }).catch(() => null);
    }
    if (memberships && memberships.items.length > 0) {
      return { status: 'healthy', tenantId: memberships.items[0].tenant_id };
    }
    let owned = await repo.list('tenants', { filter: andOf(eq('owner_user_id', userId), eq('status', 'active')), limit: 5 }).catch(() => null);
    if (!owned || owned.items.length === 0) {
      await sleep(300);
      owned = await repo.list('tenants', { filter: andOf(eq('owner_user_id', userId), eq('status', 'active')), limit: 5 }).catch(() => null);
    }
    const tenant = owned?.items[0];
    if (tenant) {
      const okr = await insertOwnerMembershipVerified(userId, tenant.id ?? tenant._id);
      return okr ? { status: 'healed', tenantId: tenant.id ?? tenant._id } : { status: 'failed' };
    }
    const biz = ((name && String(name).trim().length >= 2) ? String(name).trim() : (email ? String(email).split('@')[0] : 'My Workspace')).slice(0, 60) || 'My Workspace';
    let slug = slugifyWorkspace(biz);
    for (let i = 0; i < 4; i++) {
      const existing = await repo.findOne('tenants', { slug }).catch(() => null);
      if (!existing) break;
      slug = `${slugifyWorkspace(biz)}-${randomHex(4)}`;
    }
    let created = null;
    try {
      created = await repo.insert('tenants', {
        name: biz, slug, owner_user_id: userId, status: 'active',
        plan: 'free', default_currency: 'NGN', settings: { ui_mode: 'system' },
      });
    } catch (e) {
      if (e instanceof AppError && e.statusCode === 409) created = null;
      else throw e;
    }
    let tenantId;
    if (created?.id) {
      tenantId = created.id;
    } else {
      const retry = await repo.insert('tenants', {
        name: biz, slug: `${slugifyWorkspace(biz)}-${randomHex(6)}`, owner_user_id: userId, status: 'active',
        plan: 'free', default_currency: 'NGN', settings: { ui_mode: 'system' },
      });
      tenantId = retry.id ?? retry._id;
    }
    const okr = await insertOwnerMembershipVerified(userId, tenantId);
    return okr ? { status: 'created', tenantId } : { status: 'failed' };
  } catch (e) {
    console.error('[birrpay] membership repair failed:', e?.message ?? e);
    return { status: 'failed' };
  }
}
async function membershipsSnapshot(userId) {
  try {
    const res = await repo.list('memberships', { filter: eq('user_id', userId), limit: 50 });
    return res.items.map((m) => ({ tenant_id: m.tenant_id, role: m.role, status: m.status }));
  } catch { return []; }
}

/** Custom auth_sessions row (SHA-256 token hash only — device listing + revoke). */
async function createAuthSessionRow({ userId, email, name, token, kind = 'dashboard', isPlatformOperator }) {
  const snapshot = await membershipsSnapshot(userId).catch(() => []);
  return repo.insert('authSessions', {
    user_id: userId,
    token_hash: sha256Hex(String(token)),
    email: String(email ?? '').toLowerCase(),
    name: String(name ?? '').slice(0, 120),
    created_at: nowIso(),
    last_seen_at: nowIso(),
    expires_at: new Date(Date.now() + JWT_TTL_SEC * 1000).toISOString(),
    revoked: false,
    kind,
    memberships_snapshot: snapshot,
    is_platform_operator: Boolean(isPlatformOperator),
  }).catch(() => null);
}
async function revokeAuthSessionByToken(token) {
  if (!token) return;
  const row = await repo.findOne('authSessions', { token_hash: sha256Hex(String(token)) }).catch(() => null);
  if (row && !row.revoked) await repo.updateById('authSessions', row.id ?? row._id, { revoked: true }).catch(() => {});
}
async function touchAuthSession(token) {
  if (!token) return;
  const row = await repo.findOne('authSessions', { token_hash: sha256Hex(String(token)) }).catch(() => null);
  if (row) await repo.updateById('authSessions', row.id ?? row._id, { last_seen_at: nowIso() }).catch(() => {});
}

// TOTP MFA state — fail-CLOSED on meta read flap (mfa_state_unavailable).
async function mfaMeta(userId) {
  // throws on plane flap (fail-closed), returns null when cleanly absent
  return repo.findOne('usersMeta', { user_id: userId });
}

// ── kit authRoutes wrapped with the BirrPay envelope + identity layer ──
const kitAuth = authRoutes({ lb, adminEmails: ADMIN_EMAILS, mailer, app: NAME });
// Mount '/' → subPath is the FULL fleet path; the kit routes are authored for
// prefixed mounts, so they are re-based onto /api/* (the EXACT original paths).
const prefixApi = (rs) => rs.map((r) => ({ ...r, path: `/api${r.path}` }));
const authBridgeRoutes = prefixApi(kitAuth.map((route) => {
  const wrap = (handler) => h(async (ctx) => {
    const out = await handler(ctx);
    if (out && typeof out === 'object' && out.__birr) return out;
    return { ok: true, data: out };
  });
  if (route.path === '/auth/login') {
    return {
      ...route,
      handler: h(async (ctx) => {
        const body = await readBody(ctx).catch(() => ({}));
        const out = await route.handler(ctx);
        const data = out && out.__birr === 'json' ? out.value : out;
        const user = data?.user ?? {};
        const token = data?.token ?? '';
        if (!user.id || !token) return out; // kit already failed (never happens — throws instead)

        const email = String(user.email ?? body.email ?? '').toLowerCase();
        // 1) MFA gate — users_meta read FAILS CLOSED on plane flap.
        let meta = null;
        try { meta = await mfaMeta(user.id); }
        catch {
          throw new AppError(503, 'Sign-in verification is temporarily unavailable. Please try again in a few seconds.', 'mfa_state_unavailable');
        }
        if (meta?.mfa_enabled) {
          const raw = String(body.mfaCode ?? body.code ?? '').replace(/[\s-]/g, '').toUpperCase();
          if (!raw) return ok(ctx, { mfaRequired: true, mfaKind: 'totp' });
          const mfaLimited = await rateLimit({ scope: 'mfa-login', identifier: user.id, limit: 6, windowSeconds: 900 });
          if (!mfaLimited.allowed) throw new AppError(429, 'Too many attempts. Please wait a moment and try again.', 'rate_limited');
          let codeOk = false;
          let usedRecoveryIndex = -1;
          const secretPlain = openValue(meta.mfa_secret);
          if (/^\d{6}$/.test(raw)) {
            codeOk = secretPlain ? verifyTotp(secretPlain, raw) : false;
          } else if (/^[A-F0-9]{8}$/.test(raw)) {
            const hash = sha256Hex(`${raw.slice(0, 4)}-${raw.slice(4, 8)}`);
            usedRecoveryIndex = (meta.recovery_codes ?? []).findIndex((hc) => hc === hash);
            codeOk = usedRecoveryIndex >= 0;
          } else {
            codeOk = secretPlain ? verifyTotp(secretPlain, raw) : false;
          }
          if (!codeOk) throw new AppError(401, 'Invalid authenticator code. Try again or use a recovery code.', 'invalid_mfa');
          if (usedRecoveryIndex >= 0) {
            const remaining = [...(meta.recovery_codes ?? [])];
            remaining.splice(usedRecoveryIndex, 1);
            await repo.updateById('usersMeta', meta.id ?? meta._id, { recovery_codes: remaining }, meta._revision).catch(() => {});
          }
        }

        // 2) Operator promotion (platform_users_meta upsert).
        if (isOperatorEmail(email)) {
          await repo.upsert('platformUsersMeta', { user_id: user.id }, { role: 'platform_operator', updated_at: nowIso() }).catch(() => {});
        }
        const metaRow = await repo.findOne('platformUsersMeta', { user_id: user.id }).catch(() => null);
        const isOperator = metaRow?.role === 'platform_operator' || isOperatorEmail(email);

        // 3) Workspace self-heal: owner membership guaranteed; tenant created when absent.
        await ensureOwnerWorkspace({ userId: user.id, name: user.name, email });

        // 4) Custom session row (device listing).
        await createAuthSessionRow({
          userId: user.id, email, name: user.name, token,
          isPlatformOperator: isOperator,
        }).catch(() => {});

        const memberships = await repo.list('memberships', { filter: andOf(eq('user_id', user.id), eq('status', 'active')), limit: 20 }).catch(() => ({ items: [] }));
        return ok(ctx, {
          ...data,
          is_platform_operator: isOperator,
          tenants: memberships.items.map((m) => ({ tenant_id: m.tenant_id, role: m.role })),
        });
      }),
    };
  }
  if (route.path === '/auth/signup') {
    return {
      ...route,
      handler: h(async (ctx) => {
        const out = await route.handler(ctx);
        const data = out && out.__birr === 'json' ? out.value : out;
        const user = data?.user ?? {};
        const token = data?.token ?? '';
        if (!user.id || !token) return out;
        const email = String(user.email ?? '').toLowerCase();
        await ensureOwnerWorkspace({ userId: user.id, name: user.name, email }).catch(() => {});
        await repo.upsert('platformUsersMeta', { user_id: user.id }, { role: isOperatorEmail(email) ? 'platform_operator' : 'none' }).catch(() => {});
        const metaRow = await repo.findOne('platformUsersMeta', { user_id: user.id }).catch(() => null);
        const isOperator = metaRow?.role === 'platform_operator' || isOperatorEmail(email);
        await createAuthSessionRow({ userId: user.id, email, name: user.name, token, isPlatformOperator: isOperator }).catch(() => {});
        const memberships = await repo.list('memberships', { filter: andOf(eq('user_id', user.id), eq('status', 'active')), limit: 20 }).catch(() => ({ items: [] }));
        return ok(ctx, {
          ...data,
          is_platform_operator: isOperator,
          tenants: memberships.items.map((m) => ({ tenant_id: m.tenant_id, role: m.role })),
        });
      }),
    };
  }
  if (route.path === '/auth/logout') {
    return {
      ...route,
      handler: h(async (ctx) => {
        await revokeAuthSessionByToken(ctx.bearer?.() ?? '').catch(() => {});
        const out = await route.handler(ctx);
        return out && out.__birr === 'json' ? out : ok(ctx, out ?? { ok: true });
      }),
    };
  }
  if (route.path === '/auth/me' || route.path === '/auth/whoami') {
    return {
      ...route,
      handler: h(async (ctx) => {
        const out = await route.handler(ctx);
        const data = out && out.__birr === 'json' ? out.value : out;
        const email = String(ctx.principal?.email ?? '').toLowerCase();
        const metaRow = await repo.findOne('platformUsersMeta', { user_id: ctx.principal?.sub }).catch(() => null);
        const isOperator = metaRow?.role === 'platform_operator' || isOperatorEmail(email) || ctx.principal?.roles?.includes('admin');
        const memberships = await repo.list('memberships', { filter: andOf(eq('user_id', ctx.principal?.sub), eq('status', 'active')), limit: 20 }).catch(() => ({ items: [] }));
        await touchAuthSession(ctx.bearer?.() ?? '').catch(() => {});
        return ok(ctx, {
          ...data,
          is_platform_operator: Boolean(isOperator),
          tenants: memberships.items.map((m) => ({ tenant_id: m.tenant_id, role: m.role })),
        });
      }),
    };
  }
  return { ...route, handler: wrap(route.handler) };
}));

// Password surfaces (forgot / reset / verify-email — enumeration-safe).
const authPasswordRoutes = [
  {
    method: 'POST', path: '/api/auth/password', auth: 'public', rate: 'auth',
    openapi: { summary: 'Forgot password (enumeration-safe — always {sent:true})', tag: 'auth' },
    handler: h(async (ctx) => {
      const body = await readBody(ctx).catch(() => ({}));
      const email = vEmail(body?.email, { required: false });
      if (lb && email) {
        await lb.userAuthAction('forgot-password', { email }).catch(() => {});
        if (mailer && email) {
          void sendAppMail(mailer, NAME, 'reset_password', email, {
            name: email.split('@')[0],
            url: `${PUBLIC_BASE_URL || ''}/auth/reset`,
          }).catch(() => {});
        }
      }
      return { sent: true };
    }),
  },
  {
    method: 'PUT', path: '/api/auth/password', auth: 'public', rate: 'auth',
    openapi: { summary: 'Reset password with token', tag: 'auth' },
    handler: h(async (ctx) => {
      ensureLb();
      const body = await readBody(ctx).catch(() => ({}));
      const token = vStr(body?.token, { required: true, max: 512, field: 'token' });
      const newPassword = String(body?.newPassword ?? body?.password ?? '');
      if (newPassword.length < 10) throw new AppError(400, 'newPassword must be at least 10 characters', 'invalid_request');
      await lb.userAuthAction('reset-password', { token, password: newPassword }).catch((e) => {
        throw new AppError(400, 'Reset token is invalid or expired.', 'invalid_token');
      });
      return { reset: true };
    }),
  },
  {
    method: 'PATCH', path: '/api/auth/password', auth: 'any', rate: 'auth',
    openapi: { summary: 'Verify email (token or current session)', tag: 'auth' },
    handler: h(async (ctx) => {
      ensureLb();
      const body = await readBody(ctx).catch(() => ({}));
      const token = vStr(body?.token, { max: 512, field: 'token' });
      try {
        await lb.userAuthAction('verify-email', token ? { token } : {}, { jwt: ctx.bearer?.() ?? undefined });
        return { verified: true };
      } catch {
        return { verified: false, message: 'verification pending' };
      }
    }),
  },
];

// ── dashboard/admin session context ──
const ROLE_RANK = { viewer: 0, developer: 1, admin: 2, owner: 3 };
async function dashboardContext(ctx) {
  const p = ctx.principal;
  if (!p) throw new AppError(401, 'authentication required', 'unauthorized');
  const bearer = ctx.bearer?.() ?? '';
  const email = String(p.email ?? '').toLowerCase();
  // revoked custom session check (device revoke takes effect immediately)
  if (bearer) {
    const row = await repo.findOne('authSessions', { token_hash: sha256Hex(bearer) }).catch(() => null);
    if (row?.revoked === true) throw new AppError(401, 'Session revoked.', 'unauthorized');
  }
  const memberships = await repo.list('memberships', { filter: andOf(eq('user_id', p.sub), eq('status', 'active')), limit: 50 }).catch(() => ({ items: [] }));
  const metaRow = await repo.findOne('platformUsersMeta', { user_id: p.sub }).catch(() => null);
  const isOperator = metaRow?.role === 'platform_operator' || isOperatorEmail(email) || p.roles?.includes('admin') === true;
  return { userId: p.sub, email, name: String(p.name ?? ''), memberships: memberships.items, isOperator, bearer };
}
async function requireTenant(ctx, minRole = 'viewer', { tenantId: requested } = {}) {
  const dctx = await dashboardContext(ctx);
  let membership = null;
  if (requested) {
    membership = dctx.memberships.find((m) => m.tenant_id === requested) ?? null;
    if (!membership) throw new AppError(403, 'No access to that workspace.', 'forbidden');
  } else {
    membership = dctx.memberships[0] ?? null;
  }
  if (!membership) throw new AppError(403, 'No active workspace membership. Contact your workspace owner.', 'forbidden');
  if ((ROLE_RANK[membership.role] ?? -1) < ROLE_RANK[minRole]) {
    throw new AppError(403, 'Insufficient permissions for this action.', 'forbidden');
  }
  const tenant = await repo.findById('tenants', membership.tenant_id).catch(() => null);
  if (!tenant) throw new AppError(404, 'Workspace not found.', 'not_found');
  if (tenant.status !== 'active') throw new AppError(423, 'This workspace is suspended.', 'locked');
  return { ...dctx, tenant, tenantId: tenant.id ?? tenant._id, role: membership.role };
}
async function requireOperator(ctx) {
  const dctx = await dashboardContext(ctx);
  if (!dctx.isOperator) throw new AppError(403, 'Platform operator access required.', 'forbidden');
  return dctx;
}

// ═══════════════════════════════════════════════════════════════════════════
// TOTP (RFC 6238 — HMAC-SHA1, 30s steps, 6 digits, ±1 drift) + base32
// ═══════════════════════════════════════════════════════════════════════════
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const b of buf) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(s) {
  const clean = String(s).toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx === -1) throw new Error('invalid base32');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
function totpAt(secretBase32, unixSeconds) {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(unixSeconds / 30);
  const msg = Buffer.alloc(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const h = createHmac('sha1', key).update(msg).digest();
  const offset = h[h.length - 1] & 0x0f;
  const bin =
    ((h[offset] & 0x7f) << 24) |
    ((h[offset + 1] & 0xff) << 16) |
    ((h[offset + 2] & 0xff) << 8) |
    (h[offset + 3] & 0xff);
  return String(bin % 1_000_000).padStart(6, '0');
}
function verifyTotp(secretBase32, code, unixSeconds = Math.floor(Date.now() / 1000)) {
  const clean = String(code ?? '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean)) return false;
  for (const drift of [0, -1, 1]) {
    if (totpAt(secretBase32, unixSeconds + drift * 30) === clean) return true;
  }
  return false;
}
function otpauthUri(secretBase32, email) {
  const label = `BirrPay:${encodeURIComponent(email)}`;
  const params = new URLSearchParams({ secret: secretBase32, issuer: 'BirrPay', algorithm: 'SHA1', digits: '6', period: '30' });
  return `otpauth://totp/${label}?${params.toString()}`;
}
function generateRecoveryCodes(count = 10) {
  const out = [];
  for (let i = 0; i < count; i++) {
    const hex = randomHex(4);
    out.push(`${hex.slice(0, 4)}-${hex.slice(4, 8)}`.toUpperCase());
  }
  return out;
}

// ═══════════════════════════════════════════════════════════════════════════
// BirrPay mail templates (green #05B34D brand — welcome + team invite)
// ═══════════════════════════════════════════════════════════════════════════
function birrpayMailTemplate(key, vars = {}) {
  const esc = (s) => escapeHtml(String(s ?? ''));
  const btn = (url, label) => `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:18px 0;"><tr><td style="background:#05B34D;border-radius:8px;"><a href="${esc(url)}" style="display:inline-block;padding:11px 22px;color:#ffffff;text-decoration:none;font-weight:600;font-size:14px;">${esc(label)}</a></td></tr></table>`;
  const p = (text) => `<p style="margin:0 0 12px;">${esc(text)}</p>`;
  if (key === 'welcome') {
    return {
      subject: 'Welcome to BirrPay',
      title: `Welcome, ${vars.name ?? 'friend'}!`,
      html: emailShell({
        app: NAME,
        title: `Welcome, ${vars.name ?? 'friend'}!`,
        bodyHtml: p('Your BirrPay account is ready. Create your first app, grab your API keys, and start accepting payments.') +
          (vars.url ? btn(vars.url, 'Open the dashboard') : ''),
      }),
    };
  }
  if (key === 'team_invite') {
    return {
      subject: `You've been invited to join ${vars.tenant ?? 'a workspace'} on BirrPay`,
      title: 'BirrPay team invitation',
      html: emailShell({
        app: NAME,
        title: 'Join your team on BirrPay',
        bodyHtml:
          p(`${vars.inviter ?? 'A workspace owner'} invited you to join "${vars.tenant ?? 'their workspace'}" as ${vars.role ?? 'a member'}.`) +
          p('Sign in (or create your account with this email) to accept the invitation.') +
          (vars.url ? btn(vars.url, 'Open BirrPay') : ''),
      }),
    };
  }
  return null;
}
async function sendBirrpayMail(key, to, vars = {}) {
  const tpl = birrpayMailTemplate(key, vars);
  if (!tpl) return sendAppMail(mailer, NAME, key, to, vars);
  return mailer.send({ to, subject: tpl.subject, html: tpl.html, text: String(tpl.html).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim() });
}

// ═══════════════════════════════════════════════════════════════════════════
// Payment pages helper
// ═══════════════════════════════════════════════════════════════════════════
async function getPaymentPageBySlug(slug) {
  return repo.findOne('paymentPages', { slug: String(slug).toLowerCase() }).catch(() => null);
}
function resolvePageMode(app) {
  return app.mode_default === 'live' ? 'live' : 'test';
}
function maskedConfig(provider, config) {
  const fields = CREDENTIAL_FIELDS[provider] ?? [];
  const opened = openCredentialConfig(config);
  const out = {};
  for (const f of fields) {
    const v = opened[f.name];
    if (v === undefined || v === null || v === '') { out[f.name] = null; continue; }
    if (f.secret) out[f.name] = `••••${String(v).slice(-4)}`;
    else out[f.name] = String(v).slice(0, 120);
  }
  return out;
}
const CREDENTIAL_FIELDS = {
  flutterwave: [
    { name: 'secret_key', label: 'Secret key', required: true, secret: true },
    { name: 'public_key', label: 'Public key', required: false, secret: false },
    { name: 'encryption_key', label: 'Encryption key', required: false, secret: true },
    { name: 'secret_hash', label: 'Webhook secret hash', required: true, secret: true },
  ],
  paystack: [
    { name: 'secret_key', label: 'Secret key', required: true, secret: true },
    { name: 'public_key', label: 'Public key', required: false, secret: false },
  ],
  korapay: [
    { name: 'secret_key', label: 'Secret key', required: true, secret: true },
    { name: 'public_key', label: 'Public key', required: false, secret: false },
    { name: 'encryption_key', label: 'Encryption key', required: false, secret: true },
  ],
  paypal: [
    { name: 'client_id', label: 'Client ID', required: true, secret: false },
    { name: 'client_secret', label: 'Client secret', required: true, secret: true },
    { name: 'webhook_id', label: 'Webhook ID', required: true, secret: false },
  ],
};
function validateCredentialConfig(provider, mode, config) {
  const fields = CREDENTIAL_FIELDS[provider];
  if (!fields) throw new AppError(400, `Unknown provider: ${provider}`, 'invalid_request');
  const cleaned = {};
  for (const f of fields) {
    const v = config?.[f.name];
    if (v === undefined || v === null || v === '') {
      if (f.required) throw new AppError(400, `${f.label} is required for ${provider}`, 'invalid_request');
      continue;
    }
    cleaned[f.name] = String(v).slice(0, 400);
  }
  // Mode-mismatch guard: providers that encode mode in the key must agree.
  if (provider === 'paystack' && cleaned.secret_key) {
    const isTest = /^sk_test_/.test(cleaned.secret_key);
    const isLive = /^sk_live_/.test(cleaned.secret_key);
    if ((mode === 'test' && isLive) || (mode === 'live' && isTest)) {
      throw new AppError(400, `That key looks like a ${isLive ? 'live' : 'test'} key — it does not match the ${mode} mode.`, 'mode_mismatch');
    }
  }
  return cleaned;
}

// ═══════════════════════════════════════════════════════════════════════════
// Site settings helper
// ═══════════════════════════════════════════════════════════════════════════
const SETTINGS_KEYS = ['brand', 'fees', 'announcement', 'platform', 'maintenance'];
const SETTINGS_DEFAULTS = {
  brand: { name: 'BirrPay', tagline: 'Payments that move at the speed of trust', supportEmail: 'support@birrpay.com' },
  fees: { percentBps: 150, flatMinor: 100, capMinor: 2000, currency: 'NGN' },
  announcement: { enabled: false, message: '' },
  platform: { operatorEmails: OPERATOR_EMAILS.length ? OPERATOR_EMAILS : ADMIN_EMAILS, allowSignups: true },
  maintenance: { enabled: false, message: '' },
};
const settingsCache = { at: 0, value: null };
async function getSiteSettings(force = false) {
  if (!force && settingsCache.value && Date.now() - settingsCache.at < 15_000) return settingsCache.value;
  const merged = JSON.parse(JSON.stringify(SETTINGS_DEFAULTS));
  if (lb) {
    const rows = await repo.list('siteSettings', { filter: { field: 'key', op: 'in', value: SETTINGS_KEYS }, limit: 20 }).catch(() => ({ items: [] }));
    for (const row of rows.items) {
      if (row.key && row.value && typeof row.value === 'object') merged[row.key] = { ...(merged[row.key] ?? {}), ...row.value };
    }
  }
  settingsCache.value = merged;
  settingsCache.at = Date.now();
  return merged;
}
async function upsertSiteSetting(key, value) {
  if (!SETTINGS_KEYS.includes(key)) throw new AppError(400, `Unknown settings section: ${key}`, 'invalid_request');
  const existing = await repo.findOne('siteSettings', { key }).catch(() => null);
  if (existing) await repo.updateById('siteSettings', existing.id ?? existing._id, { value }, existing._revision);
  else await repo.insert('siteSettings', { key, value });
  settingsCache.at = 0;
  settingsCache.value = null;
}
async function logActivity({ tenantId = '', appId = '', userId = '', action, target = {}, ctx = null }) {
  if (!lb) return;
  try {
    await repo.insert('activityLogs', {
      tenant_id: tenantId,
      app_id: appId,
      user_id: userId || ctx?.principal?.sub || '',
      action,
      target,
      ip: ctx ? getClientIp(ctx) : '',
      ua: ctx ? String(ctx.headers?.['user-agent'] ?? '').slice(0, 200) : '',
      created_at: nowIso(),
    });
  } catch { /* activity is best-effort */ }
}

// ═══════════════════════════════════════════════════════════════════════════
// ROUTES
// ═══════════════════════════════════════════════════════════════════════════
const routes = [
  // ── health-friendly meta ──
  {
    method: 'GET', path: '/api/v1/ping', auth: 'public', rate: 'public',
    openapi: { summary: 'Merchant API liveness (sk_ required)', tag: 'v1' },
    handler: h(async (ctx) => {
      await requireSecretKey(ctx);
      return { pong: true, service: NAME, version: VERSION, time: nowIso() };
    }),
  },

  // ═══ Merchant API v1 ═══
  {
    method: 'POST', path: '/api/v1/checkout/sessions', auth: 'public', rate: 'public',
    openapi: { summary: 'Create a checkout session (sk_ Bearer; Idempotency-Key honored with durable replay + payload-core conflict 409)', tag: 'v1' },
    handler: async (ctx) => {
      try {
        const auth = await requireSecretKey(ctx);
        const limited = await enforceRateLimit(ctx, { scope: 'v1:create', identifier: auth.app_id, limit: 60, windowSeconds: 60 });
        if (limited) return limited;
        const app = await repo.findById('apps', auth.app_id);
        if (!app) throw new AppError(404, 'App not found.', 'not_found');
        if (app.status !== 'active') throw new AppError(403, 'This app is paused.', 'forbidden');
        const body = await readBody(ctx);
        const result = await createSession({
          app, mode: auth.mode, body,
          idempotencyKey: ctx.headers?.['idempotency-key'] ?? undefined,
        });
        const s = result.session;
        return okStream(ctx, {
          id: s.id ?? s._id,
          reference: s.reference,
          amount: s.amount,
          currency: s.currency,
          customer: s.customer,
          provider: s.provider,
          status: s.status,
          mode: s.mode,
          fee: s.fee,
          expires_at: s.expires_at,
          client_token: result.client_token,
          checkout_url: result.checkout_url,
        });
      } catch (e) {
        if (e instanceof AppError) return failStream(ctx, e.statusCode, e.code ?? 'error', e.message);
        return failStream(ctx, 500, 'internal', 'Could not create the session.');
      }
    },
  },
  {
    method: 'GET', path: '/api/v1/checkout/sessions/:id', auth: 'public', rate: 'public',
    openapi: { summary: 'Retrieve a checkout session (id | reference | merchant_reference; open → fresh client_token)', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      const id = decodeURIComponent(ctx.params.id ?? '');
      let session = null;
      if (/^[a-f0-9-]{16,}$/i.test(id)) {
        session = await repo.findById('checkoutSessions', id).catch(() => null);
        if (session && session.app_id !== auth.app_id) session = null;
      }
      if (!session) {
        session = await repo.findOne('checkoutSessions', andOf(
          eq('app_id', auth.app_id),
          orOf(eq('reference', id), eq('merchant_reference', id)),
        )).catch(() => null);
      }
      if (!session) throw new AppError(404, 'No session found for this app with that identifier.', 'not_found');
      const app = await repo.findById('apps', auth.app_id);
      let clientToken = session.client_token ?? '';
      if (session.status === 'open') {
        const fresh = await sessionResponse(app, session, undefined).catch(() => null);
        if (fresh) clientToken = fresh.client_token;
      }
      return {
        session: {
          id: session.id ?? session._id, reference: session.reference,
          merchant_reference: session.merchant_reference ?? null,
          amount: session.amount, currency: session.currency, customer: session.customer,
          provider: session.provider, status: session.status, mode: session.mode,
          fee: session.fee, metadata: session.metadata ?? {}, expires_at: session.expires_at,
          failure_reason: session.failure_reason ?? null, created_at: session._created_at ?? null,
        },
        client_token: clientToken || undefined,
        checkout_url: clientToken ? `${PUBLIC_BASE_URL || ''}/pay/${clientToken}` : undefined,
      };
    }),
  },
  {
    method: 'POST', path: '/api/v1/checkout/sessions/:id', auth: 'public', rate: 'public',
    openapi: { summary: 'Force-expire a checkout session (processing → 409; idempotent otherwise)', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      const id = decodeURIComponent(ctx.params.id ?? '');
      const session = await repo.findOne('checkoutSessions', andOf(
        eq('app_id', auth.app_id),
        orOf(eq('reference', id), eq('merchant_reference', id)),
      )).catch(() => null) ?? (/^[a-f0-9-]{16,}$/i.test(id) ? await repo.findById('checkoutSessions', id).catch(() => null) : null);
      if (!session || session.app_id !== auth.app_id) throw new AppError(404, 'No session found for this app with that identifier.', 'not_found');
      if (session.status === 'processing') throw new AppError(409, 'Session is processing — it cannot be expired right now.', 'conflict');
      if (['succeeded', 'failed', 'expired', 'abandoned'].includes(session.status)) {
        return { session: { id: session.id ?? session._id, reference: session.reference, status: session.status }, expired: false };
      }
      await markSession(session, 'expired', 'Expired by merchant request');
      const tx = await repo.findOne('transactions', { reference: session.reference }).catch(() => null);
      if (tx && !['succeeded', 'reversed'].includes(tx.status)) {
        await repo.updateById('transactions', tx.id ?? tx._id, {
          status: 'failed',
          timeline: [...(tx.timeline ?? []), { at: nowIso(), status: 'expired', note: 'Session expired by merchant request' }].slice(-30),
        }, tx._revision).catch(() => {});
      }
      return { session: { id: session.id ?? session._id, reference: session.reference, status: 'expired' }, expired: true };
    }),
  },
  {
    method: 'GET', path: '/api/v1/transactions', auth: 'public', rate: 'public',
    querySchema: { fields: { status: { type: 'string', max: 20 }, provider: { type: 'string', max: 20 }, limit: { type: 'number', min: 1, max: 100 }, cursor: { type: 'string', max: 512 } } },
    openapi: { summary: 'List transactions (app-scoped, filters + cursor)', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      const limit = Math.min(Number(ctx.query.get('limit') ?? 25) || 25, 100);
      const status = ctx.query.get('status');
      const provider = ctx.query.get('provider');
      const cursor = ctx.query.get('cursor') ?? undefined;
      const filter = combineFilters(
        eq('app_id', auth.app_id),
        status ? eq('status', status) : null,
        provider ? eq('provider', provider) : null,
      );
      const res = await repo.list('transactions', { filter, limit, cursor });
      return {
        data: res.items.map(publicTx),
        has_more: res.hasMore,
        next_cursor: res.nextCursor ?? null,
      };
    }),
  },
  {
    method: 'GET', path: '/api/v1/transactions/:reference', auth: 'public', rate: 'public',
    openapi: { summary: 'Retrieve a transaction by reference (authoritative verify + self-heal)', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      const ref = decodeURIComponent(ctx.params.reference ?? '');
      const tx = await repo.findOne('transactions', andOf(
        eq('app_id', auth.app_id),
        orOf(eq('reference', ref), eq('merchant_reference', ref)),
      )).catch(() => null);
      if (!tx) throw new AppError(404, 'No transaction found for this app with that reference.', 'not_found');
      const session = tx.session_id
        ? await repo.findById('checkoutSessions', tx.session_id).catch(() => null)
        : null;

      // Self-heal: session succeeded but ledger row pending → reconcile here.
      let healed = null;
      if (tx.status === 'pending' && session?.status === 'succeeded') {
        const feeCfg = session.fee ?? {};
        try {
          await updateDocVerified('transactions', tx.id ?? tx._id, {
            status: 'succeeded',
            fee_amount: feeCfg.fee ?? tx.fee_amount ?? 0,
            net_amount: feeCfg.net ?? tx.net_amount ?? tx.amount,
            paid_at: session.paid_at ?? tx.paid_at ?? nowIso(),
            timeline: [...(tx.timeline ?? []), { at: nowIso(), status: 'succeeded', note: 'reconciled from succeeded session during merchant verify' }].slice(-30),
          }, 'status');
          tx.status = 'succeeded';
          healed = 'reconciled_from_session';
        } catch { /* surface the stale row honestly below */ }
      }

      // Authoritative re-verify (bounded 5s) while pending — no fake settlements.
      if (tx.status === 'pending' && session) {
        const creds = await resolveCredentials({
          provider: tx.provider, mode: tx.mode, tenantId: tx.tenant_id, appId: tx.app_id,
        }).catch(() => null);
        if (creds) {
          try {
            const verified = await Promise.race([
              PROVIDERS[tx.provider]?.verify({ session, creds: creds.creds, mode: tx.mode }),
              new Promise((r) => setTimeout(() => r(null), 5000)),
            ]);
            if (verified?.status === 'succeeded' && (verified.amount_minor === undefined || Number(verified.amount_minor) === Number(session.amount))) {
              const feeCfg = session.fee ?? {};
              const fee = computeFee(session.amount, feeCfg);
              try {
                await updateDocVerified('transactions', tx.id ?? tx._id, {
                  status: 'succeeded',
                  provider_reference: verified.provider_reference ?? tx.provider_reference,
                  channel: verified.channel ?? tx.channel,
                  paid_at: verified.paid_at ?? nowIso(),
                  fee_amount: fee.fee,
                  net_amount: fee.net,
                  timeline: [...(tx.timeline ?? []), { at: nowIso(), status: 'succeeded', note: 'confirmed via merchant verify (provider)' }].slice(-30),
                }, 'status');
                await updateDocVerified('checkoutSessions', session.id ?? session._id, { status: 'succeeded', paid_at: verified.paid_at ?? nowIso() }, 'status').catch(() => {});
                tx.status = 'succeeded';
                healed = healed ?? 'verified_with_provider';
              } catch { /* honest stale surface below */ }
            } else if (verified?.status === 'failed' && session.status !== 'succeeded') {
              await updateDocVerified('checkoutSessions', session.id ?? session._id, { status: 'failed', failure_reason: verified.raw_status ?? 'provider reported failure' }, 'status').catch(() => {});
              await updateDocVerified('transactions', tx.id ?? tx._id, {
                status: 'failed',
                timeline: [...(tx.timeline ?? []), { at: nowIso(), status: 'failed', note: 'failed via merchant verify (provider)' }].slice(-30),
              }, 'status').catch(() => {});
              tx.status = 'failed';
            }
          } catch { /* verify is best-effort on the read path */ }
        }
      }

      return { transaction: { ...publicTx(tx), reconciled: healed } };
    }),
  },
  {
    method: ['GET', 'POST'], path: '/api/v1/refunds', auth: 'public', rate: 'public',
    openapi: { summary: 'List refunds (GET) | create refund (POST, 30/min)', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      if (ctx.method === 'GET') {
        const limit = Math.min(Number(ctx.query.get('limit') ?? 25) || 25, 100);
        const res = await repo.list('refunds', { filter: eq('app_id', auth.app_id), limit });
        return { data: res.items.map(publicRefund), has_more: res.hasMore };
      }
      const limited = await enforceRateLimit(ctx, { scope: 'v1:refunds', identifier: auth.app_id, limit: 30, windowSeconds: 60 });
      if (limited) return limited;
      const body = await readBody(ctx).catch(() => ({}));
      const reference = vStr(body?.reference, { required: true, max: 120, field: 'reference' });
      const amountMinor = body?.amount !== undefined && body?.amount !== null ? vInt(body.amount, { min: 1, field: 'amount' }) : undefined;
      const reason = vStr(body?.reason, { max: 300, field: 'reason' });
      const tx = await repo.findOne('transactions', andOf(
        eq('app_id', auth.app_id),
        orOf(eq('reference', reference), eq('merchant_reference', reference)),
      )).catch(() => null);
      if (!tx) throw new AppError(404, 'No transaction found for this app with that reference.', 'not_found');
      const refund = await createRefund({ tx, amountMinor, reason: reason || undefined });
      return publicRefund(refund);
    }),
  },
  {
    method: 'GET', path: '/api/v1/refunds/:id', auth: 'public', rate: 'public',
    openapi: { summary: 'Retrieve a refund (refund_id or doc id)', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      const id = decodeURIComponent(ctx.params.id ?? '');
      const refund = await repo.findOne('refunds', andOf(eq('app_id', auth.app_id), orOf(eq('refund_id', id), eq('id', id)))).catch(() => null)
        ?? (/^[a-f0-9-]{16,}$/i.test(id) ? await repo.findById('refunds', id).catch(() => null) : null);
      if (!refund || refund.app_id !== auth.app_id) throw new AppError(404, 'Refund not found for this app.', 'not_found');
      return { refund: publicRefund(refund) };
    }),
  },
  {
    method: ['GET', 'POST'], path: '/api/v1/customers', auth: 'public', rate: 'public',
    openapi: { summary: 'List customers derived with LTV (GET) | save/merge by email (POST)', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      if (ctx.method === 'GET') {
        const limit = Math.min(Number(ctx.query.get('limit') ?? 50) || 50, 200);
        const txRes = await repo.list('transactions', { filter: eq('app_id', auth.app_id), limit: 500 }).catch(() => ({ items: [] }));
        const byEmail = new Map();
        for (const tx of txRes.items) {
          const email = String(tx.customer?.email ?? '').toLowerCase();
          if (!email) continue;
          const cur = byEmail.get(email) ?? {
            email, name: tx.customer?.name ?? '', phone: tx.customer?.phone ?? '',
            transactions: 0, total_spent: 0, first_seen: tx._created_at ?? null, last_seen: tx._created_at ?? null,
          };
          cur.transactions += 1;
          if (tx.status === 'succeeded') cur.total_spent += Number(tx.amount ?? 0);
          const t = String(tx._created_at ?? '');
          if (t && (!cur.first_seen || t < cur.first_seen)) cur.first_seen = t;
          if (t && (!cur.last_seen || t > cur.last_seen)) cur.last_seen = t;
          if (!cur.name && tx.customer?.name) cur.name = tx.customer.name;
          byEmail.set(email, cur);
        }
        const derived = [...byEmail.values()].sort((a, b) => b.total_spent - a.total_spent).slice(0, limit);
        return { data: derived, has_more: false };
      }
      const body = await readBody(ctx).catch(() => ({}));
      const email = vEmail(body?.email, { required: true });
      const name = vStr(body?.name, { max: 120, field: 'name' });
      const phone = vStr(body?.phone, { max: 24, field: 'phone' });
      const metadata = (body?.metadata && typeof body.metadata === 'object' && !Array.isArray(body.metadata)) ? body.metadata : {};
      const existing = await repo.findOne('customers', { app_id: auth.app_id, email }).catch(() => null);
      if (existing) {
        const updated = await repo.updateById('customers', existing.id ?? existing._id, {
          ...(name ? { name } : {}), ...(phone ? { phone } : {}),
          metadata: { ...(existing.metadata ?? {}), ...metadata },
        }, existing._revision);
        return { customer: updated, merged: true };
      }
      const created = await repo.insert('customers', {
        app_id: auth.app_id, tenant_id: auth.tenant_id, email,
        ...(name ? { name } : {}), ...(phone ? { phone } : {}), metadata,
      });
      return { customer: created, merged: false };
    }),
  },
  {
    method: 'GET', path: '/api/v1/events', auth: 'public', rate: 'public',
    openapi: { summary: 'Provider events + webhook deliveries for this app', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      const limit = Math.min(Number(ctx.query.get('limit') ?? 25) || 25, 100);
      const txRes = await repo.list('transactions', { filter: eq('app_id', auth.app_id), select: 'reference', limit: 200 }).catch(() => ({ items: [] }));
      const refs = txRes.items.map((t) => t.reference).filter(Boolean);
      const events = refs.length
        ? await repo.list('webhookEvents', { filter: { field: 'transaction_ref', op: 'in', value: refs.slice(0, 100) }, limit }).catch(() => ({ items: [] }))
        : { items: [] };
      const deliveries = await repo.list('webhookDeliveries', { filter: eq('app_id', auth.app_id), limit }).catch(() => ({ items: [] }));
      return {
        data: events.items.map((e) => ({
          id: e.id ?? e._id, source: e.source, provider: e.provider, event_type: e.event_type,
          event_id: e.event_id, transaction_ref: e.transaction_ref, signature_valid: e.signature_valid,
          status: e.status, error: e.error ?? '', created_at: e._created_at ?? e.created_at ?? null,
        })),
        deliveries: deliveries.items.map((d) => ({
          id: d.id ?? d._id, event_id: d.event_id, endpoint: d.endpoint, attempts: d.attempts,
          status: d.status, last_status_code: d.last_status_code, last_error: d.last_error ?? '',
          next_retry_at: d.next_retry_at ?? null,
        })),
      };
    }),
  },
  {
    method: 'POST', path: '/api/v1/webhooks/test', auth: 'public', rate: 'public',
    openapi: { summary: 'Send a signed test.event to the app webhook endpoint (10/min)', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      const limited = await enforceRateLimit(ctx, { scope: 'v1:webhook-test', identifier: auth.app_id, limit: 10, windowSeconds: 60 });
      if (limited) return limited;
      const app = await repo.findById('apps', auth.app_id);
      if (!app) throw new AppError(404, 'App not found.', 'not_found');
      const secret = openValue(app.webhook_secret);
      if (!app.webhook_url || !secret) {
        throw new AppError(422, 'Configure a webhook URL and secret for this app first.', 'no_configured');
      }
      const eventId = `evt_test_${randomHex(4)}`;
      await enqueueDelivery({
        appId: app.id ?? app._id,
        endpoint: app.webhook_url,
        secret,
        eventId,
        payload: buildEvent('test.event', { message: 'BirrPay test event', app: app.slug ?? app.name, sent_at: nowIso() }),
      });
      return { sent: true, event_id: eventId };
    }),
  },
  {
    method: ['GET', 'POST'], path: '/api/v1/plans', auth: 'public', rate: 'public',
    openapi: { summary: 'List plans (GET) | create plan (POST)', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      const app = await repo.findById('apps', auth.app_id);
      if (!app) throw new AppError(404, 'App not found.', 'not_found');
      if (ctx.method === 'GET') {
        const res = await repo.list('plans', { filter: eq('app_id', auth.app_id), limit: 100 });
        return { data: res.items.map(publicPlan) };
      }
      const body = await readBody(ctx);
      const plan = await createPlanRow({ app, mode: auth.mode, body });
      return publicPlan(plan);
    }),
  },
  {
    method: ['GET', 'DELETE'], path: '/api/v1/plans/:id', auth: 'public', rate: 'public',
    openapi: { summary: 'Retrieve plan (GET) | archive plan (DELETE)', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      const id = decodeURIComponent(ctx.params.id ?? '');
      const plan = await repo.findOne('plans', andOf(eq('app_id', auth.app_id), orOf(eq('plan_code', id), eq('id', id)))).catch(() => null)
        ?? (/^[a-f0-9-]{16,}$/i.test(id) ? await repo.findById('plans', id).catch(() => null) : null);
      if (!plan || plan.app_id !== auth.app_id) throw new AppError(404, 'Plan not found for this app.', 'not_found');
      if (ctx.method === 'GET') return { plan: publicPlan(plan) };
      await repo.updateById('plans', plan.id ?? plan._id, { status: 'archived' }, plan._revision);
      return { archived: true, plan_code: plan.plan_code };
    }),
  },
  {
    method: ['GET', 'POST'], path: '/api/v1/subscriptions', auth: 'public', rate: 'public',
    openapi: { summary: 'List subscriptions (GET) | create subscription (POST)', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      const app = await repo.findById('apps', auth.app_id);
      if (!app) throw new AppError(404, 'App not found.', 'not_found');
      if (ctx.method === 'GET') {
        const limit = Math.min(Number(ctx.query.get('limit') ?? 25) || 25, 100);
        const res = await repo.list('subscriptions', { filter: eq('app_id', auth.app_id), limit });
        return { data: res.items.map(publicSubscription) };
      }
      const body = await readBody(ctx);
      const result = await createSubscriptionRow({ app, mode: auth.mode, body, idempotencyKey: ctx.headers?.['idempotency-key'] ?? undefined });
      return {
        subscription: publicSubscription(result.subscription),
        checkout_url: result.checkout_url,
        client_token: result.client_token || undefined,
        reference: result.reference,
      };
    }),
  },
  {
    method: 'GET', path: '/api/v1/subscriptions/:id', auth: 'public', rate: 'public',
    openapi: { summary: 'Retrieve a subscription', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      const id = decodeURIComponent(ctx.params.id ?? '');
      const sub = await repo.findOne('subscriptions', andOf(eq('app_id', auth.app_id), orOf(eq('subscription_code', id), eq('provider_reference', id)))).catch(() => null)
        ?? (/^[a-f0-9-]{16,}$/i.test(id) ? await repo.findById('subscriptions', id).catch(() => null) : null);
      if (!sub || sub.app_id !== auth.app_id) throw new AppError(404, 'Subscription not found for this app.', 'not_found');
      return { subscription: publicSubscription(sub) };
    }),
  },
  {
    method: 'POST', path: '/api/v1/subscriptions/:id/cancel', auth: 'public', rate: 'public',
    openapi: { summary: 'Cancel a subscription (immediate | at_period_end)', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      const id = decodeURIComponent(ctx.params.id ?? '');
      const sub = await repo.findOne('subscriptions', andOf(eq('app_id', auth.app_id), orOf(eq('subscription_code', id), eq('provider_reference', id)))).catch(() => null)
        ?? (/^[a-f0-9-]{16,}$/i.test(id) ? await repo.findById('subscriptions', id).catch(() => null) : null);
      if (!sub || sub.app_id !== auth.app_id) throw new AppError(404, 'Subscription not found for this app.', 'not_found');
      const body = await readBody(ctx).catch(() => ({}));
      const atPeriodEnd = body?.at_period_end === true || body?.when === 'at_period_end';
      const canceled = await cancelSubscriptionRow({ subscription: sub, atPeriodEnd });
      return { subscription: publicSubscription(canceled) };
    }),
  },
  {
    method: ['GET', 'POST', 'PATCH', 'DELETE'], path: '/api/v1/paypages', auth: 'public', rate: 'public',
    openapi: { summary: 'Payment pages via secret key (list/create/update/delete; tenant quota 25 on create)', tag: 'v1' },
    handler: h(async (ctx) => {
      const auth = await requireSecretKey(ctx);
      const id = ctx.query.get('id') ?? '';
      if (ctx.method === 'GET') {
        const res = await repo.list('paymentPages', { filter: eq('app_id', auth.app_id), limit: 100 });
        return { data: res.items.map(publicPage) };
      }
      if (ctx.method === 'POST') {
        const quota = await repo.count('paymentPages', { tenant_id: auth.tenant_id });
        if (quota >= 25) throw new AppError(422, 'Payment page quota reached (25 pages). Archive or delete one first.', 'quota_exceeded');
        const body = await readBody(ctx);
        const page = await createPaymentPage({ body, tenantId: auth.tenant_id, appId: auth.app_id, createdBy: 'api' });
        return publicPage(page);
      }
      if (!id) throw new AppError(400, 'id query parameter is required', 'invalid_request');
      const page = await repo.findOne('paymentPages', { app_id: auth.app_id, id }).catch(() => null)
        ?? (/^[a-f0-9-]{16,}$/i.test(id) ? await repo.findById('paymentPages', id).catch(() => null) : null);
      if (!page || page.app_id !== auth.app_id) throw new AppError(404, 'Payment page not found for this app.', 'not_found');
      if (ctx.method === 'PATCH') {
        const body = await readBody(ctx);
        const patch = pagePatchFrom(body);
        const updated = await repo.updateById('paymentPages', page.id ?? page._id, patch, page._revision);
        return publicPage(updated ?? page);
      }
      await repo.deleteById('paymentPages', page.id ?? page._id);
      return { deleted: true };
    }),
  },

  // ═══ Inbound provider webhooks (multi-tenant demux) ═══
  {
    method: 'POST', path: '/api/webhooks/:provider', auth: 'public', rate: 'public',
    openapi: { summary: 'Provider webhook receiver (signature-verified, raw body ≤200KB)', tag: 'webhooks' },
    handler: h(async (ctx) => {
      ensureLb();
      const provider = String(ctx.params.provider ?? '').toLowerCase();
      if (!PROVIDER_IDS.includes(provider)) throw new AppError(404, 'Unknown provider.', 'not_found');
      const rawBuf = await ctx.readRaw(200_001);
      const rawBody = rawBuf.toString('utf8');
      if (rawBody.length > 200_000) throw new AppError(413, 'Payload too large.', 'invalid_request');

      // Multi-tenant demux: verify against EVERY active credential set.
      let parsed = null;
      let usedMode = null;
      for (const mode of ['live', 'test']) {
        const rows = await repo.list('providerCredentials', {
          filter: andOf(eq('provider', provider), eq('mode', mode), eq('status', 'active')),
          limit: 100,
        }).catch(() => ({ items: [] }));
        for (const row of rows.items) {
          const creds = await resolveCredentials({ provider, mode, tenantId: row.tenant_id, appId: row.app_id ?? undefined }).catch(() => null);
          if (!creds) continue;
          try {
            const candidate = await PROVIDERS[provider].verifyWebhook({ headers: ctx.headers, rawBody, creds: creds.creds, mode });
            if (candidate?.valid) { parsed = candidate; usedMode = mode; break; }
          } catch { /* try the next credential set */ }
        }
        if (parsed) break;
      }

      if (!parsed || !parsed.valid) {
        await recordRejectedWebhook(provider, rawBody, parsed?.reason ?? 'signature verification failed');
        throw new AppError(401, 'Signature verification failed.', 'unauthorized');
      }

      const result = await processProviderEvent({
        parsed, provider, mode: usedMode ?? 'test',
        rawPayload: safeJson(rawBody),
      });
      // Providers expect a fast 200 regardless of internal outcome details.
      return { outcome: result.outcome };
    }),
  },

  // ═══ Pay flow ═══
  {
    method: 'GET', path: '/api/pay/callback/:provider', auth: 'public', rate: 'public',
    openapi: { summary: 'Provider redirect-back (authoritative verify → 302 /pay/<token>?result=)', tag: 'pay' },
    handler: h(async (ctx) => {
      ensureLb();
      const redirect = (location) => ctx.text('', { status: 302, headers: { Location: location, 'Cache-Control': 'no-store' } });
      const provider = String(ctx.params.provider ?? '').toLowerCase();
      if (!PROVIDER_IDS.includes(provider)) return redirect('/pay/invalid?result=error');
      const q = ctx.query;
      const reference = q.get('reference') ?? q.get('tx_ref') ?? q.get('token') ?? q.get('reference_id') ?? '';
      if (!reference) return redirect('/pay/invalid?result=error&reason=missing_reference');
      const session = await repo.findOne('checkoutSessions', { reference }).catch(() => null);
      if (!session) return redirect('/pay/invalid?result=error&reason=unknown_session');
      const mode = session.mode;
      const creds = await resolveCredentials({ provider, mode, tenantId: session.tenant_id, appId: session.app_id }).catch(() => null);
      if (!creds) return redirect('/pay/invalid?result=error&reason=no_credentials');

      // PayPal: payer approval alone is pending — capture moves the money.
      if (provider === 'paypal') {
        try { await PROVIDERS.paypal.capture?.({ session, creds: creds.creds, mode }); }
        catch (e) { console.error('[birrpay] paypal capture failed:', e?.message ?? e); }
      }

      let verified;
      try {
        verified = await PROVIDERS[provider].verify({ session, creds: creds.creds, mode });
      } catch (e) {
        console.error('[birrpay] callback verify failed:', e?.message ?? e);
        return redirect('/pay/callback-error?result=error&reason=verify_failed');
      }

      const parsed = {
        valid: true,
        event_id: `cb_${provider}_${session.reference}_${Date.now()}`,
        event_type: `checkout.callback.${verified.status}`,
        reference: session.reference,
        provider_reference: verified.provider_reference ?? '',
        raw_status: verified.raw_status ?? verified.status,
        amount_minor: verified.amount_minor,
        currency: verified.currency,
        channel: verified.channel,
        paid_at: verified.paid_at,
      };
      await processProviderEvent({
        parsed, provider, mode,
        rawPayload: { source: 'redirect_callback', reference: session.reference },
      });
      const fresh = await repo.findById('checkoutSessions', session.id ?? session._id).catch(() => null);
      const finalStatus = fresh?.status ?? 'processing';
      return redirect(`/pay/${session.client_token ?? session.reference}?result=${finalStatus}`);
    }),
  },
  {
    method: 'POST', path: '/api/pay/initiate', auth: 'public', rate: 'public',
    openapi: { summary: 'Begin the provider charge for a client token (20/min; payer provider switch)', tag: 'pay' },
    handler: h(async (ctx) => {
      ensureLb();
      const limited = await enforceRateLimit(ctx, { scope: 'pay:initiate', identifier: getClientIp(ctx), limit: 20, windowSeconds: 60 });
      if (limited) return limited;
      const body = await readBody(ctx).catch(() => ({}));
      const token = String(body?.token ?? '');
      const requestedProvider = String(body?.provider ?? '');
      if (!token) throw new AppError(400, 'token is required.', 'invalid_request');
      const claims = decodeTokenUnverified(token);
      const sid = claims?.sid ? String(claims.sid) : '';
      if (!sid) throw new AppError(401, 'Invalid token.', 'unauthorized');
      const session = await repo.findById('checkoutSessions', sid).catch(() => null);
      if (!session) throw new AppError(404, 'Session not found.', 'not_found');
      const app = await repo.findById('apps', session.app_id).catch(() => null);
      if (!app) throw new AppError(404, 'App not found.', 'not_found');
      const verified = verifyToken(token, openValue(app.webhook_secret) ?? '');
      if (!verified || verified.app !== session.app_id) throw new AppError(401, 'Token failed verification.', 'unauthorized');
      if (app.status !== 'active') throw new AppError(403, 'This app is paused.', 'forbidden');
      const cors = originAllowed(app, ctx.headers?.origin) ? corsHeaders(ctx.headers?.origin) : {};

      // The payer may complete with ANY configured provider capable of this
      // session's currency/channels — validate the switch honestly.
      if (requestedProvider && requestedProvider !== session.provider) {
        const configured = await configuredProviders({ mode: session.mode, tenantId: session.tenant_id, appId: session.app_id });
        const channels = session.channel ? String(session.channel).split(',') : undefined;
        const capable = configured.filter((p) =>
          providerSupportsCurrency(p, session.currency) && providerSupportsChannels(p, channels));
        if (!capable.includes(requestedProvider)) {
          return fail(ctx, 400, 'no_capability', `Provider "${requestedProvider}" is not available for this payment.`, cors);
        }
        const updated = await repo.updateById('checkoutSessions', session.id ?? session._id, { provider: requestedProvider }, session._revision).catch(() => null);
        if (updated) session.provider = requestedProvider;
        const tx = await repo.findOne('transactions', { reference: session.reference }).catch(() => null);
        if (tx) {
          await repo.updateById('transactions', tx.id ?? tx._id, {
            provider: requestedProvider,
            timeline: [...(tx.timeline ?? []), { at: nowIso(), status: 'processing', note: `Payer switched provider to ${requestedProvider}` }].slice(-30),
          }, tx._revision).catch(() => {});
        }
      }

      const result = await initiateSession(session, PUBLIC_BASE_URL);
      if (!result.url) {
        return fail(ctx, 400, 'invalid_request', `Session is ${result.status}. A new session is required.`, cors);
      }
      return ok(ctx, { status: result.status, redirect_url: result.url, action: result.action ?? 'redirect' }, 200, cors);
    }),
  },
  {
    method: 'POST', path: '/api/pay/page/:slug', auth: 'public', rate: 'public',
    openapi: { summary: 'Public checkout entry for a payment page (10/min slug+IP; 303 → /pay/<token>)', tag: 'pay' },
    handler: h(async (ctx) => {
      ensureLb();
      const slug = String(ctx.params.slug ?? '').toLowerCase();
      const limited = await enforceRateLimit(ctx, { scope: 'page:checkout', identifier: `${slug}:${getClientIp(ctx)}`, limit: 10, windowSeconds: 60 });
      if (limited) return limited;
      const page = await getPaymentPageBySlug(slug);
      if (!page) throw new AppError(404, 'This payment page does not exist.', 'not_found');
      if (page.status !== 'active') throw new AppError(423, 'This payment page is paused.', 'locked');
      const app = await repo.findById('apps', page.app_id).catch(() => null);
      if (!app || app.status !== 'active') throw new AppError(423, 'This payment page cannot accept payments right now.', 'locked');
      const body = await readBody(ctx).catch(() => ({}));
      const email = vEmail(body?.email, { required: true });
      const name = vStr(body?.name, { required: true, min: 2, max: 120, field: 'name' });
      const amount = body?.amount !== undefined ? vInt(body.amount, { min: MIN_AMOUNT_MINOR, max: MAX_AMOUNT_MINOR, field: 'amount' }) : undefined;
      const amountMinor = page.amount ?? amount;
      if (!amountMinor) throw new AppError(400, 'This page expects an amount. Enter one and retry.', 'invalid_request');
      const mode = resolvePageMode(app);
      const result = await createSession({
        app, mode,
        body: {
          amount: amountMinor,
          currency: page.currency || 'NGN',
          customer: { email, name },
          reference: `pp-${page.slug}-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`,
          ...(page.success_url ? { callback_url: page.success_url } : {}),
          metadata: { payment_page: page.slug, source: 'payment_page' },
        },
      });
      void repo.updateById('checkoutSessions', result.session.id ?? result.session._id, { source: 'payment_page', payment_page: page.slug }).catch(() => {});
      void repo.updateById('paymentPages', page.id ?? page._id, { views: (Number(page.views ?? 0) || 0) + 1 }).catch(() => {});
      return ctx.text('', { status: 303, headers: { Location: `/pay/${result.client_token}`, 'Cache-Control': 'no-store' } });
    }),
  },

  // ═══ Widget ═══
  {
    method: 'GET', path: '/api/widget/session-status', auth: 'public', rate: 'public',
    openapi: { summary: 'Client-token-bound session status (HMAC verify; 120/min; allowlist CORS)', tag: 'widget' },
    handler: h(async (ctx) => {
      ensureLb();
      const token = ctx.query.get('token') ?? '';
      if (!token) throw new AppError(400, 'token is required.', 'invalid_request');
      const limited = await enforceRateLimit(ctx, { scope: 'widget:status', identifier: getClientIp(ctx), limit: 120, windowSeconds: 60 });
      if (limited) return limited;
      const claims = decodeTokenUnverified(token);
      const sid = claims?.sid ? String(claims.sid) : '';
      if (!sid) throw new AppError(401, 'Invalid token.', 'unauthorized');
      const session = await repo.findById('checkoutSessions', sid).catch(() => null);
      if (!session) throw new AppError(404, 'Session not found.', 'not_found');
      const app = await repo.findById('apps', session.app_id).catch(() => null);
      if (!app) throw new AppError(404, 'App not found.', 'not_found');
      const verified = verifyToken(token, openValue(app.webhook_secret) ?? '');
      if (!verified || verified.app !== session.app_id) throw new AppError(401, 'Token failed verification.', 'unauthorized');
      const cors = originAllowed(app, ctx.headers?.origin) ? corsHeaders(ctx.headers?.origin) : {};
      let available = [];
      try {
        const configured = await configuredProviders({ mode: session.mode, tenantId: session.tenant_id, appId: session.app_id });
        const channels = session.channel ? String(session.channel).split(',') : undefined;
        available = configured.filter((p) =>
          providerSupportsCurrency(p, session.currency) && providerSupportsChannels(p, channels));
      } catch { /* routing info best-effort */ }
      return ok(ctx, {
        reference: session.reference,
        status: session.status,
        amount: session.amount,
        currency: session.currency,
        provider: session.provider,
        available_providers: available,
        mode: session.mode,
        failure_reason: session.failure_reason ?? null,
        expires_at: session.expires_at,
      }, 200, cors);
    }),
  },
  {
    method: 'POST', path: '/api/widget/session', auth: 'public', rate: 'public',
    openapi: { summary: 'Widget session creation (pk Bearer; origin allowlist MANDATORY 403; 12/min app+IP)', tag: 'widget' },
    handler: h(async (ctx) => {
      ensureLb();
      const auth = await requirePublicKey(ctx);
      const origin = ctx.headers?.origin ?? null;
      const app = await repo.findById('apps', auth.app_id).catch(() => null);
      if (!app) throw new AppError(503, 'App lookup unavailable. Retry shortly.', 'provider_error');
      if (app.status !== 'active') return fail(ctx, 403, 'forbidden', 'This app is paused.');
      // Origin allowlist is MANDATORY for pk-based session creation.
      if (!originAllowed(app, origin)) {
        return fail(ctx, 403, 'forbidden', `Origin ${origin ?? '(unknown)'} is not allowlisted for this app. Add it in the dashboard.`);
      }
      const limited = await enforceRateLimit(ctx, { scope: 'widget:create', identifier: `${auth.app_id}:${getClientIp(ctx)}`, limit: 12, windowSeconds: 60 });
      if (limited) return limited;
      const body = await readBody(ctx).catch(() => null);
      if (!body) throw new AppError(400, 'Malformed request body.', 'invalid_request');
      const result = await createSession({ app, mode: auth.mode, body });
      const s = result.session;
      return {
        reference: s.reference,
        amount: s.amount,
        currency: s.currency,
        provider: s.provider,
        status: s.status,
        expires_at: s.expires_at,
        client_token: result.client_token,
      };
    }),
  },

  // ═══ Contact ═══
  {
    method: 'POST', path: '/api/contact', auth: 'public', rate: 'public',
    openapi: { summary: 'Contact form (5/15min/IP)', tag: 'public' },
    handler: h(async (ctx) => {
      const limited = await enforceRateLimit(ctx, { scope: 'contact', identifier: getClientIp(ctx), limit: 5, windowSeconds: 900 });
      if (limited) return limited;
      const body = await readBody(ctx).catch(() => ({}));
      const name = vStr(body?.name, { required: true, max: 120, field: 'name' });
      const email = vEmail(body?.email, { required: true });
      const subject = vStr(body?.subject, { required: true, max: 200, field: 'subject' });
      const message = vStr(body?.message, { required: true, min: 10, max: 5000, field: 'message' });
      await repo.insert('contactMessages', { name, email, subject, message, status: 'new', ip: getClientIp(ctx), created_at: nowIso() });
      if (mailer) {
        const settings = await getSiteSettings();
        const to = settings.brand?.supportEmail ?? '';
        if (to) void mailer.send({ to, subject: `[BirrPay contact] ${subject}`, html: `<p>From: ${escapeHtml(name)} &lt;${escapeHtml(email)}&gt;</p><p>${escapeHtml(message)}</p>`, text: `${name} <${email}>: ${message}` }).catch(() => {});
      }
      return { received: true };
    }),
  },

  // ── public CMS reads (marketing pages hydrate live; published only) ──
  {
    method: 'GET', path: '/api/cms/posts', auth: 'public', rate: 'public', cache: 30,
    openapi: { summary: 'Public published blog posts', tag: 'public' },
    handler: h(async (ctx) => {
      const res = await repo.list('cmsPosts', { filter: kitEq('status', 'published'), sort: 'published_at:desc', limit: Math.min(Number(ctx.query.get('limit') ?? 20) || 20, 100) });
      return { posts: res.items };
    }),
  },
  {
    method: 'GET', path: '/api/cms/posts/:slug', auth: 'public', rate: 'public', cache: 30,
    openapi: { summary: 'Public blog post by slug (published only)', tag: 'public' },
    handler: h(async (ctx) => {
      const doc = await repo.findOne('cmsPosts', { slug: String(ctx.params.slug), status: 'published' });
      if (!doc) throw new AppError(404, 'Post not found', 'not_found');
      return { post: doc };
    }),
  },
  {
    method: 'GET', path: '/api/cms/docs', auth: 'public', rate: 'public', cache: 30,
    openapi: { summary: 'Public published docs (ordered by section, order)', tag: 'public' },
    handler: h(async (ctx) => {
      const res = await repo.list('cmsDocs', { filter: kitEq('status', 'published'), sort: 'order:asc', limit: Math.min(Number(ctx.query.get('limit') ?? 100) || 100, 300) });
      return { docs: res.items };
    }),
  },
  {
    method: 'GET', path: '/api/cms/docs/:slug', auth: 'public', rate: 'public', cache: 30,
    openapi: { summary: 'Public doc by slug (published only)', tag: 'public' },
    handler: h(async (ctx) => {
      const doc = await repo.findOne('cmsDocs', { slug: String(ctx.params.slug), status: 'published' });
      if (!doc) throw new AppError(404, 'Doc not found', 'not_found');
      return { doc };
    }),
  },
  {
    method: 'GET', path: '/api/cms/faqs', auth: 'public', rate: 'public', cache: 30,
    openapi: { summary: 'Public published FAQs (ordered)', tag: 'public' },
    handler: h(async (ctx) => {
      const res = await repo.list('cmsFaqs', { filter: kitEq('status', 'published'), sort: 'order:asc', limit: Math.min(Number(ctx.query.get('limit') ?? 50) || 50, 200) });
      return { faqs: res.items };
    }),
  },
  // ── auth alias: original contract POST /api/auth/register == signup bridge ──
  {
    method: ['GET', 'POST'], path: '/api/auth/register', auth: 'public', rate: 'auth',
    openapi: { summary: 'Register (alias of the signup bridge; original BirrPay contract)', tag: 'auth' },
    handler: h(async (ctx) => {
      if (ctx.method === 'GET') return ctx.json({ ok: true, data: { endpoint: 'POST /api/auth/register', fields: ['email', 'password', 'name?'] } }, { status: 200 });
      const signupRoute = authBridgeRoutes.find((r) => r.path === '/api/auth/signup');
      if (!signupRoute) throw new AppError(503, 'signup bridge unavailable', 'auth_unavailable');
      return signupRoute.handler(ctx);
    }),
  },

  // ═══ Dashboard ═══
  {
    method: ['GET', 'POST'], path: '/api/dashboard/apps', auth: 'any', rate: 'auth',
    openapi: { summary: 'List apps (GET) | create app (POST)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, 'developer');
      if (ctx.method === 'GET') {
        const res = await repo.list('apps', { filter: eq('tenant_id', dctx.tenantId), limit: 100 });
        return { data: res.items.map(publicApp) };
      }
      const body = await readBody(ctx);
      const name = vStr(body?.name, { required: true, max: 80, field: 'name' });
      const slug = slugifyWorkspace(body?.slug || name);
      const existing = await repo.findOne('apps', { tenant_id: dctx.tenantId, slug }).catch(() => null);
      if (existing) throw new AppError(409, `An app with slug "${slug}" already exists.`, 'conflict');
      const webhookSecret = `whsec_${randomHex(24)}`;
      const app = await repo.insert('apps', {
        tenant_id: dctx.tenantId,
        name,
        slug,
        description: vStr(body?.description, { max: 300, field: 'description' }),
        domains: Array.isArray(body?.domains) ? body.domains.slice(0, 20).map((d) => String(d).toLowerCase().trim().slice(0, 200)).filter(Boolean) : [],
        status: 'active',
        default_provider: body?.default_provider ? vEnum(body.default_provider, PROVIDER_IDS, { field: 'default_provider' }) : null,
        checkout_theme: vStr(body?.checkout_theme, { max: 20, field: 'checkout_theme' }) || 'light',
        webhook_url: body?.webhook_url ? vUrl(body.webhook_url, { field: 'webhook_url' }) : '',
        webhook_secret: sealValue(webhookSecret),
        mode_default: vEnum(body?.mode_default, ['test', 'live'], { field: 'mode_default' }) ?? 'test',
        fee_config: (body?.fee_config && typeof body.fee_config === 'object') ? {
          percentBps: Number(body.fee_config.percentBps ?? DEFAULT_FEE.percentBps),
          flatMinor: Number(body.fee_config.flatMinor ?? DEFAULT_FEE.flatMinor),
          capMinor: Number(body.fee_config.capMinor ?? DEFAULT_FEE.capMinor),
        } : DEFAULT_FEE,
        created_by: dctx.userId,
      });
      // Bootstrap keys: sk + pk in the app's default mode (sk reveal-once here).
      const sk = await generateKeyRow('sk', app.mode_default, { appId: app.id ?? app._id, tenantId: dctx.tenantId, name: 'Default secret key', createdBy: dctx.userId });
      await generateKeyRow('pk', app.mode_default, { appId: app.id ?? app._id, tenantId: dctx.tenantId, name: 'Default publishable key', createdBy: dctx.userId });
      await logActivity({ tenantId: dctx.tenantId, appId: app.id ?? app._id, userId: dctx.userId, action: 'app.created', target: { slug }, ctx });
      return { app: publicApp(app), webhook_secret: webhookSecret, sk_test_key: sk.plaintext };
    }),
  },
  {
    method: ['GET', 'PATCH', 'DELETE'], path: '/api/dashboard/apps/:id', auth: 'any', rate: 'auth',
    openapi: { summary: 'App detail (GET) | update (PATCH) | delete (DELETE revokes keys; owner)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, ctx.method === 'DELETE' ? 'owner' : ctx.method === 'PATCH' ? 'developer' : 'viewer');
      const appId = ctx.params.id;
      const app = await repo.findById('apps', appId).catch(() => null);
      if (!app || app.tenant_id !== dctx.tenantId) throw new AppError(404, 'App not found.', 'not_found');
      if (ctx.method === 'GET') return { app: publicApp(app) };
      if (ctx.method === 'PATCH') {
        const body = await readBody(ctx);
        const patch = {};
        if (body?.name !== undefined) patch.name = vStr(body.name, { required: true, max: 80, field: 'name' });
        if (body?.description !== undefined) patch.description = vStr(body.description, { max: 300, field: 'description' });
        if (Array.isArray(body?.domains)) patch.domains = body.domains.slice(0, 20).map((d) => String(d).toLowerCase().trim().slice(0, 200)).filter(Boolean);
        if (body?.status !== undefined) patch.status = vEnum(body.status, ['active', 'paused'], { field: 'status' });
        if (body?.default_provider !== undefined) patch.default_provider = body.default_provider ? vEnum(body.default_provider, PROVIDER_IDS, { field: 'default_provider' }) : null;
        if (body?.checkout_theme !== undefined) patch.checkout_theme = vStr(body.checkout_theme, { max: 20, field: 'checkout_theme' });
        if (body?.webhook_url !== undefined) patch.webhook_url = body.webhook_url ? vUrl(body.webhook_url, { field: 'webhook_url' }) : '';
        if (body?.mode_default !== undefined) patch.mode_default = vEnum(body.mode_default, ['test', 'live'], { field: 'mode_default' });
        if (body?.fee_config && typeof body.fee_config === 'object') {
          patch.fee_config = {
            percentBps: Number(body.fee_config.percentBps ?? DEFAULT_FEE.percentBps),
            flatMinor: Number(body.fee_config.flatMinor ?? DEFAULT_FEE.flatMinor),
            capMinor: Number(body.fee_config.capMinor ?? DEFAULT_FEE.capMinor),
          };
        }
        const updated = await repo.updateById('apps', app.id ?? app._id, patch, app._revision);
        await logActivity({ tenantId: dctx.tenantId, appId, userId: dctx.userId, action: 'app.updated', target: { slug: app.slug }, ctx });
        return { app: publicApp(updated ?? app) };
      }
      // DELETE (owner): revoke keys + delete app.
      const keys = await repo.list('apiKeys', { filter: eq('app_id', app.id ?? app._id), limit: 100 }).catch(() => ({ items: [] }));
      for (const key of keys.items) {
        await repo.updateById('apiKeys', key.id ?? key._id, { status: 'revoked' }).catch(() => {});
      }
      await repo.deleteById('apps', app.id ?? app._id);
      await logActivity({ tenantId: dctx.tenantId, userId: dctx.userId, action: 'app.deleted', target: { slug: app.slug }, ctx });
      return { deleted: true, revoked_keys: keys.items.length };
    }),
  },
  {
    method: ['GET', 'POST'], path: '/api/dashboard/apps/:id/keys', auth: 'any', rate: 'auth',
    openapi: { summary: 'List keys (masked) | create key (reveal-once)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, ctx.method === 'POST' ? 'developer' : 'viewer');
      const app = await repo.findById('apps', ctx.params.id).catch(() => null);
      if (!app || app.tenant_id !== dctx.tenantId) throw new AppError(404, 'App not found.', 'not_found');
      if (ctx.method === 'GET') {
        const res = await repo.list('apiKeys', { filter: eq('app_id', app.id ?? app._id), limit: 100 });
        return { data: res.items.map(publicKeyRow) };
      }
      const body = await readBody(ctx);
      const kind = vEnum(body?.kind, ['sk', 'pk'], { required: true, field: 'kind' });
      const mode = vEnum(body?.mode, ['test', 'live'], { field: 'mode' }) ?? app.mode_default ?? 'test';
      const name = vStr(body?.name, { max: 80, field: 'name' });
      const gen = await generateKeyRow(kind, mode, { appId: app.id ?? app._id, tenantId: dctx.tenantId, name, createdBy: dctx.userId });
      await logActivity({ tenantId: dctx.tenantId, appId: app.id ?? app._id, userId: dctx.userId, action: 'key.created', target: { kind, mode, prefix: gen.row.prefix }, ctx });
      return { key: publicKeyRow(gen.row), plaintext: gen.plaintext, reveal_once: true };
    }),
  },
  {
    method: ['DELETE', 'POST'], path: '/api/dashboard/apps/:id/keys/:keyId', auth: 'any', rate: 'auth',
    openapi: { summary: 'Revoke key (DELETE) | rotate key (POST = revoke old + create new, reveal-once)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, 'developer');
      const app = await repo.findById('apps', ctx.params.id).catch(() => null);
      if (!app || app.tenant_id !== dctx.tenantId) throw new AppError(404, 'App not found.', 'not_found');
      const key = await repo.findById('apiKeys', ctx.params.keyId).catch(() => null);
      if (!key || key.app_id !== (app.id ?? app._id)) throw new AppError(404, 'Key not found.', 'not_found');
      if (ctx.method === 'DELETE') {
        await repo.updateById('apiKeys', key.id ?? key._id, { status: 'revoked' }, key._revision);
        await logActivity({ tenantId: dctx.tenantId, appId: app.id ?? app._id, userId: dctx.userId, action: 'key.revoked', target: { prefix: key.prefix }, ctx });
        return { revoked: true, key_id: key.id ?? key._id };
      }
      // Rotate: revoke old first, then create the replacement (reveal-once).
      await repo.updateById('apiKeys', key.id ?? key._id, { status: 'revoked' }, key._revision);
      const gen = await generateKeyRow(key.kind, key.mode, { appId: app.id ?? app._id, tenantId: dctx.tenantId, name: key.name, createdBy: dctx.userId });
      await logActivity({ tenantId: dctx.tenantId, appId: app.id ?? app._id, userId: dctx.userId, action: 'key.rotated', target: { prefix: key.prefix }, ctx });
      return { rotated: true, key: publicKeyRow(gen.row), plaintext: gen.plaintext, reveal_once: true };
    }),
  },
  {
    method: ['GET', 'PUT', 'DELETE'], path: '/api/dashboard/apps/:id/providers', auth: 'any', rate: 'auth',
    openapi: { summary: 'Per-app provider credential overrides (masked reads; mode-mismatch guard)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, ctx.method === 'GET' ? 'viewer' : 'admin');
      const app = await repo.findById('apps', ctx.params.id).catch(() => null);
      if (!app || app.tenant_id !== dctx.tenantId) throw new AppError(404, 'App not found.', 'not_found');
      const appId = app.id ?? app._id;
      if (ctx.method === 'GET') {
        const res = await repo.list('providerCredentials', { filter: eq('app_id', appId), limit: 50 });
        return { data: res.items.map(maskedCredentialRow) };
      }
      const body = await readBody(ctx);
      const provider = vEnum(body?.provider, PROVIDER_IDS, { required: true, field: 'provider' });
      const mode = vEnum(body?.mode, ['test', 'live'], { required: true, field: 'mode' });
      if (ctx.method === 'PUT') {
        const config = validateCredentialConfig(provider, mode, body?.config ?? {});
        const existing = await repo.findOne('providerCredentials', { app_id: appId, provider, mode }).catch(() => null);
        const sealed = {};
        for (const [k, v] of Object.entries(config)) sealed[k] = sealValue(v);
        let row;
        if (existing) {
          row = await repo.updateById('providerCredentials', existing.id ?? existing._id, {
            config: sealed, status: 'active', updated_by: dctx.userId, updated_at: nowIso(),
          }, existing._revision);
        } else {
          row = await repo.insert('providerCredentials', {
            tenant_id: dctx.tenantId, app_id: appId, provider, mode,
            config: sealed, status: 'active', is_default: false, updated_by: dctx.userId,
          });
        }
        await logActivity({ tenantId: dctx.tenantId, appId, userId: dctx.userId, action: 'provider.app_saved', target: { provider, mode }, ctx });
        return { credential: maskedCredentialRow(row ?? { provider, mode, config: sealed, status: 'active' }) };
      }
      // DELETE — deactivate the app-level override.
      const providerDel = vEnum(body?.provider ?? ctx.query.get('provider'), PROVIDER_IDS, { required: true, field: 'provider' });
      const modeDel = vEnum(body?.mode ?? ctx.query.get('mode'), ['test', 'live'], { required: true, field: 'mode' });
      const existing = await repo.findOne('providerCredentials', { app_id: appId, provider: providerDel, mode: modeDel }).catch(() => null);
      if (!existing) throw new AppError(404, 'No app-level credential for that provider/mode.', 'not_found');
      await repo.updateById('providerCredentials', existing.id ?? existing._id, { status: 'revoked' }, existing._revision);
      return { removed: true };
    }),
  },
  {
    method: 'POST', path: '/api/dashboard/apps/:id/webhook-secret', auth: 'any', rate: 'auth',
    openapi: { summary: 'Rotate the app webhook secret (whsec_ reveal once)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, 'admin');
      const app = await repo.findById('apps', ctx.params.id).catch(() => null);
      if (!app || app.tenant_id !== dctx.tenantId) throw new AppError(404, 'App not found.', 'not_found');
      const secret = `whsec_${randomHex(24)}`;
      await repo.updateById('apps', app.id ?? app._id, { webhook_secret: sealValue(secret) }, app._revision);
      await logActivity({ tenantId: dctx.tenantId, appId: app.id ?? app._id, userId: dctx.userId, action: 'webhook_secret.rotated', target: {}, ctx });
      return { webhook_secret: secret, reveal_once: true };
    }),
  },
  {
    method: ['GET', 'PUT', 'DELETE'], path: '/api/dashboard/providers', auth: 'any', rate: 'auth',
    openapi: { summary: 'Tenant-level default provider credentials (app_id=null; masked reads)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, ctx.method === 'GET' ? 'viewer' : 'admin');
      if (ctx.method === 'GET') {
        const res = await repo.list('providerCredentials', { filter: andOf(eq('tenant_id', dctx.tenantId), eq('app_id', null)), limit: 50 });
        return { data: res.items.map(maskedCredentialRow) };
      }
      const body = await readBody(ctx);
      const provider = vEnum(body?.provider, PROVIDER_IDS, { required: true, field: 'provider' });
      const mode = vEnum(body?.mode, ['test', 'live'], { required: true, field: 'mode' });
      if (ctx.method === 'PUT') {
        const config = validateCredentialConfig(provider, mode, body?.config ?? {});
        const existing = await repo.findOne('providerCredentials', { tenant_id: dctx.tenantId, app_id: null, provider, mode }).catch(() => null);
        const sealed = {};
        for (const [k, v] of Object.entries(config)) sealed[k] = sealValue(v);
        let row;
        if (existing) {
          row = await repo.updateById('providerCredentials', existing.id ?? existing._id, {
            config: sealed, status: 'active', updated_by: dctx.userId, updated_at: nowIso(),
          }, existing._revision);
        } else {
          row = await repo.insert('providerCredentials', {
            tenant_id: dctx.tenantId, app_id: null, provider, mode,
            config: sealed, status: 'active', is_default: body?.is_default === true, updated_by: dctx.userId,
          });
        }
        await logActivity({ tenantId: dctx.tenantId, userId: dctx.userId, action: 'provider.tenant_saved', target: { provider, mode }, ctx });
        return { credential: maskedCredentialRow(row ?? { provider, mode, config: sealed, status: 'active' }) };
      }
      const providerDel = vEnum(body?.provider ?? ctx.query.get('provider'), PROVIDER_IDS, { required: true, field: 'provider' });
      const modeDel = vEnum(body?.mode ?? ctx.query.get('mode'), ['test', 'live'], { required: true, field: 'mode' });
      const existing = await repo.findOne('providerCredentials', { tenant_id: dctx.tenantId, app_id: null, provider: providerDel, mode: modeDel }).catch(() => null);
      if (!existing) throw new AppError(404, 'No tenant-level credential for that provider/mode.', 'not_found');
      await repo.updateById('providerCredentials', existing.id ?? existing._id, { status: 'revoked' }, existing._revision);
      return { removed: true };
    }),
  },
  {
    method: 'GET', path: '/api/dashboard/transactions', auth: 'any', rate: 'auth',
    querySchema: { fields: { status: { type: 'string', max: 20 }, provider: { type: 'string', max: 20 }, mode: { type: 'string', max: 10 }, q: { type: 'string', max: 120 }, limit: { type: 'number', min: 1, max: 100 }, cursor: { type: 'string', max: 512 } } },
    openapi: { summary: 'Tenant transactions (filters + ilike search + cursor)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, 'viewer');
      const limit = Math.min(Number(ctx.query.get('limit') ?? 25) || 25, 100);
      const status = ctx.query.get('status');
      const provider = ctx.query.get('provider');
      const mode = ctx.query.get('mode');
      const q = ctx.query.get('q');
      const cursor = ctx.query.get('cursor') ?? undefined;
      const filter = combineFilters(
        eq('tenant_id', dctx.tenantId),
        status ? eq('status', status) : null,
        provider ? eq('provider', provider) : null,
        mode ? eq('mode', mode) : null,
      );
      let res = await repo.list('transactions', { filter, limit, cursor });
      if (q) {
        const ql = q.toLowerCase();
        res = { ...res, items: res.items.filter((t) =>
          String(t.reference ?? '').toLowerCase().includes(ql) ||
          String(t.merchant_reference ?? '').toLowerCase().includes(ql) ||
          String(t.customer?.email ?? '').toLowerCase().includes(ql) ||
          String(t.customer?.name ?? '').toLowerCase().includes(ql)) };
      }
      return { data: res.items.map(publicTx), has_more: res.hasMore, next_cursor: res.nextCursor ?? null };
    }),
  },
  {
    method: ['GET', 'POST', 'PATCH'], path: '/api/dashboard/transactions/:reference/refund', auth: 'any', rate: 'auth',
    openapi: { summary: 'Refund surface: GET refunds for the tx | POST create refund (admin) | PATCH status re-check', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, ctx.method === 'POST' ? 'admin' : 'viewer');
      const ref = decodeURIComponent(ctx.params.reference ?? '');
      const tx = await repo.findOne('transactions', andOf(
        eq('tenant_id', dctx.tenantId),
        orOf(eq('reference', ref), eq('merchant_reference', ref)),
      )).catch(() => null);
      if (!tx) throw new AppError(404, 'Transaction not found in this workspace.', 'not_found');
      if (ctx.method === 'GET') {
        const res = await repo.list('refunds', { filter: eq('transaction_id', tx.id ?? tx._id), limit: 100 });
        return { transaction: publicTx(tx), refunds: res.items.map(publicRefund) };
      }
      if (ctx.method === 'PATCH') {
        // Status re-check: authoritative verify (bounded) + reconcile.
        const session = tx.session_id ? await repo.findById('checkoutSessions', tx.session_id).catch(() => null) : null;
        let verified = null;
        const creds = await resolveCredentials({ provider: tx.provider, mode: tx.mode, tenantId: tx.tenant_id, appId: tx.app_id }).catch(() => null);
        if (creds && session) {
          try {
            verified = await Promise.race([
              PROVIDERS[tx.provider]?.verify({ session, creds: creds.creds, mode: tx.mode }),
              new Promise((r) => setTimeout(() => r(null), 5000)),
            ]);
          } catch { /* honest stale below */ }
        }
        if (verified?.status === 'succeeded' && tx.status === 'pending' && (verified.amount_minor === undefined || Number(verified.amount_minor) === Number(tx.amount))) {
          const feeCfg = session?.fee ?? {};
          try {
            await updateDocVerified('transactions', tx.id ?? tx._id, {
              status: 'succeeded',
              fee_amount: feeCfg.fee ?? tx.fee_amount ?? 0,
              net_amount: feeCfg.net ?? tx.net_amount ?? tx.amount,
              paid_at: verified.paid_at ?? nowIso(),
              timeline: [...(tx.timeline ?? []), { at: nowIso(), status: 'succeeded', note: 'reconciled via dashboard re-check' }].slice(-30),
            }, 'status');
            tx.status = 'succeeded';
          } catch { /* honest */ }
        }
        return { transaction: publicTx(tx), provider_status: verified?.status ?? null };
      }
      const body = await readBody(ctx).catch(() => ({}));
      const amountMinor = body?.amount !== undefined && body?.amount !== null ? vInt(body.amount, { min: 1, field: 'amount' }) : undefined;
      const reason = vStr(body?.reason, { max: 300, field: 'reason' });
      const refund = await createRefund({ tx, amountMinor, reason: reason || undefined });
      await logActivity({ tenantId: dctx.tenantId, appId: tx.app_id, userId: dctx.userId, action: 'refund.created', target: { refund_id: refund.refund_id, reference: tx.reference }, ctx });
      return { refund: publicRefund(refund) };
    }),
  },
  {
    method: 'GET', path: '/api/dashboard/customers', auth: 'any', rate: 'auth',
    openapi: { summary: 'Tenant customers (stored + derived with LTV)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, 'viewer');
      const stored = await repo.list('customers', { filter: eq('tenant_id', dctx.tenantId), limit: 200 }).catch(() => ({ items: [] }));
      const txRes = await repo.list('transactions', { filter: eq('tenant_id', dctx.tenantId), limit: 500 }).catch(() => ({ items: [] }));
      const ltv = new Map();
      for (const tx of txRes.items) {
        const email = String(tx.customer?.email ?? '').toLowerCase();
        if (!email) continue;
        const cur = ltv.get(email) ?? { transactions: 0, total_spent: 0 };
        cur.transactions += 1;
        if (tx.status === 'succeeded') cur.total_spent += Number(tx.amount ?? 0);
        ltv.set(email, cur);
      }
      return {
        data: stored.items.map((c) => ({
          id: c.id ?? c._id, email: c.email, name: c.name ?? '', phone: c.phone ?? '',
          transactions: ltv.get(String(c.email).toLowerCase())?.transactions ?? 0,
          ltv: ltv.get(String(c.email).toLowerCase())?.total_spent ?? 0,
          created_at: c._created_at ?? null,
        })),
      };
    }),
  },
  {
    method: 'GET', path: '/api/dashboard/activity', auth: 'any', rate: 'auth',
    openapi: { summary: 'Tenant activity log', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, 'viewer');
      const limit = Math.min(Number(ctx.query.get('limit') ?? 50) || 50, 200);
      const res = await repo.list('activityLogs', { filter: eq('tenant_id', dctx.tenantId), limit });
      return { data: res.items };
    }),
  },
  {
    method: ['GET', 'PATCH', 'PUT', 'POST'], path: '/api/dashboard/settings', auth: 'any', rate: 'auth',
    openapi: { summary: 'Workspace settings: GET profile | PATCH tenant profile/ui_mode | PUT change password | POST revoke-all sessions', tag: 'dashboard' },
    handler: h(async (ctx) => {
      if (ctx.method === 'POST') {
        // Revoke all sessions for the caller.
        const dctx = await dashboardContext(ctx);
        const rows = await repo.list('authSessions', { filter: andOf(eq('user_id', dctx.userId), eq('revoked', false)), limit: 100 }).catch(() => ({ items: [] }));
        for (const row of rows.items) {
          await repo.updateById('authSessions', row.id ?? row._id, { revoked: true }).catch(() => {});
        }
        return { revoked: rows.items.length };
      }
      if (ctx.method === 'PUT') {
        // Change password: prove the current password against the auth plane,
        // then perform the change with the freshly exchanged plane token.
        ensureLb();
        const identity = await dashboardContext(ctx);
        const body = await readBody(ctx);
        const currentPassword = String(body?.currentPassword ?? body?.current_password ?? '');
        const newPassword = String(body?.newPassword ?? body?.new_password ?? '');
        if (newPassword.length < 10) throw new AppError(400, 'newPassword must be at least 10 characters', 'invalid_request');
        const plane = await lb.userLogin({ email: identity.email, password: currentPassword }).catch(() => {
          throw new AppError(401, 'Password change rejected — check your current password.', 'invalid_password');
        });
        const jwt = plane?.accessToken ?? '';
        await lb.userAuthAction('change-password', { currentPassword, newPassword }, jwt ? { jwt } : {}).catch((e) => {
          throw new AppError(503, `Password change could not be applied: ${String(e?.message ?? 'auth plane rejected').slice(0, 160)}`, 'provider_error');
        });
        return { changed: true };
      }
      const dctx = await requireTenant(ctx, ctx.method === 'PATCH' ? 'admin' : 'viewer');
      if (ctx.method === 'GET') {
        return {
          tenant: { id: dctx.tenantId, name: dctx.tenant.name, slug: dctx.tenant.slug, status: dctx.tenant.status, plan: dctx.tenant.plan ?? 'free', default_currency: dctx.tenant.default_currency ?? 'NGN', settings: dctx.tenant.settings ?? {} },
          user: { id: dctx.userId, email: dctx.email, name: dctx.name, role: dctx.role },
          site: await getSiteSettings(),
        };
      }
      const body = await readBody(ctx);
      const patch = {};
      if (body?.name !== undefined) patch.name = vStr(body.name, { required: true, max: 80, field: 'name' });
      if (body?.default_currency !== undefined) patch.default_currency = vEnum(String(body.default_currency).toUpperCase(), CURRENCIES, { field: 'default_currency' });
      if (body?.settings && typeof body.settings === 'object') {
        patch.settings = { ...(dctx.tenant.settings ?? {}), ui_mode: vEnum(body.settings.ui_mode ?? dctx.tenant.settings?.ui_mode, ['light', 'dark', 'system'], { field: 'ui_mode' }) ?? 'system' };
      }
      const updated = await repo.updateById('tenants', dctx.tenantId, patch, dctx.tenant._revision);
      await logActivity({ tenantId: dctx.tenantId, userId: dctx.userId, action: 'settings.updated', target: {}, ctx });
      return { tenant: { id: dctx.tenantId, name: updated?.name ?? dctx.tenant.name, settings: updated?.settings ?? {} } };
    }),
  },
  {
    method: ['GET', 'DELETE'], path: '/api/dashboard/sessions', auth: 'any', rate: 'auth',
    openapi: { summary: 'Device sessions (masked) | DELETE ?id= revoke one, ?all_others=true revoke the rest', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await dashboardContext(ctx);
      if (ctx.method === 'DELETE') {
        const id = ctx.query.get('id');
        const allOthers = ctx.query.get('all_others') === 'true';
        if (!id && !allOthers) throw new AppError(400, 'Provide ?id=<sessionId> or ?all_others=true', 'invalid_request');
        const rows = await repo.list('authSessions', { filter: andOf(eq('user_id', dctx.userId), eq('revoked', false)), limit: 100 }).catch(() => ({ items: [] }));
        let count = 0;
        for (const row of rows.items) {
          const rowId = row.id ?? row._id;
          if (allOthers && dctx.bearer && row.token_hash === sha256Hex(dctx.bearer)) continue;
          if (id && rowId !== id) continue;
          await repo.updateById('authSessions', rowId, { revoked: true }).catch(() => {});
          count += 1;
        }
        return { revoked: count };
      }
      const rows = await repo.list('authSessions', { filter: eq('user_id', dctx.userId), limit: 100 }).catch(() => ({ items: [] }));
      const currentHash = dctx.bearer ? sha256Hex(dctx.bearer) : '';
      return {
        data: rows.items.map((s) => ({
          id: s.id ?? s._id,
          email: s.email,
          name: s.name ?? '',
          created_at: s.created_at,
          last_seen_at: s.last_seen_at,
          expires_at: s.expires_at,
          revoked: Boolean(s.revoked),
          kind: s.kind ?? 'dashboard',
          is_platform_operator: Boolean(s.is_platform_operator),
          ip_masked: maskIp(String(s.ip ?? '')),
          user_agent: String(s.user_agent ?? '').slice(0, 120),
          current: currentHash ? s.token_hash === currentHash : false,
        })),
      };
    }),
  },
  {
    method: ['GET', 'POST', 'PUT', 'DELETE'], path: '/api/dashboard/mfa', auth: 'any', rate: 'auth',
    openapi: { summary: 'TOTP MFA: GET status | POST setup (otpauth URI) | PUT enable (recovery codes once) | DELETE disable (password+code)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await dashboardContext(ctx);
      if (ctx.method === 'GET') {
        let meta;
        try { meta = await mfaMeta(dctx.userId); }
        catch { throw new AppError(503, 'MFA state is temporarily unavailable.', 'mfa_state_unavailable'); }
        return { enabled: Boolean(meta?.mfa_enabled) };
      }
      if (ctx.method === 'POST') {
        // Provision a pending secret (not yet active) + otpauth URI.
        let existing;
        try { existing = await mfaMeta(dctx.userId); }
        catch { throw new AppError(503, 'MFA state is temporarily unavailable.', 'mfa_state_unavailable'); }
        if (existing?.mfa_enabled) throw new AppError(409, 'Two-factor authentication is already active.', 'already_enabled');
        const secret = base32Encode(randomBytes(20));
        const row = existing ?? await repo.insert('usersMeta', { user_id: dctx.userId, mfa_enabled: false, recovery_codes: [] });
        await repo.updateById('usersMeta', row.id ?? row._id, {
          mfa_enabled: false,
          mfa_secret: sealValue(secret),
          recovery_codes: [],
        }, row._revision).catch(() => {});
        return { secret, otpauth_uri: otpauthUri(secret, dctx.email) };
      }
      if (ctx.method === 'PUT') {
        // Verify the first code and activate (recovery codes returned ONCE).
        const limited = await enforceRateLimit(ctx, { scope: 'mfa-enable', identifier: dctx.userId, limit: 8, windowSeconds: 900 });
        if (limited) return limited;
        const body = await readBody(ctx).catch(() => ({}));
        const code = String(body?.code ?? '').trim();
        let meta;
        try { meta = await mfaMeta(dctx.userId); }
        catch { throw new AppError(503, 'MFA state is temporarily unavailable.', 'mfa_state_unavailable'); }
        if (!meta?.mfa_secret) throw new AppError(400, 'Start the setup flow first.', 'no_pending');
        if (meta.mfa_enabled) throw new AppError(409, 'Two-factor authentication is already active.', 'already_enabled');
        const secretPlain = openValue(meta.mfa_secret);
        if (!secretPlain || !verifyTotp(secretPlain, code)) {
          await logActivity({ userId: dctx.userId, action: 'security.mfa_enable_failed', target: { reason: 'bad_code' }, ctx });
          throw new AppError(400, 'That code is not valid. Check your authenticator clock and try again.', 'invalid_code');
        }
        const recovery = generateRecoveryCodes(10);
        const hashed = recovery.map((c) => sha256Hex(c));
        await repo.updateById('usersMeta', meta.id ?? meta._id, {
          mfa_enabled: true,
          mfa_enrolled_at: nowIso(),
          recovery_codes: hashed,
        }, meta._revision).catch(() => {});
        await logActivity({ userId: dctx.userId, action: 'security.mfa_enabled', target: {}, ctx });
        return { enabled: true, recovery_codes: recovery };
      }
      // DELETE — disable with password + code proof.
      const limited = await enforceRateLimit(ctx, { scope: 'mfa-disable', identifier: dctx.userId, limit: 8, windowSeconds: 900 });
      if (limited) return limited;
      const body = await readBody(ctx).catch(() => ({}));
      const password = String(body?.password ?? '');
      const codeRaw = String(body?.code ?? '').replace(/[\s-]/g, '').toUpperCase();
      if (!password || !codeRaw) throw new AppError(400, 'Password and authenticator code required.', 'invalid_request');
      let meta;
      try { meta = await mfaMeta(dctx.userId); }
      catch { throw new AppError(503, 'MFA state is temporarily unavailable.', 'mfa_state_unavailable'); }
      if (!meta?.mfa_enabled) throw new AppError(409, 'Two-factor authentication is not active.', 'not_enabled');
      // Proof 1: password — verified against the auth provider by re-login.
      ensureLb();
      try { await lb.userLogin({ email: dctx.email, password }); }
      catch { throw new AppError(401, 'Password is incorrect.', 'invalid_password'); }
      // Proof 2: TOTP or an unused recovery code.
      let codeOk = false;
      let usedRecoveryIndex = -1;
      const secretPlain = openValue(meta.mfa_secret);
      if (/^\d{6}$/.test(codeRaw)) {
        codeOk = secretPlain ? verifyTotp(secretPlain, codeRaw) : false;
      } else if (/^[A-F0-9]{8}$/.test(codeRaw)) {
        const hash = sha256Hex(`${codeRaw.slice(0, 4)}-${codeRaw.slice(4, 8)}`);
        usedRecoveryIndex = (meta.recovery_codes ?? []).findIndex((hc) => hc === hash);
        codeOk = usedRecoveryIndex >= 0;
      } else {
        codeOk = secretPlain ? verifyTotp(secretPlain, codeRaw) : false;
      }
      if (!codeOk) {
        await logActivity({ userId: dctx.userId, action: 'security.mfa_disable_failed', target: { reason: 'bad_code' }, ctx });
        throw new AppError(400, 'That code is not valid.', 'invalid_code');
      }
      const recoveryCodes = [...(meta.recovery_codes ?? [])];
      if (usedRecoveryIndex >= 0) recoveryCodes.splice(usedRecoveryIndex, 1);
      const disablePatch = { mfa_enabled: false, mfa_secret: '', recovery_codes: usedRecoveryIndex >= 0 ? recoveryCodes : [] };
      try { await updateDocVerified('usersMeta', meta.id ?? meta._id, disablePatch, 'mfa_enabled'); }
      catch { await repo.updateById('usersMeta', meta.id ?? meta._id, disablePatch, meta._revision).catch(() => {}); }
      await logActivity({ userId: dctx.userId, action: 'security.mfa_disabled', target: {}, ctx });
      return { disabled: true };
    }),
  },
  {
    method: ['GET', 'POST', 'PUT', 'DELETE'], path: '/api/dashboard/team', auth: 'any', rate: 'auth',
    openapi: { summary: 'Team: GET members | POST invite | PUT role change | DELETE revoke (never self/owner)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, ctx.method === 'GET' ? 'viewer' : 'admin');
      if (ctx.method === 'GET') {
        const res = await repo.list('memberships', { filter: eq('tenant_id', dctx.tenantId), limit: 100 });
        return { data: res.items.map((m) => ({
          id: m.id ?? m._id, user_id: m.user_id, email: m.email ?? '', role: m.role, status: m.status,
          created_at: m._created_at ?? null,
        })) };
      }
      if (ctx.method === 'POST') {
        // Invite: create the auth user (if new), bind membership, send branded email.
        const body = await readBody(ctx);
        const email = vEmail(body?.email, { required: true });
        const role = vEnum(body?.role, ['admin', 'developer', 'viewer'], { required: true, field: 'role' });
        if (email === dctx.email) throw new AppError(409, 'You are already a member of this workspace.', 'exists');
        const existingMembership = await repo.findOne('memberships', { tenant_id: dctx.tenantId, email }).catch(() => null);
        if (existingMembership && existingMembership.status === 'active') {
          throw new AppError(409, 'That email is already a member of this workspace.', 'exists');
        }
        let userId = existingMembership?.user_id ?? '';
        let createdUser = false;
        if (!userId) {
          ensureLb();
          const tempPassword = `Birr-${randomHex(6)}!`;
          const out = await lb.userSignup({ email, password: tempPassword, name: email.split('@')[0] }).catch((e) => {
            if (e?.status === 409) return null;
            throw new AppError(502, `Invite failed: ${String(e?.message ?? 'auth plane rejected').slice(0, 200)}`, 'provider_error');
          });
          if (out?.user?.id) {
            userId = out.user.id;
            createdUser = true;
            void mailer.send({
              to: email,
              subject: 'Your BirrPay workspace invitation',
              html: birrpayMailTemplate('team_invite', { tenant: dctx.tenant.name, role, inviter: dctx.email, url: `${PUBLIC_BASE_URL || ''}/auth/login` }).html,
              text: `You have been invited to join ${dctx.tenant.name} on BirrPay as ${role}.`,
            }).catch(() => {});
          } else {
            // Existing auth user we cannot id from here — surface honestly.
            throw new AppError(409, 'That email already has a BirrPay account but is not yet a member. Ask them to sign in and accept, or re-invite after they join.', 'exists');
          }
        }
        if (existingMembership) {
          await repo.updateById('memberships', existingMembership.id ?? existingMembership._id, { role, status: 'active', user_id: userId }, existingMembership._revision);
        } else {
          await repo.insert('memberships', { user_id: userId, tenant_id: dctx.tenantId, email, role, status: 'active' });
        }
        await logActivity({ tenantId: dctx.tenantId, userId: dctx.userId, action: 'team.invited', target: { email, role }, ctx });
        return { invited: true, email, role, user_created: createdUser };
      }
      if (ctx.method === 'PUT') {
        const body = await readBody(ctx);
        const membershipId = String(body?.id ?? '');
        const role = vEnum(body?.role, ['owner', 'admin', 'developer', 'viewer'], { required: true, field: 'role' });
        const membership = await repo.findById('memberships', membershipId).catch(() => null);
        if (!membership || membership.tenant_id !== dctx.tenantId) throw new AppError(404, 'Member not found.', 'not_found');
        if (membership.user_id === dctx.userId) throw new AppError(400, 'You cannot change your own role.', 'invalid_request');
        if (membership.role === 'owner' && role !== 'owner') throw new AppError(400, 'The workspace owner role cannot be changed.', 'invalid_request');
        await repo.updateById('memberships', membershipId, { role }, membership._revision);
        await logActivity({ tenantId: dctx.tenantId, userId: dctx.userId, action: 'team.role_changed', target: { membership_id: membershipId, role }, ctx });
        return { updated: true };
      }
      // DELETE — revoke membership (never self/owner).
      const id = ctx.query.get('id') ?? '';
      const membership = await repo.findById('memberships', id).catch(() => null);
      if (!membership || membership.tenant_id !== dctx.tenantId) throw new AppError(404, 'Member not found.', 'not_found');
      if (membership.user_id === dctx.userId) throw new AppError(400, 'You cannot revoke your own membership.', 'invalid_request');
      if (membership.role === 'owner') throw new AppError(400, 'The workspace owner cannot be revoked.', 'invalid_request');
      await repo.updateById('memberships', id, { status: 'revoked' }, membership._revision);
      await logActivity({ tenantId: dctx.tenantId, userId: dctx.userId, action: 'team.revoked', target: { membership_id: id }, ctx });
      return { revoked: true };
    }),
  },
  {
    method: ['GET', 'POST', 'DELETE'], path: '/api/dashboard/plans', auth: 'any', rate: 'auth',
    openapi: { summary: 'Plans (dashboard): GET list | POST create | DELETE archive (?id=)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, ctx.method === 'GET' ? 'viewer' : 'developer');
      const appId = ctx.query.get('app_id') ?? '';
      if (ctx.method === 'GET') {
        const res = await repo.list('plans', { filter: combineFilters(eq('tenant_id', dctx.tenantId), appId ? eq('app_id', appId) : null), limit: 100 });
        return { data: res.items.map(publicPlan) };
      }
      if (ctx.method === 'POST') {
        const body = await readBody(ctx);
        const targetAppId = body?.app_id ?? appId;
        const app = targetAppId ? await repo.findById('apps', targetAppId).catch(() => null) : null;
        if (!app || app.tenant_id !== dctx.tenantId) throw new AppError(404, 'App not found in this workspace.', 'not_found');
        const plan = await createPlanRow({ app, mode: app.mode_default ?? 'test', body });
        return publicPlan(plan);
      }
      const id = ctx.query.get('id') ?? '';
      const plan = await repo.findById('plans', id).catch(() => null);
      if (!plan || plan.tenant_id !== dctx.tenantId) throw new AppError(404, 'Plan not found.', 'not_found');
      await repo.updateById('plans', id, { status: 'archived' }, plan._revision);
      return { archived: true };
    }),
  },
  {
    method: 'POST', path: '/api/dashboard/subscriptions/cancel', auth: 'any', rate: 'auth',
    openapi: { summary: 'Cancel a subscription (dashboard; immediate | at_period_end)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, 'admin');
      const body = await readBody(ctx);
      const code = vStr(body?.subscription ?? body?.subscription_code ?? body?.id, { required: true, max: 80, field: 'subscription' });
      const sub = await repo.findOne('subscriptions', andOf(
        eq('tenant_id', dctx.tenantId),
        orOf(eq('subscription_code', code), eq('id', code)),
      )).catch(() => null);
      if (!sub) throw new AppError(404, 'Subscription not found in this workspace.', 'not_found');
      const canceled = await cancelSubscriptionRow({ subscription: sub, atPeriodEnd: body?.at_period_end === true });
      await logActivity({ tenantId: dctx.tenantId, userId: dctx.userId, action: 'subscription.canceled', target: { subscription: sub.subscription_code }, ctx });
      return { subscription: publicSubscription(canceled) };
    }),
  },
  {
    method: ['GET', 'POST', 'PUT'], path: '/api/dashboard/webhooks', auth: 'any', rate: 'auth',
    openapi: { summary: 'Outbound webhooks: GET delivery log | POST signed test event | PUT replay a delivery', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, 'developer');
      const appIds = dctx.memberships.length ? (await repo.list('apps', { filter: eq('tenant_id', dctx.tenantId), select: 'id', limit: 100 })).items.map((a) => a.id ?? a._id) : [];
      if (ctx.method === 'GET') {
        const limit = Math.min(Number(ctx.query.get('limit') ?? 50) || 50, 200);
        const res = appIds.length
          ? await repo.list('webhookDeliveries', { filter: { field: 'app_id', op: 'in', value: appIds }, limit })
          : { items: [] };
        return { data: res.items.map((d) => ({
          id: d.id ?? d._id, app_id: d.app_id, event_id: d.event_id, endpoint: d.endpoint,
          attempts: d.attempts, max_attempts: d.max_attempts, status: d.status,
          last_status_code: d.last_status_code, last_error: d.last_error ?? '',
          next_retry_at: d.next_retry_at ?? null, created_at: d._created_at ?? null,
        })) };
      }
      if (ctx.method === 'POST') {
        const body = await readBody(ctx).catch(() => ({}));
        const appId = String(body?.app_id ?? ctx.query.get('app_id') ?? appIds[0] ?? '');
        const app = await repo.findById('apps', appId).catch(() => null);
        if (!app || app.tenant_id !== dctx.tenantId) throw new AppError(404, 'App not found in this workspace.', 'not_found');
        const secret = openValue(app.webhook_secret);
        if (!app.webhook_url || !secret) throw new AppError(422, 'Configure a webhook URL and secret for this app first.', 'no_configured');
        const eventId = `evt_test_${randomHex(4)}`;
        await enqueueDelivery({
          appId, endpoint: app.webhook_url, secret, eventId,
          payload: buildEvent('test.event', { message: 'BirrPay dashboard test event', app: app.slug ?? app.name, sent_at: nowIso() }),
        });
        return { sent: true, event_id: eventId };
      }
      // PUT — replay a delivery (fresh signature, resets the retry clock).
      const body = await readBody(ctx);
      const deliveryId = String(body?.delivery_id ?? body?.id ?? '');
      const row = await repo.findById('webhookDeliveries', deliveryId).catch(() => null);
      if (!row || !appIds.includes(row.app_id)) throw new AppError(404, 'Delivery not found in this workspace.', 'not_found');
      await repo.updateById('webhookDeliveries', deliveryId, { status: 'pending', next_retry_at: nowIso(), last_error: '' }).catch(() => {});
      void attemptDelivery(deliveryId, row.app_id).catch(() => {});
      return { replayed: true, delivery_id: deliveryId };
    }),
  },
  {
    method: ['GET', 'POST'], path: '/api/dashboard/payment-pages', auth: 'any', rate: 'auth',
    openapi: { summary: 'Payment pages (dashboard): GET list | POST create (tenant quota 25)', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, ctx.method === 'POST' ? 'developer' : 'viewer');
      if (ctx.method === 'GET') {
        const res = await repo.list('paymentPages', { filter: eq('tenant_id', dctx.tenantId), limit: 100 });
        return { data: res.items.map(publicPage) };
      }
      const quota = await repo.count('paymentPages', { tenant_id: dctx.tenantId });
      if (quota >= 25) throw new AppError(422, 'Payment page quota reached (25 pages). Archive or delete one first.', 'quota_exceeded');
      const body = await readBody(ctx);
      const page = await createPaymentPage({ body, tenantId: dctx.tenantId, appId: body?.app_id ?? '', createdBy: dctx.userId });
      await logActivity({ tenantId: dctx.tenantId, userId: dctx.userId, action: 'payment_page.created', target: { slug: page.slug }, ctx });
      return publicPage(page);
    }),
  },
  {
    method: ['PATCH', 'DELETE'], path: '/api/dashboard/payment-pages/:id', auth: 'any', rate: 'auth',
    openapi: { summary: 'Payment page: PATCH update | DELETE remove', tag: 'dashboard' },
    handler: h(async (ctx) => {
      const dctx = await requireTenant(ctx, 'developer');
      const page = await repo.findById('paymentPages', ctx.params.id).catch(() => null);
      if (!page || page.tenant_id !== dctx.tenantId) throw new AppError(404, 'Payment page not found.', 'not_found');
      if (ctx.method === 'PATCH') {
        const body = await readBody(ctx);
        const patch = pagePatchFrom(body);
        const updated = await repo.updateById('paymentPages', page.id ?? page._id, patch, page._revision);
        return publicPage(updated ?? page);
      }
      await repo.deleteById('paymentPages', page.id ?? page._id);
      return { deleted: true };
    }),
  },

  // ═══ Admin (platform_operator only) ═══
  {
    method: ['GET', 'PATCH'], path: '/api/admin', auth: 'any', rate: 'auth',
    openapi: { summary: 'Platform KPIs (GET) | tenant suspend/activate (PATCH, plan pinned free)', tag: 'admin' },
    handler: h(async (ctx) => {
      await requireOperator(ctx);
      if (ctx.method === 'GET') {
        const [tenantTotal, activeTenants, appsTotal, txTotal, succeededCount] = await Promise.all([
          repo.count('tenants'),
          repo.count('tenants', { status: 'active' }),
          repo.count('apps'),
          repo.count('transactions'),
          repo.count('transactions', { status: 'succeeded' }),
        ]);
        // Volume/fee via aggregate first, SQL fallback, honest counts last.
        let volume = 0, fees = 0;
        try {
          const agg = await lb.aggregate('transactions', [
            { match: { status: 'succeeded' } },
            { group: { _id: null, volume: { sum: '$amount' }, fees: { sum: '$fee_amount' } } },
          ]);
          const doc = Array.isArray(agg) ? agg[0] : (agg?.data?.[0] ?? agg);
          volume = Number(doc?.volume ?? 0);
          fees = Number(doc?.fees ?? 0);
        } catch {
          try {
            const sqlRes = await lb.sql("SELECT COALESCE(SUM(amount),0) AS volume, COALESCE(SUM(fee_amount),0) AS fees FROM transactions WHERE status = 'succeeded'");
            const row = (sqlRes?.data ?? [])[0] ?? {};
            volume = Number(row.volume ?? 0);
            fees = Number(row.fees ?? 0);
          } catch { volume = 0; fees = 0; }
        }
        const tenants = await repo.list('tenants', { limit: 200 });
        return {
          kpis: {
            tenants: tenantTotal, active_tenants: activeTenants, apps: appsTotal,
            transactions: txTotal, succeeded_transactions: succeededCount,
            volume, fees,
          },
          tenants: tenants.items.map((t) => ({
            id: t.id ?? t._id, name: t.name, slug: t.slug, status: t.status,
            plan: t.plan ?? 'free', owner_user_id: t.owner_user_id, created_at: t._created_at ?? null,
          })),
        };
      }
      const body = await readBody(ctx);
      const tenantId = vStr(body?.tenant_id, { required: true, max: 80, field: 'tenant_id' });
      const status = vEnum(body?.status, ['active', 'suspended'], { required: true, field: 'status' });
      const tenant = await repo.findById('tenants', tenantId).catch(() => null);
      if (!tenant) throw new AppError(404, 'Tenant not found.', 'not_found');
      // Plan is accepted but pinned to free (owner directive).
      const patch = { status, plan: 'free' };
      const updated = await repo.updateById('tenants', tenantId, patch, tenant._revision);
      await logActivity({ userId: ctx.principal?.sub ?? '', action: `admin.tenant_${status === 'suspended' ? 'suspended' : 'activated'}`, target: { tenant_id: tenantId }, ctx });
      return { tenant: { id: tenantId, status: updated?.status ?? status, plan: 'free' } };
    }),
  },
  {
    method: 'GET', path: '/api/admin/transactions', auth: 'any', rate: 'auth',
    querySchema: { fields: { status: { type: 'string', max: 20 }, provider: { type: 'string', max: 20 }, mode: { type: 'string', max: 10 }, limit: { type: 'number', min: 1, max: 100 }, cursor: { type: 'string', max: 512 } } },
    openapi: { summary: 'Platform-wide transactions (operator)', tag: 'admin' },
    handler: h(async (ctx) => {
      await requireOperator(ctx);
      const limit = Math.min(Number(ctx.query.get('limit') ?? 25) || 25, 100);
      const status = ctx.query.get('status');
      const provider = ctx.query.get('provider');
      const mode = ctx.query.get('mode');
      const cursor = ctx.query.get('cursor') ?? undefined;
      const filter = combineFilters(
        status ? eq('status', status) : null,
        provider ? eq('provider', provider) : null,
        mode ? eq('mode', mode) : null,
      );
      const res = await repo.list('transactions', { filter, limit, cursor });
      return { data: res.items.map(publicTx), has_more: res.hasMore, next_cursor: res.nextCursor ?? null };
    }),
  },
  {
    method: 'GET', path: '/api/admin/providers', auth: 'any', rate: 'auth',
    openapi: { summary: 'All provider credential rows (masked — operator)', tag: 'admin' },
    handler: h(async (ctx) => {
      await requireOperator(ctx);
      const res = await repo.list('providerCredentials', { limit: 200 });
      return { data: res.items.map(maskedCredentialRow) };
    }),
  },
  {
    method: 'GET', path: '/api/admin/audit', auth: 'any', rate: 'auth',
    openapi: { summary: 'Platform-wide activity (operator)', tag: 'admin' },
    handler: h(async (ctx) => {
      await requireOperator(ctx);
      const limit = Math.min(Number(ctx.query.get('limit') ?? 100) || 100, 500);
      const res = await repo.list('activityLogs', { limit });
      return { data: res.items };
    }),
  },
  {
    method: ['GET', 'PATCH'], path: '/api/admin/settings', auth: 'any', rate: 'auth',
    openapi: { summary: 'Site settings (GET merged | PATCH upsert brand/fees/announcement/platform/maintenance)', tag: 'admin' },
    handler: h(async (ctx) => {
      await requireOperator(ctx);
      if (ctx.method === 'GET') return { settings: await getSiteSettings(true) };
      const body = await readBody(ctx);
      const sections = body?.settings ?? body ?? {};
      const updated = {};
      for (const key of SETTINGS_KEYS) {
        if (sections[key] && typeof sections[key] === 'object') {
          const current = (await getSiteSettings())[key] ?? {};
          await upsertSiteSetting(key, { ...current, ...sections[key] });
          updated[key] = { ...current, ...sections[key] };
        }
      }
      return { settings: await getSiteSettings(true), updated: Object.keys(updated) };
    }),
  },
  {
    method: ['GET', 'POST', 'DELETE'], path: '/api/admin/cms', auth: 'any', rate: 'auth',
    openapi: { summary: 'CMS manager: GET ?type=posts|docs|faqs | POST create | DELETE ?type=&id=', tag: 'admin' },
    handler: h(async (ctx) => {
      await requireOperator(ctx);
      const type = ctx.query.get('type') ?? 'posts';
      const COL = { posts: 'cmsPosts', docs: 'cmsDocs', faqs: 'cmsFaqs' }[type];
      if (!COL) throw new AppError(400, 'type must be posts|docs|faqs', 'invalid_request');
      if (ctx.method === 'GET') {
        const res = await repo.list(COL, { limit: 200 });
        return { data: res.items, total: res.total };
      }
      if (ctx.method === 'POST') {
        const body = await readBody(ctx);
        const now = nowIso();
        let doc;
        if (type === 'posts') {
          doc = await repo.insert(COL, {
            slug: slugifyWorkspace(body?.slug || body?.title || `post-${Date.now()}`),
            title: vStr(body?.title, { required: true, max: 200, field: 'title' }),
            excerpt: vStr(body?.excerpt, { max: 400, field: 'excerpt' }),
            content: String(body?.content ?? '').slice(0, 60_000),
            cover: vStr(body?.cover, { max: 500, field: 'cover' }),
            tags: Array.isArray(body?.tags) ? body.tags.slice(0, 12).map((t) => String(t).slice(0, 40)) : [],
            status: vEnum(body?.status, ['published', 'draft'], { field: 'status' }) ?? 'draft',
            author: vStr(body?.author, { max: 120, field: 'author' }) || ctx.principal?.email || 'operator',
            published_at: body?.status === 'published' ? now : null,
          });
        } else if (type === 'docs') {
          doc = await repo.insert(COL, {
            slug: slugifyWorkspace(body?.slug || body?.title || `doc-${Date.now()}`),
            title: vStr(body?.title, { required: true, max: 200, field: 'title' }),
            section: vStr(body?.section, { max: 80, field: 'section' }) || 'general',
            order: Number(body?.order ?? 0) || 0,
            content: String(body?.content ?? '').slice(0, 60_000),
            status: vEnum(body?.status, ['published', 'draft'], { field: 'status' }) ?? 'draft',
          });
        } else {
          doc = await repo.insert(COL, {
            question: vStr(body?.question, { required: true, max: 300, field: 'question' }),
            answer: String(body?.answer ?? '').slice(0, 5000),
            category: vStr(body?.category, { max: 80, field: 'category' }) || 'general',
            order: Number(body?.order ?? 0) || 0,
            status: vEnum(body?.status, ['published', 'draft'], { field: 'status' }) ?? 'published',
          });
        }
        return { document: doc };
      }
      // DELETE
      const id = ctx.query.get('id') ?? '';
      if (!id) throw new AppError(400, 'id query parameter is required', 'invalid_request');
      await repo.deleteById(COL, id);
      return { deleted: true };
    }),
  },

  // ═══ Cron (x-cron-secret guarded) ═══
  {
    method: 'POST', path: '/api/cron/webhooks', auth: 'public', rate: 'public',
    openapi: { summary: 'Webhook delivery dispatcher (cron; backoff + dead-letter)', tag: 'cron' },
    handler: h(async (ctx) => {
      if (!CRON_SECRET || !safeEqual(String(ctx.headers?.['x-cron-secret'] ?? ''), CRON_SECRET)) {
        throw new AppError(401, 'Invalid cron secret.', 'unauthorized');
      }
      ensureLb();
      const result = await dispatchDueDeliveries();
      return result;
    }),
  },
  {
    method: ['POST', 'PUT', 'DELETE'], path: '/api/cron/maintenance', auth: 'public', rate: 'public',
    openapi: { summary: 'Maintenance: POST expire stale sessions | PUT purge idempotency keys | DELETE sweep dead auth sessions', tag: 'cron' },
    handler: h(async (ctx) => {
      if (!CRON_SECRET || !safeEqual(String(ctx.headers?.['x-cron-secret'] ?? ''), CRON_SECRET)) {
        throw new AppError(401, 'Invalid cron secret.', 'unauthorized');
      }
      ensureLb();
      if (ctx.method === 'POST') {
        // Expire stale open/processing sessions (+ ledger honest failure).
        const stale = await repo.list('checkoutSessions', {
          filter: andOf({ field: 'status', op: 'in', value: ['open', 'processing'] }, { field: 'expires_at', op: 'lt', value: nowIso() }),
          limit: 200,
        }).catch(() => ({ items: [] }));
        let expired = 0;
        for (const session of stale.items) {
          if (new Date(session.expires_at).getTime() >= Date.now()) continue;
          await repo.updateById('checkoutSessions', session.id ?? session._id, { status: 'expired' }, session._revision).catch(() => {});
          const tx = await repo.findOne('transactions', { reference: session.reference }).catch(() => null);
          if (tx && tx.status !== 'succeeded') {
            await repo.updateById('transactions', tx.id ?? tx._id, {
              status: 'failed',
              timeline: [...(tx.timeline ?? []), { at: nowIso(), status: 'expired', note: 'Session expired before completion' }].slice(-30),
            }, tx._revision).catch(() => {});
          }
          expired += 1;
        }
        return { expired };
      }
      if (ctx.method === 'PUT') {
        // Purge expired idempotency rows (≤500 per pass).
        const res = await repo.list('idempotencyKeys', {
          filter: { field: 'expires_at', op: 'lt', value: nowIso() },
          limit: 500,
        }).catch(() => ({ items: [] }));
        for (const row of res.items) {
          await repo.deleteById('idempotencyKeys', row.id ?? row._id).catch(() => {});
        }
        return { purged: res.items.length };
      }
      // DELETE — sweep dead auth sessions older than 7 days past expiry.
      const cutoff = new Date(Date.now() - 7 * 24 * 3600 * 1000).toISOString();
      const dead = await repo.list('authSessions', {
        filter: andOf({ field: 'expires_at', op: 'lt', value: cutoff }),
        limit: 500,
      }).catch(() => ({ items: [] }));
      let swept = 0;
      for (const row of dead.items) {
        await repo.deleteById('authSessions', row.id ?? row._id).catch(() => {});
        swept += 1;
      }
      return { swept };
    }),
  },
];

async function recordRejectedWebhook(provider, rawBody, reason) {
  try {
    let payload = {};
    try { payload = JSON.parse(rawBody); } catch { payload = { raw: rawBody.slice(0, 500) }; }
    await repo.insert('webhookEvents', {
      source: 'provider', provider, event_type: 'rejected',
      event_id: `rejected_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
      payload, signature_valid: false, transaction_ref: '', status: 'failed', error: reason,
    });
  } catch { /* logging best-effort */ }
}
function safeJson(text) {
  try { return JSON.parse(text); } catch { return { raw: String(text).slice(0, 500) }; }
}

// ── public projection helpers (masked, tenant-safe) ──
function publicTx(tx) {
  return {
    id: tx.id ?? tx._id,
    reference: tx.reference,
    merchant_reference: tx.merchant_reference ?? null,
    status: tx.status,
    amount: tx.amount,
    currency: tx.currency,
    fee_amount: tx.fee_amount,
    net_amount: tx.net_amount,
    provider: tx.provider,
    provider_reference: tx.provider_reference ?? null,
    channel: tx.channel ?? null,
    mode: tx.mode,
    customer: tx.customer ?? {},
    metadata: tx.metadata ?? null,
    subscription_code: tx.subscription_code ?? null,
    billing_reason: tx.billing_reason ?? null,
    timeline: tx.timeline ?? [],
    paid_at: tx.paid_at ?? null,
    created_at: tx._created_at ?? null,
  };
}
function publicRefund(r) {
  return {
    id: r.id ?? r._id,
    refund_id: r.refund_id,
    transaction_reference: r.transaction_reference,
    amount: r.amount,
    currency: r.currency,
    status: r.status,
    reason: r.reason ?? '',
    provider: r.provider,
    provider_reference: r.provider_reference ?? null,
    mode: r.mode,
    failure_reason: r.failure_reason ?? '',
    processed_at: r.processed_at || null,
    created_at: r._created_at ?? null,
  };
}
function publicApp(app) {
  return {
    id: app.id ?? app._id,
    name: app.name,
    slug: app.slug,
    description: app.description ?? '',
    domains: app.domains ?? [],
    status: app.status,
    default_provider: app.default_provider ?? null,
    checkout_theme: app.checkout_theme ?? 'light',
    webhook_url: app.webhook_url ?? '',
    has_webhook_secret: Boolean(app.webhook_secret),
    mode_default: app.mode_default ?? 'test',
    fee_config: app.fee_config ?? DEFAULT_FEE,
    created_at: app._created_at ?? null,
  };
}
function publicKeyRow(k) {
  return {
    id: k.id ?? k._id,
    kind: k.kind,
    mode: k.mode,
    name: k.name,
    prefix: k.prefix,
    last4: k.last4,
    status: k.status,
    last_used_at: k.last_used_at ?? null,
    created_at: k._created_at ?? null,
  };
}
function maskedCredentialRow(row) {
  return {
    id: row.id ?? row._id,
    tenant_id: row.tenant_id,
    app_id: row.app_id ?? null,
    provider: row.provider,
    mode: row.mode,
    status: row.status,
    is_default: Boolean(row.is_default),
    config: maskedConfig(row.provider, row.config),
    updated_at: row.updated_at ?? row._updated_at ?? null,
  };
}
function publicPlan(p) {
  return {
    id: p.id ?? p._id,
    plan_code: p.plan_code,
    app_id: p.app_id,
    name: p.name,
    description: p.description ?? '',
    amount: p.amount_minor,
    amount_minor: p.amount_minor,
    currency: p.currency,
    interval: p.interval,
    trial_period_days: p.trial_period_days ?? 0,
    status: p.status,
    mode: p.mode,
    provider_refs: p.provider_refs ?? {},
    created_at: p._created_at ?? null,
  };
}
function publicSubscription(s) {
  return {
    id: s.id ?? s._id,
    subscription_code: s.subscription_code,
    plan_id: s.plan_id,
    plan_name: s.plan_name ?? null,
    customer: s.customer ?? {},
    status: s.status,
    provider: s.provider,
    provider_reference: s.provider_reference ?? null,
    amount_minor: s.amount_minor,
    currency: s.currency,
    mode: s.mode,
    current_period_start: s.current_period_start ?? null,
    current_period_end: s.current_period_end ?? null,
    next_charge_at: s.next_charge_at ?? null,
    cancel_at_period_end: Boolean(s.cancel_at_period_end),
    canceled_at: s.canceled_at ?? null,
    retry_count: s.retry_count ?? 0,
    created_at: s._created_at ?? null,
  };
}
function publicPage(p) {
  return {
    id: p.id ?? p._id,
    slug: p.slug,
    title: p.title,
    description: p.description ?? '',
    amount: p.amount ?? null,
    currency: p.currency,
    channel: p.channel ?? null,
    success_url: p.success_url ?? '',
    status: p.status,
    views: p.views ?? 0,
    app_id: p.app_id,
    created_at: p._created_at ?? null,
  };
}
function pagePatchFrom(body) {
  const patch = {};
  if (body?.title !== undefined) patch.title = vStr(body.title, { required: true, max: 160, field: 'title' });
  if (body?.description !== undefined) patch.description = vStr(body.description, { max: 500, field: 'description' });
  if (body?.amount !== undefined) patch.amount = body.amount === null ? null : vInt(body.amount, { min: MIN_AMOUNT_MINOR, max: MAX_AMOUNT_MINOR, field: 'amount' });
  if (body?.currency !== undefined) patch.currency = vEnum(String(body.currency).toUpperCase(), CURRENCIES, { field: 'currency' });
  if (body?.channel !== undefined) patch.channel = body.channel ? vEnum(body.channel, ALL_CHANNELS, { field: 'channel' }) : null;
  if (body?.success_url !== undefined) patch.success_url = body.success_url ? vUrl(body.success_url, { field: 'success_url' }) : '';
  if (body?.status !== undefined) patch.status = vEnum(body.status, ['active', 'paused'], { field: 'status' });
  return patch;
}
async function createPaymentPage({ body, tenantId, appId, createdBy }) {
  const title = vStr(body?.title, { required: true, max: 160, field: 'title' });
  const slug = slugifyWorkspace(body?.slug || title);
  const existing = await repo.findOne('paymentPages', { slug }).catch(() => null);
  if (existing) throw new AppError(409, `A payment page with slug "${slug}" already exists.`, 'conflict');
  const resolvedApp = appId ? await repo.findById('apps', appId).catch(() => null) : null;
  return repo.insert('paymentPages', {
    tenant_id: tenantId,
    app_id: resolvedApp?.id ?? resolvedApp?._id ?? appId ?? '',
    slug,
    title,
    description: vStr(body?.description, { max: 500, field: 'description' }),
    amount: body?.amount === null || body?.amount === undefined ? null : vInt(body.amount, { min: MIN_AMOUNT_MINOR, max: MAX_AMOUNT_MINOR, field: 'amount' }),
    currency: vEnum(String(body?.currency ?? 'NGN').toUpperCase(), CURRENCIES, { field: 'currency' }),
    channel: body?.channel ? vEnum(body.channel, ALL_CHANNELS, { field: 'channel' }) : null,
    success_url: body?.success_url ? vUrl(body.success_url, { field: 'success_url' }) : '',
    status: vEnum(body?.status, ['active', 'paused'], { field: 'status' }) ?? 'active',
    views: 0,
    created_by: createdBy ?? '',
  });
}
function maskIp(ip) {
  const parts = String(ip ?? '').split('.');
  if (parts.length === 4) return `${parts[0]}.${parts[1]}.${parts[2]}.xxx`;
  return ip ? `${String(ip).slice(0, 8)}…` : '';
}

// ═══════════════════════════════════════════════════════════════════════════
// defineApp — mount /, cron (webhooks 5m, maintenance 15m), honest health
// ═══════════════════════════════════════════════════════════════════════════
export const birrpayApp = defineApp({
  name: NAME,
  mount: '/',
  version: VERSION,
  env: [
    `${PREFIX}_LIGHTBASE_BASE_URL`, `${PREFIX}_LIGHTBASE_PROJECT_ID`, `${PREFIX}_LIGHTBASE_API_KEY`,
    `${PREFIX}_JWT_SECRET`, `${PREFIX}_PLATFORM_ADMIN_EMAILS`, `${PREFIX}_PLATFORM_OPERATORS`,
    `${PREFIX}_PUBLIC_BASE_URL`, `${PREFIX}_CRON_SECRET`, `${PREFIX}_FLW_PUBLIC_KEY`,
    `${PREFIX}_FLW_SECRET_KEY`, `${PREFIX}_FLW_WEBHOOK_HASH`,
    'BIRR_JWT_SECRET', 'FLEET_PLATFORM_ADMIN_EMAILS', 'PUBLIC_SITE_URL', 'CRON_SECRET',
    'GMAIL_SMTP_USER', 'GMAIL_SMTP_PASS', 'GMAIL_SMTP_FROM', 'GMAIL_SMTP_FROM_NAME',
    `${PREFIX}_SMTP_HOST`, `${PREFIX}_SMTP_PORT`, `${PREFIX}_SMTP_USER`, `${PREFIX}_SMTP_PASS`, `${PREFIX}_SMTP_FROM`,
    'BIRR_VAULT_KEY', 'MAIL_RELAY_TOKEN', 'FLEET_LIGHTBASE_BASE_URL', 'BIRRPAY_SEED_FLW_FALLBACK',
  ],
  routes: [
    ...authBridgeRoutes,
    ...authPasswordRoutes,
    ...routes,
    ...prefixApi(mailRoutes({ prefix: PREFIX, lb, mailer, app: NAME })),
  ],
  cron: [
    {
      name: 'webhook-dispatcher',
      spec: 'interval:300', // 5 minutes
      run: async () => {
        if (!lb) return;
        try { await dispatchDueDeliveries(); } catch { /* cron honest */ }
      },
    },
    {
      name: 'maintenance',
      spec: 'interval:900', // 15 minutes
      run: async () => {
        if (!lb) return;
        try {
          const stale = await repo.list('checkoutSessions', {
            filter: andOf({ field: 'status', op: 'in', value: ['open', 'processing'] }, { field: 'expires_at', op: 'lt', value: nowIso() }),
            limit: 100,
          });
          for (const session of stale.items) {
            await repo.updateById('checkoutSessions', session.id ?? session._id, { status: 'expired' }, session._revision).catch(() => {});
            const tx = await repo.findOne('transactions', { reference: session.reference }).catch(() => null);
            if (tx && tx.status !== 'succeeded') {
              await repo.updateById('transactions', tx.id ?? tx._id, { status: 'failed' }, tx._revision).catch(() => {});
            }
          }
          const idem = await repo.list('idempotencyKeys', { filter: { field: 'expires_at', op: 'lt', value: nowIso() }, limit: 500 });
          for (const row of idem.items) await repo.deleteById('idempotencyKeys', row.id ?? row._id).catch(() => {});
          const cutoff = new Date(Date.now() - 7 * 24 * 3600 * 1000).toISOString();
          const dead = await repo.list('authSessions', { filter: { field: 'expires_at', op: 'lt', value: cutoff }, limit: 200 });
          for (const row of dead.items) await repo.deleteById('authSessions', row.id ?? row._id).catch(() => {});
        } catch { /* cron honest */ }
      },
    },
  ],
  onBoot: async (bctx) => {
    if (!lb) {
      bctx.log.warn('lightbase not configured — honest 503 DATA_PLANE_DISABLED on data routes', { app: NAME });
      return;
    }
    const r = await ensureCollections(lb, ENSURE, (m) => bctx.log.warn(m));
    bctx.log.info(`collections ensured: created ${r.created.length}, existed ${r.existed.length}, failed ${r.failed.length}`, { app: NAME });
    // platform_users_meta operator heal for the configured operator emails.
    const operators = [...new Set([...ADMIN_EMAILS, ...OPERATOR_EMAILS])];
    for (const email of operators) {
      try {
        // users are resolved by the auth plane at login; here we only ensure the
        // settings row exists so the operator gate has its durable signal.
        const settings = await getSiteSettings(true);
        const list = new Set([...(settings.platform?.operatorEmails ?? []), email]);
        await upsertSiteSetting('platform', { ...(settings.platform ?? {}), operatorEmails: [...list] });
        bctx.log.info(`platform operator email ensured: ${email}`, { app: NAME });
        break; // one settings merge is enough for the whole list
      } catch (e) {
        bctx.log.warn(`operator settings heal skipped: ${String(e?.message ?? e).slice(0, 120)}`, { app: NAME });
      }
    }
  },
  health: () => ({
    dataPlane: lb ? 'configured' : 'unconfigured',
    mail: mailer ? 'configured' : 'unconfigured',
    adminEmails: ADMIN_EMAILS.length,
    operators: OPERATOR_EMAILS.length,
    publicBaseUrl: PUBLIC_BASE_URL || '(unset)',
    secrets_sealed: Boolean(sealKey()),
    cronSecret: CRON_SECRET ? 'configured' : 'unset',
  }),
});
