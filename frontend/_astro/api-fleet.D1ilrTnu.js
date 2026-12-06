// BismiLLAH — BirrPay pair api-fleet runtime (1448 AH reconstruction).
// The deployed auth bundles import THIS module by its exact hashed filename
// (`./api-fleet.D1ilrTnu.js`) with the export contract below. The original
// shared chunk was missing from the mirrored artifact, which made every auth
// bundle throw on import ("Unexpected token '<'" — HTML 404 fallback), so the
// login/register forms fell back to native GET submits (credentials leaking
// into the URL). This module restores the exact export surface the deployed
// bundles bind to: { _, d, n, o, u, v, y }.
//   _  = setUser(user)            d  = me() -> { user, memberships } | null
//   n  = ApiError(status,message,code)
//   o  = apiPost(path, body, opts)
//   u  = tokenOf(authResponse)
//   v  = setTenant(tenantId)      y  = setToken(token)
// API base comes from /app-config.js (window.__APP_CONFIG__.API_BASE — the CF
// Pages env contract; never baked, editable in the dashboard).

const cfg = (typeof window !== 'undefined' ? (window.__APP_CONFIG__ ?? {}) : {});
const API_BASE = String(cfg.API_BASE ?? '').replace(/\/+$/, '');

const TOKEN_KEY = 'bp_access';
const USER_KEY = 'bp_user';
const TENANT_KEY = 'bp_tenant';

function lsGet(k) {
  try { return localStorage.getItem(k); } catch { return null; }
}
function lsSet(k, v) {
  try { if (v === null || v === undefined) localStorage.removeItem(k); else localStorage.setItem(k, String(v)); } catch { /* private mode */ }
}

export function y(token) {
  lsSet(TOKEN_KEY, token);
}
export function _(user) {
  try { lsSet(USER_KEY, JSON.stringify(user ?? {})); } catch { /* non-serializable */ }
}
export function v(tenantId) {
  lsSet(TENANT_KEY, tenantId ?? null);
}
export function getToken() {
  return lsGet(TOKEN_KEY);
}

export class n extends Error {
  constructor(status, message, code = 'ERROR') {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

function headers(extra) {
  const h = { 'Content-Type': 'application/json', ...(extra ?? {}) };
  const t = getToken();
  if (t) h['authorization'] = `Bearer ${t}`;
  return h;
}

function unwrap(json, status) {
  if (json && typeof json === 'object' && 'ok' in json) {
    if (json.ok) return json.data !== undefined ? json.data : json;
    const err = json.error || {};
    throw new n(status || 500, err.message || err.code || 'Request failed', err.code || 'internal');
  }
  if (json && json.error && typeof json.error === 'object') {
    throw new n(status || 500, json.error.message || json.error.code || 'Request failed', json.error.code || 'internal');
  }
  return json;
}

async function request(method, path, body, opts = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    method,
    headers: headers(opts.headers),
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const ctype = res.headers.get('content-type') ?? '';
  let json = null;
  if (ctype.includes('application/json')) {
    try { json = await res.json(); } catch { /* non-json body */ }
  }
  if (!res.ok) {
    const err = (json && json.error) || {};
    throw new n(res.status, err.message || `Request failed (${res.status})`, err.code || 'ERROR');
  }
  return unwrap(json, res.status);
}

export function o(path, body, opts = {}) {
  return request('POST', path, body, opts);
}

export function u(data) {
  if (!data || typeof data !== 'object') return null;
  return data.token ?? data.accessToken ?? data.sessionToken ?? data.access_token ?? null;
}

export async function d() {
  const t = getToken();
  if (!t) return null;
  try {
    const res = await fetch(`${API_BASE}/api/auth/me`, { headers: headers() });
    if (res.status === 401) { y(null); return null; }
    const ctype = res.headers.get('content-type') ?? '';
    let json = null;
    if (ctype.includes('application/json')) { try { json = await res.json(); } catch { /* */ } }
    if (!res.ok) return null;
    return unwrap(json, res.status);
  } catch {
    return null;
  }
}
