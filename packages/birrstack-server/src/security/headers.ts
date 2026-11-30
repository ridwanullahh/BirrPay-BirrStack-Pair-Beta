/**
 * birrstack-server — hardened headers + CORS (security/headers).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Response hardening (SPEC §5.8) and mount-configurable CORS. CORS origins are
 * runtime config — never baked.
 */

export interface CorsConfig {
  /** allowed origins; '*' = any (creds disabled automatically, legacy mode only) */
  origins: string[];
  methods?: string[];
  headers?: string[];
  maxAgeSec?: number;
  /** strict (default when an allowlist exists): explicit origins only, no simple-CRS
   *  bypass paths; legacy: v1.1 posture for preflight-hostile upstreams (audit-logged). */
  mode?: 'strict' | 'legacy';
}

const DEFAULT_METHODS = 'GET,POST,PUT,PATCH,DELETE,OPTIONS';
const DEFAULT_HEADERS = 'Authorization,Content-Type,apikey,X-Birr-Session,X-Requested-With,X-Birr-Timestamp,X-Birr-Signature,Last-Event-ID,If-Match,Idempotency-Key';

/** Apply hardened security headers. Returns headers object to extend. */
export function securityHeaders(): Record<string, string> {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'cross-origin',
    'X-DNS-Prefetch-Control': 'off',
    'X-Permitted-Cross-Domain-Policies': 'none',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  };
}

export function hstsHeader(enableHttps: boolean): string | null {
  return enableHttps ? 'max-age=31536000; includeSubDomains' : null;
}

export function cspFor(apiResponse: boolean): string | null {
  if (!apiResponse) return null;
  // JSON/API responses: no documents rendered, lock everything down
  return "default-src 'none'; frame-ancestors 'none'; sandbox";
}

/** Compute CORS headers for a request origin. */
export function corsHeaders(cfg: CorsConfig, origin: string | undefined, isPreflight: boolean): Record<string, string> {
  const headers: Record<string, string> = {};
  if (!cfg.origins.length) return headers;
  const strict = (cfg.mode ?? 'strict') === 'strict';
  const wildcard = !strict && cfg.origins.includes('*');
  const allowed = wildcard || (origin !== undefined && cfg.origins.includes(origin));
  if (!allowed) return headers; // disallowed origin: no ACAO → browser blocks (strict also 403s at kernel)
  if (wildcard) {
    headers['Access-Control-Allow-Origin'] = '*';
    // Spec: credentials are FORBIDDEN with the '*' origin — never emitted here.
  } else if (origin) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Vary'] = 'Origin';
    // Explicit allow-listed origin → credentialed requests (fetch credentials:
    // 'include' + HttpOnly session cookies) are safe and expected: strict mode
    // only ever echoes a single exact origin from the runtime allowlist.
    headers['Access-Control-Allow-Credentials'] = 'true';
  }
  if (isPreflight) {
    headers['Access-Control-Allow-Methods'] = cfg.methods?.join(',') ?? DEFAULT_METHODS;
    headers['Access-Control-Allow-Headers'] = cfg.headers?.join(',') ?? DEFAULT_HEADERS;
    headers['Access-Control-Max-Age'] = String(cfg.maxAgeSec ?? 600);
  }
  return headers;
}

export function isPreflight(method: string): boolean {
  return method === 'OPTIONS';
}

/** Is `origin` explicitly allowed? (strict-mode kernel checks) */
export function originAllowed(cfg: CorsConfig, origin: string | undefined): boolean {
  if (!cfg.origins.length) return true; // no allowlist configured → kernel stays permissive-by-absence
  if (cfg.origins.includes('*') && (cfg.mode ?? 'strict') === 'legacy') return true;
  return origin !== undefined && cfg.origins.includes(origin);
}
