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
/** Apply hardened security headers. Returns headers object to extend. */
export declare function securityHeaders(): Record<string, string>;
export declare function hstsHeader(enableHttps: boolean): string | null;
export declare function cspFor(apiResponse: boolean): string | null;
/** Compute CORS headers for a request origin. */
export declare function corsHeaders(cfg: CorsConfig, origin: string | undefined, isPreflight: boolean): Record<string, string>;
export declare function isPreflight(method: string): boolean;
/** Is `origin` explicitly allowed? (strict-mode kernel checks) */
export declare function originAllowed(cfg: CorsConfig, origin: string | undefined): boolean;
//# sourceMappingURL=headers.d.ts.map