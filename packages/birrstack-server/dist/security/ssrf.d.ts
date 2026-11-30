/**
 * birrstack-server — SSRF guard + safeFetch (security/ssrf).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * ALL outbound fetches the server performs go through safeFetch (SPEC §5.7):
 * - scheme allowlist (http/https only; https enforced for non-allowlisted hosts)
 * - DNS-resolved IP check: loopback / private / link-local / ULA / CGNAT ranges denied
 * - redirect re-validation (manual follow, max 3)
 * - response byte cap (bounded memory)
 * - timeout budget
 */
export interface SafeFetchOptions {
    /** max response bytes (default 8 MB) */
    maxBytes?: number;
    /** total timeout ms (default 15000) */
    timeoutMs?: number;
    /** allow private networks (localhost lightbase, tests). Default false. */
    allowPrivate?: boolean;
    headers?: Record<string, string>;
    method?: string;
    body?: string | Uint8Array;
    maxRedirects?: number;
    signal?: AbortSignal;
}
export declare class SsrfError extends Error {
    constructor(message: string);
}
/** Resolve host and deny private addresses. */
export declare function assertPublicHost(hostname: string, allowPrivate: boolean): Promise<void>;
/** Validate an outbound URL against the SSRF policy (without fetching). */
export declare function assertSafeUrl(rawUrl: string, allowPrivate?: boolean): Promise<URL>;
/** The ONLY sanctioned outbound fetch for BirrStack server code and apps. */
export declare function safeFetch(rawUrl: string, opts?: SafeFetchOptions): Promise<Response>;
//# sourceMappingURL=ssrf.d.ts.map