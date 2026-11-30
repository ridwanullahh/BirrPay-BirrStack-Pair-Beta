/**
 * birrstack-server — static/SPA file serving (http/static).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Traversal-proof (SPEC §5.8): paths resolved inside root only; symlink escape
 * denied; immutable caching for hashed assets; ETags for everything; SPA
 * fallback for HTML5 routing. Streams from disk — never buffers whole files.
 */
export interface StaticOptions {
    root: string;
    /** serve index.html for unknown paths (SPA). Default true. */
    spa?: boolean;
    maxAgeSec?: number;
    /** paths to exclude (never serve) */
    exclude?: (relPath: string) => boolean;
}
export interface StaticResult {
    status: number;
    filePath: string;
    contentType: string;
    etag: string;
    cacheControl: string;
    size: number;
}
export declare function resolveStatic(opts: StaticOptions, urlPath: string): StaticResult | null;
export declare function streamFile(res: import('node:http').ServerResponse, result: StaticResult, ifNoneMatch: string | undefined): void;
//# sourceMappingURL=static.d.ts.map