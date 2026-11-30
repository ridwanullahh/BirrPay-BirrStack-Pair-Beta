/**
 * birrstack-server — OpenAPI 3.1 generation (openapi.ts).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * The route table is the single source of truth: paths, auth, tags, summaries.
 * Client SDKs (Python/Go/TS/Swift/Kotlin) are generated FROM this document.
 */
import type { RouteDef } from './http/router.js';
import type { Schema } from './security/validate.js';
export declare function schemaToOpenApi(schema?: Schema): Record<string, unknown> | undefined;
export declare function openApiFor(opts: {
    title: string;
    version: string;
    servers: string[];
    routes: RouteDef[];
    description?: string;
}): Record<string, unknown>;
//# sourceMappingURL=openapi.d.ts.map