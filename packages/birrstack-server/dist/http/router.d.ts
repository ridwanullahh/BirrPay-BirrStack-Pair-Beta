/**
 * birrstack-server — request router (http/router).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Compiled segment trie (`:param` + `*wildcard`). Route modules may be lazy: a
 * route can declare `load: () => Promise<Handler>` — the module is imported on
 * first hit and cached (SPEC §3, memory discipline). Lookup is O(path segments).
 */
export type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD' | 'OPTIONS';
export interface RouterMatch<P = Record<string, string>> {
    handler: LazyHandler;
    params: P;
    route: RouteDef;
}
export interface RouteDef {
    method: Method | Method[];
    path: string;
    handler?: Handler;
    load?: () => Promise<Handler>;
    auth?: RouteAuth;
    rate?: 'public' | 'auth' | 'expensive' | 'burst';
    summary?: string;
    tag?: string;
    schema?: unknown;
    /** public-GET response cache TTL seconds (kernel ByteCache; anonymous only) */
    cache?: number;
    raw?: RouteDef;
    /** BismiLLAH (kernel fix): THIS route's param names in path order — the trie
     *  shares paramChild nodes across routes, so param NAMES must come from the
     *  matched def, never from whichever route first created the node. Without
     *  this, /api/brands/:id (declared first) made every /api/brands/:brandId/*
     *  sub-route resolve params as { id } and read params.brandId → undefined. */
    paramNames?: string[];
    wildcardName?: string;
}
export interface RouteAuth {
    /** 'public' = no auth; 'any' = any authenticated principal; else roles required */
    kind: 'public' | 'any' | 'roles';
    roles?: string[];
    perms?: string[];
    /** deny-by-default marker: undeclared routes are denied for EVERYONE (SPEC §5.1) */
    denyAll?: boolean;
}
export type LazyHandler = Handler;
export type Handler = (ctx: unknown) => Promise<unknown> | unknown;
export declare class Router {
    private root;
    add(def: RouteDef): void;
    /** Find handler for method+path. Returns match or null; also HEAD→GET fallback. */
    match(method: string, path: string): RouterMatch | null;
    /** All registered routes (for OpenAPI + health). */
    routes(): RouteDef[];
    count(): number;
}
export declare function notFoundHandler(): Promise<never>;
//# sourceMappingURL=router.d.ts.map