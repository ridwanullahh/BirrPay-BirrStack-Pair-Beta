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
function newNode() {
    return { children: new Map(), paramChild: null, paramName: null, wildcard: null, routes: new Map() };
}
export class Router {
    root = newNode();
    add(def) {
        const parts = splitPath(def.path);
        def.paramNames = [];
        def.wildcardName = undefined;
        let node = this.root;
        for (let i = 0; i < parts.length; i++) {
            const part = parts[i];
            if (part === '*') {
                def.wildcardName = '*';
                if (!node.wildcard)
                    node.wildcard = newNode();
                node = node.wildcard;
                continue;
            }
            if (part.startsWith(':')) {
                def.paramNames.push(part.slice(1));
                if (!node.paramChild) {
                    node.paramChild = newNode();
                    node.paramName = part.slice(1);
                }
                node = node.paramChild;
                continue;
            }
            let child = node.children.get(part);
            if (!child) {
                child = newNode();
                node.children.set(part, child);
            }
            node = child;
        }
        const methods = Array.isArray(def.method) ? def.method : [def.method];
        for (const m of methods)
            node.routes.set(m, def);
    }
    /** Find handler for method+path. Returns match or null; also HEAD→GET fallback. */
    match(method, path) {
        const parts = splitPath(path);
        let node = this.root;
        const paramValues = [];
        let wildcardNode = null;
        let wildcardIdx = -1;
        let wildcardValues = null;
        for (let i = 0; i < parts.length; i++) {
            const part = parts[i];
            if (node.wildcard) {
                wildcardNode = node.wildcard;
                wildcardIdx = i;
                wildcardValues = [...paramValues];
            }
            const next = node.children.get(part);
            if (next) {
                node = next;
                continue;
            }
            if (node.paramChild) {
                paramValues.push(part);
                node = node.paramChild;
                continue;
            }
            node = null;
            break;
        }
        let resolved = null;
        if (node) {
            let def = node.routes.get(method);
            if (!def && method === 'HEAD')
                def = node.routes.get('GET');
            if (def)
                resolved = { def, values: [...paramValues] };
        }
        if (!resolved && wildcardNode) {
            let def = wildcardNode.routes.get(method);
            if (!def && method === 'HEAD')
                def = wildcardNode.routes.get('GET');
            if (def) {
                resolved = { def, values: wildcardValues ?? [] };
            }
        }
        if (!resolved)
            return null;
        // BismiLLAH (kernel fix): name the captured values from the MATCHED def's own
        // paramNames (aligned by order) — never from a shared node's first-seen name.
        const names = resolved.def.paramNames ?? [];
        const params = {};
        for (let i = 0; i < resolved.values.length; i++)
            params[names[i] ?? '_'] = resolved.values[i];
        if (wildcardIdx !== -1 && !resolved.def.paramNames?.length && (resolved.def.wildcardName ?? '*')) {
            params[resolved.def.wildcardName ?? '*'] = parts.slice(wildcardIdx).join('/');
        }
        return { handler: makeLazy(resolved.def), params, route: resolved.def };
    }
    /** All registered routes (for OpenAPI + health). */
    routes() {
        const out = [];
        walk(this.root, '', out);
        return out;
    }
    count() {
        return this.routes().length;
    }
}
function walk(node, prefix, out) {
    for (const def of node.routes.values()) {
        out.push({ ...def, path: prefix || '/' });
    }
    for (const [seg, child] of node.children)
        walk(child, prefix + '/' + seg, out);
    if (node.paramChild)
        walk(node.paramChild, prefix + '/:' + (node.paramName ?? '_'), out);
    if (node.wildcard)
        walk(node.wildcard, prefix + '/*', out);
}
function splitPath(path) {
    const clean = path.startsWith('/') ? path.slice(1) : path;
    if (!clean || clean === '')
        return [];
    return clean.split('/').filter((s) => s.length > 0);
}
const lazyCache = new WeakMap();
function makeLazy(def) {
    if (def.handler)
        return def.handler;
    const cached = lazyCache.get(def);
    if (cached)
        return cached;
    if (!def.load)
        return notFoundHandler;
    // reserve: first concurrent hits await the same promise
    let pending = null;
    const lazy = async (ctx) => {
        if (!pending) {
            pending = def.load().then((h) => {
                if (typeof h !== 'function')
                    throw new Error('lazy route module did not resolve to a handler');
                return h;
            });
        }
        const h = await pending;
        lazyCache.set(def, h);
        return h(ctx);
    };
    return lazy;
}
export async function notFoundHandler() {
    throw Object.assign(new Error('route not found'), { statusCode: 404, code: 'NOT_FOUND' });
}
//# sourceMappingURL=router.js.map