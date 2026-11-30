/**
 * birrstack-server — OpenAPI 3.1 generation (openapi.ts).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * The route table is the single source of truth: paths, auth, tags, summaries.
 * Client SDKs (Python/Go/TS/Swift/Kotlin) are generated FROM this document.
 */
export function schemaToOpenApi(schema) {
    if (!schema)
        return undefined;
    const props = {};
    const required = [];
    for (const [name, spec] of Object.entries(schema.fields)) {
        const t = spec.type === 'datetime' ? 'string' : spec.type === 'id' ? 'string' : spec.type === 'json' ? {} : spec.type;
        const prop = { type: t };
        if (spec.type === 'datetime')
            prop.format = 'date-time';
        if (spec.type === 'email')
            prop.format = 'email';
        if (spec.description)
            prop.description = spec.description;
        if (spec.type === 'enum')
            prop.enum = spec.values;
        if (spec.type === 'object')
            prop.properties = schemaToOpenApi({ fields: (spec.fields ?? {}) })?.properties ?? {};
        if (spec.type === 'array' && spec.items) {
            prop.items = spec.items.type === 'object'
                ? { type: 'object', properties: schemaToOpenApi({ fields: (spec.items.fields ?? {}) })?.properties ?? {} }
                : { type: spec.items.type };
        }
        props[name] = prop;
        if (spec.required)
            required.push(name);
    }
    return { type: 'object', properties: props, ...(required.length ? { required } : {}) };
}
export function openApiFor(opts) {
    const paths = {};
    const tags = new Set();
    for (const route of opts.routes) {
        if (!route.auth || route.summary === undefined) { /* still include */ }
        const methods = Array.isArray(route.method) ? route.method : [route.method];
        const openApiPath = route.path.replace(/:([A-Za-z0-9_]+)/g, '{$1}');
        const pathItem = paths[openApiPath] ?? {};
        for (const method of methods) {
            if (method === 'OPTIONS' || method === 'HEAD')
                continue;
            const op = {
                operationId: `${method.toLowerCase()}${openApiPath.replace(/[^A-Za-z0-9]+/g, '_')}`,
                responses: {
                    '200': { description: 'Success', content: { 'application/json': { schema: {} } } },
                    '401': { description: 'Unauthorized' },
                    '403': { description: 'Forbidden' },
                    '429': { description: 'Rate limited' },
                },
            };
            if (route.summary)
                op.summary = route.summary;
            if (route.tag) {
                op.tags = [route.tag];
                tags.add(route.tag);
            }
            if (route.auth && route.auth.kind !== 'public')
                op.security = [{ bearerAuth: [] }];
            const schema = route.schema;
            if (schema && (method === 'POST' || method === 'PUT' || method === 'PATCH')) {
                op.requestBody = { required: true, content: { 'application/json': { schema: schemaToOpenApi(schema) } } };
            }
            pathItem[method.toLowerCase()] = op;
        }
        if (Object.keys(pathItem).length)
            paths[openApiPath] = pathItem;
    }
    return {
        openapi: '3.1.0',
        info: {
            title: opts.title,
            version: opts.version,
            description: opts.description ?? 'BirrStack Server API — built from the ground up. BismiLLAH.',
        },
        servers: opts.servers.map((s) => ({ url: s })),
        tags: [...tags].map((t) => ({ name: t })),
        components: {
            securitySchemes: {
                bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' },
            },
        },
        paths,
    };
}
//# sourceMappingURL=openapi.js.map