/**
 * birrstack-server — app definition (app.ts).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * defineApp(): the contract apps implement to mount onto a BirrStack Server.
 * Routes (declared auth — deny default), schemas, jobs, cron, lifecycle hooks,
 * runtime env declarations (audited at boot; missing envs degrade honestly).
 */
export function defineApp(def) {
    // normalize routes: convert shorthand auth to RouteAuth
    for (const r of def.routes) {
        const original = r;
        let auth;
        if (r.auth === 'public')
            auth = { kind: 'public' };
        else if (!r.auth)
            auth = { kind: 'roles', roles: [], denyAll: true }; // deny-by-default (SPEC §5.1)
        else if (r.auth === 'any')
            auth = { kind: 'any' };
        else if (r.auth === 'roles')
            auth = { kind: 'roles', roles: [] };
        else
            auth = { kind: 'roles', roles: r.auth.roles ?? [], perms: r.auth.perms ?? [] };
        original.raw = {
            method: r.method,
            path: r.path,
            handler: r.handler,
            load: r.load,
            auth,
            rate: r.rate,
            summary: r.openapi?.summary,
            tag: r.openapi?.tag,
            schema: r.schema,
            cache: r.cache,
        };
    }
    return def;
}
/** Audit env declarations at boot: which declared vars are present/missing. */
export function auditEnv(app, vault) {
    const present = [];
    const missing = [];
    const values = new Map();
    for (const name of app.env) {
        const raw = process.env[name];
        if (raw === undefined || raw === '') {
            missing.push(name);
            continue;
        }
        present.push(name);
        try {
            values.set(name, vault.open(raw));
        }
        catch {
            values.set(name, raw);
        }
    }
    return { present, missing, values };
}
/** Decrypt-on-demand env accessor — plaintext is never retained beyond the call (SPEC §5.2). */
export function envOpener(vault) {
    return (name) => {
        const raw = process.env[name];
        if (raw === undefined || raw === '')
            return undefined;
        try {
            return vault.open(raw);
        }
        catch {
            return raw;
        }
    };
}
//# sourceMappingURL=app.js.map