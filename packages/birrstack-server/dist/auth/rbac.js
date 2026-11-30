/**
 * birrstack-server — RBAC + API keys (auth/rbac, auth/apikeys).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Deny-by-default RBAC (SPEC §5.1): role→perm expansion with explicit wildcards
 * only; API keys are SHA-256 hashed at rest, prefix-indexed (first 8 chars) for
 * constant-bounds lookup, bounded store.
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
export class Rbac {
    roles = new Map();
    /** Register a role with explicit perms. '*' is honored ONLY when passed literally here. */
    role(name, perms) {
        this.roles.set(name, new Set(perms));
        return this;
    }
    /** Expand principal roles+perms into a permission set. */
    expand(roles, extraPerms) {
        const out = new Set(extraPerms);
        for (const r of roles) {
            const set = this.roles.get(r);
            if (!set)
                continue; // unknown role grants nothing (deny-default)
            for (const p of set)
                out.add(p);
        }
        return out;
    }
    /** Check: does the principal's grant set satisfy required perms (AND) / anyOf (OR)? */
    allows(granted, required, anyOf = false) {
        if (!required.length)
            return granted.size > 0; // empty requirement = some grant needed
        if (granted.has('*'))
            return true;
        if (anyOf)
            return required.some((p) => granted.has(p));
        return required.every((p) => granted.has(p));
    }
}
// standard roles every server has (apps may add more)
export function defaultRbac() {
    return new Rbac()
        .role('user', ['self:read', 'self:write'])
        .role('staff', ['self:read', 'self:write', 'data:read'])
        .role('admin', ['self:read', 'self:write', 'data:read', 'data:write', 'users:manage', 'settings:manage', 'jobs:manage', 'audit:read']);
}
const MAX_KEYS = 5000;
export class ApiKeyStore {
    byPrefix = new Map();
    byId = new Map();
    /** Create a key; returns the PLAIN token exactly once. */
    create(name, roles, perms = [], ttlMs) {
        const token = 'birr_' + randomBytes(24).toString('base64url');
        const record = this.intern(token, name, roles, perms, ttlMs);
        return { token, record };
    }
    /** Register an externally-provided token (e.g. BIRR_BOOTSTRAP_ADMIN_KEY) — hashed at rest. */
    registerToken(token, name, roles, perms = [], ttlMs) {
        if (typeof token !== 'string' || token.length < 16 || token.length > 128)
            return null;
        const existing = this.verify(token);
        if (existing)
            return existing;
        return this.intern(token, name, roles, perms, ttlMs);
    }
    intern(token, name, roles, perms, ttlMs) {
        if (this.byId.size >= MAX_KEYS)
            throw new Error('api key store full');
        const record = {
            id: createHash('sha256').update(token).digest('base64url').slice(0, 16),
            prefix: token.slice(0, 13),
            hash: createHash('sha256').update(token).digest('base64url'),
            name,
            roles: [...roles],
            perms: [...perms],
            createdAt: Date.now(),
            expiresAt: ttlMs ? Date.now() + ttlMs : undefined,
        };
        const list = this.byPrefix.get(record.prefix) ?? [];
        list.push(record);
        this.byPrefix.set(record.prefix, list);
        this.byId.set(record.id, record);
        return record;
    }
    /** Verify a presented token → record or null (constant-time digest compare). */
    verify(token) {
        if (typeof token !== 'string' || token.length < 16 || token.length > 128)
            return null;
        const prefix = token.slice(0, 13);
        const hash = createHash('sha256').update(token).digest('base64url');
        const list = this.byPrefix.get(prefix);
        if (!list)
            return null;
        const hashBuf = Buffer.from(hash);
        for (const r of list) {
            if (r.revoked || (r.expiresAt && Date.now() >= r.expiresAt))
                continue;
            if (r.hash.length === hashBuf.length && timingSafeEqual(Buffer.from(r.hash), hashBuf))
                return r;
        }
        return null;
    }
    revoke(id) {
        const r = this.byId.get(id);
        if (!r)
            return false;
        r.revoked = true;
        return true;
    }
    list() {
        return [...this.byId.values()].map((r) => ({ ...r, hash: '[redacted]' }));
    }
    count() {
        return this.byId.size;
    }
}
//# sourceMappingURL=rbac.js.map