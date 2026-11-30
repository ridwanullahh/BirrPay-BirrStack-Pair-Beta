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
export interface RoleDef {
    name: string;
    perms: string[];
}
export declare class Rbac {
    private roles;
    /** Register a role with explicit perms. '*' is honored ONLY when passed literally here. */
    role(name: string, perms: string[]): this;
    /** Expand principal roles+perms into a permission set. */
    expand(roles: string[], extraPerms: string[]): Set<string>;
    /** Check: does the principal's grant set satisfy required perms (AND) / anyOf (OR)? */
    allows(granted: Set<string>, required: string[], anyOf?: boolean): boolean;
}
export declare function defaultRbac(): Rbac;
export interface ApiKeyRecord {
    id: string;
    prefix: string;
    hash: string;
    name: string;
    roles: string[];
    perms: string[];
    createdAt: number;
    expiresAt?: number;
    revoked?: boolean;
}
export declare class ApiKeyStore {
    private byPrefix;
    private byId;
    /** Create a key; returns the PLAIN token exactly once. */
    create(name: string, roles: string[], perms?: string[], ttlMs?: number): {
        token: string;
        record: ApiKeyRecord;
    };
    /** Register an externally-provided token (e.g. BIRR_BOOTSTRAP_ADMIN_KEY) — hashed at rest. */
    registerToken(token: string, name: string, roles: string[], perms?: string[], ttlMs?: number): ApiKeyRecord | null;
    private intern;
    /** Verify a presented token → record or null (constant-time digest compare). */
    verify(token: string): ApiKeyRecord | null;
    revoke(id: string): boolean;
    list(): ApiKeyRecord[];
    count(): number;
}
//# sourceMappingURL=rbac.d.ts.map