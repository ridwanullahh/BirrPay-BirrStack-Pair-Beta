/**
 * birrstack-server — principal (auth/principal).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * The authenticated identity carried by Ctx. Deny-by-default: a principal with
 * zero roles passes only `kind: 'any'` gates; role checks require explicit grants.
 */
export function hasRole(p, role) {
    if (!p)
        return false;
    if (p.kind === 'service' && p.roles.includes('admin'))
        return true; // service principals may be granted admin — still explicit
    return p.roles.includes(role);
}
export function hasPerm(p, perm) {
    if (!p)
        return false;
    return p.perms.includes(perm) || p.perms.includes('*');
}
export function isAuthed(p) {
    return p !== null;
}
//# sourceMappingURL=principal.js.map