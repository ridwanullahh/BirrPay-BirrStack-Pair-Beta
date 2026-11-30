/**
 * birrstack-server — principal (auth/principal).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * The authenticated identity carried by Ctx. Deny-by-default: a principal with
 * zero roles passes only `kind: 'any'` gates; role checks require explicit grants.
 */

export interface Principal {
  /** stable subject id (user id / service id / api key id) */
  sub: string;
  /** principal type */
  kind: 'user' | 'service' | 'apikey' | 'webhook';
  /** explicit role grants (RBAC, deny-default) */
  roles: string[];
  /** explicit permission grants (finer than roles) */
  perms: string[];
  /** issuer (app mount or 'system') */
  iss: string;
  /** token expiry (epoch ms) if applicable */
  exp?: number;
  /** display metadata (never secrets) */
  name?: string;
  email?: string;
}

export function hasRole(p: Principal | null, role: string): boolean {
  if (!p) return false;
  if (p.kind === 'service' && p.roles.includes('admin')) return true; // service principals may be granted admin — still explicit
  return p.roles.includes(role);
}

export function hasPerm(p: Principal | null, perm: string): boolean {
  if (!p) return false;
  return p.perms.includes(perm) || p.perms.includes('*');
}

export function isAuthed(p: Principal | null): boolean {
  return p !== null;
}
