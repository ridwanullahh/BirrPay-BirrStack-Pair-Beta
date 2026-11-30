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

// ─────────────────────────────── RBAC ───────────────────────────────

export interface RoleDef {
  name: string;
  perms: string[];
}

export class Rbac {
  private roles = new Map<string, Set<string>>();

  /** Register a role with explicit perms. '*' is honored ONLY when passed literally here. */
  role(name: string, perms: string[]): this {
    this.roles.set(name, new Set(perms));
    return this;
  }

  /** Expand principal roles+perms into a permission set. */
  expand(roles: string[], extraPerms: string[]): Set<string> {
    const out = new Set<string>(extraPerms);
    for (const r of roles) {
      const set = this.roles.get(r);
      if (!set) continue; // unknown role grants nothing (deny-default)
      for (const p of set) out.add(p);
    }
    return out;
  }

  /** Check: does the principal's grant set satisfy required perms (AND) / anyOf (OR)? */
  allows(granted: Set<string>, required: string[], anyOf = false): boolean {
    if (!required.length) return granted.size > 0; // empty requirement = some grant needed
    if (granted.has('*')) return true;
    if (anyOf) return required.some((p) => granted.has(p));
    return required.every((p) => granted.has(p));
  }
}

// standard roles every server has (apps may add more)
export function defaultRbac(): Rbac {
  return new Rbac()
    .role('user', ['self:read', 'self:write'])
    .role('staff', ['self:read', 'self:write', 'data:read'])
    .role('admin', ['self:read', 'self:write', 'data:read', 'data:write', 'users:manage', 'settings:manage', 'jobs:manage', 'audit:read']);
}

// ────────────────────────────── API keys ────────────────────────────

export interface ApiKeyRecord {
  id: string;
  prefix: string;          // first 8 chars of token (display + index)
  hash: string;            // sha256(base64url token)
  name: string;
  roles: string[];
  perms: string[];
  createdAt: number;
  expiresAt?: number;
  revoked?: boolean;
}

const MAX_KEYS = 5000;

export class ApiKeyStore {
  private byPrefix = new Map<string, ApiKeyRecord[]>();
  private byId = new Map<string, ApiKeyRecord>();

  /** Create a key; returns the PLAIN token exactly once. */
  create(name: string, roles: string[], perms: string[] = [], ttlMs?: number): { token: string; record: ApiKeyRecord } {
    const token = 'birr_' + randomBytes(24).toString('base64url');
    const record = this.intern(token, name, roles, perms, ttlMs);
    return { token, record };
  }

  /** Register an externally-provided token (e.g. BIRR_BOOTSTRAP_ADMIN_KEY) — hashed at rest. */
  registerToken(token: string, name: string, roles: string[], perms: string[] = [], ttlMs?: number): ApiKeyRecord | null {
    if (typeof token !== 'string' || token.length < 16 || token.length > 128) return null;
    const existing = this.verify(token);
    if (existing) return existing;
    return this.intern(token, name, roles, perms, ttlMs);
  }

  private intern(token: string, name: string, roles: string[], perms: string[], ttlMs?: number): ApiKeyRecord {
    if (this.byId.size >= MAX_KEYS) throw new Error('api key store full');
    const record: ApiKeyRecord = {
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
  verify(token: string): ApiKeyRecord | null {
    if (typeof token !== 'string' || token.length < 16 || token.length > 128) return null;
    const prefix = token.slice(0, 13);
    const hash = createHash('sha256').update(token).digest('base64url');
    const list = this.byPrefix.get(prefix);
    if (!list) return null;
    const hashBuf = Buffer.from(hash);
    for (const r of list) {
      if (r.revoked || (r.expiresAt && Date.now() >= r.expiresAt)) continue;
      if (r.hash.length === hashBuf.length && timingSafeEqual(Buffer.from(r.hash), hashBuf)) return r;
    }
    return null;
  }

  revoke(id: string): boolean {
    const r = this.byId.get(id);
    if (!r) return false;
    r.revoked = true;
    return true;
  }

  list(): ApiKeyRecord[] {
    return [...this.byId.values()].map((r) => ({ ...r, hash: '[redacted]' }));
  }

  count(): number {
    return this.byId.size;
  }
}
