/**
 * birrstack-server tests — auth primitives.
 * BismiLLAH Ar-Rahman Ar-Raheem.
 */
import { describe, it, expect } from 'vitest';
import { jwtSign, jwtVerify, jwtForPrincipal, type JwtKeySet } from '../src/auth/jwt.js';
import { hashPassword, verifyPassword, passwordIssues } from '../src/auth/password.js';
import { SessionStore } from '../src/auth/sessions.js';
import { Rbac, ApiKeyStore, defaultRbac } from '../src/auth/rbac.js';

function keyset(): JwtKeySet {
  return { keys: new Map([['k1', Buffer.from('test-secret-0123456789abcdef').toString('base64')]]), activeKid: 'k1' };
}

describe('auth/jwt', () => {
  it('sign + verify round trip with claims', () => {
    const ks = keyset();
    const token = jwtForPrincipal({ sub: 'u1', kind: 'user', roles: ['user'], perms: [], iss: 'test' }, ks, 60, 'test');
    const v = jwtVerify(token, ks);
    expect(v.ok).toBe(true);
    expect(v.claims!.sub).toBe('u1');
    expect(v.claims!.roles).toEqual(['user']);
  });
  it('rejects tampered tokens', () => {
    const ks = keyset();
    const token = jwtSign({ sub: 'u1', iss: 'test' }, ks);
    const parts = token.split('.');
    const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8'));
    payload.roles = ['admin'];
    parts[1] = Buffer.from(JSON.stringify(payload)).toString('base64url');
    expect(jwtVerify(parts.join('.'), ks).ok).toBe(false);
  });
  it('rejects expired tokens and unknown kids', () => {
    const ks = keyset();
    const expired = jwtSign({ sub: 'u', iss: 't', exp: Math.floor(Date.now() / 1000) - 10 }, ks);
    expect(jwtVerify(expired, ks).error).toBe('EXPIRED');
    const other = jwtSign({ sub: 'u', iss: 't' }, ks);
    expect(jwtVerify(other, { keys: new Map([['k2', ks.keys.get('k1')!]]), activeKid: 'k2' }).error).toBe('UNKNOWN_KID');
  });
});

describe('auth/password', () => {
  it('hash + verify', async () => {
    const hash = await hashPassword('Laailaaha-illa-ALLAH1');
    expect(hash.startsWith('scrypt$')).toBe(true);
    expect(await verifyPassword('Laailaaha-illa-ALLAH1', hash)).toBe(true);
    expect(await verifyPassword('wrong-password', hash)).toBe(false);
  });
  it('policy rejects weak passwords', () => {
    expect(passwordIssues('short').length).toBeGreaterThan(0);
    expect(passwordIssues('password123!').length).toBeGreaterThan(0);
    expect(passwordIssues('Laailaaha-illa-ALLAH1')).toEqual([]);
  });
});

describe('auth/sessions', () => {
  it('create/get/destroy lifecycle', () => {
    const store = new SessionStore();
    const { token } = store.create({ sub: 'u1', kind: 'user', roles: ['user'], perms: [], iss: 't' });
    const s = store.get(token);
    expect(s?.principal.sub).toBe('u1');
    store.destroy(s!.id);
    expect(store.get(token)).toBeNull();
    store.stop();
  });
  it('destroyAllForUser + destroyAll', () => {
    const store = new SessionStore();
    const t1 = store.create({ sub: 'u1', kind: 'user', roles: [], perms: [], iss: 't' }).token;
    const t2 = store.create({ sub: 'u1', kind: 'user', roles: [], perms: [], iss: 't' }).token;
    const t3 = store.create({ sub: 'u2', kind: 'user', roles: [], perms: [], iss: 't' }).token;
    expect(store.destroyAllForUser('u1')).toBe(2);
    expect(store.get(t1)).toBeNull();
    expect(store.get(t2)).toBeNull();
    expect(store.get(t3)).not.toBeNull();
    expect(store.destroyAll()).toBe(1);
    store.stop();
  });
});

describe('auth/rbac', () => {
  it('deny-default: unknown roles grant nothing', () => {
    const rbac = defaultRbac();
    const granted = rbac.expand(['nonexistent'], []);
    expect(rbac.allows(granted, ['data:read'])).toBe(false);
  });
  it('role expansion and admin wildcard', () => {
    const rbac = defaultRbac();
    expect(rbac.allows(rbac.expand(['user'], []), ['self:read'])).toBe(true);
    expect(rbac.allows(rbac.expand(['user'], []), ['data:read'])).toBe(false);
    expect(rbac.allows(rbac.expand(['admin'], []), ['anything:at:all'])).toBe(false); // admin has listed perms, not '*'
    const wildcard = rbac.expand([], ['*']);
    expect(rbac.allows(wildcard, ['data:read'])).toBe(true);
  });
  it('api keys hash at rest and verify', () => {
    const store = new ApiKeyStore();
    const { token, record } = store.create('ci', ['staff'], ['data:read']);
    expect(record.hash).not.toContain(token);
    const verified = store.verify(token);
    expect(verified?.name).toBe('ci');
    expect(store.verify('birr_bogus_token')).toBeNull();
    store.revoke(record.id);
    expect(store.verify(token)).toBeNull();
  });
});
