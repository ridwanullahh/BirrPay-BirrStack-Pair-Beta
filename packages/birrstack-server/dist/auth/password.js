/**
 * birrstack-server — password hashing (auth/password).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * scrypt (node:crypto — zero deps, memory-bounded parameters tuned for small
 * boxes: N=16384 → 16 MiB per hash, transient). Format: scrypt$N$r$p$salt$hash.
 * Async everywhere so the event loop stays responsive.
 */
import { scrypt as _scrypt, randomBytes, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
const scrypt = promisify(_scrypt);
const N = 16384;
const R = 8;
const P = 1;
const KEYLEN = 32;
const MAXMEM = 64 * 1024 * 1024;
export async function hashPassword(password) {
    const salt = randomBytes(16);
    const key = await scrypt(password.normalize('NFKC'), salt, KEYLEN, { N, r: R, p: P, maxmem: MAXMEM });
    return `scrypt$${N}$${R}$${P}$${salt.toString('base64url')}$${key.toString('base64url')}`;
}
export async function verifyPassword(password, stored) {
    const parts = stored.split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt')
        return false;
    const n = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    if (!Number.isInteger(n) || !Number.isInteger(r) || !Number.isInteger(p) || n < 4096 || n > 1 << 20)
        return false;
    let salt;
    let want;
    try {
        salt = Buffer.from(parts[4], 'base64url');
        want = Buffer.from(parts[5], 'base64url');
    }
    catch {
        return false;
    }
    if (salt.length < 8 || want.length < 16)
        return false;
    try {
        const got = await scrypt(password.normalize('NFKC'), salt, want.length, { N: n, r, p, maxmem: MAXMEM });
        return got.length === want.length && timingSafeEqual(got, want);
    }
    catch {
        return false;
    }
}
/** Basic password policy (entropy-oriented, no composition theater). */
export function passwordIssues(password) {
    const issues = [];
    if (password.length < 10)
        issues.push('at least 10 characters');
    if (password.length > 256)
        issues.push('at most 256 characters');
    if (/^(password|12345|qwerty|letmein|admin)/i.test(password))
        issues.push('not a commonly-used password');
    if (/^(.)\1+$/.test(password))
        issues.push('not a single repeated character');
    return issues;
}
//# sourceMappingURL=password.js.map