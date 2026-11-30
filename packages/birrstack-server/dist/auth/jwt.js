/**
 * birrstack-server — JWT (auth/jwt).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * HS256/HS512 with kid support (key rotation, SPEC §5.10). Pure node:crypto.
 * Claims map onto Principal. Verification is constant-time (HMAC compare via
 * digest equality after normalization).
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
function b64urlJson(obj) {
    return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}
function signPart(data, secretB64, alg) {
    const secret = Buffer.from(secretB64, 'base64');
    const hmac = createHmac(alg === 'HS512' ? 'sha512' : 'sha256', secret).update(data).digest();
    return hmac.toString('base64url');
}
export function jwtSign(claims, keys) {
    const alg = keys.defaultAlg ?? 'HS256';
    const header = { alg, typ: 'JWT', kid: keys.activeKid };
    const part1 = b64urlJson(header);
    const part2 = b64urlJson(claims);
    const sig = signPart(`${part1}.${part2}`, keys.keys.get(keys.activeKid), alg);
    return `${part1}.${part2}.${sig}`;
}
export function jwtVerify(token, keys) {
    const parts = token.split('.');
    if (parts.length !== 3)
        return { ok: false, error: 'MALFORMED' };
    const [h, p, s] = parts;
    let header;
    try {
        header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8'));
    }
    catch {
        return { ok: false, error: 'MALFORMED' };
    }
    if ((header.alg !== 'HS256' && header.alg !== 'HS512') || !header.kid)
        return { ok: false, error: 'MALFORMED' };
    const secret = keys.keys.get(header.kid);
    if (!secret)
        return { ok: false, error: 'UNKNOWN_KID' };
    const expected = Buffer.from(signPart(`${h}.${p}`, secret, header.alg), 'base64url');
    let actual;
    try {
        actual = Buffer.from(s, 'base64url');
    }
    catch {
        return { ok: false, error: 'BAD_SIGNATURE' };
    }
    if (expected.length !== actual.length || !timingSafeEqual(expected, actual))
        return { ok: false, error: 'BAD_SIGNATURE' };
    let claims;
    try {
        claims = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
    }
    catch {
        return { ok: false, error: 'MALFORMED' };
    }
    const now = Date.now() / 1000;
    if (claims.exp !== undefined && now >= claims.exp)
        return { ok: false, error: 'EXPIRED', claims };
    if (claims.nbf !== undefined && now < claims.nbf)
        return { ok: false, error: 'NOT_YET_VALID', claims };
    return { ok: true, claims };
}
export function principalFromClaims(claims, iss) {
    return {
        sub: claims.sub,
        kind: claims.kind ?? 'user',
        roles: claims.roles ?? [],
        perms: claims.perms ?? [],
        iss,
        exp: claims.exp !== undefined ? claims.exp * 1000 : undefined,
        name: claims.name,
        email: claims.email,
    };
}
/** Convenience: mint a token for a principal. */
export function jwtForPrincipal(p, keys, ttlSec = 3600, iss = 'birr') {
    const now = Math.floor(Date.now() / 1000);
    return jwtSign({
        sub: p.sub, iss, iat: now, nbf: now, exp: now + ttlSec,
        jti: Buffer.from(`${p.sub}:${now}:${Math.floor(Math.random() * 1e9)}`).toString('base64url'),
        kind: p.kind, roles: p.roles, perms: p.perms, name: p.name, email: p.email,
    }, keys);
}
//# sourceMappingURL=jwt.js.map