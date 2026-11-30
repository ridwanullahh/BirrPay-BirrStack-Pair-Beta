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
import type { Principal } from './principal.js';
export interface JwtClaims {
    sub: string;
    iss: string;
    exp?: number;
    nbf?: number;
    iat?: number;
    jti?: string;
    kind?: Principal['kind'];
    roles?: string[];
    perms?: string[];
    name?: string;
    email?: string;
    [k: string]: unknown;
}
export interface JwtKeySet {
    /** key id → base64 secret */
    keys: Map<string, string>;
    /** active kid for signing */
    activeKid: string;
    defaultAlg?: 'HS256' | 'HS512';
}
export declare function jwtSign(claims: JwtClaims, keys: JwtKeySet): string;
export interface JwtVerifyResult {
    ok: boolean;
    claims?: JwtClaims;
    error?: 'MALFORMED' | 'UNKNOWN_KID' | 'BAD_SIGNATURE' | 'EXPIRED' | 'NOT_YET_VALID';
}
export declare function jwtVerify(token: string, keys: JwtKeySet): JwtVerifyResult;
export declare function principalFromClaims(claims: JwtClaims, iss: string): Principal;
/** Convenience: mint a token for a principal. */
export declare function jwtForPrincipal(p: Principal, keys: JwtKeySet, ttlSec?: number, iss?: string): string;
//# sourceMappingURL=jwt.d.ts.map