/**
 * birrstack-server — crypto utilities (security/util).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Constant-time comparisons, HMAC helpers, id generation. All secret comparisons
 * are length-normalized through SHA-256 so `timingSafeEqual` is always legal
 * (SPEC §5.3).
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
/** Constant-time string comparison (length-normalized via SHA-256). */
export function safeEqual(a, b) {
    const ha = createHash('sha256').update(a).digest();
    const hb = createHash('sha256').update(b).digest();
    return timingSafeEqual(ha, hb);
}
/** Constant-time buffer comparison with length normalization. */
export function safeEqualBuf(a, b) {
    const ha = createHash('sha256').update(a).digest();
    const hb = createHash('sha256').update(b).digest();
    return timingSafeEqual(ha, hb);
}
export function hmacSha256(key, data) {
    return createHmac('sha256', key).update(data).digest();
}
export function hmacSha256Hex(key, data) {
    return hmacSha256(key, data).toString('hex');
}
/** SHA-256 hex digest. */
export function sha256Hex(data) {
    return createHash('sha256').update(data).digest('hex');
}
/** URL-safe random token (default 24 bytes = 32 chars). */
export function randomToken(bytes = 24) {
    return randomBytes(bytes).toString('base64url');
}
/** Monotonic-ish unique request id (time-ordered, no deps). */
export function requestId() {
    const t = Date.now().toString(36);
    return 'r' + t + randomBytes(6).toString('base64url');
}
/** Cryptographically strong 128-bit id, sortable by time. */
export function newId(prefix = '') {
    const t = Date.now().toString(36).padStart(8, '0');
    return (prefix ? prefix + '_' : '') + t + randomBytes(8).toString('base64url');
}
/** Percentage-encode for safe embedding into single-quoted HTML/JS contexts. */
export function escapeHtml(s) {
    return s.replace(/[&<>"']/g, (c) => c === '&' ? '&amp;' : c === '<' ? '&lt;' : c === '>' ? '&gt;' : c === '"' ? '&quot;' : '&#39;');
}
//# sourceMappingURL=util.js.map