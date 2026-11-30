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
/** Constant-time string comparison (length-normalized via SHA-256). */
export declare function safeEqual(a: string, b: string): boolean;
/** Constant-time buffer comparison with length normalization. */
export declare function safeEqualBuf(a: Uint8Array, b: Uint8Array): boolean;
export declare function hmacSha256(key: string | Buffer, data: string): Buffer;
export declare function hmacSha256Hex(key: string | Buffer, data: string): string;
/** SHA-256 hex digest. */
export declare function sha256Hex(data: string | Buffer): string;
/** URL-safe random token (default 24 bytes = 32 chars). */
export declare function randomToken(bytes?: number): string;
/** Monotonic-ish unique request id (time-ordered, no deps). */
export declare function requestId(): string;
/** Cryptographically strong 128-bit id, sortable by time. */
export declare function newId(prefix?: string): string;
/** Percentage-encode for safe embedding into single-quoted HTML/JS contexts. */
export declare function escapeHtml(s: string): string;
//# sourceMappingURL=util.d.ts.map