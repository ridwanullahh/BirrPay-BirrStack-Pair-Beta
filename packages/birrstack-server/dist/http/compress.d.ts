/**
 * birrstack-server — response compression (http/compress).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * gzip/deflate via node:zlib (brotli when beneficial). Threshold-guarded: tiny
 * payloads skip compression (CPU > bytes). Streams compress on the fly.
 */
export type Encoding = 'br' | 'gzip' | 'deflate' | null;
/** Pick the best encoding from Accept-Encoding. */
export declare function pickEncoding(acceptEncoding: string | undefined, contentLength: number, contentType: string): Encoding;
/** Compress a buffer with the chosen encoding. Returns null if not worth it. */
export declare function compressBuffer(data: Buffer, encoding: Encoding): {
    data: Buffer;
    encoding: string;
} | null;
/** Wrap a ReadableStream in a compressing Transform (streaming responses). */
export declare function compressStream(stream: ReadableStream<Uint8Array>, encoding: 'gzip' | 'deflate' | 'br'): ReadableStream<Uint8Array>;
//# sourceMappingURL=compress.d.ts.map