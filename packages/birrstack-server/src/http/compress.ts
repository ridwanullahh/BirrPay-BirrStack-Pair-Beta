/**
 * birrstack-server — response compression (http/compress).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * gzip/deflate via node:zlib (brotli when beneficial). Threshold-guarded: tiny
 * payloads skip compression (CPU > bytes). Streams compress on the fly.
 */

import { gzipSync, deflateSync, brotliCompressSync, constants, createGzip, createDeflate, createBrotliCompress } from 'node:zlib';
import { Readable } from 'node:stream';

const MIN_COMPRESS_BYTES = 512;
const COMPRESSIBLE = /^(text\/|application\/(json|javascript|xml|yaml|toml|rss|atom)\b|image\/svg)/;

export type Encoding = 'br' | 'gzip' | 'deflate' | null;

/** Pick the best encoding from Accept-Encoding. */
export function pickEncoding(acceptEncoding: string | undefined, contentLength: number, contentType: string): Encoding {
  if (!acceptEncoding) return null;
  if (contentLength > 0 && contentLength < MIN_COMPRESS_BYTES) return null;
  if (!COMPRESSIBLE.test(contentType)) return null;
  const ae = acceptEncoding.toLowerCase();
  if (/\bbr\b/.test(ae) && contentLength < 1024 * 1024) return 'br'; // brotli for small/medium only (CPU discipline)
  if (/\bgzip\b/.test(ae)) return 'gzip';
  if (/\bdeflate\b/.test(ae)) return 'deflate';
  return null;
}

/** Compress a buffer with the chosen encoding. Returns null if not worth it. */
export function compressBuffer(data: Buffer, encoding: Encoding): { data: Buffer; encoding: string } | null {
  if (!encoding) return null;
  let out: Buffer;
  if (encoding === 'br') out = brotliCompressSync(data, { params: { [constants.BROTLI_PARAM_QUALITY]: 4 } });
  else if (encoding === 'deflate') out = deflateSync(data, { level: 6 });
  else out = gzipSync(data, { level: 6 });
  // honest check: if compression did not help (headers+body), skip
  if (out.length >= data.length - 32) return null;
  return { data: out, encoding: encoding === 'br' ? 'br' : encoding };
}

/** Wrap a ReadableStream in a compressing Transform (streaming responses). */
export function compressStream(stream: ReadableStream<Uint8Array>, encoding: 'gzip' | 'deflate' | 'br'): ReadableStream<Uint8Array> {
  let z: import('node:stream').Transform;
  if (encoding === 'br') z = createBrotliCompress({ params: { [constants.BROTLI_PARAM_QUALITY]: 4 } });
  else if (encoding === 'deflate') z = createDeflate({ level: 6 });
  else z = createGzip({ level: 6 });
  const nodeReadable = Readable.fromWeb(stream as never);
  nodeReadable.pipe(z);
  return Readable.toWeb(z) as ReadableStream<Uint8Array>;
}
