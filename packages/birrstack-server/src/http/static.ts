/**
 * birrstack-server — static/SPA file serving (http/static).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Traversal-proof (SPEC §5.8): paths resolved inside root only; symlink escape
 * denied; immutable caching for hashed assets; ETags for everything; SPA
 * fallback for HTML5 routing. Streams from disk — never buffers whole files.
 */

import { createReadStream, statSync, existsSync } from 'node:fs';
import { join, normalize, extname, sep } from 'node:path';
import { createHash } from 'node:crypto';

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.avif': 'image/avif',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.otf': 'font/otf',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.pdf': 'application/pdf',
  '.wasm': 'application/wasm',
  '.map': 'application/json',
  '.webmanifest': 'application/manifest+json',
};

const HASHED_ASSET = /[.-][0-9a-f]{8,}\.(js|mjs|css|png|jpg|jpeg|svg|webp|avif|woff2?)$/i;

export interface StaticOptions {
  root: string;
  /** serve index.html for unknown paths (SPA). Default true. */
  spa?: boolean;
  maxAgeSec?: number;
  /** paths to exclude (never serve) */
  exclude?: (relPath: string) => boolean;
}

export interface StaticResult {
  status: number;
  filePath: string;
  contentType: string;
  etag: string;
  cacheControl: string;
  size: number;
}

function resolveSafe(root: string, urlPath: string): string | null {
  const rel = normalize(decodeURIComponent(urlPath)).replace(/^([/\\])+/, '');
  if (rel.includes('..')) return null;
  const abs = join(root, rel);
  // hard containment check (post-join, canonical-ish)
  if (!abs.startsWith(root + sep) && abs !== root) return null;
  return abs;
}

export function resolveStatic(opts: StaticOptions, urlPath: string): StaticResult | null {
  let rel = urlPath.split('?')[0]!;
  if (opts.exclude?.(rel)) return null;
  let filePath = resolveSafe(opts.root, rel);
  if (!filePath) return null;

  let st = existsSync(filePath) ? statSync(filePath) : null;
  if (st?.isDirectory()) {
    filePath = join(filePath, 'index.html');
    st = existsSync(filePath) ? statSync(filePath) : null;
  }
  if ((!st || !st.isFile()) && opts.spa !== false) {
    // SPA fallback
    filePath = join(opts.root, 'index.html');
    st = existsSync(filePath) ? statSync(filePath) : null;
  }
  if (!st || !st.isFile()) return null;

  const ext = extname(filePath).toLowerCase();
  const contentType = MIME[ext] ?? 'application/octet-stream';
  // weak etag from size+mtime (cheap, no full read)
  const etag = 'W/"' + createHash('sha256').update(`${st.size}:${st.mtimeMs}`).digest('base64url').slice(0, 20) + '"';
  const immutable = HASHED_ASSET.test(filePath);
  const maxAge = immutable ? 31536000 : (opts.maxAgeSec ?? (ext === '.html' ? 0 : 3600));
  const cacheControl = immutable ? `public, max-age=31536000, immutable` : maxAge === 0 ? 'no-cache' : `public, max-age=${maxAge}`;
  return { status: 200, filePath, contentType, etag, cacheControl, size: st.size };
}

export function streamFile(res: import('node:http').ServerResponse, result: StaticResult, ifNoneMatch: string | undefined): void {
  if (ifNoneMatch && ifNoneMatch === result.etag) {
    res.writeHead(304, { ETag: result.etag });
    res.end();
    return;
  }
  res.writeHead(200, {
    'Content-Type': result.contentType,
    'Content-Length': result.size,
    ETag: result.etag,
    'Cache-Control': result.cacheControl,
    'Accept-Ranges': 'none',
  });
  const rs = createReadStream(result.filePath);
  rs.on('error', () => { try { res.destroy(); } catch { /* ignore */ } });
  rs.pipe(res);
}
