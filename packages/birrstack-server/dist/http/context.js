/**
 * birrstack-server — request context (http/context).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * The handler-facing surface. Tiny, typed, streaming-first. Handlers return a
 * BirrResult (json/text/bytes/stream) or use helpers. Per-request budget caps.
 */
import { readBounded, parseJson, multipartBoundary, parseMultipart, BodyError } from './body.js';
import { requestId, newId } from '../security/util.js';
const DEFAULT_JSON_CAP = 1024 * 1024; // 1 MB
const DEFAULT_RAW_CAP = 8 * 1024 * 1024; // 8 MB
export function createContext(init) {
    const url = new URL(init.req.url ?? '/', 'http://internal');
    const controller = new AbortController();
    const signal = init.signal ?? controller.signal;
    init.req.on('aborted', () => controller.abort(new Error('client aborted')));
    init.req.on('error', () => controller.abort(new Error('req error')));
    init.res.on('close', () => { if (!init.res.writableEnded)
        controller.abort(new Error('res closed')); });
    let bodyCache = init.preBody !== undefined ? { kind: 'json', value: init.preBody } : null;
    let rawCache = null;
    const ctx = {
        id: requestId(),
        method: (init.req.method ?? 'GET').toUpperCase(),
        path: init.path,
        params: init.params,
        query: url.searchParams,
        headers: init.req.headers,
        req: init.req,
        res: init.res,
        body: null,
        principal: null,
        app: init.app,
        signal,
        state: new Map(),
        json(value, rInit) { return { __birr: 'json', value, status: rInit?.status ?? 200, headers: rInit?.headers }; },
        text(value, rInit) { return { __birr: 'bytes', buffer: value, contentType: 'text/plain; charset=utf-8', status: rInit?.status ?? 200, headers: rInit?.headers }; },
        bytes(buffer, contentType, rInit) { return { __birr: 'bytes', buffer, contentType, status: rInit?.status ?? 200, headers: rInit?.headers }; },
        stream(stream, contentType, rInit) { return { __birr: 'stream', stream, contentType, status: rInit?.status ?? 200, headers: rInit?.headers }; },
        noContent() { },
        async readJson(maxBytes = DEFAULT_JSON_CAP) {
            if (bodyCache) {
                if (bodyCache.kind === 'json')
                    return bodyCache.value;
                if (bodyCache.kind === 'raw')
                    return parseJson(bodyCache.buffer, maxBytes);
                return {};
            }
            const raw = await ctx.readRaw(maxBytes);
            const value = parseJson(raw, maxBytes);
            bodyCache = { kind: 'json', value };
            return value;
        },
        async readRaw(maxBytes = DEFAULT_RAW_CAP) {
            if (rawCache)
                return rawCache;
            const contentLength = Number(init.req.headers['content-length'] ?? '0');
            if (contentLength > maxBytes)
                throw new BodyError(`body exceeds ${maxBytes} bytes`);
            const buf = await readBounded(init.req, maxBytes, signal);
            rawCache = buf;
            if (!bodyCache)
                bodyCache = buf.length === 0 ? { kind: 'empty' } : { kind: 'raw', buffer: buf };
            return buf;
        },
        async readMultipart(onChunk, maxTotalBytes = 64 * 1024 * 1024) {
            const boundary = multipartBoundary(init.req.headers['content-type']);
            if (!boundary)
                throw Object.assign(new Error('expected multipart/form-data'), { statusCode: 400, code: 'INVALID_CONTENT_TYPE' });
            // true streaming (SPEC §6): every chunk goes to the sink; parts are metadata-only
            const collected = [];
            const iterator = parseMultipart(init.req, {
                boundary,
                maxTotalBytes,
                signal,
                sink: async (meta, chunk) => { await onChunk(meta, chunk); },
            });
            for await (const part of iterator) {
                collected.push(part);
            }
            return collected;
        },
        ip() {
            if (init.trustProxy) {
                const xff = init.req.headers['x-forwarded-for'];
                if (typeof xff === 'string' && xff.length) {
                    // BismiLLAH (security hardening 2026-11-26 — live ethical-hack catch):
                    // keying on the FULL chain was BOTH spoofable and unstable. A client
                    // can prepend arbitrary entries (rotating `X-Forwarded-For: 1.2.3.4`,
                    // …) and never share a bucket — the auth-class limiter never engaged
                    // in live bursts; and rotating trusted edges changed chain lengths
                    // per request, fragmenting buckets anyway. The RIGHTMOST entry is the
                    // one appended by the trusted edge itself — unspoofable (the client
                    // cannot touch it) and stable across edge rotation.
                    const chain = xff.split(',').map((s) => s.trim()).filter(Boolean);
                    if (chain.length)
                        return chain[chain.length - 1];
                }
            }
            return init.req.socket.remoteAddress ?? '0.0.0.0';
        },
        /** BismiLLAH (security hardening 2026-11-26): COARSENED client identity for
         *  rate-limit bucketing only. Live ethical-hack catch: even the rightmost
         *  trusted xff entry varies across rotating edge proxies, so exact-IP
         *  buckets never accumulated (12-request auth burst: 0 hits 429). IPv4 →
         *  /24, IPv6 → /48 keeps the bucket stable across edge variance and CGNAT
         *  pools while broad-abuse limiting stays effective. Exact IP stays
         *  available via ip() for audit/idempotency. */
        rateIp() {
            const xff = String(init.req.headers['x-forwarded-for'] ?? '');
            const chain = xff.split(',').map((s) => s.trim()).filter(Boolean);
            const candidate = chain.length ? chain[chain.length - 1] : String(init.req.socket.remoteAddress ?? '0.0.0.0');
            if (candidate.includes('.') && !candidate.includes(':')) {
                const p = candidate.split('.');
                if (p.length === 4)
                    return `${p[0]}.${p[1]}.${p[2]}.0/24`;
                return candidate;
            }
            if (candidate.includes(':')) {
                const groups = candidate.split(':');
                return groups.slice(0, 5).join(':') + '::/48';
            }
            return candidate;
        },
        bearer() {
            const h = init.req.headers.authorization;
            if (typeof h !== 'string')
                return null;
            const m = /^Bearer\s+(.+)$/i.exec(h.trim());
            return m ? m[1].trim() : null;
        },
    };
    return ctx;
}
export function jobToken() {
    return newId('job');
}
//# sourceMappingURL=context.js.map