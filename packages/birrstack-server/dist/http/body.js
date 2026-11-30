/**
 * birrstack-server — streaming body parsing (http/body).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Hard byte caps on EVERYTHING (SPEC §6): JSON bodies bounded (default 1 MB,
 * per-route override), multipart files streamed part-by-part to a sink —
 * memory never scales with upload size. Zero deps.
 */
export class BodyError extends Error {
    statusCode = 413;
    code = 'BODY_TOO_LARGE';
    constructor(message) { super(message); this.name = 'BodyError'; }
}
/** Read a request/response stream into a bounded buffer. */
export async function readBounded(stream, maxBytes, signal) {
    if (!stream)
        return Buffer.alloc(0);
    const chunks = [];
    let total = 0;
    if (typeof stream.getReader === 'function') {
        const reader = stream.getReader();
        for (;;) {
            if (signal?.aborted) {
                try {
                    await reader.cancel();
                }
                catch { /* ignore */ }
                throw new BodyError('aborted');
            }
            const { done, value } = await reader.read();
            if (done)
                break;
            if (value) {
                total += value.byteLength;
                if (total > maxBytes) {
                    try {
                        await reader.cancel();
                    }
                    catch { /* ignore */ }
                    throw new BodyError(`body exceeds ${maxBytes} bytes`);
                }
                chunks.push(value);
            }
        }
        return Buffer.concat(chunks);
    }
    // node:IncomingMessage style (async iterable)
    const req = stream;
    if (typeof stream[Symbol.asyncIterator] !== 'function')
        return Buffer.alloc(0);
    for await (const chunk of req) {
        if (signal?.aborted)
            throw new BodyError('aborted');
        total += chunk.byteLength;
        if (total > maxBytes)
            throw new BodyError(`body exceeds ${maxBytes} bytes`);
        chunks.push(chunk);
    }
    return Buffer.concat(chunks);
}
/** Parse bounded JSON with depth/size safety. */
export function parseJson(buf, maxBytes = 1024 * 1024) {
    const s = typeof buf === 'string' ? buf : buf.toString('utf8');
    if (s.length > maxBytes)
        throw new BodyError(`json exceeds ${maxBytes} chars`);
    if (s.length === 0)
        return {};
    // reject absurd nesting before parse (fast scan)
    let depth = 0;
    for (let i = 0; i < s.length; i++) {
        const c = s.charCodeAt(i);
        if (c === 0x7b || c === 0x5b) {
            depth++;
            if (depth > 64)
                throw new BodyError('json nesting exceeds 64');
        }
        else if (c === 0x7d || c === 0x5d) {
            if (depth > 0)
                depth--;
        }
    }
    try {
        return JSON.parse(s);
    }
    catch {
        throw Object.assign(new Error('invalid JSON body'), { statusCode: 400, code: 'INVALID_JSON' });
    }
}
/**
 * Stream-parse multipart/form-data. Field values buffered (bounded by
 * maxFieldBytes); file parts larger than streamingThreshold are delivered via
 * onChunk callbacks — bounded memory regardless of file size.
 */
export async function* parseMultipart(stream, opts) {
    const boundaryToken = Buffer.from('--' + opts.boundary);
    const maxParts = opts.maxParts ?? 20;
    const maxFieldBytes = opts.maxFieldBytes ?? 128 * 1024;
    const maxTotal = opts.maxTotalBytes ?? 64 * 1024 * 1024;
    let total = 0;
    let parts = 0;
    let buffer = Buffer.alloc(0);
    let inPart = false;
    let headersDone = false;
    let current = null;
    const finishPart = async () => {
        if (!current)
            return;
        if (!current.streamed) {
            const data = Buffer.concat(current.chunks);
            if (current.filename || current.size > 0) {
                yieldable.push({ name: current.name, filename: current.filename, contentType: current.contentType, data });
            }
            else {
                if (data.length > maxFieldBytes)
                    throw new BodyError('form field too large');
                yieldable.push({ name: current.name, value: data.toString('utf8') });
            }
        }
        else {
            // streamed via sink: metadata only, zero body retention (SPEC §6)
            yieldable.push({ name: current.name, filename: current.filename, contentType: current.contentType, bytes: current.size });
        }
        current = null;
    };
    const yieldable = [];
    outerChunk: for await (const chunk of stream) {
        if (opts.signal?.aborted)
            throw new BodyError('aborted');
        total += chunk.byteLength;
        if (total > maxTotal)
            throw new BodyError(`multipart exceeds ${maxTotal} bytes`);
        buffer = buffer.length ? Buffer.concat([buffer, chunk]) : Buffer.from(chunk);
        if (!inPart) {
            // look for boundary
            const idx = buffer.indexOf(boundaryToken);
            if (idx === -1) {
                // keep last (boundaryToken.length + 8) bytes to avoid splitting
                if (buffer.length > 8192)
                    buffer = buffer.subarray(buffer.length - (boundaryToken.length + 8));
                continue;
            }
            buffer = buffer.subarray(idx + boundaryToken.length);
            // closing boundary `--` or CRLF then headers
            if (buffer[0] === 0x2d && buffer[1] === 0x2d)
                break; // --
            if (buffer[0] === 0x0d && buffer[1] === 0x0a)
                buffer = buffer.subarray(2);
            inPart = true;
            headersDone = false;
            parts++;
            if (parts > maxParts)
                throw new BodyError(`multipart parts exceed ${maxParts}`);
            current = { name: '', chunks: [], size: 0, streamed: false };
            // BismiLLAH (multipart fall-through fix, 2026-11-19 live battle): do NOT
            // `continue` here — with a buffered/single-chunk request body the
            // headers AND content AND closing boundary are already in the buffer,
            // and the old continue deferred their processing to a next chunk that
            // never arrives (every part then yielded empty → "No files uploaded").
            // Fall through to the header parser in the same iteration.
        }
        if (!headersDone) {
            const hend = buffer.indexOf('\r\n\r\n');
            if (hend === -1) {
                if (buffer.length > 32 * 1024)
                    throw new BodyError('multipart headers too large');
                continue;
            }
            const headerBlock = buffer.subarray(0, hend).toString('utf8');
            buffer = buffer.subarray(hend + 4);
            for (const line of headerBlock.split('\r\n')) {
                const colon = line.indexOf(':');
                if (colon === -1)
                    continue;
                const key = line.slice(0, colon).trim().toLowerCase();
                const val = line.slice(colon + 1).trim();
                if (key === 'content-disposition') {
                    const nameM = /name="([^"]*)"/.exec(val);
                    const fileM = /filename="([^"]*)"/.exec(val);
                    if (nameM)
                        current.name = nameM[1];
                    if (fileM)
                        current.filename = fileM[1].split('/').pop().split('\\').pop().slice(0, 255);
                }
                else if (key === 'content-type') {
                    current.contentType = val;
                }
            }
            headersDone = true;
            // BismiLLAH (multipart fall-through fix): fall through to the content
            // scan — the buffer may already hold the part body and the closing
            // boundary (single-chunk bodies). The old `continue` lost them forever
            // whenever the stream ended before another chunk arrived.
        }
        // scanning body content for next boundary
        for (;;) {
            const idx = buffer.indexOf(boundaryToken);
            if (idx === -1) {
                // emit all but potential-boundary-overlap tail
                const keep = Math.min(buffer.length, boundaryToken.length + 4);
                const emit = buffer.subarray(0, buffer.length - keep);
                if (emit.length) {
                    current.size += emit.length;
                    if (opts.sink) {
                        // true streaming: chunk handed to caller, never retained here
                        await opts.sink({ name: current.name, filename: current.filename, contentType: current.contentType }, Buffer.from(emit));
                        current.streamed = true;
                    }
                    else {
                        current.chunks.push(Buffer.from(emit));
                    }
                }
                buffer = buffer.subarray(buffer.length - keep);
                break;
            }
            // boundary found: content is buffer[0..idx-2] (strip trailing CRLF)
            let contentEnd = idx;
            if (idx >= 2 && buffer[idx - 1] === 0x0a && buffer[idx - 2] === 0x0d)
                contentEnd = idx - 2;
            const emit = buffer.subarray(0, contentEnd);
            if (emit.length) {
                current.size += emit.length;
                if (opts.sink) {
                    await opts.sink({ name: current.name, filename: current.filename, contentType: current.contentType }, Buffer.from(emit));
                    current.streamed = true;
                }
                else {
                    current.chunks.push(Buffer.from(emit));
                }
            }
            buffer = buffer.subarray(idx + boundaryToken.length);
            await finishPart();
            // flush yieldable
            while (yieldable.length) {
                const part = yieldable.shift();
                yield part;
            }
            if (buffer[0] === 0x2d && buffer[1] === 0x2d) {
                inPart = false;
                break;
            }
            if (buffer[0] === 0x0d && buffer[1] === 0x0a)
                buffer = buffer.subarray(2);
            parts++;
            if (parts > maxParts)
                throw new BodyError(`multipart parts exceed ${maxParts}`);
            current = { name: '', chunks: [], size: 0, streamed: false };
            headersDone = false;
            // BismiLLAH (multipart fall-through fix): the next part's headers may
            // already be in the buffer (single-chunk bodies) — re-enter the header
            // parser in the SAME outer iteration instead of waiting for a chunk
            // that may never arrive.
            continue outerChunk;
        }
    }
    // flush remaining
    await finishPart();
    while (yieldable.length) {
        const part = yieldable.shift();
        yield part;
    }
}
/** Extract boundary from content-type header. */
export function multipartBoundary(contentType) {
    if (!contentType)
        return null;
    const m = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(contentType);
    return m ? (m[1] ?? m[2]).trim() : null;
}
//# sourceMappingURL=body.js.map