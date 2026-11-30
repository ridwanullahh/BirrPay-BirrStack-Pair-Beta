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
export declare class BodyError extends Error {
    statusCode: number;
    code: string;
    constructor(message: string);
}
export interface ReadBodyOptions {
    maxBytes?: number;
    /** abort signal from request */
    signal?: AbortSignal;
}
/** Read a request/response stream into a bounded buffer. */
export declare function readBounded(stream: unknown, maxBytes: number, signal?: AbortSignal): Promise<Buffer>;
/** Parse bounded JSON with depth/size safety. */
export declare function parseJson(buf: Buffer | string, maxBytes?: number): unknown;
export interface MultipartPart {
    name: string;
    filename?: string;
    contentType?: string;
    /** present for small fields */
    value?: string;
    /** present for files (bounded) */
    data?: Buffer;
    /** bytes delivered via the streaming sink (no data retained) */
    bytes?: number;
    /** for streaming large files: called per chunk; if provided, `data` is not filled */
    onChunk?: (chunk: Buffer) => void | Promise<void>;
}
export interface MultipartOptions {
    boundary: string;
    maxParts?: number;
    maxFieldBytes?: number;
    /** parts larger than this stream to onChunk instead of buffering */
    streamingThreshold?: number;
    maxTotalBytes?: number;
    signal?: AbortSignal;
    /** streaming sink: invoked for every part chunk; when set, parts are NOT buffered */
    sink?: (part: MultipartPart, chunk: Buffer) => void | Promise<void>;
}
/**
 * Stream-parse multipart/form-data. Field values buffered (bounded by
 * maxFieldBytes); file parts larger than streamingThreshold are delivered via
 * onChunk callbacks — bounded memory regardless of file size.
 */
export declare function parseMultipart(stream: AsyncIterable<Buffer>, opts: MultipartOptions): AsyncGenerator<MultipartPart>;
/** Extract boundary from content-type header. */
export declare function multipartBoundary(contentType: string | undefined): string | null;
//# sourceMappingURL=body.d.ts.map