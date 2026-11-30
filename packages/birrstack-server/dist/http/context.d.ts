/**
 * birrstack-server — request context (http/context).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * The handler-facing surface. Tiny, typed, streaming-first. Handlers return a
 * BirrResult (json/text/bytes/stream) or use helpers. Per-request budget caps.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import { type MultipartPart } from './body.js';
import type { Principal } from '../auth/principal.js';
export type BirrBody = {
    kind: 'json';
    value: unknown;
} | {
    kind: 'raw';
    buffer: Buffer;
} | {
    kind: 'empty';
};
export interface BirrResponseInit {
    status?: number;
    headers?: Record<string, string>;
}
export interface JsonResult extends BirrResponseInit {
    __birr: 'json';
    value: unknown;
}
export interface BytesResult extends BirrResponseInit {
    __birr: 'bytes';
    buffer: Buffer | string;
    contentType?: string;
}
export interface StreamResult extends BirrResponseInit {
    __birr: 'stream';
    stream: ReadableStream<Uint8Array>;
    contentType?: string;
}
export type BirrResult = JsonResult | BytesResult | StreamResult | void | undefined;
export interface Ctx {
    id: string;
    method: string;
    path: string;
    /** route params */
    params: Record<string, string>;
    query: URLSearchParams;
    headers: Record<string, string | string[] | undefined>;
    req: IncomingMessage;
    res: ServerResponse;
    /** parsed body (lazy, cached) */
    body: BirrBody | null;
    /** authenticated principal (set by kernel auth stage) */
    principal: Principal | null;
    /** mount/app name */
    app: string;
    /** abort signal (client disconnect / timeout) */
    signal: AbortSignal;
    /** replay guard (webhook nonce/timestamp windows) — set by kernel */
    replay?: {
        check(key: string): boolean;
    };
    /** kernel fleet services (hub, audit, jobs, webhooks, cache, vault) — set by kernel */
    services?: FleetServices;
    /** internal scratch bag (per-request, never retained) */
    state: Map<string, unknown>;
    json(value: unknown, init?: BirrResponseInit): JsonResult;
    text(value: string, init?: BirrResponseInit): BytesResult;
    bytes(buffer: Buffer | string, contentType: string, init?: BirrResponseInit): BytesResult;
    stream(stream: ReadableStream<Uint8Array>, contentType: string, init?: BirrResponseInit): StreamResult;
    /** lazy JSON body parse with cap */
    readJson(maxBytes?: number): Promise<unknown>;
    /** lazy raw body with cap */
    readRaw(maxBytes?: number): Promise<Buffer>;
    /** streaming multipart (files never fully buffered above threshold) */
    readMultipart(onChunk: (part: MultipartPart, chunk: Buffer) => void | Promise<void>, maxTotalBytes?: number): Promise<MultipartPart[]>;
    /** client IP (best-effort, proxy-aware) */
    ip(): string;
    /** coarsened client identity for rate-limit buckets (see rateIp impl) */
    rateIp(): string;
    /** bearer token if present */
    bearer(): string | null;
    /** respond 204 etc. — handler returns void and kernel finalizes */
    noContent(): void;
}
/** Kernel services exposed to app handlers (never secrets — per-use env only). */
export interface FleetServices {
    hub: {
        publish(channel: string, event: string, data: string): number;
        stats(): unknown;
    };
    audit: {
        record(app: string, event: string, fields?: Record<string, unknown>): void;
    };
    jobs: unknown;
    webhooks: import('../obs/outweb.js').OutgoingWebhooks;
    vault: unknown;
}
export interface CtxInit {
    req: IncomingMessage;
    res: ServerResponse;
    app: string;
    path: string;
    params: Record<string, string>;
    signal?: AbortSignal;
    /** pre-parsed body (kernel inject/test path) */
    preBody?: unknown;
    /** trust X-Forwarded-For for client IP (only behind a trusted LB) */
    trustProxy?: boolean;
}
export declare function createContext(init: CtxInit): Ctx;
export declare function jobToken(): string;
//# sourceMappingURL=context.d.ts.map