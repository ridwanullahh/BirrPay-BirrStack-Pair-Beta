/**
 * birrstack-server — kernel (kernel.ts).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 * Hasbiyallaahu laa ilaaha illaa Huwa, 'alayhi tawakkaltu wa Huwa Rabbul-'Arshil-'Azeem.
 *
 * The server heart: hardened node:http server, app mounts, request pipeline
 * (request-id → metrics → hardening → CORS → route → rate-limit → auth → RBAC →
 * validation → handler → containment → compression → write), fleet endpoints
 * (/health /ready /metrics /openapi.json), realtime (SSE + WS), graceful drain.
 * Memory discipline throughout (SPEC §6). Zero dependencies.
 */
import http from 'node:http';
import { Router, type Method } from './http/router.js';
import { type CorsConfig } from './security/headers.js';
import { RateLimiter } from './security/ratelimit.js';
import { Vault } from './security/vault.js';
import { ReplayGuard } from './security/replay.js';
import { type Logger } from './obs/log.js';
import { Metrics } from './obs/metrics.js';
import { Rbac, ApiKeyStore } from './auth/rbac.js';
import { SessionStore } from './auth/sessions.js';
import { type JwtKeySet } from './auth/jwt.js';
import { ByteCache } from './data/cache.js';
import { RealtimeHub } from './realtime/hub.js';
import { JobQueue } from './jobs/queue.js';
import { Cron } from './jobs/cron.js';
import { type AppRuntime } from './app.js';
import { AuditTrail } from './obs/audit.js';
import { OutgoingWebhooks } from './obs/outweb.js';
export declare class AppError extends Error {
    statusCode: number;
    code: string;
    details?: unknown;
    constructor(statusCode: number, message: string, code?: string, details?: unknown);
}
export interface BirrServerConfig {
    port?: number;
    host?: string;
    title?: string;
    cors?: CorsConfig;
    /** vault master key (default: env BIRR_VAULT_KEY) */
    vaultKey?: string;
    /** global JWT keys (kid → base64 secret); per-app keys optional via app env */
    jwtKeys?: JwtKeySet;
    /** trust X-Forwarded-For (set when behind platform LB — AppSail/CF) */
    trustProxy?: boolean;
    /** response cache budget bytes (default 8 MB) */
    cacheBytes?: number;
    /** max jobs running concurrently */
    jobConcurrency?: number;
    /** max WS connections */
    maxWsConnections?: number;
    /** TLS-terminated upstream (enables HSTS) */
    behindHttps?: boolean;
    /** allowed SSE channels pattern guard (default alnum, colon, underscore, dash) */
    realtimeEnabled?: boolean;
    /** serve a static/SPA directory for unmatched GETs (full-backend topology, SPEC §8.3) */
    staticDir?: string;
    /** per-user job records retained for listing (default 5000, FIFO) */
    jobRecords?: number;
}
export interface MountOptions {
    app: AppRuntime;
    log: Logger;
    router: Router;
    /** decrypt-on-demand env access (plaintext never retained — SPEC §5.2) */
    envValues: Map<string, string>;
    envMissing: string[];
    appKeyset?: JwtKeySet;
    booted: boolean;
}
export interface BirrServer {
    config: Required<Pick<BirrServerConfig, 'port' | 'host'>> & BirrServerConfig;
    vault: Vault;
    metrics: Metrics;
    log: Logger;
    sessions: SessionStore;
    apiKeys: ApiKeyStore;
    rbac: Rbac;
    jobs: JobQueue;
    cron: Cron;
    hub: RealtimeHub;
    cache: ByteCache;
    limiter: RateLimiter;
    replay: ReplayGuard;
    audit: AuditTrail;
    webhooks: OutgoingWebhooks;
    mounts: Map<string, MountOptions>;
    /** start listening */
    listen(): Promise<{
        port: number;
        host: string;
    }>;
    /** dispatch without network (tests / battle scripts) */
    inject(method: string, path: string, opts?: {
        headers?: Record<string, string>;
        body?: unknown;
        remoteIp?: string;
    }): Promise<{
        status: number;
        headers: Record<string, string | string[] | undefined>;
        body: Buffer;
        json: () => unknown;
    }>;
    /** graceful shutdown */
    close(): Promise<void>;
    httpServer: http.Server;
}
export declare function createBirrServer(config: BirrServerConfig, apps: AppRuntime[]): BirrServer;
export type { Method };
//# sourceMappingURL=kernel.d.ts.map