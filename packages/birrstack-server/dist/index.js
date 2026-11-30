/**
 * birrstack-server — public API.
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 * Hasbiyallaahu laa ilaaha illaa Huwa, 'alayhi tawakkaltu wa Huwa Rabbul-'Arshil-'Azeem.
 * SubhaanALLAH wa bihamdih. Astaghfirullaaha wa atoobu ilayh.
 *
 * BirrStack Server — enterprise-grade, military-grade secure, near-zero-RAM.
 * Built from the ground up on node:http. Zero npm runtime dependencies.
 */
// kernel
export { createBirrServer, AppError } from './kernel.js';
// app contract
export { defineApp, auditEnv, envOpener } from './app.js';
// http
export { Router } from './http/router.js';
export { BodyError, readBounded, parseJson, parseMultipart, multipartBoundary } from './http/body.js';
export { resolveStatic, streamFile } from './http/static.js';
export { pickEncoding, compressBuffer, compressStream } from './http/compress.js';
// security
export { safeEqual, safeEqualBuf, hmacSha256, hmacSha256Hex, sha256Hex, randomToken, requestId, newId, escapeHtml } from './security/util.js';
export { Vault, secretFromEnv } from './security/vault.js';
export { RateLimiter, RATE_RULES } from './security/ratelimit.js';
export { validate } from './security/validate.js';
export { safeFetch, SsrfError, assertSafeUrl, assertPublicHost } from './security/ssrf.js';
export { securityHeaders, corsHeaders, hstsHeader, isPreflight } from './security/headers.js';
export { ReplayGuard } from './security/replay.js';
export { hasRole, hasPerm, isAuthed } from './auth/principal.js';
export { jwtSign, jwtVerify, jwtForPrincipal, principalFromClaims } from './auth/jwt.js';
export { hashPassword, verifyPassword, passwordIssues } from './auth/password.js';
export { SessionStore } from './auth/sessions.js';
export { Rbac, ApiKeyStore, defaultRbac } from './auth/rbac.js';
// data
export { ByteCache, etagFor } from './data/cache.js';
export { Lightbase, LightbaseCollection, LightbaseError, lightbaseFromEnv, eq, andOf, orOf } from './data/lightbase.js';
// jobs
export { JobQueue } from './jobs/queue.js';
export { Cron, nextCronTime } from './jobs/cron.js';
// ai
export { AiRouter, aiRouterFromEnv } from './ai/router.js';
// mail
export { SmtpClient, renderTemplate, gmailClientFromEnv } from './mail/smtp.js';
// payments
export { FlutterwaveProvider, SandboxPaymentProvider, paymentProviderFromEnv, PaymentError } from './pay/flutterwave.js';
export { resolvePayProvider, registerProvider, registerBuiltins } from './pay/providers.js';
// agents (long-running, checkpointed, memory-aware)
export { AgentRuntime } from './jobs/agent.js';
// outgoing signed webhooks
export { OutgoingWebhooks } from './obs/outweb.js';
// realtime
export { RealtimeHub } from './realtime/hub.js';
export { acceptUpgrade } from './realtime/ws.js';
// observability
export { Logger, log, redact } from './obs/log.js';
export { Metrics } from './obs/metrics.js';
export { AuditTrail } from './obs/audit.js';
// contract + clients
export { openApiFor, schemaToOpenApi } from './openapi.js';
export { generateClient } from './clients/generate.js';
//# sourceMappingURL=index.js.map