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
export { createBirrServer, AppError, type BirrServer, type BirrServerConfig, type MountOptions } from './kernel.js';

// app contract
export { defineApp, auditEnv, envOpener, type AppRuntime, type AppBootContext, type RouteSpec, type BirrAppDef } from './app.js';

// http
export { Router, type RouteDef, type RouteAuth, type RouterMatch, type Handler, type Method } from './http/router.js';
export type { Ctx, BirrResult, JsonResult, BytesResult, StreamResult, BirrBody } from './http/context.js';
export { BodyError, readBounded, parseJson, parseMultipart, multipartBoundary, type MultipartPart, type MultipartOptions } from './http/body.js';
export { resolveStatic, streamFile, type StaticOptions } from './http/static.js';
export { pickEncoding, compressBuffer, compressStream } from './http/compress.js';

// security
export { safeEqual, safeEqualBuf, hmacSha256, hmacSha256Hex, sha256Hex, randomToken, requestId, newId, escapeHtml } from './security/util.js';
export { Vault, secretFromEnv } from './security/vault.js';
export { RateLimiter, RATE_RULES, type RateClass } from './security/ratelimit.js';
export { validate, type Schema, type FieldSpec, type ValidationResult } from './security/validate.js';
export { safeFetch, SsrfError, assertSafeUrl, assertPublicHost, type SafeFetchOptions } from './security/ssrf.js';
export { securityHeaders, corsHeaders, hstsHeader, isPreflight, type CorsConfig } from './security/headers.js';
export { ReplayGuard } from './security/replay.js';

// auth
export type { Principal } from './auth/principal.js';
export { hasRole, hasPerm, isAuthed } from './auth/principal.js';
export { jwtSign, jwtVerify, jwtForPrincipal, principalFromClaims, type JwtClaims, type JwtKeySet } from './auth/jwt.js';
export { hashPassword, verifyPassword, passwordIssues } from './auth/password.js';
export { SessionStore, type Session } from './auth/sessions.js';
export { Rbac, ApiKeyStore, defaultRbac, type RoleDef, type ApiKeyRecord } from './auth/rbac.js';

// data
export { ByteCache, etagFor } from './data/cache.js';
export { Lightbase, LightbaseCollection, LightbaseError, lightbaseFromEnv, eq, andOf, orOf, type LbQuery, type LbQueryResult, type LbFilter } from './data/lightbase.js';

// jobs
export { JobQueue, type Job, type JobWorker, type JobStatus, type EnqueueOptions } from './jobs/queue.js';
export { Cron, nextCronTime } from './jobs/cron.js';

// ai
export { AiRouter, aiRouterFromEnv, type AiProvider, type AiCombo, type AiChatMessage, type AiChatOptions, type AiChatResult, type AiUsage } from './ai/router.js';

// mail
export { SmtpClient, renderTemplate, gmailClientFromEnv, type SmtpConfig, type MailMessage, type SmtpSendResult } from './mail/smtp.js';

// payments
export { FlutterwaveProvider, SandboxPaymentProvider, paymentProviderFromEnv, PaymentError, type PaymentProvider, type PaymentIntent, type FwVerifyResult, type FlutterwaveConfig } from './pay/flutterwave.js';
export { resolvePayProvider, registerProvider, registerBuiltins, type PayMode, type ResolvedProvider } from './pay/providers.js';

// agents (long-running, checkpointed, memory-aware)
export { AgentRuntime, type AgentKindDef, type AgentStepDef, type AgentStepContext, type AgentRunRecord, type AgentMemoryStore, type AgentMemoryScope, type AgentMemoryEntry, type AgentRuntimeOptions } from './jobs/agent.js';

// outgoing signed webhooks
export { OutgoingWebhooks, type WebhookSubscription, type WebhookDelivery } from './obs/outweb.js';

// realtime
export { RealtimeHub, type Subscriber, type HubOptions } from './realtime/hub.js';
export { acceptUpgrade, type WsConnection, type WsHandlers } from './realtime/ws.js';

// observability
export { Logger, log, redact, type LogLevel, type LogFields, type LogLine, type LoggerOptions } from './obs/log.js';
export { Metrics } from './obs/metrics.js';
export { AuditTrail, type AuditEvent, type AuditOptions } from './obs/audit.js';

// contract + clients
export { openApiFor, schemaToOpenApi } from './openapi.js';
export { generateClient, type ClientLang, type ClientGenInput } from './clients/generate.js';
