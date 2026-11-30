/**
 * birrstack-server — zero-dependency SMTP client (mail/smtp).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Minimal RFC 5321 client: implicit TLS (465) or STARTTLS (587/25), AUTH
 * LOGIN/PLAIN, dot-stuffing, bounded timeouts, single-mail merge templating.
 * In tests, a mock socket is injected. Zero npm deps.
 */
import net from 'node:net';
export interface SmtpConfig {
    host: string;
    port: number;
    secure?: 'implicit' | 'starttls' | 'none';
    auth?: {
        user: string;
        pass: string;
    };
    from: string;
    fromName?: string;
    timeoutMs?: number;
    /** test hook */
    socketFactory?: (opts: {
        host: string;
        port: number;
        secure: boolean;
    }) => Promise<net.Socket>;
}
export interface MailMessage {
    to: string;
    toName?: string;
    subject: string;
    text: string;
    html?: string;
    replyTo?: string;
    headers?: Record<string, string>;
}
export interface SmtpSendResult {
    messageId?: string;
    accepted: boolean;
}
/**
 * Gmail preset (FEATURES-50X-V2 D3.13): GMAIL_SMTP_USER + GMAIL_SMTP_PASS (an app
 * password) → submission client against smtp.gmail.com. Port/secure are env
 * overridable — some hosts (Render free egress) cannot reach port 587, so
 * GMAIL_SMTP_PORT=465 + implicit TLS is the documented escape hatch. Returns
 * null when unset — the mailer chain then falls back (Lightbase → honest failure).
 */
export declare function gmailClientFromEnv(env?: Record<string, string | undefined>): SmtpClient | null;
export declare class SmtpClient {
    private cfg;
    constructor(cfg: SmtpConfig);
    send(message: MailMessage): Promise<SmtpSendResult>;
    /** Batch send with bounded concurrency (SPEC feature 31). Results align with input order. */
    sendBatch(messages: MailMessage[], opts?: {
        concurrency?: number;
    }): Promise<Array<{
        ok: boolean;
        error?: string;
    }>>;
}
/** Simple {{var}} template renderer (no eval, no deps). */
export declare function renderTemplate(template: string, vars: Record<string, unknown>): string;
//# sourceMappingURL=smtp.d.ts.map