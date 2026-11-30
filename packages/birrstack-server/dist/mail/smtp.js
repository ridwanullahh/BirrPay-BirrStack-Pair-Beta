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
import tls from 'node:tls';
import { log } from '../obs/log.js';
/**
 * Gmail preset (FEATURES-50X-V2 D3.13): GMAIL_SMTP_USER + GMAIL_SMTP_PASS (an app
 * password) → submission client against smtp.gmail.com. Port/secure are env
 * overridable — some hosts (Render free egress) cannot reach port 587, so
 * GMAIL_SMTP_PORT=465 + implicit TLS is the documented escape hatch. Returns
 * null when unset — the mailer chain then falls back (Lightbase → honest failure).
 */
export function gmailClientFromEnv(env = process.env) {
    const user = env.GMAIL_SMTP_USER;
    const pass = env.GMAIL_SMTP_PASS;
    if (!user || !pass)
        return null;
    const port = Number(env.GMAIL_SMTP_PORT ?? 587);
    const secure = env.GMAIL_SMTP_SECURE ?? (port === 465 ? 'implicit' : 'starttls');
    return new SmtpClient({
        host: env.GMAIL_SMTP_HOST ?? 'smtp.gmail.com',
        port,
        secure,
        auth: { user, pass },
        from: env.GMAIL_SMTP_FROM ?? user,
        fromName: env.GMAIL_SMTP_FROM_NAME,
        timeoutMs: 15_000,
    });
}
const CRLF = '\r\n';
class SmtpConversation {
    timeoutMs;
    socket;
    buffer = '';
    waiters = [];
    constructor(socket, timeoutMs) {
        this.timeoutMs = timeoutMs;
        this.socket = socket;
        this.attach(socket);
    }
    /** Stop listening on the current socket (STARTTLS upgrade swaps sockets — the old raw socket must stop parsing ciphertext). */
    detach() {
        const s = this.socket;
        s.removeAllListeners('data');
        s.removeAllListeners('error');
        s.removeAllListeners('close');
    }
    attach(socket) {
        socket.on('data', (chunk) => {
            this.buffer += chunk.toString('utf8');
            this.pump();
        });
        socket.on('error', (e) => this.failAll(e));
        socket.on('close', () => this.failAll(new Error('connection closed')));
    }
    failAll(e) {
        const waiters = this.waiters.splice(0);
        for (const w of waiters)
            w.reject(e);
    }
    pump() {
        for (;;) {
            // SMTP reply: "250-..." continuation, "250 ..." final
            const idx = this.buffer.indexOf(CRLF);
            if (idx === -1)
                return;
            const line = this.buffer.slice(0, idx);
            const rest = this.buffer.slice(idx + 2);
            const m = /^(\d{3})([ -])(.*)$/.exec(line);
            if (!m) {
                this.buffer = rest;
                continue;
            }
            if (m[2] === '-') {
                this.buffer = rest;
                continue;
            }
            this.buffer = rest;
            const waiter = this.waiters.shift();
            if (waiter) {
                clearTimeout(this.timeout);
                waiter.resolve([line]);
            }
        }
    }
    timeout;
    cmd(line, expect = [250], opts = {}) {
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                const i = this.waiters.indexOf(waiter);
                if (i !== -1)
                    this.waiters.splice(i, 1);
                reject(new Error(`smtp timeout after ${this.timeoutMs}ms`));
            }, this.timeoutMs);
            const waiter = {
                code: expect[0] ?? null,
                resolve: (lines) => {
                    const code = Number(lines[lines.length - 1].slice(0, 3));
                    if (expect.includes(code))
                        resolve(lines);
                    else
                        reject(new Error(`smtp unexpected ${code}: ${lines[lines.length - 1].slice(4).slice(0, 120)}`));
                },
                reject: (e) => { clearTimeout(timer); reject(e); },
            };
            this.waiters.push(waiter);
            this.timeout = timer;
            if (opts.write !== false)
                this.socket.write(line + CRLF);
        });
    }
}
function addressHeader(name, email) {
    // strip anything that could smuggle headers
    const safeEmail = email.replace(/[\r\n<>,;"]/g, '');
    if (!name)
        return safeEmail;
    const safeName = name.replace(/[\r\n<>"\\]/g, '').slice(0, 64);
    return `"${safeName}" <${safeEmail}>`;
}
export class SmtpClient {
    cfg;
    constructor(cfg) {
        this.cfg = cfg;
    }
    async send(message) {
        const secure = this.cfg.secure ?? (this.cfg.port === 465 ? 'implicit' : 'starttls');
        const timeoutMs = this.cfg.timeoutMs ?? 15_000;
        let socket;
        if (this.cfg.socketFactory) {
            socket = await this.cfg.socketFactory({ host: this.cfg.host, port: this.cfg.port, secure: secure === 'implicit' });
        }
        else if (secure === 'implicit') {
            socket = await new Promise((resolve, reject) => {
                const s = tls.connect({ host: this.cfg.host, port: this.cfg.port, rejectUnauthorized: true, servername: this.cfg.host });
                s.once('secureConnect', () => resolve(s));
                s.once('error', reject);
            });
        }
        else {
            socket = await new Promise((resolve, reject) => {
                const s = net.connect({ host: this.cfg.host, port: this.cfg.port });
                s.once('connect', () => resolve(s));
                s.once('error', reject);
            });
        }
        let conv = new SmtpConversation(socket, timeoutMs);
        try {
            await conv.cmd('', [220], { write: false }); // greeting — read only, never write first
            await conv.cmd(`EHLO birrstack`, [250]);
            if (secure === 'starttls') {
                await conv.cmd('STARTTLS', [220]);
                socket = await new Promise((resolve, reject) => {
                    const s = tls.connect({ socket, rejectUnauthorized: true, servername: this.cfg.host }, () => resolve(s));
                    s.once('error', reject);
                });
                // CRITICAL: rebind the conversation to the TLS socket. The old raw socket now carries
                // ciphertext — keeping the conversation on it meant every later command was written in
                // PLAINTEXT into the encrypted channel and the server dropped the connection
                // (empty-error "connection closed" on every port-587 send).
                conv.detach();
                conv = new SmtpConversation(socket, timeoutMs);
                await conv.cmd('EHLO birrstack', [250]);
            }
            if (this.cfg.auth) {
                // AUTH PLAIN (single-line) when requested; LOGIN otherwise
                if (this.cfg.auth.mech === 'plain') {
                    const tok = Buffer.from(`\u0000${this.cfg.auth.user}\u0000${this.cfg.auth.pass}`).toString('base64');
                    await conv.cmd(`AUTH PLAIN ${tok}`, [235]);
                }
                else {
                    await conv.cmd('AUTH LOGIN', [334]);
                    await conv.cmd(Buffer.from(this.cfg.auth.user).toString('base64'), [334]);
                    await conv.cmd(Buffer.from(this.cfg.auth.pass).toString('base64'), [235]);
                }
            }
            const fromEmail = this.cfg.from.replace(/[\r\n<>,;"]/g, '');
            await conv.cmd(`MAIL FROM:<${fromEmail}>`, [250]);
            const toEmail = message.to.replace(/[\r\n<>,;"]/g, '');
            await conv.cmd(`RCPT TO:<${toEmail}>`, [250, 251]);
            await conv.cmd('DATA', [354]);
            const boundary = 'birr-' + Math.random().toString(36).slice(2);
            const headers = [
                `From: ${addressHeader(this.cfg.fromName, fromEmail)}`,
                `To: ${addressHeader(message.toName, toEmail)}`,
                `Subject: ${encodeSubject(message.subject)}`,
                `Date: ${new Date().toUTCString()}`,
                `Message-ID: <${Date.now()}.${Math.random().toString(36).slice(2)}@birrstack>`,
                'MIME-Version: 1.0',
            ];
            if (message.replyTo)
                headers.push(`Reply-To: ${addressHeader(undefined, message.replyTo)}`);
            for (const [k, v] of Object.entries(message.headers ?? {})) {
                if (!/^[a-z0-9-]+$/i.test(k))
                    continue;
                headers.push(`${k}: ${String(v).replace(/[\r\n]/g, ' ').slice(0, 200)}`);
            }
            let body;
            if (message.html) {
                headers.push(`Content-Type: multipart/alternative; boundary="${boundary}"`);
                body = [
                    `--${boundary}`,
                    'Content-Type: text/plain; charset=utf-8',
                    '',
                    message.text,
                    `--${boundary}`,
                    'Content-Type: text/html; charset=utf-8',
                    '',
                    message.html,
                    `--${boundary}--`,
                    '',
                ].join(CRLF);
            }
            else {
                headers.push('Content-Type: text/plain; charset=utf-8');
                body = message.text;
            }
            // dot-stuffing + terminate
            const data = headers.join(CRLF) + CRLF + CRLF + body.replace(/\r?\n/g, CRLF).replace(/(^|\r\n)\./g, '$1..') + CRLF + '.';
            socket.write(data + CRLF);
            // DATA reply arrives on the same conversation (write:false — the dot already terminated the payload;
            // writing an empty line after the dot makes strict servers emit an unread 500 reply)
            await conv.cmd('', [250], { write: false });
            await conv.cmd('QUIT', [221]).catch(() => undefined);
            return { accepted: true };
        }
        catch (e) {
            log.warn('smtp send failed', { error: e instanceof Error ? e.message : String(e) });
            try {
                socket.destroy();
            }
            catch { /* ignore */ }
            throw e;
        }
    }
    /** Batch send with bounded concurrency (SPEC feature 31). Results align with input order. */
    async sendBatch(messages, opts = {}) {
        const concurrency = Math.max(1, Math.min(opts.concurrency ?? 2, 8));
        const results = new Array(messages.length).fill(null).map(() => ({ ok: false }));
        let next = 0;
        const worker = async () => {
            for (;;) {
                const i = next++;
                if (i >= messages.length)
                    return;
                try {
                    await this.send(messages[i]);
                    results[i] = { ok: true };
                }
                catch (e) {
                    results[i] = { ok: false, error: e instanceof Error ? e.message : String(e) };
                }
            }
        };
        await Promise.all(Array.from({ length: Math.min(concurrency, messages.length) }, () => worker()));
        return results;
    }
}
function encodeSubject(s) {
    const clean = s.replace(/[\r\n]/g, ' ').slice(0, 255);
    // RFC 2047 for non-ASCII
    if (/^[\x20-\x7E]*$/.test(clean))
        return clean;
    return `=?UTF-8?B?${Buffer.from(clean, 'utf8').toString('base64')}?=`;
}
/** Simple {{var}} template renderer (no eval, no deps). */
export function renderTemplate(template, vars) {
    return template.replace(/\{\{\s*([a-zA-Z0-9_.]+)\s*\}\}/g, (_, key) => {
        let v = vars;
        for (const part of key.split('.')) {
            if (v === null || v === undefined)
                break;
            v = v[part];
        }
        if (v === null || v === undefined)
            return '';
        if (typeof v === 'object')
            return JSON.stringify(v);
        return escapeHtmlChars(String(v));
    });
}
function escapeHtmlChars(s) {
    return s.replace(/[&<>"']/g, (c) => (c === '&' ? '&amp;' : c === '<' ? '&lt;' : c === '>' ? '&gt;' : c === '"' ? '&quot;' : '&#39;'));
}
//# sourceMappingURL=smtp.js.map