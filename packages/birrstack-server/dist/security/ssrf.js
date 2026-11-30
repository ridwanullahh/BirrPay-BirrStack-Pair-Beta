/**
 * birrstack-server — SSRF guard + safeFetch (security/ssrf).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * ALL outbound fetches the server performs go through safeFetch (SPEC §5.7):
 * - scheme allowlist (http/https only; https enforced for non-allowlisted hosts)
 * - DNS-resolved IP check: loopback / private / link-local / ULA / CGNAT ranges denied
 * - redirect re-validation (manual follow, max 3)
 * - response byte cap (bounded memory)
 * - timeout budget
 */
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
const PRIVATE_V4 = [
    ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
    ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16],
    ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4],
];
function v4ToInt(ip) {
    const parts = ip.split('.');
    if (parts.length !== 4)
        return -1;
    let n = 0;
    for (const p of parts) {
        const v = Number(p);
        if (!Number.isInteger(v) || v < 0 || v > 255)
            return -1;
        n = n * 256 + v;
    }
    return n;
}
function isPrivateIp(ip) {
    const fam = isIP(ip);
    if (fam === 4) {
        const n = v4ToInt(ip);
        if (n < 0)
            return true;
        for (const [base, bits] of PRIVATE_V4) {
            const b = v4ToInt(base);
            const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
            if ((n & mask) === (b & mask))
                return true;
        }
        return false;
    }
    if (fam === 6) {
        const low = ip.toLowerCase().replace(/^\[|\]$/g, '');
        if (low === '::1' || low === '::' || low.startsWith('fe80') || low.startsWith('fc') || low.startsWith('fd'))
            return true;
        // IPv4-mapped (incl. hex-form that isIP() cannot parse), NAT64, Teredo — all tunnel v4 space
        let mapped = low.startsWith('::ffff:');
        if (!mapped && low.includes(':')) {
            // expand hex-form mapped like 0:0:0:0:0:ffff:a00:1
            const groups = low.split(':').filter(Boolean);
            if (groups.length >= 2 && groups[groups.length - 2]?.endsWith('ffff')) {
                const last = groups[groups.length - 1];
                if (/^[0-9a-f]{1,4}$/.test(last))
                    mapped = true;
            }
        }
        if (low.startsWith('64:ff9b::'))
            return true; // NAT64 well-known prefix
        if (low.startsWith('2002:'))
            return true; // Teredo 2002::/16
        if (mapped) {
            const v4part = low.includes('%') ? low.slice(low.indexOf(':ffff:') + 6).split('%')[0] : low.slice(low.lastIndexOf(':') + 1);
            const v4 = v4part.includes('.')
                ? v4part
                : v4part.length >= 8
                    ? `${parseInt(v4part.slice(0, 2) || '0', 16)}.${parseInt(v4part.slice(2, 4) || '0', 16)}.${parseInt(v4part.slice(4, 6) || '0', 16)}.${parseInt(v4part.slice(6, 8) || '0', 16)}`
                    : low.split(':').pop() ?? '';
            if (isIP(v4) === 4)
                return isPrivateIp(v4);
            return true; // unparseable mapped address — deny
        }
        return false;
    }
    return true; // unparseable → treat as private (deny)
}
export class SsrfError extends Error {
    constructor(message) { super(message); this.name = 'SsrfError'; }
}
/** Resolve host and deny private addresses. */
export async function assertPublicHost(hostname, allowPrivate) {
    if (allowPrivate)
        return;
    if (isIP(hostname)) {
        if (isPrivateIp(hostname))
            throw new SsrfError(`blocked private address: ${hostname}`);
        return;
    }
    let addrs;
    try {
        addrs = await lookup(hostname, { all: true, verbatim: true });
    }
    catch (e) {
        throw new SsrfError(`dns resolution failed for ${hostname}`);
    }
    if (!addrs.length)
        throw new SsrfError(`no addresses for ${hostname}`);
    for (const a of addrs) {
        if (isPrivateIp(a.address))
            throw new SsrfError(`blocked private address for ${hostname}: ${a.address}`);
    }
}
/** Validate an outbound URL against the SSRF policy (without fetching). */
export async function assertSafeUrl(rawUrl, allowPrivate = false) {
    let u;
    try {
        u = new URL(rawUrl);
    }
    catch {
        throw new SsrfError('invalid url');
    }
    // https-only to public hosts (SPEC §5.7); http only allowed with allowPrivate (tests/local BaaS)
    if (u.protocol !== 'https:' && u.protocol !== 'http:')
        throw new SsrfError(`blocked scheme: ${u.protocol}`);
    if (u.protocol === 'http:' && !allowPrivate)
        throw new SsrfError('http is only allowed with allowPrivate (tests/local)');
    if (u.username || u.password)
        throw new SsrfError('credentials in url are not allowed');
    await assertPublicHost(u.hostname, allowPrivate);
    return u;
}
/** Hard-capped response reader: never buffers more than maxBytes. */
async function readCapped(res, maxBytes) {
    if (!res.body)
        return Buffer.alloc(0);
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
        const { done, value } = await reader.read();
        if (done)
            break;
        if (value) {
            total += value.byteLength;
            if (total > maxBytes) {
                try {
                    await reader.cancel();
                }
                catch { /* already cancelling */ }
                throw new SsrfError(`response exceeds ${maxBytes} bytes`);
            }
            chunks.push(value);
        }
    }
    return Buffer.concat(chunks);
}
/** The ONLY sanctioned outbound fetch for BirrStack server code and apps. */
export async function safeFetch(rawUrl, opts = {}) {
    const maxBytes = opts.maxBytes ?? 8 * 1024 * 1024;
    const timeoutMs = opts.timeoutMs ?? 15_000;
    const maxRedirects = opts.maxRedirects ?? 3;
    let url = await assertSafeUrl(rawUrl, opts.allowPrivate ?? false);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error('safeFetch timeout')), timeoutMs);
    const onOuterAbort = () => controller.abort(opts.signal?.reason);
    if (opts.signal) {
        if (opts.signal.aborted) {
            clearTimeout(timer);
            throw new Error('aborted before fetch');
        }
        opts.signal.addEventListener('abort', onOuterAbort, { once: true });
    }
    try {
        for (let redirects = 0;; redirects++) {
            const res = await fetch(url, {
                method: opts.method ?? 'GET',
                headers: opts.headers,
                body: opts.body,
                redirect: 'manual',
                signal: controller.signal,
            });
            if (res.status >= 300 && res.status < 400) {
                const loc = res.headers.get('location');
                if (!loc || redirects >= maxRedirects)
                    return res;
                try {
                    await readCapped(res, 4096);
                }
                catch { /* drain best-effort */ }
                const next = new URL(loc, url);
                if (next.origin !== url.origin) {
                    // re-validate every cross-origin redirect target
                    url = await assertSafeUrl(next.toString(), opts.allowPrivate ?? false);
                }
                else {
                    url = next;
                }
                continue;
            }
            // attach capped-body helper without changing Response shape: we return a
            // Response whose body was NOT consumed for streaming use-cases.
            res.cappedBody = () => readCapped(res, maxBytes);
            return res;
        }
    }
    finally {
        clearTimeout(timer);
        if (opts.signal)
            opts.signal.removeEventListener('abort', onOuterAbort);
    }
}
//# sourceMappingURL=ssrf.js.map