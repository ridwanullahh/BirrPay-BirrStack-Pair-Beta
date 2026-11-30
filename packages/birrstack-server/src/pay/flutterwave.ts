/**
 * birrstack-server — Flutterwave payments (pay/flutterwave).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * FW v3 client with:
 * - HMAC webhook verification (verif-hash, constant-time)
 * - TEST/SANDBOX mode = the REAL Flutterwave API with TEST credentials (spend-free,
 *   legitimate). NO local auto-success shim anywhere: an abandoned checkout verifies
 *   honestly as pending/not-found and callers must treat every non-'successful'
 *   status as no-credit.
 * - idempotent payment initiation (tx_ref passthrough), verify-transaction,
 *   hosted links. Extendable provider interface for other PSPs.
 */

import { safeEqual, hmacSha256Hex } from '../security/util.js';
import { safeFetch } from '../security/ssrf.js';

const FW_BASE = 'https://api.flutterwave.com/v3';

export interface FlutterwaveConfig {
  /** operator battle mode: REAL API with TEST credentials (honestly labeled 'test') */
  testMode?: boolean;
  publicKey: string;
  secretKey: string;
  webhookHash: string;
  /** sandbox: TEST credentials detected (or forced) — the REAL API is still called with the TEST secret key */
  sandbox?: boolean;
  timeoutMs?: number;
}

export interface PaymentIntent {
  tx_ref: string;
  amount: number;
  currency: string;
  redirect_url?: string;
  customer: { email: string; name?: string; phonenumber?: string };
  customizations?: { title?: string; description?: string };
  meta?: Record<string, unknown>;
}

export interface FwVerifyResult {
  status: string;
  amount: number;
  currency: string;
  tx_ref: string;
  flw_ref?: string;
  id?: string | number;
  raw: unknown;
}

export class PaymentError extends Error {
  constructor(message: string, public status = 400) { super(message); this.name = 'PaymentError'; }
}

export interface PaymentProvider {
  readonly name: string;
  createPayment(intent: PaymentIntent, signal?: AbortSignal): Promise<{ link: string }>;
  verify(transactionId: string, signal?: AbortSignal): Promise<FwVerifyResult>;
  verifyWebhook(rawBody: string, signature: string | undefined): boolean;
  readonly sandbox: boolean;
  /** optional refund capability (admin-gated at the app layer; ledger-only discipline) */
  refund?(transactionId: string, amount: number, reason: string, signal?: AbortSignal): Promise<{ ok: boolean; ref?: string; error?: string }>;
}


/** Bounded response read — provider bodies never bypass caps (SPEC §5.7). */
async function cappedJson(res: Response, maxBytes = 1024 * 1024): Promise<Buffer> {
  const capped = (res as Response & { cappedBody?: () => Promise<Buffer> }).cappedBody;
  if (capped) return capped();
  const reader = res.body?.getReader();
  if (!reader) return Buffer.alloc(0);
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done || !value) break;
    total += value.byteLength;
    if (total > maxBytes) { try { await reader.cancel(); } catch { /* ignore */ } throw new PaymentError('provider response too large', 502); }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

export class FlutterwaveProvider implements PaymentProvider {
  readonly sandbox: boolean;
  /** real API with TEST credentials (operator battle mode) — never labeled production */
  private readonly testMode: boolean;
  private timeoutMs: number;

  constructor(private cfg: FlutterwaveConfig) {
    const isTestKey = cfg.secretKey.includes('_TEST') || cfg.secretKey.startsWith('FLWSECK_TEST') || cfg.publicKey.includes('_TEST');
    this.testMode = cfg.testMode === true;
    // honesty: testMode hits the real API with TEST credentials — no real money moves,
    // so consumers must treat this provider as not-production everywhere it's labeled.
    this.sandbox = this.testMode ? true : (cfg.sandbox ?? isTestKey);
    if (!this.sandbox && isTestKey && !this.testMode) {
      throw new PaymentError('refusing production mode with test keys', 500);
    }
    this.timeoutMs = cfg.timeoutMs ?? 20_000;
  }

  readonly name = 'flutterwave';


  /** Idempotent charge wrapper: tx_ref dedupes bounded in-flight/recent charges (SPEC feature 36). */
  private recentTx = new Map<string, number>();
  async chargeIdempotent(intent: PaymentIntent, signal?: AbortSignal): Promise<{ link: string; deduped: boolean }> {
    const now = Date.now();
    for (const [k, ts] of this.recentTx) if (now - ts > 10 * 60_000) this.recentTx.delete(k);
    const seen = this.recentTx.get(intent.tx_ref);
    if (seen) return { link: `https://checkout.flutterwave.com/r/?tx_ref=${encodeURIComponent(intent.tx_ref)}`, deduped: true };
    this.recentTx.set(intent.tx_ref, now);
    if (this.recentTx.size > 5000) this.recentTx.clear();
    const { link } = await this.createPayment(intent, signal);
    return { link, deduped: false };
  }

  async createPayment(intent: PaymentIntent, signal?: AbortSignal): Promise<{ link: string }> {
    if (!Number.isFinite(intent.amount) || intent.amount <= 0) throw new PaymentError('invalid amount');
    if (!/^[A-Za-z0-9_-]{4,64}$/.test(intent.tx_ref)) throw new PaymentError('invalid tx_ref');
    // REAL API in every mode — with TEST credentials this yields the provider's genuine
    // hosted TEST checkout (spend-free), never a fabricated local link.
    const res = await safeFetch(`${FW_BASE}/payments`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${this.cfg.secretKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(intent),
      timeoutMs: this.timeoutMs,
      signal,
    });
    const buf = await cappedJson(res);
    const json = JSON.parse(buf.toString('utf8')) as { status?: string; message?: string; data?: { link?: string } };
    if (res.status !== 200 || json.status !== 'success' || !json.data?.link) {
      throw new PaymentError(json.message ?? `flutterwave create → ${res.status}`, 502);
    }
    return { link: json.data.link };
  }

  async verify(transactionId: string, signal?: AbortSignal): Promise<FwVerifyResult> {
    if (!/^[\w-]{1,64}$/.test(transactionId)) throw new PaymentError('invalid transaction id');
    // REAL API in EVERY mode: sandbox = TEST credentials against the REAL Flutterwave
    // API (the TEST key makes the call legitimate and spend-free). No local
    // auto-success shim: a checkout abandoned before payment must verify honestly —
    // callers MUST treat any non-'successful' status as no-credit.
    // numeric id → /transactions/:id/verify; otherwise treat as a tx_ref →
    // /transactions/verify_by_reference (Flutterwave's reference lookup)
    const isNumericId = /^\d+$/.test(transactionId);
    const res = await safeFetch(
      isNumericId
        ? `${FW_BASE}/transactions/${encodeURIComponent(transactionId)}/verify`
        : `${FW_BASE}/transactions/verify_by_reference?tx_ref=${encodeURIComponent(transactionId)}`,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${this.cfg.secretKey}` },
        timeoutMs: this.timeoutMs,
        signal,
      },
    );
    const buf = await cappedJson(res);
    let json: {
      status?: string;
      message?: string;
      data?: { status?: string; amount?: number; currency?: string; tx_ref?: string; flw_ref?: string; id?: number };
    } = {};
    try { json = JSON.parse(buf.toString('utf8')); } catch { /* unparseable → the status guard below refuses */ }
    // Flutterwave signals an unknown/never-settled reference either as HTTP 404 or as a
    // 200 with status 'error' ("No transaction was found for this reference") — BOTH are
    // an honest PENDING here: nothing settled at the provider, so nothing may be credited
    // (amount 0 + empty currency can never pass a caller's amount/currency cross-check).
    const message = String(json.message ?? '');
    if (res.status === 404 || (json.status === 'error' && /no transaction/i.test(message))) {
      return { status: 'pending', amount: 0, currency: '', tx_ref: transactionId, raw: json };
    }
    if (res.status !== 200) throw new PaymentError(message || `flutterwave verify → ${res.status}`, 502);
    const d = json.data ?? {};
    return {
      status: d.status ?? json.status ?? 'unknown',
      amount: d.amount ?? -1,
      currency: d.currency ?? '?',
      tx_ref: d.tx_ref ?? '',
      flw_ref: d.flw_ref,
      id: d.id,
      raw: json,
    };
  }

  /** Constant-time verif-hash check over the RAW body. */
  verifyWebhook(rawBody: string, signature: string | undefined): boolean {
    if (!signature) return false;
    const expected = hmacSha256Hex(this.cfg.webhookHash, rawBody);
    // Flutterwave sends the verif-hash as the hash itself (legacy) — accept both forms:
    // 1) header equals the configured hash (their documented model)
    // 2) header equals HMAC-SHA256(webhookHash, rawBody) (defense in depth)
    const legacyOk = safeEqual(signature, this.cfg.webhookHash);
    const hmacOk = safeEqual(signature.toLowerCase(), expected);
    return legacyOk || hmacOk;
  }

  /** Verified refund initiation (FEATURES-50X-V2 D4.23) — production only; TEST credentials refund the provider's test ledger (spend-free). */
  async refund(transactionId: string, amount: number, reason: string, signal?: AbortSignal): Promise<{ ok: boolean; ref?: string; error?: string }> {
    if (!/^\w{1,64}$/.test(transactionId)) return { ok: false, error: 'invalid transaction id' };
    if (!Number.isFinite(amount) || amount <= 0) return { ok: false, error: 'invalid amount' };
    const res = await safeFetch(`${FW_BASE}/transactions/${encodeURIComponent(transactionId)}/refund`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${this.cfg.secretKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount, comments: String(reason).slice(0, 200) }),
      timeoutMs: this.timeoutMs,
      signal,
    });
    const buf = await cappedJson(res);
    try {
      const json = JSON.parse(buf.toString('utf8')) as { status?: string; message?: string; data?: { id?: number } };
      if (res.status === 200 && json.status === 'success') return { ok: true, ref: String(json.data?.id ?? '') };
      return { ok: false, error: json.message ?? `refund → ${res.status}` };
    } catch {
      return { ok: false, error: `refund → ${res.status} (unparseable)` };
    }
  }
}

/** Offline no-op provider (tests + forced-sandbox-without-keys: "Service other", zero real spend).
 *  HONESTY RULE: its verify is 'pending', never 'successful' — no offline path may fake a settlement. */
export class SandboxPaymentProvider implements PaymentProvider {
  readonly name = 'sandbox';
  readonly sandbox = true;
  async createPayment(intent: PaymentIntent): Promise<{ link: string }> {
    return { link: `https://sandbox.pay.test/pay/${encodeURIComponent(intent.tx_ref)}` };
  }
  async verify(transactionId: string): Promise<FwVerifyResult> {
    return { status: 'pending', amount: 0, currency: 'SANDBOX', tx_ref: transactionId, id: transactionId, raw: { sandbox: true, note: 'offline stub — nothing settled, never credit on this result' } };
  }
  verifyWebhook(rawBody: string, signature: string | undefined): boolean {
    return signature === 'sandbox-ok' && rawBody.length > 0;
  }
}

/** Resolve a payment provider from runtime env with per-app prefix. */
export function paymentProviderFromEnv(prefix: string): PaymentProvider | null {
  const pk = process.env[`${prefix}_FLW_PUBLIC_KEY`] ?? process.env.FLW_PUBLIC_KEY;
  const sk = process.env[`${prefix}_FLW_SECRET_KEY`] ?? process.env.FLW_SECRET_KEY;
  const hash = process.env[`${prefix}_FLW_WEBHOOK_HASH`] ?? process.env.FLW_WEBHOOK_HASH;
  if (pk && sk && hash) return new FlutterwaveProvider({ publicKey: pk, secretKey: sk, webhookHash: hash });
  if (process.env.BIRR_PAY_SANDBOX === '1') return new SandboxPaymentProvider();
  return null;
}
