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
    customer: {
        email: string;
        name?: string;
        phonenumber?: string;
    };
    customizations?: {
        title?: string;
        description?: string;
    };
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
export declare class PaymentError extends Error {
    status: number;
    constructor(message: string, status?: number);
}
export interface PaymentProvider {
    readonly name: string;
    createPayment(intent: PaymentIntent, signal?: AbortSignal): Promise<{
        link: string;
    }>;
    verify(transactionId: string, signal?: AbortSignal): Promise<FwVerifyResult>;
    verifyWebhook(rawBody: string, signature: string | undefined): boolean;
    readonly sandbox: boolean;
    /** optional refund capability (admin-gated at the app layer; ledger-only discipline) */
    refund?(transactionId: string, amount: number, reason: string, signal?: AbortSignal): Promise<{
        ok: boolean;
        ref?: string;
        error?: string;
    }>;
}
export declare class FlutterwaveProvider implements PaymentProvider {
    private cfg;
    readonly sandbox: boolean;
    /** real API with TEST credentials (operator battle mode) — never labeled production */
    private readonly testMode;
    private timeoutMs;
    constructor(cfg: FlutterwaveConfig);
    readonly name = "flutterwave";
    /** Idempotent charge wrapper: tx_ref dedupes bounded in-flight/recent charges (SPEC feature 36). */
    private recentTx;
    chargeIdempotent(intent: PaymentIntent, signal?: AbortSignal): Promise<{
        link: string;
        deduped: boolean;
    }>;
    createPayment(intent: PaymentIntent, signal?: AbortSignal): Promise<{
        link: string;
    }>;
    verify(transactionId: string, signal?: AbortSignal): Promise<FwVerifyResult>;
    /** Constant-time verif-hash check over the RAW body. */
    verifyWebhook(rawBody: string, signature: string | undefined): boolean;
    /** Verified refund initiation (FEATURES-50X-V2 D4.23) — production only; TEST credentials refund the provider's test ledger (spend-free). */
    refund(transactionId: string, amount: number, reason: string, signal?: AbortSignal): Promise<{
        ok: boolean;
        ref?: string;
        error?: string;
    }>;
}
/** Offline no-op provider (tests + forced-sandbox-without-keys: "Service other", zero real spend).
 *  HONESTY RULE: its verify is 'pending', never 'successful' — no offline path may fake a settlement. */
export declare class SandboxPaymentProvider implements PaymentProvider {
    readonly name = "sandbox";
    readonly sandbox = true;
    createPayment(intent: PaymentIntent): Promise<{
        link: string;
    }>;
    verify(transactionId: string): Promise<FwVerifyResult>;
    verifyWebhook(rawBody: string, signature: string | undefined): boolean;
}
/** Resolve a payment provider from runtime env with per-app prefix. */
export declare function paymentProviderFromEnv(prefix: string): PaymentProvider | null;
//# sourceMappingURL=flutterwave.d.ts.map