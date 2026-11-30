/**
 * birrstack-server — payment provider registry (pay/providers).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Pluggable provider seam (FEATURES-50X-V2 D4.19) + the production sandbox guard
 * (D4.20): sandbox is allowed only OUTSIDE production (or when explicitly forced for
 * battle tests); on live, test-mode keys resolve to a DISABLED provider — honest,
 * never a fake-success sandbox. Refunds are ledger-only and admin-gated at the app.
 */
import { PaymentError, type PaymentProvider } from './flutterwave.js';
export type { PaymentProvider, PaymentError };
type Factory = (env: Record<string, string | undefined>) => PaymentProvider | null;
/** Built-ins: Flutterwave (keys per-app prefix) + the sandbox no-op. */
export declare function registerBuiltins(): void;
/** Register an additional provider (extensibility seam — services, payments, others). */
export declare function registerProvider(name: string, factory: Factory): void;
export type PayMode = 'production' | 'sandbox' | 'test' | 'disabled';
export interface ResolvedProvider {
    provider: PaymentProvider | null;
    mode: PayMode;
    reason?: string;
}
/**
 * Resolve the effective provider with the sandbox guard.
 * - production process + FLEET_PAY_SANDBOX!=='true' → real provider only; test keys
 *   (FlutterwaveProvider refuses) ⇒ disabled with reason.
 * - EXCEPT when FLEET_PAY_TEST_MODE==='true': test-mode provider keys are explicitly
 *   permitted on a production deployment (operator battle-testing with provider test
 *   credentials) and reported honestly as mode 'test' — never labeled production.
 * - non-production → sandbox permitted unless FLEET_PAY_SANDBOX==='false'.
 */
export declare function resolvePayProvider(prefix: string, env?: Record<string, string | undefined>): ResolvedProvider;
//# sourceMappingURL=providers.d.ts.map