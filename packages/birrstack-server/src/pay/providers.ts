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

import { FlutterwaveProvider, SandboxPaymentProvider, PaymentError, type PaymentProvider } from './flutterwave.js';

export type { PaymentProvider, PaymentError };

type Factory = (env: Record<string, string | undefined>) => PaymentProvider | null;

const registry = new Map<string, Factory>();

/** Built-ins: Flutterwave (keys per-app prefix) + the sandbox no-op. */
export function registerBuiltins(): void {
  if (registry.size) return;
  registry.set('flutterwave', (env) => {
    const pk = env.FLW_PUBLIC_KEY;
    const sk = env.FLW_SECRET_KEY;
    const hash = env.FLW_WEBHOOK_HASH;
    if (!pk || !sk || !hash) return null;
    return new FlutterwaveProvider({ publicKey: pk, secretKey: sk, webhookHash: hash, testMode: env.FLEET_PAY_TEST_MODE === 'true' });
  });
  registry.set('sandbox', () => new SandboxPaymentProvider());
}

/** Register an additional provider (extensibility seam — services, payments, others). */
export function registerProvider(name: string, factory: Factory): void {
  registry.set(name, factory);
}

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
export function resolvePayProvider(prefix: string, env: Record<string, string | undefined> = process.env): ResolvedProvider {
  registerBuiltins();
  const isProduction = env.NODE_ENV === 'production';
  const sandboxForced = env.FLEET_PAY_SANDBOX === 'true' || env.BIRR_PAY_SANDBOX === '1';
  const testMode = env.FLEET_PAY_TEST_MODE === 'true';
  const sandboxAllowed = !isProduction && env.FLEET_PAY_SANDBOX !== 'false';

  const pick = (name: string): PaymentProvider | null => {
    const factory = registry.get(name);
    if (!factory) return null;
    return factory({
      // per-app key → fleet-shared key → bare key (same chain the apps declared)
      FLW_PUBLIC_KEY: env[`${prefix}_FLW_PUBLIC_KEY`] ?? env.FLEET_FLW_PUBLIC_KEY ?? env.FLW_PUBLIC_KEY,
      FLW_SECRET_KEY: env[`${prefix}_FLW_SECRET_KEY`] ?? env.FLEET_FLW_SECRET_KEY ?? env.FLW_SECRET_KEY,
      FLW_WEBHOOK_HASH: env[`${prefix}_FLW_WEBHOOK_HASH`] ?? env.FLEET_FLW_WEBHOOK_HASH ?? env.FLW_WEBHOOK_HASH,
      // posture flags must ride along — the factory sees ONLY this object
      FLEET_PAY_TEST_MODE: env.FLEET_PAY_TEST_MODE,
      NODE_ENV: env.NODE_ENV,
    });
  };

  let real: PaymentProvider | null = null;
  try {
    real = pick('flutterwave');
  } catch (e) {
    // constructor refusal (e.g. test keys on production) → honest disabled, never a crash
    return { provider: null, mode: 'disabled', reason: e instanceof Error ? e.message : 'provider refused' };
  }
  if (real) {
    if (testMode) {
      // operator opted into provider TEST credentials on this deployment — honest labeling
      return { provider: real, mode: 'test' };
    }
    if (real.sandbox && !sandboxAllowed && !sandboxForced) {
      return { provider: null, mode: 'disabled', reason: 'sandbox keys on a production deployment — payments disabled until production keys are set (or set FLEET_PAY_TEST_MODE=true for provider test credentials)' };
    }
    return { provider: real, mode: real.sandbox ? 'sandbox' : 'production' };
  }
  if (sandboxAllowed || sandboxForced) return { provider: new SandboxPaymentProvider(), mode: 'sandbox', reason: 'sandbox mode (non-production)' };
  return { provider: null, mode: 'disabled', reason: 'no payment provider configured' };
}
