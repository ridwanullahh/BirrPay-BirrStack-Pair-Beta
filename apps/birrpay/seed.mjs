// BirrPay Lightbase seeder — idempotent, honest (--dry-run supported). BismiLLAH.
//
// Seeds per audit-specs/birrpay.md §Seeding:
//   - site_settings (brand BirrPay, fees 150/100/2000 NGN, platform operator
//     emails, allowSignups true, announcement disabled, maintenance disabled)
//   - platform_users_meta operator row for withridwanullah@gmail.com
//   - Default tenant 'BirrPay' slug 'birrpay' + owner membership
//   - Default app 'Sandbox' slug 'sandbox' (mode_default test) with sk_test_ /
//     pk_test_ API keys PRINTED ONCE to stdout (only SHA-256 hashes stored)
//   - provider_credentials tenant-default Flutterwave TEST (from BIRRPAY_FLW_* env)
//   - CMS seed (2 posts, 3 docs, 4 faqs) + payment page 'demo' (flexible amount)
//
// Secrets handling: API keys are stored ONLY as SHA-256 hashes; the plaintext
// sk/pk are printed exactly once on first creation. Provider credentials and
// the app webhook secret are stored as provided by env (the seeder has no
// vault/JWT seal material by design — zero baking; the server seals on write
// when BIRRPAY_JWT_SECRET/BIRR_JWT_SECRET is configured).

import { randomBytes, createHash } from 'node:crypto';
import { Lightbase } from 'birrstack-server';

const PREFIX = 'BIRRPAY';
const baseUrl = process.env[`${PREFIX}_LIGHTBASE_BASE_URL`] ?? process.env.FLEET_LIGHTBASE_BASE_URL
  ?? 'https://beta--lightbase-serve-betalight--skbggd426pg6.code.run';
const projectId = process.env[`${PREFIX}_LIGHTBASE_PROJECT_ID`] ?? 'birrpay-beta';
const apiKey = process.env[`${PREFIX}_LIGHTBASE_API_KEY`] ?? '';

const DRY = process.argv.includes('--dry-run');
if (!apiKey && !DRY) {
  console.error(`${PREFIX}_LIGHTBASE_API_KEY is required (no values printed).`);
  process.exit(1);
}
const lb = DRY ? null : new Lightbase({ baseUrl, projectId, apiKey, allowPrivate: false });

const OPERATOR_EMAIL = (process.env[`${PREFIX}_PLATFORM_OPERATORS`] ?? process.env[`${PREFIX}_PLATFORM_ADMIN_EMAILS`] ?? 'withridwanullah@gmail.com')
  .toLowerCase().split(',').map((s) => s.trim()).filter(Boolean)[0] ?? 'withridwanullah@gmail.com';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD ?? '';

const nowIso = () => new Date().toISOString();
const sha256Hex = (s) => createHash('sha256').update(String(s)).digest('hex');
const randomHex = (bytes) => randomBytes(bytes).toString('hex');
const slug = (s) => String(s).toLowerCase().replace(/[^\w\s-]/g, '').replace(/[\s_]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 80);

// ── collections (the 25 of the spec) ──
const SCHEMAS = [
  ['tenants', { name: 'string', slug: 'string', owner_user_id: 'string', status: 'string', plan: 'string', default_currency: 'string', settings: 'json' }],
  ['memberships', { user_id: 'string', tenant_id: 'string', email: 'string', role: 'string', status: 'string' }],
  ['apps', { tenant_id: 'string', name: 'string', slug: 'string', description: 'string', domains: 'json', status: 'string', default_provider: 'string', checkout_theme: 'string', webhook_url: 'string', webhook_secret: 'string', mode_default: 'string', fee_config: 'json', created_by: 'string' }],
  ['api_keys', { app_id: 'string', tenant_id: 'string', kind: 'string', mode: 'string', name: 'string', prefix: 'string', hash: 'string', last4: 'string', status: 'string', last_used_at: 'datetime', expires_at: 'datetime', ip_allowlist: 'json' }],
  ['provider_credentials', { tenant_id: 'string', app_id: 'string', provider: 'string', mode: 'string', config: 'json', status: 'string', is_default: 'boolean', updated_by: 'string' }],
  ['checkout_sessions', { app_id: 'string', tenant_id: 'string', reference: 'string', merchant_reference: 'string', amount: 'number', currency: 'string', customer: 'json', provider: 'string', provider_reference: 'string', status: 'string', mode: 'string', fee: 'json', metadata: 'json', redirect_url: 'string', callback_url: 'string', expires_at: 'datetime', channel: 'string', failure_reason: 'string', source: 'string' }],
  ['payment_pages', { tenant_id: 'string', app_id: 'string', slug: 'string', title: 'string', description: 'string', amount: 'number', currency: 'string', channel: 'string', success_url: 'string', status: 'string', views: 'number', created_by: 'string' }],
  ['transactions', { session_id: 'string', app_id: 'string', tenant_id: 'string', reference: 'string', provider: 'string', provider_reference: 'string', amount: 'number', currency: 'string', fee_amount: 'number', net_amount: 'number', status: 'string', mode: 'string', channel: 'string', customer: 'json', metadata: 'json', timeline: 'json', paid_at: 'datetime', subscription_id: 'string', subscription_code: 'string', billing_reason: 'string', merchant_reference: 'string' }],
  ['webhook_events', { source: 'string', provider: 'string', event_type: 'string', event_id: 'string', payload: 'json', signature_valid: 'boolean', transaction_ref: 'string', status: 'string', error: 'string' }],
  ['webhook_deliveries', { app_id: 'string', endpoint: 'string', event_id: 'string', payload: 'json', signature: 'string', attempts: 'number', max_attempts: 'number', status: 'string', next_retry_at: 'datetime', last_status_code: 'number', last_error: 'string' }],
  ['refunds', { refund_id: 'string', transaction_id: 'string', transaction_reference: 'string', session_id: 'string', app_id: 'string', tenant_id: 'string', provider: 'string', provider_reference: 'string', amount: 'number', currency: 'string', status: 'string', reason: 'string', mode: 'string', failure_reason: 'string', processed_at: 'datetime' }],
  ['activity_logs', { tenant_id: 'string', app_id: 'string', user_id: 'string', action: 'string', target: 'json', ip: 'string', ua: 'string' }],
  ['idempotency_keys', { key: 'string', app_id: 'string', endpoint: 'string', status_code: 'number', response: 'json', expires_at: 'datetime' }],
  ['rate_limits', { bucket: 'string', window_start: 'datetime', count: 'number' }],
  ['cms_posts', { slug: 'string', title: 'string', excerpt: 'string', content: 'string', cover: 'string', tags: 'json', status: 'string', author: 'string', published_at: 'datetime' }],
  ['cms_docs', { slug: 'string', title: 'string', section: 'string', order: 'number', content: 'string', status: 'string' }],
  ['cms_faqs', { question: 'string', answer: 'string', category: 'string', order: 'number', status: 'string' }],
  ['site_settings', { key: 'string', value: 'json' }],
  ['platform_users_meta', { user_id: 'string', role: 'string' }],
  ['auth_sessions', { user_id: 'string', token_hash: 'string', email: 'string', name: 'string', created_at: 'datetime', last_seen_at: 'datetime', expires_at: 'datetime', revoked: 'boolean', ip: 'string', user_agent: 'string', kind: 'string', memberships_snapshot: 'json', is_platform_operator: 'boolean' }],
  ['plans', { app_id: 'string', tenant_id: 'string', plan_code: 'string', name: 'string', description: 'string', amount_minor: 'number', currency: 'string', interval: 'string', trial_period_days: 'number', status: 'string', mode: 'string', provider_refs: 'json', metadata: 'json' }],
  ['subscriptions', { app_id: 'string', tenant_id: 'string', subscription_code: 'string', plan_id: 'string', plan_name: 'string', customer: 'json', status: 'string', provider: 'string', provider_reference: 'string', provider_customer_ref: 'string', authorization_token: 'string', amount_minor: 'number', currency: 'string', mode: 'string', current_period_start: 'datetime', current_period_end: 'datetime', next_charge_at: 'datetime', cancel_at_period_end: 'boolean', canceled_at: 'datetime', retry_count: 'number', metadata: 'json' }],
  ['users_meta', { user_id: 'string', mfa_enabled: 'boolean', mfa_secret: 'string', mfa_enrolled_at: 'datetime', recovery_codes: 'json' }],
  ['customers', { app_id: 'string', tenant_id: 'string', email: 'string', name: 'string', phone: 'string', metadata: 'json' }],
  ['contact_messages', { name: 'string', email: 'string', subject: 'string', message: 'string', status: 'string', ip: 'string' }],
];

async function ensureCollections() {
  console.log(`Ensuring ${SCHEMAS.length} collections on ${projectId} ...`);
  for (const [name, fields] of SCHEMAS) {
    try {
      const r = await lb.ensureCollection(name, fields);
      console.log(`  ok${r.created ? ' (created)' : ''}: ${name}`);
    } catch (e) {
      console.error(`  FAILED: ${name}: ${String(e?.message ?? e).slice(0, 140)}`);
    }
  }
}

/** Upsert by a unique identity field — skips when present (idempotent). */
async function upsertDoc(col, idField, idValue, doc) {
  const res = await lb.query(col, { filter: { field: idField, op: 'eq', value: idValue }, limit: 1 });
  if (res.data?.length) {
    return { skipped: true, row: res.data[0] };
  }
  const created = await lb.insert(col, doc);
  return { skipped: false, row: created?.document ?? created };
}

async function seedSettings() {
  const sections = [
    ['brand', { name: 'BirrPay', tagline: 'Payments that move at the speed of trust', supportEmail: 'support@birrpay.com' }],
    ['fees', { percentBps: 150, flatMinor: 100, capMinor: 2000, currency: 'NGN' }],
    ['announcement', { enabled: false, message: '' }],
    ['platform', { operatorEmails: [OPERATOR_EMAIL], allowSignups: true }],
    ['maintenance', { enabled: false, message: '' }],
  ];
  for (const [key, value] of sections) {
    const out = await upsertDoc('site_settings', 'key', key, { key, value, updated_at: nowIso() });
    console.log(`  site_settings.${key}: ${out.skipped ? 'exists' : 'seeded'}`);
  }
}

async function seedOperator() {
  if (!ADMIN_PASSWORD) {
    console.log('  ADMIN_PASSWORD not set — operator auth-user creation SKIPPED (honest); platform_users_meta will bind at first login.');
  }
  let userId = '';
  if (ADMIN_PASSWORD && lb) {
    // Create the auth-plane user when absent; otherwise resolve via login.
    const signup = await lb.userSignup({ email: OPERATOR_EMAIL, password: ADMIN_PASSWORD, name: 'Withridwanullah' })
      .then((r) => ({ ok: true, user: r?.user }))
      .catch((e) => ({ ok: e?.status === 409, exists: e?.status === 409, user: null, error: e }));
    if (signup.ok && signup.user?.id) {
      userId = signup.user.id;
      console.log(`  operator auth user created (${OPERATOR_EMAIL})`);
    } else if (signup.exists) {
      const login = await lb.userLogin({ email: OPERATOR_EMAIL, password: ADMIN_PASSWORD }).catch(() => null);
      userId = login?.user?.id ?? '';
      console.log(`  operator auth user exists (${OPERATOR_EMAIL})${userId ? ' — id resolved via login' : ' — id unresolvable (password mismatch?)'}`);
    } else {
      console.log(`  operator auth user creation failed: ${String(signup.error?.message ?? signup.error).slice(0, 140)}`);
    }
  }
  if (userId) {
    const meta = await upsertDoc('platform_users_meta', 'user_id', userId, { user_id: userId, role: 'platform_operator', updated_at: nowIso() });
    console.log(`  platform_users_meta: ${meta.skipped ? 'exists' : 'seeded'} (platform_operator)`);
  }
  return userId;
}

async function seedTenantAndMembership(userId) {
  const tenant = await upsertDoc('tenants', 'slug', 'birrpay', {
    name: 'BirrPay', slug: 'birrpay', owner_user_id: userId ?? '', status: 'active',
    plan: 'free', default_currency: 'NGN', settings: { ui_mode: 'system' }, created_at: nowIso(),
  });
  console.log(`  tenant 'birrpay': ${tenant.skipped ? 'exists' : 'seeded'}`);
  const tenantId = tenant.row?.id ?? tenant.row?._id;
  if (userId && tenantId) {
    const existingMembership = await lb.query('memberships', {
      filter: { and: [{ field: 'user_id', op: 'eq', value: userId }, { field: 'tenant_id', op: 'eq', value: tenantId }] }, limit: 1,
    }).catch(() => ({ data: [] }));
    if (existingMembership.data?.length) {
      console.log('  owner membership: exists');
    } else {
      await lb.insert('memberships', { user_id: userId, tenant_id: tenantId, email: OPERATOR_EMAIL, role: 'owner', status: 'active' });
      console.log('  owner membership: seeded');
    }
  } else {
    console.log('  owner membership: deferred (binds at first operator login via membership heal)');
  }
  return tenantId;
}

async function seedAppAndKeys(tenantId) {
  const webhookSecret = `whsec_${randomHex(24)}`;
  const app = await upsertDoc('apps', 'slug', 'sandbox', {
    tenant_id: tenantId ?? '', name: 'Sandbox', slug: 'sandbox',
    description: 'BirrPay default sandbox app for the demo payment page and API keys.',
    domains: ['localhost', 'birrpay.pages.dev'],
    status: 'active', default_provider: 'flutterwave', checkout_theme: 'light',
    webhook_url: '', webhook_secret: webhookSecret, mode_default: 'test',
    fee_config: { percentBps: 150, flatMinor: 100, capMinor: 2000 },
    created_by: 'seed', created_at: nowIso(),
  });
  console.log(`  app 'sandbox': ${app.skipped ? 'exists' : 'seeded'}`);
  const appId = app.row?.id ?? app.row?._id;

  // API keys: generated + PRINTED ONCE when newly created; only hashes stored.
  // Idempotency is by (app_id, kind, mode, status) — a re-run must NEVER mint
  // duplicates (the plaintext is not re-printable by design).
  for (const kind of ['sk', 'pk']) {
    const mode = 'test';
    const existing = await lb.query('api_keys', {
      filter: { and: [
        { field: 'app_id', op: 'eq', value: appId ?? '' },
        { field: 'kind', op: 'eq', value: kind },
        { field: 'mode', op: 'eq', value: mode },
        { field: 'status', op: 'eq', value: 'active' },
      ] }, limit: 1,
    }).catch(() => ({ data: [] }));
    if (existing.data?.length) {
      console.log(`  ${kind}_test key: exists (hash stored, plaintext not re-printable)`);
      continue;
    }
    const plaintext = `${kind}_${mode}_${randomHex(kind === 'sk' ? 24 : 12)}`;
    const hash = sha256Hex(plaintext);
    await lb.insert('api_keys', {
      app_id: appId ?? '', tenant_id: tenantId ?? '', kind, mode,
      name: kind === 'sk' ? 'Sandbox secret key (seed)' : 'Sandbox publishable key (seed)',
      prefix: `${kind}_${mode}_`, hash, last4: plaintext.slice(-4),
      status: 'active', created_at: nowIso(),
    });
    if (kind === 'sk') console.log(`\n  ┌─ BIRRPAY SANDBOX SECRET KEY (reveal-once — store it now) ─────────`);
    else console.log(`  ┌─ BIRRPAY SANDBOX PUBLISHABLE KEY (reveal-once) ─────────────────`);
    console.log(`  │  ${plaintext}`);
    console.log(`  └──────────────────────────────────────────────────────────────────`);
  }
  if (!app.skipped) {
    console.log(`  app webhook secret (whsec_…): generated and stored (printed here ONCE): ${webhookSecret}`);
  }
  return appId;
}

async function seedProviderCredentials(tenantId) {
  const publicKey = process.env.BIRRPAY_FLW_PUBLIC_KEY ?? '';
  const secretKey = process.env.BIRRPAY_FLW_SECRET_KEY ?? '';
  const webhookHash = process.env.BIRRPAY_FLW_WEBHOOK_HASH ?? '';
  if (!publicKey || !secretKey || !webhookHash) {
    console.log('  provider_credentials flutterwave: SKIPPED (BIRRPAY_FLW_* env not fully provided — honest, no fake creds)');
    return;
  }
  const config = {
    secret_key: secretKey,
    public_key: publicKey,
    secret_hash: webhookHash,
  };
  const res = await lb.query('provider_credentials', {
    filter: { and: [
      { field: 'tenant_id', op: 'eq', value: tenantId ?? '' },
      { field: 'app_id', op: 'is', value: null },
      { field: 'provider', op: 'eq', value: 'flutterwave' },
      { field: 'mode', op: 'eq', value: 'test' },
    ] }, limit: 1,
  }).catch(() => ({ data: [] }));
  if (res.data?.length) {
    console.log('  provider_credentials flutterwave test (tenant default): exists');
    return;
  }
  await lb.insert('provider_credentials', {
    tenant_id: tenantId ?? '', app_id: null, provider: 'flutterwave', mode: 'test',
    config, status: 'active', is_default: true, updated_by: 'seed', created_at: nowIso(),
  });
  console.log('  provider_credentials flutterwave test (tenant default): seeded from BIRRPAY_FLW_* env');
}

async function seedCms() {
  const posts = [
    {
      slug: 'introducing-birrpay', title: 'Introducing BirrPay — payments for African builders',
      excerpt: 'One integration, every major African payment provider, honest fees and honest settlement.',
      content: 'BirrPay gives developers a single checkout API across Flutterwave, Paystack, KoraPay and PayPal — with a merchant dashboard, hosted payment pages, webhooks that tell the truth, and fees you can compute in your head: 1.5% + 100 kobo, capped at 2000 kobo per transaction.',
      tags: ['product', 'launch'], status: 'published', author: 'BirrPay Team',
    },
    {
      slug: 'webhooks-that-tell-the-truth', title: 'Webhooks that tell the truth',
      excerpt: 'Why BirrPay re-verifies every settlement with the provider before your app hears success.',
      content: 'A webhook payload is a claim, not a fact. BirrPay treats provider events as untrusted until an authoritative API re-verification (bounded to 5 seconds) confirms the amount and status. Amount tampering is flagged, never settled. Your ledger stays append-only, capped at 30 timeline entries per transaction.',
      tags: ['engineering', 'security'], status: 'published', author: 'BirrPay Engineering',
    },
  ];
  for (const p of posts) {
    const out = await upsertDoc('cms_posts', 'slug', p.slug, { ...p, cover: '', published_at: p.status === 'published' ? nowIso() : null, created_at: nowIso() });
    console.log(`  cms_posts/${p.slug}: ${out.skipped ? 'exists' : 'seeded'}`);
  }
  const docs = [
    { slug: 'quickstart', title: 'Quickstart', section: 'getting-started', order: 1, content: '1. Sign up. 2. Create an app. 3. Copy your sk_test key. 4. POST /api/v1/checkout/sessions with an Idempotency-Key. 5. Redirect the payer to checkout_url. 6. Listen for payment.succeeded.' },
    { slug: 'webhooks', title: 'Webhooks', section: 'integrations', order: 2, content: 'BirrPay signs every delivery with t=<unix>,v1=<HMAC-SHA256(secret, "<ts>.<body")> in the X-BirrPay-Signature header. Retries back off 1,2,4,8,16,32,64,128 minutes; after 8 attempts a delivery is parked as dead. Replay from the dashboard.' },
    { slug: 'fees', title: 'Fees', section: 'money', order: 3, content: 'fee = min(cap, floor(amount * percentBps / 10000) + flat). Defaults: 150 bps (1.5%) + 100 flat, capped at 2000 minor units. net = amount - fee. Fees are frozen on the session at creation time.' },
  ];
  for (const d of docs) {
    const out = await upsertDoc('cms_docs', 'slug', d.slug, { ...d, status: 'published', created_at: nowIso() });
    console.log(`  cms_docs/${d.slug}: ${out.skipped ? 'exists' : 'seeded'}`);
  }
  const faqs = [
    { question: 'What currencies does BirrPay support?', answer: 'NGN, GHS, KES, ZAR, USD, GBP, EUR, XOF and XAF. XOF and XAF use a 0-decimal exponent.', category: 'payments', order: 1 },
    { question: 'How are fees computed?', answer: '1.5% (150 bps) plus a 100 minor-unit flat, capped at 2000 minor units per transaction — computed on minor-unit integers and frozen on the session at creation.', category: 'money', order: 2 },
    { question: 'Do test mode payments move real money?', answer: 'No. Test-mode sessions use provider test credentials and never move real money. Live mode requires live credentials configured in your dashboard.', category: 'payments', order: 3 },
    { question: 'Can I refund a partial amount?', answer: 'Yes — refunds validate against the remaining (amount minus pending and succeeded refunds) balance, and a fully refunded transaction is marked reversed in the ledger.', category: 'payments', order: 4 },
  ];
  for (const f of faqs) {
    const out = await upsertDoc('cms_faqs', 'question', f.question, { ...f, status: 'published', created_at: nowIso() });
    console.log(`  cms_faqs: ${out.skipped ? 'exists' : 'seeded'} (${f.question.slice(0, 48)}…)`);
  }
}

async function seedPaymentPage(tenantId, appId) {
  const out = await upsertDoc('payment_pages', 'slug', 'demo', {
    tenant_id: tenantId ?? '', app_id: appId ?? '', slug: 'demo',
    title: 'BirrPay Demo Payment Page',
    description: 'A flexible-amount demo page — pay any amount to see the BirrPay checkout in action.',
    amount: null, currency: 'NGN', channel: null, success_url: '',
    status: 'active', views: 0, created_by: 'seed', created_at: nowIso(),
  });
  console.log(`  payment_pages/demo: ${out.skipped ? 'exists' : 'seeded'}`);
}

async function main() {
  if (DRY) {
    console.log(`[dry-run] would ensure ${SCHEMAS.length} collections and seed on project '${projectId}':`);
    for (const [name] of SCHEMAS) console.log(`  collection: ${name}`);
    console.log('  site_settings: brand/fees/announcement/platform/maintenance');
    console.log(`  platform_users_meta: ${OPERATOR_EMAIL} (platform_operator)`);
    console.log("  tenant 'BirrPay' slug 'birrpay' + owner membership");
    console.log("  app 'Sandbox' slug 'sandbox' + sk_test_/pk_test_ keys (printed once)");
    console.log('  provider_credentials: flutterwave test (from BIRRPAY_FLW_* env)');
    console.log('  cms: 2 posts, 3 docs, 4 faqs');
    console.log("  payment_pages: 'demo' (flexible amount)");
    return;
  }

  console.log(`BirrPay seed → ${baseUrl} project=${projectId}`);
  await ensureCollections();
  console.log('Seeding (idempotent by unique identity) ...');
  await seedSettings();
  const userId = await seedOperator();
  const tenantId = await seedTenantAndMembership(userId);
  const appId = await seedAppAndKeys(tenantId);
  await seedProviderCredentials(tenantId);
  await seedCms();
  await seedPaymentPage(tenantId, appId);
  console.log('Seed complete.');
}

main().catch((e) => { console.error(String(e?.stack ?? e)); process.exit(1); });
