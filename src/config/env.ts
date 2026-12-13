import 'dotenv/config';
import { z } from 'zod';

/**
 * Optional secret/config value where an empty or whitespace-only value
 * counts as "not configured" (e.g. PAYSTACK_SECRET_KEY= in .env), so
 * routes can fail with a clean 503 instead of the process failing to
 * boot on a min(1) check.
 */
const optionalNonEmpty = z
  .string()
  .optional()
  .transform((value) => {
    const trimmed = value?.trim();
    return trimmed ? trimmed : undefined;
  });

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  HOST: z.string().min(1).default('0.0.0.0'),
  CORS_ORIGIN: z.string().min(1).default('http://localhost:3000'),
  // Optional for now so the service (and /health) runs before the
  // database and Paystack account exist. Routes that need them must
  // check presence and fail loud, never silently.
  DATABASE_URL: z.string().url().optional(),
  // Signs admin JWTs. Required in production (enforced below); in
  // development a loud-warning fallback keeps local setup friction-free.
  JWT_SECRET: z.string().min(32).optional(),
  // Only read by `npm run seed:admin`, never by the running server.
  ADMIN_EMAIL: z.email().optional(),
  ADMIN_PASSWORD: z.string().min(1).optional(),
  ADMIN_NAME: z.string().min(1).optional(),
  // Paystack. Unset/empty secret = payments disabled: contribution
  // creation and the webhook return 503 payments_not_configured and
  // create no rows. Test keys first, never live keys in development
  // (enforced by the config guards below).
  PAYSTACK_SECRET_KEY: optionalNonEmpty,
  PAYSTACK_PUBLIC_KEY: optionalNonEmpty,
  // Overridable so tests can point at a mock Paystack; production
  // leaves this unset and gets the real API. Allowlist enforced below:
  // the secret key must only ever be sent to Paystack itself (or, outside
  // production, to a localhost mock).
  PAYSTACK_API_BASE_URL: z.url().default('https://api.paystack.co'),
  // Where Paystack sends the contributor back to after checkout:
  // callback_url = PUBLIC_UI_URL + /contribute/callback.
  PUBLIC_UI_URL: z.url().default('http://localhost:3000'),
  // Receipts. Each channel sends only when its key is configured;
  // otherwise the receipt is logged as skipped, never fake-sent.
  ARKESEL_API_KEY: optionalNonEmpty,
  // Registered Arkesel sender ID (max 11 chars). SMS receipts need both
  // this and ARKESEL_API_KEY; an unregistered sender would be rejected
  // or, worse, spoof someone else's ID, so there is no default.
  ARKESEL_SENDER_ID: optionalNonEmpty,
  RESEND_API_KEY: optionalNonEmpty,
  // Verified Resend sender, e.g. "Star Legends <receipts@example.com>".
  // Email receipts need both this and RESEND_API_KEY.
  // RECEIPT_FROM_EMAIL is the current name; RESEND_FROM_EMAIL is kept
  // as a legacy alias so existing .env files keep working.
  RECEIPT_FROM_EMAIL: optionalNonEmpty,
  RESEND_FROM_EMAIL: optionalNonEmpty,
  // Contribute abuse limits (Phase 3). Per-IP is enforced by
  // @fastify/rate-limit, per-phone by an in-memory fixed window
  // (lib/rate-limit.ts). In-memory means per-process: fine for the
  // single-instance v1 deployment, revisit before scaling out.
  CONTRIBUTE_RATE_LIMIT_IP_PER_HOUR: z.coerce
    .number()
    .int()
    .min(1)
    .max(100_000)
    .default(10),
  CONTRIBUTE_RATE_LIMIT_PHONE_PER_HOUR: z.coerce
    .number()
    .int()
    .min(1)
    .max(100_000)
    .default(5),
  // Lost-webhook sweeper (npm run sweep:pending): only re-verify
  // initiated/pending contributions at least this old, so a payment
  // still in flight at Paystack is left alone.
  SWEEP_MIN_AGE_MINUTES: z.coerce.number().int().min(0).max(10_080).default(10),
  // Only trust X-Forwarded-For (request.ip = client IP) when the API
  // really sits behind a proxy that sets it. Default false: trusting
  // it unconditionally lets any client spoof its IP past rate limits
  // and into audit logs. Set TRUST_PROXY=true behind a real proxy.
  // Avatar uploads (Phase 4) are stored under <UPLOADS_DIR>/avatars/
  // on local disk and served by GET /uploads/avatars/:file. This is a
  // single-instance v1 store: in production move avatars to object
  // storage (Supabase Storage / S3) and keep only the URL in the DB,
  // otherwise a redeploy or a second instance loses/strands files.
  UPLOADS_DIR: z.string().min(1).default('uploads'),
  // Shared secret identifying the trusted UI server (Phase 4 review).
  // The UI calls this API server-side, so without this every visitor
  // collapses into the UI server's single IP for rate limiting. When
  // set, a request carrying x-sl-ui-secret matching this value
  // (timing-safe) plus a valid x-sl-client-ip is rate-limited (and
  // audit-logged) as that client IP; see lib/client-ip.ts. Optional
  // in development, REQUIRED in production (config guard below),
  // minimum 32 characters when set. Never expose it to browsers:
  // it lives only in the UI server's environment.
  UI_PROXY_SECRET: optionalNonEmpty,
  TRUST_PROXY: z
    .enum(['true', 'false'])
    .default('false')
    .transform((value) => value === 'true'),
});

const parsed = envSchema.safeParse(process.env);

if (!parsed.success) {
  // Fail loud at boot. Field names and messages only, never values,
  // so a misconfigured secret cannot leak into logs.
  const issues = parsed.error.issues
    .map((issue) => `${issue.path.join('.')}: ${issue.message}`)
    .join('\n');
  throw new Error(`Invalid environment configuration:\n${issues}`);
}

export const env = parsed.data;
export type Env = z.infer<typeof envSchema>;

/**
 * Config guards (Phase 3). These catch the classic money-platform
 * misconfigurations at boot instead of at the first real transaction:
 * - production with a test secret key (payments silently fake), or a
 *   live secret key outside production (real money from a dev box);
 * - a non-HTTPS public UI URL in production (callback downgrade);
 * - a Paystack API base URL outside the allowlist (the secret key is
 *   sent as a Bearer token to this origin, so it must only ever be
 *   Paystack itself, or a localhost mock outside production).
 * Messages name fields, never values.
 */
export function validateEnvConfig(config: Env): void {
  const problems: string[] = [];
  const isProduction = config.NODE_ENV === 'production';

  if (config.PAYSTACK_SECRET_KEY) {
    const isLiveKey = config.PAYSTACK_SECRET_KEY.startsWith('sk_live_');
    if (isProduction && !isLiveKey) {
      problems.push(
        'PAYSTACK_SECRET_KEY: production requires a live secret key (sk_live_...); ' +
          'unset it to run production with payments disabled',
      );
    }
    if (!isProduction && isLiveKey) {
      problems.push(
        'PAYSTACK_SECRET_KEY: a live secret key (sk_live_...) must never be used ' +
          'outside production; use a test key (sk_test_...)',
      );
    }
  }

  if (isProduction) {
    let publicUi: URL | undefined;
    try {
      publicUi = new URL(config.PUBLIC_UI_URL);
    } catch {
      publicUi = undefined;
    }
    if (!publicUi || publicUi.protocol !== 'https:') {
      problems.push('PUBLIC_UI_URL: must be an https URL in production');
    }
  }

  let paystackBase: URL | undefined;
  try {
    paystackBase = new URL(config.PAYSTACK_API_BASE_URL);
  } catch {
    paystackBase = undefined;
  }
  const isRealPaystack =
    paystackBase?.protocol === 'https:' &&
    paystackBase.hostname === 'api.paystack.co' &&
    (paystackBase.pathname === '/' || paystackBase.pathname === '');
  const isLocalhostMock =
    !isProduction &&
    paystackBase !== undefined &&
    (paystackBase.protocol === 'http:' || paystackBase.protocol === 'https:') &&
    (paystackBase.hostname === 'localhost' ||
      paystackBase.hostname === '127.0.0.1') &&
    (paystackBase.pathname === '/' || paystackBase.pathname === '');
  if (!isRealPaystack && !isLocalhostMock) {
    problems.push(
      'PAYSTACK_API_BASE_URL: must be https://api.paystack.co' +
        (isProduction
          ? ' in production'
          : ' (or http://localhost / http://127.0.0.1 for a mock outside production)'),
    );
  }

  if (config.UI_PROXY_SECRET && config.UI_PROXY_SECRET.length < 32) {
    problems.push('UI_PROXY_SECRET: must be at least 32 characters when set');
  }
  if (isProduction && !config.UI_PROXY_SECRET) {
    problems.push(
      'UI_PROXY_SECRET: required in production so per-client rate limits ' +
        'survive the UI server proxy (see lib/client-ip.ts)',
    );
  }

  if (isProduction && !config.JWT_SECRET) {
    problems.push(
      'JWT_SECRET: required when NODE_ENV=production (min 32 characters)',
    );
  }

  if (problems.length > 0) {
    throw new Error(
      `Invalid environment configuration:\n${problems.join('\n')}`,
    );
  }
}

validateEnvConfig(env);

/** Sender for email receipts; RECEIPT_FROM_EMAIL wins over the alias. */
export const receiptFromEmail: string | undefined =
  env.RECEIPT_FROM_EMAIL ?? env.RESEND_FROM_EMAIL;

/**
 * Secret used to sign admin JWTs. The development fallback is public
 * knowledge by design (it is in this repo), so it must never sign a
 * production token; production without JWT_SECRET fails at boot above.
 */
export const jwtSecret: string =
  env.JWT_SECRET ?? 'dev-only-insecure-jwt-secret-do-not-use-in-production';
export const usingDevJwtSecret = !env.JWT_SECRET;
