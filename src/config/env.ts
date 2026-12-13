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
  // create no rows. Test keys first, never live keys in development.
  PAYSTACK_SECRET_KEY: optionalNonEmpty,
  PAYSTACK_PUBLIC_KEY: optionalNonEmpty,
  // Overridable so tests can point at a mock Paystack; production
  // leaves this unset and gets the real API.
  PAYSTACK_API_BASE_URL: z.url().default('https://api.paystack.co'),
  // Where Paystack sends the contributor back to after checkout:
  // callback_url = PUBLIC_UI_URL + /contribute/callback.
  PUBLIC_UI_URL: z.url().default('http://localhost:3000'),
  // Receipts. Each channel sends only when its key is configured;
  // otherwise the receipt is logged as skipped, never fake-sent.
  ARKESEL_API_KEY: optionalNonEmpty,
  // Registered Arkesel sender ID (max 11 chars).
  ARKESEL_SENDER_ID: optionalNonEmpty,
  RESEND_API_KEY: optionalNonEmpty,
  // Verified Resend sender, e.g. "Star Legends <receipts@example.com>".
  // Email receipts need both this and RESEND_API_KEY.
  RESEND_FROM_EMAIL: optionalNonEmpty,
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

if (env.NODE_ENV === 'production' && !env.JWT_SECRET) {
  throw new Error(
    'JWT_SECRET is required when NODE_ENV=production (min 32 characters)',
  );
}

/**
 * Secret used to sign admin JWTs. The development fallback is public
 * knowledge by design (it is in this repo), so it must never sign a
 * production token; production without JWT_SECRET fails at boot above.
 */
export const jwtSecret: string =
  env.JWT_SECRET ?? 'dev-only-insecure-jwt-secret-do-not-use-in-production';
export const usingDevJwtSecret = !env.JWT_SECRET;
