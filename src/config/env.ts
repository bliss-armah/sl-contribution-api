import 'dotenv/config';
import { z } from 'zod';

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
  PAYSTACK_SECRET_KEY: z.string().min(1).optional(),
  PAYSTACK_PUBLIC_KEY: z.string().min(1).optional(),
  ARKESEL_API_KEY: z.string().min(1).optional(),
  RESEND_API_KEY: z.string().min(1).optional(),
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
