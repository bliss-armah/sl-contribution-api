/**
 * Star Legends API, Supabase Edge Function port (Phases A2-A4).
 *
 * Single function `api`, verify_jwt off: this code does its own
 * HS256 role-claim auth, identical contract to the Fastify API in
 * src/ (which stays source of truth until cutover, Phase A6).
 *
 * A2: GET /health, POST /auth/login (admin), POST /users/login.
 * A3: every GET read route (campaigns, leaderboards, profiles,
 * settings, admin reads, refund list, reconciliation, status).
 * A4: money writes (contribution create/initialize, Paystack
 * webhook + credit, maker-checker refunds) ported 1:1 from
 * src/routes/{contributions,webhooks,refunds}.ts and
 * src/lib/{credit,refunds,paystack,money,receipts}.ts: same
 * transactions, atomic status guards, ledger entries, HMAC +
 * server-to-server verify, idempotency and error shapes.
 * Paths, shapes, status codes and error bodies match the Fastify
 * routes exactly.
 * A5: users/admin writes (register, profile, password, claim,
 * avatar to private Storage bucket served via /uploads/avatars,
 * admin campaign create/edit, settings kill switch, PII reveal
 * with fail-closed audit). Route parity complete.
 * A6: pg_cron sweepers (lost-webhook + refund recovery ported from
 * src/lib/sweep.ts, daily reconciliation, rate-window prune,
 * avatar orphan sweep) behind POST /internal/cron/:job, gated by
 * the SL_CRON_SECRET header (constant-time), single-flight via
 * cron_leases (migration 0009), batched with deadlines so a run
 * fits the Edge wall clock and the next tick continues the work.
 *
 * Invariants carried over unchanged:
 * - Direct Postgres via postgres-js + Drizzle (prepare:false,
 *   transaction pooler, TLS required). supabase-js/PostgREST is
 *   never used for data access: RLS is on with zero
 *   anon/authenticated grants, so this function's postgres
 *   connection is the only data path.
 * - Argon2id hashes verified at the original params (hash-wasm
 *   reads params from the encoded hash); dummy-hash verify for
 *   unknown emails so timing does not enumerate accounts.
 * - One generic 401 for unknown email / wrong password / inactive.
 * - JWT claims identical to @fastify/jwt output (sub, email, role,
 *   tv for users, iat, exp; admin 24h, user 7d), signed with the
 *   same JWT_SECRET so existing sessions survive cutover.
 * - Errors use { error: { code, message, details? } }; stack
 *   traces, SQL and bound params never reach clients or logs.
 * - Rate limits are DB-backed fixed windows (rate_limit_windows,
 *   migration 0007): isolates recycle per request, so in-memory
 *   windows proved ineffective live in A2 review. Per-route IP
 *   10/15min + per-account failure throttle 10/15min, same numbers
 *   as Fastify. Argon2 verifies are semaphore-bounded per isolate
 *   so concurrent logins cannot OOM the 256MB worker.
 */
import { argon2id, argon2Verify } from "npm:hash-wasm@4.12.0";
import { jwtVerify, SignJWT } from "npm:jose@6.1.0";
import postgres from "npm:postgres@3.4.7";
import { drizzle } from "npm:drizzle-orm@0.45.4/postgres-js";
import {
  and,
  asc,
  desc,
  eq,
  inArray,
  isNotNull,
  isNull,
  lt,
  or,
  sql,
} from "npm:drizzle-orm@0.45.4";
import {
  alias,
  bigint,
  boolean,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  uuid,
} from "npm:drizzle-orm@0.45.4/pg-core";
import { z } from "npm:zod@4.6.7";

// ---------------------------------------------------------------- env

const DATABASE_URL = Deno.env.get("DATABASE_URL") ?? "";
const JWT_SECRET = Deno.env.get("JWT_SECRET") ?? "";
const CORS_ORIGINS = (Deno.env.get("CORS_ORIGIN") ?? "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);
const UI_PROXY_SECRET = Deno.env.get("UI_PROXY_SECRET")?.trim() || undefined;
// Optional: absent means reconciliation reports configured:false,
// exactly like Fastify. Base URL is pinned exactly like
// src/config/env.ts: only https://api.paystack.co, anything else
// is a config problem (fail closed, never a silent fallback that
// could send the secret to a typo'd host or hit production from
// staging). Live keys are rejected unless explicitly allowed, so
// this staging function cannot quietly take a live secret.
const PAYSTACK_SECRET_KEY = Deno.env.get("PAYSTACK_SECRET_KEY")?.trim() ||
  undefined;
const PAYSTACK_API_BASE_URL = "https://api.paystack.co";
const paystackConfigProblems: string[] = [];
{
  const rawBase = Deno.env.get("PAYSTACK_API_BASE_URL")?.trim();
  if (rawBase && rawBase.replace(/\/+$/, "") !== PAYSTACK_API_BASE_URL) {
    paystackConfigProblems.push(
      "PAYSTACK_API_BASE_URL: must be https://api.paystack.co",
    );
  }
  if (
    PAYSTACK_SECRET_KEY?.startsWith("sk_live_") &&
    Deno.env.get("ALLOW_LIVE_PAYSTACK") !== "true"
  ) {
    paystackConfigProblems.push(
      "PAYSTACK_SECRET_KEY: live key requires ALLOW_LIVE_PAYSTACK=true",
    );
  }
}

// A4 money env, mirroring src/config/env.ts defaults/guards.
const PUBLIC_UI_URL = Deno.env.get("PUBLIC_UI_URL")?.trim() ||
  "http://localhost:3000";
// Explicit environment assertion (A4 review M4): production
// requires https UI URL + live Paystack key; staging requires a
// test key when payments are configured. Default staging so a
// missing secret can never silently behave as production.
const EDGE_ENV = Deno.env.get("EDGE_ENV")?.trim() || "staging";
function rateLimitEnv(name: string, fallback: number): number {
  const raw = Deno.env.get(name)?.trim();
  if (!raw) return fallback;
  const value = Number(raw);
  return Number.isInteger(value) && value >= 1 && value <= 100_000 ? value : -1;
}
const CONTRIBUTE_RATE_LIMIT_IP_PER_HOUR = rateLimitEnv(
  "CONTRIBUTE_RATE_LIMIT_IP_PER_HOUR",
  10,
);
const CONTRIBUTE_RATE_LIMIT_PHONE_PER_HOUR = rateLimitEnv(
  "CONTRIBUTE_RATE_LIMIT_PHONE_PER_HOUR",
  5,
);
// A6 cron: dedicated secret for POST /internal/cron/:job, sent by
// pg_cron (Vault 'sl_cron_secret') as x-sl-cron-secret. Required:
// without it the internal endpoints would be unauthenticated money
// triggers, so a missing/short value is a config problem (fail
// closed) rather than a silently open or silently dead sweeper.
const SL_CRON_SECRET = Deno.env.get("SL_CRON_SECRET")?.trim() || "";
// lib/sweep.ts min age, src/config/env.ts default 10 minutes.
const SWEEP_MIN_AGE_MINUTES = (() => {
  const raw = Deno.env.get("SWEEP_MIN_AGE_MINUTES")?.trim();
  if (!raw) return 10;
  const value = Number(raw);
  return Number.isInteger(value) && value >= 0 && value <= 10_080 ? value : -1;
})();
// Receipt channels send only when fully configured (lib/receipts.ts);
// absent = logged skipped, never fake-sent.
const ARKESEL_API_KEY = Deno.env.get("ARKESEL_API_KEY")?.trim() || undefined;
const ARKESEL_SENDER_ID = Deno.env.get("ARKESEL_SENDER_ID")?.trim() ||
  undefined;
const RESEND_API_KEY = Deno.env.get("RESEND_API_KEY")?.trim() || undefined;
const RECEIPT_FROM_EMAIL = Deno.env.get("RECEIPT_FROM_EMAIL")?.trim() ||
  Deno.env.get("RESEND_FROM_EMAIL")?.trim() || undefined;

// Field names only, never values, in logs and error responses.
const configProblems: string[] = [];
if (!DATABASE_URL) {
  configProblems.push("DATABASE_URL: required");
} else {
  try {
    const parsed = new URL(DATABASE_URL);
    if (parsed.protocol !== "postgres:" && parsed.protocol !== "postgresql:") {
      configProblems.push("DATABASE_URL: must be a postgres URL");
    }
  } catch {
    configProblems.push("DATABASE_URL: must be a valid URL");
  }
}
if (JWT_SECRET.length < 32) {
  configProblems.push("JWT_SECRET: required, min 32 characters");
}
if (CORS_ORIGINS.length === 0) configProblems.push("CORS_ORIGIN: required");
// A deployed function is production-like: Fastify requires the
// trusted-UI secret in production, so require it here too. Without
// it every UI visitor collapses into one rate-limit bucket.
if (!UI_PROXY_SECRET) {
  configProblems.push("UI_PROXY_SECRET: required");
} else if (UI_PROXY_SECRET.length < 32) {
  configProblems.push("UI_PROXY_SECRET: must be at least 32 characters");
}
configProblems.push(...paystackConfigProblems);
try {
  const publicUi = new URL(PUBLIC_UI_URL);
  if (EDGE_ENV === "production" && publicUi.protocol !== "https:") {
    configProblems.push("PUBLIC_UI_URL: must be an https URL in production");
  }
} catch {
  configProblems.push("PUBLIC_UI_URL: must be a valid URL");
}
if (EDGE_ENV !== "staging" && EDGE_ENV !== "production") {
  configProblems.push("EDGE_ENV: must be staging or production");
}
if (EDGE_ENV === "production") {
  if (!PAYSTACK_SECRET_KEY?.startsWith("sk_live_")) {
    configProblems.push(
      "PAYSTACK_SECRET_KEY: production requires a live secret key",
    );
  }
} else if (PAYSTACK_SECRET_KEY?.startsWith("sk_live_")) {
  // Already covered by ALLOW_LIVE_PAYSTACK guard above; staging
  // with an explicit allow is a deliberate, visible choice.
}
if (CONTRIBUTE_RATE_LIMIT_IP_PER_HOUR < 0) {
  configProblems.push(
    "CONTRIBUTE_RATE_LIMIT_IP_PER_HOUR: must be an integer 1..100000",
  );
}
// Cron config problems fail ONLY /health + /internal/cron/* (A6
// review M1): a missing/rotated cron secret must never take the
// public API or payments down with it.
const cronConfigProblems: string[] = [];
if (SL_CRON_SECRET.length < 32) {
  cronConfigProblems.push("SL_CRON_SECRET: required, at least 32 characters");
}
if (SWEEP_MIN_AGE_MINUTES < 0) {
  cronConfigProblems.push(
    "SWEEP_MIN_AGE_MINUTES: must be an integer 0..10080",
  );
}
if (CONTRIBUTE_RATE_LIMIT_PHONE_PER_HOUR < 0) {
  configProblems.push(
    "CONTRIBUTE_RATE_LIMIT_PHONE_PER_HOUR: must be an integer 1..100000",
  );
}

// ------------------------------------------------------------- schema
// Table definitions for the A2+A3 routes. Column names/types
// mirror src/db/schema.ts.

const admins = pgTable("admins", {
  id: uuid("id").primaryKey().defaultRandom(),
  email: text("email").notNull().unique(),
  passwordHash: text("password_hash").notNull(),
  displayName: text("display_name").notNull(),
  isActive: boolean("is_active").notNull().default(true),
});

const users = pgTable("users", {
  id: uuid("id").primaryKey().defaultRandom(),
  email: text("email").notNull(),
  passwordHash: text("password_hash").notNull(),
  displayName: text("display_name").notNull(),
  username: text("username").notNull(),
  avatarUrl: text("avatar_url"),
  leaderboardOptOut: boolean("leaderboard_opt_out").notNull().default(false),
  isActive: boolean("is_active").notNull().default(true),
  tokenVersion: integer("token_version").notNull().default(0),
  createdAt: timestamp("created_at", { withTimezone: true })
    .notNull()
    .defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true })
    .notNull()
    .defaultNow(),
});

const auditLog = pgTable("audit_log", {
  id: uuid("id").primaryKey().defaultRandom(),
  adminId: uuid("admin_id"),
  action: text("action").notNull(),
  entityType: text("entity_type").notNull(),
  entityId: uuid("entity_id"),
  metadata: jsonb("metadata"),
  ipAddress: text("ip_address"),
  createdAt: timestamp("created_at", { withTimezone: true })
    .notNull()
    .defaultNow(),
});

// A3 read tables. Enums are text here: reads only compare values.
const campaigns = pgTable("campaigns", {
  id: uuid("id").primaryKey().defaultRandom(),
  slug: text("slug").notNull(),
  title: text("title").notNull(),
  story: text("story").notNull(),
  photoUrl: text("photo_url"),
  category: text("category"),
  targetPesewas: bigint("target_pesewas", { mode: "number" }).notNull(),
  status: text("status").notNull(),
  deadline: timestamp("deadline", { withTimezone: true }),
  createdByAdminId: uuid("created_by_admin_id").notNull(),
  closedAt: timestamp("closed_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull()
    .defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull()
    .defaultNow(),
});

const contributions = pgTable("contributions", {
  id: uuid("id").primaryKey().defaultRandom(),
  campaignId: uuid("campaign_id").notNull(),
  userId: uuid("user_id"),
  reference: text("reference").notNull(),
  idempotencyKey: text("idempotency_key").notNull(),
  contributorName: text("contributor_name").notNull(),
  contributorPhone: text("contributor_phone").notNull(),
  contributorEmail: text("contributor_email"),
  isAnonymous: boolean("is_anonymous").notNull().default(false),
  message: text("message"),
  amountPesewas: bigint("amount_pesewas", { mode: "number" }).notNull(),
  chargedPesewas: bigint("charged_pesewas", { mode: "number" }).notNull(),
  currency: text("currency").notNull().default("GHS"),
  status: text("status").notNull(),
  paidAt: timestamp("paid_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull()
    .defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull()
    .defaultNow(),
});

const paymentTransactions = pgTable("payment_transactions", {
  id: uuid("id").primaryKey().defaultRandom(),
  contributionId: uuid("contribution_id").notNull(),
  provider: text("provider").notNull().default("paystack"),
  providerReference: text("provider_reference").notNull(),
  channel: text("channel"),
  authorizationUrl: text("authorization_url"),
  status: text("status").notNull(),
  chargedPesewas: bigint("charged_pesewas", { mode: "number" }).notNull(),
  providerFeePesewas: bigint("provider_fee_pesewas", { mode: "number" }),
  netPesewas: bigint("net_pesewas", { mode: "number" }),
  currency: text("currency").notNull().default("GHS"),
  rawResponse: jsonb("raw_response"),
  verifiedAt: timestamp("verified_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull()
    .defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull()
    .defaultNow(),
});

// A4 money tables. entry_type/status are enums in Postgres; text
// here compares/inserts the same values (DB enforces the enum).
const ledgerEntries = pgTable("ledger_entries", {
  id: uuid("id").primaryKey().defaultRandom(),
  campaignId: uuid("campaign_id").notNull(),
  contributionId: uuid("contribution_id"),
  entryType: text("entry_type").notNull(),
  amountPesewas: bigint("amount_pesewas", { mode: "number" }).notNull(),
  currency: text("currency").notNull().default("GHS"),
  metadata: jsonb("metadata"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull()
    .defaultNow(),
});

const webhookEvents = pgTable("webhook_events", {
  id: uuid("id").primaryKey().defaultRandom(),
  provider: text("provider").notNull().default("paystack"),
  eventId: text("event_id"),
  eventType: text("event_type").notNull(),
  providerReference: text("provider_reference"),
  payloadHash: text("payload_hash"),
  payload: jsonb("payload").notNull(),
  signatureValid: boolean("signature_valid"),
  processedAt: timestamp("processed_at", { withTimezone: true }),
  processingError: text("processing_error"),
  receivedAt: timestamp("received_at", { withTimezone: true }).notNull()
    .defaultNow(),
});

const disputes = pgTable("disputes", {
  id: uuid("id").primaryKey().defaultRandom(),
  provider: text("provider").notNull().default("paystack"),
  providerDisputeId: text("provider_dispute_id"),
  transactionReference: text("transaction_reference"),
  contributionId: uuid("contribution_id"),
  amountPesewas: bigint("amount_pesewas", { mode: "number" }),
  currency: text("currency").notNull().default("GHS"),
  reason: text("reason"),
  status: text("status").notNull(),
  resolution: text("resolution"),
  raw: jsonb("raw"),
  resolvedAt: timestamp("resolved_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull()
    .defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull()
    .defaultNow(),
});

const refunds = pgTable("refunds", {
  id: uuid("id").primaryKey().defaultRandom(),
  contributionId: uuid("contribution_id").notNull(),
  paymentTransactionId: uuid("payment_transaction_id"),
  amountPesewas: bigint("amount_pesewas", { mode: "number" }).notNull(),
  feeKeptPesewas: bigint("fee_kept_pesewas", { mode: "number" }),
  providerRefundId: text("provider_refund_id"),
  providerReference: text("provider_reference"),
  providerRefundReference: text("provider_refund_reference"),
  providerStatus: text("provider_status"),
  status: text("status").notNull(),
  reason: text("reason").notNull(),
  rejectReason: text("reject_reason"),
  failureReason: text("failure_reason"),
  initiatedByAdminId: uuid("initiated_by_admin_id").notNull(),
  approvedByAdminId: uuid("approved_by_admin_id"),
  rejectedByAdminId: uuid("rejected_by_admin_id"),
  decidedAt: timestamp("decided_at", { withTimezone: true }),
  completedAt: timestamp("completed_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull()
    .defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull()
    .defaultNow(),
});

const platformSettings = pgTable("platform_settings", {
  key: text("key").primaryKey(),
  value: jsonb("value").notNull(),
  updatedByAdminId: uuid("updated_by_admin_id"),
  createdAt: timestamp("created_at", { withTimezone: true })
    .notNull()
    .defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true })
    .notNull()
    .defaultNow(),
});

// One client per isolate, capped small: many isolates share the
// transaction pooler. prepare:false is required on port 6543.
let db: ReturnType<typeof drizzle> | undefined;
function getDb() {
  if (!db) {
    const client = postgres(DATABASE_URL, {
      prepare: false,
      max: 2,
      idle_timeout: 20,
      connect_timeout: 10,
      // TLS always, even if a rotated secret drops sslmode.
      ssl: "require",
      onnotice: () => {},
      connection: { statement_timeout: 10000 },
    });
    db = drizzle(client);
  }
  return db;
}

// ------------------------------------------------------------- errors

class ApiError extends Error {
  retryAfterSeconds?: number;
  constructor(
    readonly statusCode: number,
    readonly code: string,
    message: string,
    readonly details?: unknown,
  ) {
    super(message);
  }
}

const unauthorized = (message: string) =>
  new ApiError(401, "UNAUTHORIZED", message);
const rateLimited = (retryAfterSeconds: number = 15 * 60) => {
  const error = new ApiError(
    429,
    "RATE_LIMITED",
    "Too many requests, please try again later",
  );
  error.retryAfterSeconds = retryAfterSeconds;
  return error;
};

function errorBody(code: string, message: string, details?: unknown) {
  return details === undefined
    ? { error: { code, message } }
    : { error: { code, message, details } };
}

function scrubLogText(text: string): string {
  return text
    .replace(/\nparams:[\s\S]*$/i, "")
    .replace(/\$argon2[^\s'"]+/g, "[redacted-hash]")
    .replace(/postgres(?:ql)?:\/\/[^\s'"]+/gi, "[redacted-db-url]");
}

/**
 * Log-safe error summary. Drizzle/postgres-js errors embed SQL and
 * bound params (password hashes, emails); withhold message/stack
 * for DB errors entirely, scrub hashes and DB URLs everywhere else.
 */
function logError(error: unknown, context: string): void {
  let summary: Record<string, unknown>;
  if (typeof error === "object" && error !== null) {
    const record = error as Record<string, unknown>;
    const cause = record.cause as Record<string, unknown> | undefined;
    const code = typeof record.code === "string"
      ? record.code
      : typeof cause?.code === "string"
      ? cause.code
      : undefined;
    const isDbError = (rec: Record<string, unknown>): boolean =>
      "query" in rec || "params" in rec ||
      (typeof rec.code === "string" && /^[0-9A-Z]{5}$/.test(rec.code) &&
        ("severity" in rec || "detail" in rec || "constraint" in rec)) ||
      (typeof rec.cause === "object" && rec.cause !== null &&
        isDbError(rec.cause as Record<string, unknown>));
    summary = {
      context,
      type: typeof record.name === "string" ? record.name : "Error",
      ...(isDbError(record)
        ? {
          message: "Database query failed (query and params withheld)",
          ...(code ? { code } : {}),
        }
        : {
          message: scrubLogText(String(record.message ?? "Unknown error")),
        }),
    };
  } else {
    summary = { context, type: "Error", message: scrubLogText(String(error)) };
  }
  console.error(JSON.stringify({ level: "error", ...summary }));
}

// --------------------------------------------------------- rate limit
// DB-backed fixed windows, atomically incremented. Same numbers as
// Fastify: per-route IP 10/15min, per-account failures 10/15min.

const WINDOW_SECONDS = 15 * 60;

/**
 * Count one attempt in the current fixed window; returns the new
 * count. Expired windows reset in the same upsert.
 */
async function countAttempt(
  key: string,
  windowSeconds: number = WINDOW_SECONDS,
): Promise<number> {
  const rows = await getDb().execute(sql`
    insert into rate_limit_windows (key, count, window_start)
    values (${key}, 1, now())
    on conflict (key) do update set
      count = case
        when rate_limit_windows.window_start
             <= now() - make_interval(secs => ${windowSeconds})
        then 1
        else rate_limit_windows.count + 1
      end,
      window_start = case
        when rate_limit_windows.window_start
             <= now() - make_interval(secs => ${windowSeconds})
        then now()
        else rate_limit_windows.window_start
      end
    returning count
  `);
  const row = (rows as unknown as Array<{ count: number }>)[0];
  // Opportunistic prune so per-IP keys cannot grow the table
  // forever. Probabilistic (A4 review M3): a DELETE on every
  // attempt amplifies unauthenticated floods into DB writes.
  if (Math.random() < 0.01) {
    await getDb().execute(sql`
      delete from rate_limit_windows
      where window_start <= now() - interval '1 day'
    `).catch(() => {});
  }
  return row?.count ?? 1;
}

/** Current attempt count without incrementing (0 when expired). */
async function attemptCount(
  key: string,
  windowSeconds: number,
): Promise<number> {
  const rows = await getDb().execute(sql`
    select count from rate_limit_windows
    where key = ${key}
      and window_start > now() - make_interval(secs => ${windowSeconds})
  `);
  const row = (rows as unknown as Array<{ count: number }>)[0];
  return row?.count ?? 0;
}

/** Current failure count without incrementing (0 when expired). */
async function failureCount(key: string): Promise<number> {
  const rows = await getDb().execute(sql`
    select count from rate_limit_windows
    where key = ${key}
      and window_start > now() - make_interval(secs => ${WINDOW_SECONDS})
  `);
  const row = (rows as unknown as Array<{ count: number }>)[0];
  return row?.count ?? 0;
}

async function clearWindow(key: string): Promise<void> {
  await getDb().execute(sql`
    delete from rate_limit_windows where key = ${key}
  `);
}

// -------------------------------------------------------- cron lease
// Single-flight for internal jobs + reconciliation (migration
// 0009): atomic claim of a lease row; overlapping pg_cron ticks,
// manual invokes and admin reconciliation cannot run the same job
// concurrently. A crashed holder's lease expires on its own. The
// token makes release safe against a lease that already expired
// and was re-claimed by someone else.

async function acquireLease(
  job: string,
  leaseSeconds: number,
): Promise<string | null> {
  const token = crypto.randomUUID();
  const rows = await getDb().execute(sql`
    insert into cron_leases (job, token, locked_until, updated_at)
    values (${job}, ${token}, now() + make_interval(secs => ${leaseSeconds}), now())
    on conflict (job) do update set
      token = excluded.token,
      locked_until = excluded.locked_until,
      updated_at = now()
    where cron_leases.locked_until <= now()
    returning token
  `);
  const row = (rows as unknown as Array<{ token: string }>)[0];
  return row?.token === token ? token : null;
}

async function releaseLease(job: string, token: string): Promise<void> {
  await getDb().execute(sql`
    delete from cron_leases where job = ${job} and token = ${token}
  `).catch(() => {});
}

// ---------------------------------------------------------- client IP
// Mirrors lib/client-ip.ts: x-sl-client-ip is trusted only when
// x-sl-ui-secret matches UI_PROXY_SECRET (timing-safe via SHA-256
// digests). Otherwise x-forwarded-for decides: live-tested
// 2026-12-15, the platform overwrites it with the real client IP
// (spoofed value did not reach audit_log), so the first hop is the
// platform's value, not the caller's.

function isIp(value: string): boolean {
  // IPv4: four octets, no leading zeros (canonical form only, so
  // one address cannot mint multiple rate-limit buckets).
  const v4 = value.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    return v4.slice(1).every((part) =>
      Number(part) <= 255 && String(Number(part)) === part
    );
  }
  // IPv6: groups of 1-4 hex digits, at most one :: compression,
  // 8 groups uncompressed. Zone IDs rejected.
  if (!value.includes(":") || value.includes("%")) return false;
  const halves = value.split("::");
  if (halves.length > 2) return false;
  const groups = (part: string) => (part === "" ? [] : part.split(":"));
  const left = groups(halves[0]);
  const right = halves.length === 2 ? groups(halves[1]) : null;
  const validGroup = (g: string) => /^[0-9a-f]{1,4}$/.test(g);
  if (!left.every(validGroup)) return false;
  if (right === null) return left.length === 8;
  return right.every(validGroup) && left.length + right.length < 8;
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value),
  );
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function secretMatches(
  presented: string | null,
  expected: string | undefined = UI_PROXY_SECRET,
): Promise<boolean> {
  if (!expected || !presented) return false;
  const [a, b] = await Promise.all([
    sha256Hex(presented),
    sha256Hex(expected),
  ]);
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/** Platform IP only, never the trusted-UI claimed IP. Webhook
 * rate limiting/audit use this (A4 review M3): Fastify keys the
 * webhook limit on request.ip, so the UI secret cannot rotate
 * webhook buckets or forge webhook audit IPs. */
/**
 * Canonical IP spelling (A3 should-fix, client-IP normalization):
 * IPv4 is already canonical-only in isIp; IPv6 variants of one
 * address (expanded zeros, :: placement, leading zeros, case) must
 * collapse to one rate-limit bucket / audit value. Returns null
 * for anything isIp rejects.
 */
function normalizeIp(value: string): string | null {
  const v = value.trim().toLowerCase();
  // IPv4-mapped dotted form collapses to the IPv4 bucket.
  const mapped = v.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (mapped) return isIp(mapped[1]) ? mapped[1] : null;
  if (!isIp(v)) return null;
  if (!v.includes(":")) return v;
  const halves = v.split("::");
  const parse = (part: string) =>
    part === "" ? [] : part.split(":").map((g) => parseInt(g, 16));
  const left = parse(halves[0]);
  const right = halves.length === 2 ? parse(halves[1]) : [];
  const groups = halves.length === 2
    ? [...left, ...Array(8 - left.length - right.length).fill(0), ...right]
    : left;
  // ::ffff:xxxx:xxxx is the same host as the dotted IPv4.
  if (
    groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff
  ) {
    return `${groups[6] >> 8}.${groups[6] & 255}.${groups[7] >> 8}.${
      groups[7] & 255
    }`;
  }
  // IPv4-mapped/compatible tail stays hex-canonical; one spelling.
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (groups[i] !== 0) {
      i += 1;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j += 1;
    if (j - i > bestLen) {
      bestLen = j - i;
      bestStart = i;
    }
    i = j;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestLen < 2) return hex.join(":");
  const head = hex.slice(0, bestStart).join(":");
  const tail = hex.slice(bestStart + bestLen).join(":");
  return `${head}::${tail}`;
}

function resolvePlatformIp(req: Request): string {
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    const first = forwarded.split(",")[0];
    const normalized = first ? normalizeIp(first) : null;
    if (normalized) return normalized;
  }
  return "unknown";
}

async function resolveClientIp(req: Request): Promise<string> {
  if (await secretMatches(req.headers.get("x-sl-ui-secret"))) {
    const claimed = req.headers.get("x-sl-client-ip");
    const normalized = claimed ? normalizeIp(claimed) : null;
    if (normalized) return normalized;
  }
  return resolvePlatformIp(req);
}

// --------------------------------------------------------------- auth

// Verified against when the email does not exist, so response
// timing does not reveal whether an account exists. Same dummy as
// the Fastify routes; not a real credential.
const DUMMY_HASH =
  "$argon2id$v=19$m=65536,t=3,p=4$QlyGSohBV5G15UVDEmE2aA$XCtAkDtYDF5F/u3VbKl+ckDZ3BrBfKo1ovgnnXUbvN0";

// Bound concurrent argon2 verifies per isolate: each allocates
// ~64MiB WASM memory, so unbounded concurrency can OOM the 256MB
// worker and 546 legitimate logins. Excess queues briefly, then
// gets the contract 429.
const ARGON_MAX_CONCURRENT = 2;
const ARGON_MAX_QUEUE = 8;
let argonActive = 0;
const argonQueue: Array<() => void> = [];

async function runArgon<T>(fn: () => Promise<T>): Promise<T> {
  if (argonActive >= ARGON_MAX_CONCURRENT) {
    if (argonQueue.length >= ARGON_MAX_QUEUE) throw rateLimited();
    await new Promise<void>((resolve) => argonQueue.push(resolve));
  }
  argonActive += 1;
  try {
    return await fn();
  } finally {
    argonActive -= 1;
    argonQueue.shift()?.();
  }
}

async function verifyPassword(
  hash: string,
  password: string,
): Promise<boolean> {
  try {
    return await runArgon(() => argon2Verify({ password, hash }));
  } catch (error) {
    if (error instanceof ApiError) throw error;
    return false;
  }
}

const jwtKey = new TextEncoder().encode(JWT_SECRET);

async function signToken(
  claims: Record<string, unknown>,
  expiresIn: string,
): Promise<string> {
  return await new SignJWT(claims)
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setIssuedAt()
    .setExpirationTime(expiresIn)
    .sign(jwtKey);
}

// Admin login body: src/routes/auth.ts loginBody (email validated
// as-is, normalized after parse; Fastify bodyLimit caps size).
const adminLoginBody = z.object({
  email: z.email().max(254),
  password: z.string().min(1).max(200),
});

// User login body: src/routes/users.ts loginBody (email trimmed +
// lowercased by schema, password min 1 at login; min 8 is
// register-only).
const userLoginBody = z.object({
  email: z.string().trim().toLowerCase().pipe(z.email().max(254)),
  password: z.string().min(1).max(200),
});

async function adminLogin(req: Request, clientIp: string): Promise<unknown> {
  const input = adminLoginBody.parse(await readJsonBody(req));
  const normalizedEmail = input.email.trim().toLowerCase();
  const throttleKey = `admin-login:${normalizedEmail}`;
  if (await failureCount(throttleKey) >= 10) throw rateLimited();

  const [admin] = await getDb()
    .select()
    .from(admins)
    .where(eq(admins.email, normalizedEmail))
    .limit(1);

  const passwordOk = await verifyPassword(
    admin?.passwordHash ?? DUMMY_HASH,
    input.password,
  );

  // One generic message for unknown email, wrong password, and
  // deactivated accounts: no user enumeration.
  if (!admin || !admin.isActive || !passwordOk) {
    await countAttempt(throttleKey);
    throw unauthorized("Invalid email or password");
  }
  await clearWindow(throttleKey);

  const token = await signToken(
    { sub: admin.id, email: admin.email, role: "admin" },
    "24h",
  );

  // Best-effort audit, same as lib/audit.ts: failure is logged
  // loudly but never fails the login it describes.
  try {
    await getDb().insert(auditLog).values({
      adminId: admin.id,
      action: "admin.login",
      entityType: "admin",
      entityId: admin.id,
      ipAddress: clientIp,
    });
  } catch (error) {
    logError(error, "audit log write failed (admin.login)");
  }

  return {
    token,
    admin: { id: admin.id, email: admin.email, displayName: admin.displayName },
  };
}

async function userLogin(req: Request): Promise<unknown> {
  const input = userLoginBody.parse(await readJsonBody(req));
  const throttleKey = `login:${input.email}`;
  if (await failureCount(throttleKey) >= 10) throw rateLimited();

  const [user] = await getDb()
    .select()
    .from(users)
    .where(sql`lower(${users.email}) = ${input.email}`)
    .limit(1);

  const passwordOk = await verifyPassword(
    user?.passwordHash ?? DUMMY_HASH,
    input.password,
  );

  if (!user || !user.isActive || !passwordOk) {
    await countAttempt(throttleKey);
    throw unauthorized("Invalid email or password");
  }
  await clearWindow(throttleKey);

  const token = await signToken(
    { sub: user.id, email: user.email, role: "user", tv: user.tokenVersion },
    "7d",
  );

  return {
    token,
    user: {
      id: user.id,
      email: user.email,
      displayName: user.displayName,
      username: user.username,
      avatarUrl: user.avatarUrl,
      leaderboardOptOut: user.leaderboardOptOut,
      createdAt: user.createdAt.toISOString(),
    },
  };
}

// ---------------------------------------------------------- A3 reads
// Read routes ported 1:1 from src/routes/*.ts + src/lib/*.ts.
// Shapes, status codes, masking and privacy rules are identical to
// Fastify; see each Fastify lib for the rationale. Reveal landed in
// A5 below; avatar bytes serve from Storage in the A5 section.

const notFound = (message = "Not found") =>
  new ApiError(404, "NOT_FOUND", message);

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

interface TokenPayload {
  sub?: unknown;
  email?: unknown;
  role?: unknown;
  tv?: unknown;
}

async function verifyRole(
  req: Request,
  role: "admin" | "user",
): Promise<{ sub: string; tv: number }> {
  const header = req.headers.get("authorization") ?? "";
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match) throw unauthorized("Invalid or expired token");
  let payload: TokenPayload;
  try {
    const verified = await jwtVerify(match[1].trim(), jwtKey, {
      algorithms: ["HS256"],
      requiredClaims: ["exp"],
    });
    payload = verified.payload as TokenPayload;
  } catch {
    throw unauthorized("Invalid or expired token");
  }
  if (
    payload.role !== role || typeof payload.sub !== "string" ||
    !UUID_RE.test(payload.sub)
  ) {
    throw unauthorized("Invalid or expired token");
  }
  if (
    payload.tv !== undefined &&
    (typeof payload.tv !== "number" || !Number.isInteger(payload.tv))
  ) {
    throw unauthorized("Invalid or expired token");
  }
  return { sub: payload.sub, tv: payload.tv ?? 0 };
}

/** lib/auth.ts authenticate: role + still-active admin, every request. */
async function authenticateAdmin(req: Request) {
  const { sub } = await verifyRole(req, "admin");
  const [admin] = await getDb()
    .select({
      id: admins.id,
      email: admins.email,
      displayName: admins.displayName,
      isActive: admins.isActive,
    })
    .from(admins)
    .where(eq(admins.id, sub))
    .limit(1);
  if (!admin || !admin.isActive) {
    throw unauthorized("Invalid or expired token");
  }
  return { id: admin.id, email: admin.email, displayName: admin.displayName };
}

/** lib/auth.ts authenticateUser: role + active + token version. */
async function authenticateUser(req: Request) {
  const { sub, tv } = await verifyRole(req, "user");
  const [user] = await getDb()
    .select({
      id: users.id,
      email: users.email,
      displayName: users.displayName,
      username: users.username,
      avatarUrl: users.avatarUrl,
      leaderboardOptOut: users.leaderboardOptOut,
      isActive: users.isActive,
      tokenVersion: users.tokenVersion,
      createdAt: users.createdAt,
    })
    .from(users)
    .where(eq(users.id, sub))
    .limit(1);
  if (!user || !user.isActive || tv !== user.tokenVersion) {
    throw unauthorized("Invalid or expired token");
  }
  return user;
}

/** Query object like Fastify's: repeated keys become arrays. */
function queryObject(url: URL): Record<string, unknown> {
  const out: Record<string, unknown> = Object.create(null);
  for (const [key, value] of url.searchParams) {
    if (Object.hasOwn(out, key)) {
      const prev = out[key];
      out[key] = Array.isArray(prev) ? [...prev, value] : [prev, value];
    } else {
      out[key] = value;
    }
  }
  return out;
}

// lib/pagination.ts: default 50, clamp 200 / offset 100k, bad = 400.
const paginationQuery = z.object({
  limit: z.coerce.number().int().min(1).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});
function parsePagination(query: Record<string, unknown>) {
  const parsed = paginationQuery.parse(query ?? {});
  return {
    limit: Math.min(parsed.limit, 200),
    offset: Math.min(parsed.offset, 100_000),
  };
}

const slugParams = z.object({ slug: z.string().min(1).max(200) });
const usernameParams = z.object({ username: z.string().min(1).max(30) });
const referenceParams = z.object({
  reference: z.string().min(1).max(100),
});
const periodQuery = z.object({
  period: z.enum(["all", "month"]).default("all"),
});

// lib/pii.ts masking, identical.
function maskPhone(phone: string): string {
  const digits = phone.replace(/\D/g, "");
  if (digits.length <= 4) return "•••";
  const last4 = digits.slice(-4);
  const prefix = digits.startsWith("233") ? "233" : digits.slice(0, 3);
  return `${prefix}•••${last4}`;
}
function maskEmail(email: string | null): string | null {
  if (!email) return null;
  const at = email.indexOf("@");
  if (at <= 0) return "•••";
  return `${email[0]}•••@${email.slice(at + 1)}`;
}

// lib/settings.ts getContributionsEnabled: absent = enabled,
// malformed = fail closed + throttled audit flag.
async function getContributionsEnabled(): Promise<boolean> {
  const [row] = await getDb()
    .select({ value: platformSettings.value })
    .from(platformSettings)
    .where(eq(platformSettings.key, "contributions_enabled"))
    .limit(1);
  if (!row) return true;
  if (typeof row.value === "boolean") return row.value;
  // DB-backed throttle (per-isolate state resets every request on
  // Edge): insert only when no malformed-value audit row exists in
  // the last hour, so public GET /settings cannot flood audit_log
  // while the kill-switch value stays corrupt.
  try {
    await getDb().execute(sql`
      insert into audit_log (admin_id, action, entity_type, metadata)
      select null, 'settings.malformed_value', 'platform_settings',
        ${
      JSON.stringify({
        key: "contributions_enabled",
        valueType: Array.isArray(row.value) ? "array" : typeof row.value,
        effect: "contributions_paused_fail_closed",
      })
    }::jsonb
      where not exists (
        select 1 from audit_log
        where action = 'settings.malformed_value'
          and created_at > now() - interval '1 hour'
      )
    `);
  } catch {
    // Fail-closed answer stands even if the audit write fails.
  }
  return false;
}

// lib/campaigns.ts read model.
function campaignQuery() {
  return getDb()
    .select({
      campaign: campaigns,
      raisedAmountPesewas: sql<
        number
      >`coalesce(sum(${contributions.amountPesewas}), 0)::bigint`,
      contributorCount: sql<number>`count(${contributions.id})::int`,
    })
    .from(campaigns)
    .leftJoin(
      contributions,
      and(
        eq(contributions.campaignId, campaigns.id),
        eq(contributions.status, "success"),
      ),
    )
    .groupBy(campaigns.id);
}

// deno-lint-ignore no-explicit-any
function campaignToResponse(row: any) {
  const c = row.campaign;
  return {
    id: c.id,
    slug: c.slug,
    title: c.title,
    story: c.story,
    photoUrl: c.photoUrl,
    category: c.category,
    targetAmountPesewas: Number(c.targetPesewas),
    raisedAmountPesewas: Number(row.raisedAmountPesewas),
    contributorCount: Number(row.contributorCount),
    deadline: c.deadline ? c.deadline.toISOString() : null,
    status: c.status,
    createdAt: c.createdAt.toISOString(),
    updatedAt: c.updatedAt.toISOString(),
  };
}

// lib/contributions.ts recentContributors: anonymous fully masked.
async function recentContributors(campaignId: string) {
  const rows = await getDb()
    .select({
      contributorName: contributions.contributorName,
      isAnonymous: contributions.isAnonymous,
      message: contributions.message,
      amountPesewas: contributions.amountPesewas,
      createdAt: contributions.createdAt,
    })
    .from(contributions)
    .where(
      and(
        eq(contributions.campaignId, campaignId),
        eq(contributions.status, "success"),
      ),
    )
    .orderBy(
      desc(sql`coalesce(${contributions.paidAt}, ${contributions.createdAt})`),
    )
    .limit(20);
  return rows.map((row) => ({
    name: row.isAnonymous ? "Anonymous" : row.contributorName,
    amountPesewas: Number(row.amountPesewas),
    message: row.isAnonymous ? null : row.message,
    createdAt: row.createdAt.toISOString(),
  }));
}

// lib/contributions.ts adminContributions: masked PII, fee drift.
async function adminContributions(
  campaignId: string,
  pagination: { limit: number; offset: number },
) {
  const [countRow] = await getDb()
    .select({ total: sql<number>`count(*)::int` })
    .from(contributions)
    .where(eq(contributions.campaignId, campaignId));
  const total = Number(countRow?.total ?? 0);
  const rows = await getDb()
    .select()
    .from(contributions)
    .where(eq(contributions.campaignId, campaignId))
    .orderBy(desc(contributions.createdAt))
    .limit(pagination.limit)
    .offset(pagination.offset);
  if (rows.length === 0) return { contributions: [], total };
  const txRows = await getDb()
    .select({
      contributionId: paymentTransactions.contributionId,
      feePesewas: paymentTransactions.providerFeePesewas,
    })
    .from(paymentTransactions)
    .where(
      inArray(
        paymentTransactions.contributionId,
        rows.map((row) => row.id),
      ),
    )
    .orderBy(desc(paymentTransactions.createdAt));
  const feeByContribution = new Map<string, number | null>();
  for (const tx of txRows) {
    if (!feeByContribution.has(tx.contributionId)) {
      feeByContribution.set(
        tx.contributionId,
        tx.feePesewas === null ? null : Number(tx.feePesewas),
      );
    }
  }
  return {
    total,
    contributions: rows.map((row) => {
      const amountPesewas = Number(row.amountPesewas);
      const chargedPesewas = Number(row.chargedPesewas);
      const feePesewas = feeByContribution.get(row.id) ?? null;
      return {
        id: row.id,
        reference: row.reference,
        name: row.contributorName,
        phone: maskPhone(row.contributorPhone),
        email: maskEmail(row.contributorEmail),
        anonymous: row.isAnonymous,
        message: row.message,
        amountPesewas,
        chargedPesewas,
        feePesewas,
        feeDrift: row.status === "success" && feePesewas !== null &&
          Math.abs(chargedPesewas - feePesewas - amountPesewas) > 1,
        status: row.status,
        createdAt: row.createdAt.toISOString(),
        paidAt: row.paidAt ? row.paidAt.toISOString() : null,
      };
    }),
  };
}

// lib/users.ts badges/stats/totals/leaderboard.
function computeBadges(totalGivenPesewas: number, contributionCount: number) {
  return [
    {
      id: "first_contribution",
      label: "First contribution",
      earned: contributionCount >= 1,
    },
    {
      id: "total_100",
      label: "GHc100 given",
      earned: totalGivenPesewas >= 10_000,
    },
    {
      id: "total_500",
      label: "GHc500 given",
      earned: totalGivenPesewas >= 50_000,
    },
    {
      id: "total_1000",
      label: "GHc1000 given",
      earned: totalGivenPesewas >= 100_000,
    },
    { id: "count_5", label: "5 contributions", earned: contributionCount >= 5 },
    {
      id: "count_10",
      label: "10 contributions",
      earned: contributionCount >= 10,
    },
  ];
}

async function userStats(user: { id: string; createdAt: Date }) {
  const [row] = await getDb()
    .select({
      totalGivenPesewas: sql<
        number
      >`coalesce(sum(${contributions.amountPesewas}), 0)::bigint`,
      contributionCount: sql<number>`count(${contributions.id})::int`,
      campaignsSupported: sql<
        number
      >`count(distinct ${contributions.campaignId})::int`,
    })
    .from(contributions)
    .where(
      and(
        eq(contributions.userId, user.id),
        eq(contributions.status, "success"),
      ),
    );
  const totalGivenPesewas = Number(row?.totalGivenPesewas ?? 0);
  const contributionCount = Number(row?.contributionCount ?? 0);
  return {
    totalGivenPesewas,
    contributionCount,
    campaignsSupported: Number(row?.campaignsSupported ?? 0),
    memberSince: user.createdAt.toISOString(),
    badges: computeBadges(totalGivenPesewas, contributionCount),
  };
}

async function publicUserTotals(userId: string) {
  const [row] = await getDb()
    .select({
      totalGivenPesewas: sql<
        number
      >`coalesce(sum(${contributions.amountPesewas}), 0)::bigint`,
      contributionCount: sql<number>`count(${contributions.id})::int`,
    })
    .from(contributions)
    .where(
      and(
        eq(contributions.userId, userId),
        eq(contributions.status, "success"),
        eq(contributions.isAnonymous, false),
      ),
    );
  return {
    totalGivenPesewas: Number(row?.totalGivenPesewas ?? 0),
    contributionCount: Number(row?.contributionCount ?? 0),
  };
}

async function leaderboard(options: {
  period: "all" | "month";
  campaignId?: string;
}) {
  const paidInstant =
    sql`coalesce(${contributions.paidAt}, ${contributions.createdAt})`;
  // deno-lint-ignore no-explicit-any
  const conditions: any[] = [
    eq(contributions.status, "success"),
    eq(contributions.isAnonymous, false),
    eq(users.leaderboardOptOut, false),
    eq(users.isActive, true),
  ];
  if (options.campaignId) {
    conditions.push(eq(contributions.campaignId, options.campaignId));
  }
  if (options.period === "month") {
    conditions.push(
      sql`(${paidInstant} AT TIME ZONE 'Africa/Accra') >= date_trunc('month', now() AT TIME ZONE 'Africa/Accra')`,
      sql`(${paidInstant} AT TIME ZONE 'Africa/Accra') < date_trunc('month', now() AT TIME ZONE 'Africa/Accra') + interval '1 month'`,
    );
  }
  const total = sql<number>`sum(${contributions.amountPesewas})::bigint`;
  const count = sql<number>`count(${contributions.id})::int`;
  const firstAt = sql`min(${paidInstant})`;
  const rows = await getDb()
    .select({
      displayName: users.displayName,
      username: users.username,
      avatarUrl: users.avatarUrl,
      totalGivenPesewas: total,
      contributionCount: count,
    })
    .from(contributions)
    .innerJoin(users, eq(users.id, contributions.userId))
    .where(and(...conditions))
    .groupBy(users.id, users.displayName, users.username, users.avatarUrl)
    .orderBy(desc(total), desc(count), asc(firstAt), asc(users.username))
    .limit(50);
  return rows.map((row, index) => ({
    rank: index + 1,
    user: {
      displayName: row.displayName,
      username: row.username,
      avatarUrl: row.avatarUrl,
    },
    totalGivenPesewas: Number(row.totalGivenPesewas),
    contributionCount: Number(row.contributionCount),
  }));
}

const USERNAME_RE = /^[a-z0-9_]{3,30}$/;

// lib/refunds.ts listRefundRequests read model.
const refundRequester = alias(admins, "refund_requester");
const refundApprover = alias(admins, "refund_approver");
const refundRejecter = alias(admins, "refund_rejecter");

function refundSelect() {
  return getDb()
    .select({
      refund: refunds,
      reference: contributions.reference,
      chargedPesewas: contributions.chargedPesewas,
      intendedPesewas: contributions.amountPesewas,
      providerFeePesewas: paymentTransactions.providerFeePesewas,
      campaignId: campaigns.id,
      campaignTitle: campaigns.title,
      campaignSlug: campaigns.slug,
      requestedByEmail: refundRequester.email,
      approvedByEmail: refundApprover.email,
      rejectedByEmail: refundRejecter.email,
    })
    .from(refunds)
    .innerJoin(contributions, eq(contributions.id, refunds.contributionId))
    .innerJoin(campaigns, eq(campaigns.id, contributions.campaignId))
    .leftJoin(
      paymentTransactions,
      eq(paymentTransactions.id, refunds.paymentTransactionId),
    )
    .leftJoin(
      refundRequester,
      eq(refundRequester.id, refunds.initiatedByAdminId),
    )
    .leftJoin(refundApprover, eq(refundApprover.id, refunds.approvedByAdminId))
    .leftJoin(refundRejecter, eq(refundRejecter.id, refunds.rejectedByAdminId));
}

// deno-lint-ignore no-explicit-any
function refundToResponse(row: any) {
  const r = row.refund;
  const feeKeptPesewas = r.feeKeptPesewas !== null
    ? Number(r.feeKeptPesewas)
    : row.providerFeePesewas !== null
    ? Number(row.providerFeePesewas)
    : Number(row.chargedPesewas) - Number(row.intendedPesewas);
  return {
    id: r.id,
    contributionId: r.contributionId,
    reference: row.reference,
    campaignId: row.campaignId,
    campaignTitle: row.campaignTitle,
    campaignSlug: row.campaignSlug,
    amountPesewas: Number(r.amountPesewas),
    feeKeptPesewas,
    status: r.status,
    reason: r.reason,
    rejectReason: r.rejectReason,
    failureReason: r.failureReason,
    requestedByEmail: row.requestedByEmail,
    approvedByEmail: row.approvedByEmail,
    rejectedByEmail: row.rejectedByEmail,
    providerRefundId: r.providerRefundId,
    providerReference: r.providerReference,
    providerStatus: r.providerStatus,
    createdAt: r.createdAt.toISOString(),
    updatedAt: r.updatedAt.toISOString(),
    decidedAt: r.decidedAt ? r.decidedAt.toISOString() : null,
    completedAt: r.completedAt ? r.completedAt.toISOString() : null,
  };
}

// lib/reconciliation.ts + lib/paystack.ts list calls, read-only.
// Paystack secret comes from function secrets; absent = the same
// { configured: false } report Fastify returns. Provider messages
// are never propagated; failures become the generic 500, as in
// Fastify's error handler for PaystackError.
class PaystackError extends Error {
  readonly status?: number;
  readonly retryable: boolean;
  constructor(
    message: string,
    options?: { status?: number; retryable?: boolean },
  ) {
    super(message);
    this.name = "PaystackError";
    this.status = options?.status;
    this.retryable = options?.retryable ?? false;
  }
}

function isRetryablePaystackStatus(status: number): boolean {
  return status >= 500 || status === 429 || status === 404;
}

// lib/paystack.ts paystackFetch: secret only as Authorization to
// the pinned base, provider messages never propagated, network /
// timeout / 5xx / 429 / 404 are retryable (404: a just-created
// transaction may not be visible to verify yet).
async function paystackFetch(
  path: string,
  init: { method?: string; body?: string; timeoutMs?: number } = {},
): Promise<unknown> {
  if (!PAYSTACK_SECRET_KEY) {
    throw new PaystackError("PAYSTACK_SECRET_KEY is not configured");
  }
  let response: Response;
  try {
    response = await fetch(`${PAYSTACK_API_BASE_URL}${path}`, {
      method: init.method ?? "GET",
      body: init.body,
      headers: {
        Authorization: `Bearer ${PAYSTACK_SECRET_KEY}`,
        "Content-Type": "application/json",
      },
      signal: AbortSignal.timeout(init.timeoutMs ?? 10_000),
      redirect: "error",
    });
  } catch {
    throw new PaystackError("Paystack request failed (network or timeout)", {
      retryable: true,
    });
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new PaystackError("Paystack returned a non-JSON response", {
      status: response.status,
      retryable: isRetryablePaystackStatus(response.status),
    });
  }
  const ok = response.ok && typeof body === "object" && body !== null &&
    (body as { status?: unknown }).status === true;
  if (!ok) {
    throw new PaystackError(
      `Paystack request rejected (HTTP ${response.status})`,
      {
        status: response.status,
        retryable: isRetryablePaystackStatus(response.status),
      },
    );
  }
  return body;
}

function parsePaystackRefund(data: Record<string, unknown>) {
  const id = data.id;
  const amount = data.amount;
  const transaction = data.transaction;
  let transactionReference: string | null = null;
  if (
    typeof transaction === "object" && transaction !== null &&
    typeof (transaction as Record<string, unknown>).reference === "string"
  ) {
    transactionReference = (transaction as Record<string, unknown>)
      .reference as string;
  } else if (typeof data.transaction_reference === "string") {
    transactionReference = data.transaction_reference;
  }
  return {
    providerRefundId: typeof id === "number" || typeof id === "string"
      ? String(id)
      : null,
    providerRefundReference:
      typeof data.reference === "string" && data.reference.length > 0
        ? data.reference
        : null,
    amountPesewas: typeof amount === "number" && Number.isSafeInteger(amount)
      ? amount
      : null,
    status: typeof data.status === "string" ? data.status : "",
    transactionReference,
  };
}

async function listPaystackTransactions(
  page: number,
  perPage: number,
  timeoutMs?: number,
) {
  const body = (await paystackFetch(
    `/transaction?page=${page}&perPage=${perPage}`,
    { timeoutMs },
  )) as { data?: unknown; meta?: Record<string, unknown> };
  const rows = Array.isArray(body.data) ? body.data : [];
  const transactions = [];
  for (const row of rows) {
    if (typeof row !== "object" || row === null) continue;
    const record = row as Record<string, unknown>;
    if (typeof record.reference !== "string") continue;
    const amount = record.amount;
    const fees = record.fees;
    transactions.push({
      reference: record.reference,
      status: typeof record.status === "string" ? record.status : "",
      amountPesewas: typeof amount === "number" && Number.isSafeInteger(amount)
        ? amount
        : -1,
      feesPesewas:
        typeof fees === "number" && Number.isSafeInteger(fees) && fees >= 0
          ? fees
          : null,
      currency: typeof record.currency === "string" ? record.currency : "",
    });
  }
  const meta = body.meta ?? {};
  return {
    transactions,
    pageCount: typeof meta.pageCount === "number" ? meta.pageCount : null,
  };
}

async function listPaystackRefunds(
  page: number,
  perPage: number,
  timeoutMs?: number,
) {
  const body = (await paystackFetch(
    `/refund?page=${page}&perPage=${perPage}`,
    { timeoutMs },
  )) as { data?: unknown; meta?: Record<string, unknown> };
  const rows = Array.isArray(body.data) ? body.data : [];
  const refundRows = [];
  for (const row of rows) {
    if (typeof row !== "object" || row === null) continue;
    refundRows.push(parsePaystackRefund(row as Record<string, unknown>));
  }
  const meta = body.meta ?? {};
  return {
    refunds: refundRows,
    pageCount: typeof meta.pageCount === "number" ? meta.pageCount : null,
  };
}

async function runReconciliation(
  options: { deadlineMs?: number } = {},
) {
  const deadline = Date.now() + (options.deadlineMs ?? 100_000);
  const remainingMs = () => deadline - Date.now();
  const generatedAt = new Date().toISOString();
  if (!PAYSTACK_SECRET_KEY) {
    return {
      configured: false,
      generatedAt,
      truncated: false,
      pagesFetched: 0,
      refundPagesFetched: 0,
      summary: null,
      mismatches: [],
    };
  }
  const PER_PAGE = 100;
  const MAX_PAGES = 20;
  const FEE_TOLERANCE = 1;

  const creditedRows = await getDb()
    .select({
      reference: contributions.reference,
      status: contributions.status,
      chargedPesewas: contributions.chargedPesewas,
      feePesewas: paymentTransactions.providerFeePesewas,
      txCreatedAt: paymentTransactions.createdAt,
    })
    .from(contributions)
    .leftJoin(
      paymentTransactions,
      eq(paymentTransactions.contributionId, contributions.id),
    )
    .where(inArray(contributions.status, ["success", "refunded"]))
    .orderBy(desc(paymentTransactions.createdAt));
  interface LocalRow {
    reference: string;
    status: string;
    chargedPesewas: number;
    feePesewas: number | null;
    refundStatus: string | null;
  }
  const byReference = new Map<string, LocalRow>();
  for (const row of creditedRows) {
    if (byReference.has(row.reference)) continue;
    byReference.set(row.reference, {
      reference: row.reference,
      status: row.status,
      chargedPesewas: Number(row.chargedPesewas),
      feePesewas: row.feePesewas === null ? null : Number(row.feePesewas),
      refundStatus: null,
    });
  }
  const refundStateRows = await getDb()
    .select({ reference: contributions.reference, status: refunds.status })
    .from(refunds)
    .innerJoin(contributions, eq(contributions.id, refunds.contributionId))
    .where(
      inArray(refunds.status, ["pending", "processing", "processed", "failed"]),
    );
  for (const row of refundStateRows) {
    const local = byReference.get(row.reference);
    if (local) local.refundStatus = row.status;
  }
  const local = [...byReference.values()];
  const localByReference = new Map(local.map((row) => [row.reference, row]));

  const localRefundRows = await getDb()
    .select({
      contributionReference: contributions.reference,
      contributionStatus: contributions.status,
      status: refunds.status,
      amountPesewas: refunds.amountPesewas,
      providerRefundId: refunds.providerRefundId,
      providerReference: refunds.providerReference,
      providerRefundReference: refunds.providerRefundReference,
    })
    .from(refunds)
    .innerJoin(contributions, eq(contributions.id, refunds.contributionId))
    .where(inArray(refunds.status, ["processing", "processed", "failed"]));
  const refundsLocal = localRefundRows.map((row) => ({
    ...row,
    amountPesewas: Number(row.amountPesewas),
  }));

  type RemoteTx = Awaited<
    ReturnType<typeof listPaystackTransactions>
  >["transactions"][number];
  const paystackByReference = new Map<string, RemoteTx>();
  let pagesFetched = 0;
  let truncated = false;
  for (let page = 1; page <= MAX_PAGES; page++) {
    // Deadline (A3 should-fix): stop paging rather than blow the
    // Edge wall clock; truncated=true keeps a partial comparison
    // from ever reading as clean, same contract as the page cap.
    if (remainingMs() < 2_000) {
      truncated = true;
      break;
    }
    let result;
    try {
      result = await listPaystackTransactions(
        page,
        PER_PAGE,
        Math.min(10_000, remainingMs()),
      );
    } catch (error) {
      if (remainingMs() < 2_000) {
        truncated = true;
        break;
      }
      throw error;
    }
    pagesFetched = page;
    for (const tx of result.transactions) {
      if (tx.reference.startsWith("sl_")) {
        paystackByReference.set(tx.reference, tx);
      }
    }
    if (result.pageCount !== null && page >= result.pageCount) break;
    if (result.transactions.length < PER_PAGE) break;
    if (page === MAX_PAGES) {
      truncated = result.pageCount === null || result.pageCount > MAX_PAGES;
    }
  }

  const localRefundKeys = new Set<string>();
  for (const refund of refundsLocal) {
    if (refund.providerRefundId) localRefundKeys.add(refund.providerRefundId);
    if (refund.providerReference) localRefundKeys.add(refund.providerReference);
    if (refund.providerRefundReference) {
      localRefundKeys.add(refund.providerRefundReference);
    }
  }
  type RemoteRefund = ReturnType<typeof parsePaystackRefund>;
  const isOurRefund = (remote: RemoteRefund): boolean =>
    (remote.providerRefundReference?.startsWith("sl_refund_") ?? false) ||
    (remote.providerRefundId !== null &&
      localRefundKeys.has(remote.providerRefundId)) ||
    (remote.providerRefundReference !== null &&
      localRefundKeys.has(remote.providerRefundReference)) ||
    (remote.transactionReference?.startsWith("sl_") ?? false);
  const paystackRefunds: RemoteRefund[] = [];
  let refundPagesFetched = 0;
  for (let page = 1; page <= MAX_PAGES; page++) {
    if (remainingMs() < 2_000) {
      truncated = true;
      break;
    }
    let result;
    try {
      result = await listPaystackRefunds(
        page,
        PER_PAGE,
        Math.min(10_000, remainingMs()),
      );
    } catch (error) {
      if (remainingMs() < 2_000) {
        truncated = true;
        break;
      }
      throw error;
    }
    refundPagesFetched = page;
    for (const remote of result.refunds) {
      if (isOurRefund(remote)) paystackRefunds.push(remote);
    }
    if (result.pageCount !== null && page >= result.pageCount) break;
    if (result.refunds.length < PER_PAGE) break;
    if (page === MAX_PAGES) {
      truncated = truncated || result.pageCount === null ||
        result.pageCount > MAX_PAGES;
    }
  }

  // deno-lint-ignore no-explicit-any
  const mismatches: any[] = [];
  for (const row of local) {
    const remote = paystackByReference.get(row.reference);
    const base = {
      reference: row.reference,
      localStatus: row.status,
      localChargedPesewas: row.chargedPesewas,
      localFeePesewas: row.feePesewas,
    };
    if (row.feePesewas === null) {
      mismatches.push({
        ...base,
        type: "local_missing_fee",
        paystackStatus: remote?.status ?? null,
        paystackAmountPesewas: remote?.amountPesewas ?? null,
        paystackFeePesewas: remote?.feesPesewas ?? null,
      });
      continue;
    }
    if (!remote) {
      mismatches.push({
        ...base,
        type: "missing_in_paystack",
        paystackStatus: null,
        paystackAmountPesewas: null,
        paystackFeePesewas: null,
      });
      continue;
    }
    if (remote.status === "reversed") {
      const expected = row.status === "refunded" ||
        row.refundStatus === "processing";
      if (!expected) {
        mismatches.push({
          ...base,
          type: "refunded_in_paystack_not_local",
          paystackStatus: remote.status,
          paystackAmountPesewas: remote.amountPesewas,
          paystackFeePesewas: remote.feesPesewas,
        });
        continue;
      }
    } else if (remote.status !== "success") {
      mismatches.push({
        ...base,
        type: "not_success_in_paystack",
        paystackStatus: remote.status,
        paystackAmountPesewas: remote.amountPesewas,
        paystackFeePesewas: remote.feesPesewas,
      });
      continue;
    }
    if (remote.amountPesewas !== row.chargedPesewas) {
      mismatches.push({
        ...base,
        type: "amount_mismatch",
        paystackStatus: remote.status,
        paystackAmountPesewas: remote.amountPesewas,
        paystackFeePesewas: remote.feesPesewas,
      });
      continue;
    }
    if (
      remote.feesPesewas === null ||
      Math.abs(remote.feesPesewas - row.feePesewas) > FEE_TOLERANCE
    ) {
      mismatches.push({
        ...base,
        type: "fee_mismatch",
        paystackStatus: remote.status,
        paystackAmountPesewas: remote.amountPesewas,
        paystackFeePesewas: remote.feesPesewas,
      });
    }
  }

  const uncredited = [...paystackByReference.values()].filter(
    (remote) =>
      (remote.status === "success" || remote.status === "reversed") &&
      !localByReference.has(remote.reference),
  );
  const uncreditedLocalStatus = new Map<string, string>();
  if (uncredited.length > 0) {
    const rows = await getDb()
      .select({
        reference: contributions.reference,
        status: contributions.status,
      })
      .from(contributions)
      .where(
        inArray(
          contributions.reference,
          uncredited.map((remote) => remote.reference),
        ),
      );
    for (const row of rows) {
      uncreditedLocalStatus.set(row.reference, row.status);
    }
  }
  for (const remote of uncredited) {
    mismatches.push({
      type: remote.status === "reversed"
        ? "refunded_in_paystack_not_local"
        : "uncredited_in_paystack",
      reference: remote.reference,
      localStatus: uncreditedLocalStatus.get(remote.reference) ?? null,
      paystackStatus: remote.status,
      localChargedPesewas: null,
      paystackAmountPesewas: remote.amountPesewas,
      localFeePesewas: null,
      paystackFeePesewas: remote.feesPesewas,
    });
  }

  const processedRemote = paystackRefunds.filter(
    (remote) => remote.status === "processed",
  );
  const processedLocal = refundsLocal.filter(
    (refund) => refund.status === "processed",
  );
  const localRefundFor = (remote: RemoteRefund) =>
    refundsLocal.find(
      (refund) =>
        (remote.providerRefundId !== null &&
          refund.providerRefundId === remote.providerRefundId) ||
        (remote.providerRefundReference !== null &&
          (refund.providerReference === remote.providerRefundReference ||
            refund.providerRefundReference ===
              remote.providerRefundReference)),
    );
  const remoteRefundFor = (refund: typeof refundsLocal[number]) =>
    processedRemote.find(
      (remote) =>
        (refund.providerRefundId !== null &&
          remote.providerRefundId === refund.providerRefundId) ||
        (remote.providerRefundReference !== null &&
          (refund.providerReference === remote.providerRefundReference ||
            refund.providerRefundReference ===
              remote.providerRefundReference)),
    );
  for (const remote of processedRemote) {
    const localRefund = localRefundFor(remote);
    const reference = remote.transactionReference ??
      localRefund?.contributionReference ??
      remote.providerRefundReference ?? remote.providerRefundId ?? "unknown";
    if (!localRefund || localRefund.status !== "processed") {
      mismatches.push({
        type: "paystack_refund_not_local",
        reference,
        localStatus: localRefund
          ? `${localRefund.contributionStatus}/refund_${localRefund.status}`
          : null,
        paystackStatus: remote.status,
        localChargedPesewas: localRefund?.amountPesewas ?? null,
        paystackAmountPesewas: remote.amountPesewas,
        localFeePesewas: null,
        paystackFeePesewas: null,
      });
    } else if (remote.amountPesewas !== localRefund.amountPesewas) {
      mismatches.push({
        type: "refund_amount_mismatch",
        reference,
        localStatus: `${localRefund.contributionStatus}/refund_processed`,
        paystackStatus: remote.status,
        localChargedPesewas: localRefund.amountPesewas,
        paystackAmountPesewas: remote.amountPesewas,
        localFeePesewas: null,
        paystackFeePesewas: null,
      });
    }
  }
  for (const refund of processedLocal) {
    if (!remoteRefundFor(refund)) {
      mismatches.push({
        type: "local_refund_missing_in_paystack",
        reference: refund.contributionReference,
        localStatus: `${refund.contributionStatus}/refund_processed`,
        paystackStatus: null,
        localChargedPesewas: refund.amountPesewas,
        paystackAmountPesewas: null,
        localFeePesewas: null,
        paystackFeePesewas: null,
      });
    }
  }

  const localGross = local.reduce((sum, r) => sum + r.chargedPesewas, 0);
  const localFees = local.reduce((sum, r) => sum + (r.feePesewas ?? 0), 0);
  const refunded = local.filter((r) => r.status === "refunded");
  const paystackCredited = [...paystackByReference.values()].filter(
    (tx) => tx.status === "success" || tx.status === "reversed",
  );
  const paystackGross = paystackCredited.reduce(
    (sum, tx) => sum + tx.amountPesewas,
    0,
  );
  const paystackFees = paystackCredited.reduce(
    (sum, tx) => sum + (tx.feesPesewas ?? 0),
    0,
  );
  return {
    configured: true,
    generatedAt,
    truncated,
    pagesFetched,
    refundPagesFetched,
    summary: {
      local: {
        count: local.length,
        grossPesewas: localGross,
        feesPesewas: localFees,
        netPesewas: localGross - localFees,
        refundedCount: refunded.length,
        refundedPesewas: refunded.reduce(
          (sum, r) => sum + r.chargedPesewas,
          0,
        ),
      },
      paystack: {
        count: paystackCredited.length,
        grossPesewas: paystackGross,
        feesPesewas: paystackFees,
        netPesewas: paystackGross - paystackFees,
        refundedCount: processedRemote.length,
        refundedPesewas: processedRemote.reduce(
          (sum, remote) => sum + (remote.amountPesewas ?? 0),
          0,
        ),
      },
      mismatchCount: mismatches.length,
    },
    mismatches,
  };
}

/**
 * A3 GET dispatch. Returns the payload, or undefined when the path
 * is not an A3 read route (caller 404s). Throws ApiError/ZodError
 * exactly like the Fastify handlers.
 */
async function handleRead(
  req: Request,
  path: string,
  url: URL,
): Promise<unknown> {
  const query = queryObject(url);
  // Trailing slash / double slash: Fastify 404s, never validation.
  if (path !== "/" && path.split("/").slice(1).some((s) => s === "")) {
    return undefined;
  }
  const seg = path.split("/").slice(1).map((part) => {
    try {
      return decodeURIComponent(part);
    } catch {
      throw new ApiError(400, "BAD_REQUEST", "Malformed request");
    }
  });
  const db = getDb();

  if (path === "/") {
    return { service: "sl-contribution-api", version: "0.1.0", status: "ok" };
  }
  if (path === "/settings") {
    return {
      contributionsEnabled: await getContributionsEnabled(),
      paymentsConfigured: Boolean(PAYSTACK_SECRET_KEY),
    };
  }
  if (path === "/campaigns") {
    const rows = await campaignQuery()
      .where(eq(campaigns.status, "active"))
      .orderBy(desc(campaigns.createdAt));
    return { campaigns: rows.map(campaignToResponse) };
  }
  if (seg.length === 2 && seg[0] === "campaigns") {
    const { slug } = slugParams.parse({ slug: seg[1] });
    const rows = await campaignQuery().where(
      and(eq(campaigns.slug, slug), eq(campaigns.status, "active")),
    );
    if (!rows[0]) throw notFound("Campaign not found");
    const campaign = campaignToResponse(rows[0]);
    return {
      campaign: {
        ...campaign,
        recentContributors: await recentContributors(campaign.id),
      },
    };
  }
  if (seg.length === 3 && seg[0] === "campaigns" && seg[2] === "leaderboard") {
    const { slug } = slugParams.parse({ slug: seg[1] });
    const { period } = periodQuery.parse(query);
    const [campaign] = await db
      .select({
        id: campaigns.id,
        title: campaigns.title,
        slug: campaigns.slug,
      })
      .from(campaigns)
      .where(and(eq(campaigns.slug, slug), eq(campaigns.status, "active")))
      .limit(1);
    if (!campaign) throw notFound("Campaign not found");
    return {
      period,
      campaign: { title: campaign.title, slug: campaign.slug },
      leaderboard: await leaderboard({ period, campaignId: campaign.id }),
    };
  }
  if (path === "/leaderboards/global") {
    const { period } = periodQuery.parse(query);
    return { period, leaderboard: await leaderboard({ period }) };
  }
  if (
    seg.length === 3 && seg[0] === "contributions" && seg[2] === "status"
  ) {
    // Fastify: 60/min per resolved client IP.
    const clientIp = await resolveClientIp(req);
    const count = await countAttempt(
      `contribution-status:${clientIp}`,
      60,
    );
    if (count > 60) throw rateLimited(60);
    const { reference } = referenceParams.parse({ reference: seg[1] });
    const [row] = await db
      .select({
        status: contributions.status,
        amountPesewas: contributions.amountPesewas,
        createdAt: contributions.createdAt,
        campaignTitle: campaigns.title,
        campaignSlug: campaigns.slug,
      })
      .from(contributions)
      .innerJoin(campaigns, eq(campaigns.id, contributions.campaignId))
      .where(eq(contributions.reference, reference))
      .limit(1);
    if (!row) throw notFound("Contribution not found");
    return {
      status: row.status,
      amountPesewas: Number(row.amountPesewas),
      campaign: { title: row.campaignTitle, slug: row.campaignSlug },
      createdAt: row.createdAt.toISOString(),
    };
  }
  if (path === "/auth/me") {
    const admin = await authenticateAdmin(req);
    const [row] = await db
      .select()
      .from(admins)
      .where(eq(admins.id, admin.id))
      .limit(1);
    if (!row || !row.isActive) {
      throw unauthorized("Invalid or expired token");
    }
    return {
      admin: { id: row.id, email: row.email, displayName: row.displayName },
    };
  }
  if (path === "/users/me") {
    const user = await authenticateUser(req);
    const [row] = await db
      .select()
      .from(users)
      .where(eq(users.id, user.id))
      .limit(1);
    if (!row || !row.isActive) {
      throw unauthorized("Invalid or expired token");
    }
    return {
      user: {
        id: row.id,
        email: row.email,
        displayName: row.displayName,
        username: row.username,
        avatarUrl: row.avatarUrl,
        leaderboardOptOut: row.leaderboardOptOut,
        createdAt: row.createdAt.toISOString(),
      },
    };
  }
  if (path === "/users/me/contributions") {
    const user = await authenticateUser(req);
    const pagination = parsePagination(query);
    const where = eq(contributions.userId, user.id);
    const [countRow] = await db
      .select({ total: sql<number>`count(*)::int` })
      .from(contributions)
      .where(where);
    const rows = await db
      .select({
        reference: contributions.reference,
        amountPesewas: contributions.amountPesewas,
        chargedPesewas: contributions.chargedPesewas,
        status: contributions.status,
        anonymous: contributions.isAnonymous,
        createdAt: contributions.createdAt,
        paidAt: contributions.paidAt,
        campaignTitle: campaigns.title,
        campaignSlug: campaigns.slug,
      })
      .from(contributions)
      .innerJoin(campaigns, eq(campaigns.id, contributions.campaignId))
      .where(where)
      .orderBy(desc(contributions.createdAt), desc(contributions.id))
      .limit(pagination.limit)
      .offset(pagination.offset);
    return {
      contributions: rows.map((row) => ({
        reference: row.reference,
        campaign: { title: row.campaignTitle, slug: row.campaignSlug },
        amountPesewas: Number(row.amountPesewas),
        chargedPesewas: Number(row.chargedPesewas),
        status: row.status,
        anonymous: row.anonymous,
        createdAt: row.createdAt.toISOString(),
        paidAt: row.paidAt ? row.paidAt.toISOString() : null,
      })),
      total: Number(countRow?.total ?? 0),
      limit: pagination.limit,
      offset: pagination.offset,
    };
  }
  if (path === "/users/me/stats") {
    const user = await authenticateUser(req);
    return userStats({ id: user.id, createdAt: user.createdAt });
  }
  if (seg.length === 2 && seg[0] === "users") {
    const { username } = usernameParams.parse({ username: seg[1] });
    const normalized = username.toLowerCase();
    if (!USERNAME_RE.test(normalized)) throw notFound("User not found");
    const [user] = await db
      .select()
      .from(users)
      .where(eq(users.username, normalized))
      .limit(1);
    if (!user || !user.isActive) throw notFound("User not found");
    if (user.leaderboardOptOut) {
      return {
        user: {
          displayName: user.displayName,
          username: user.username,
          avatarUrl: user.avatarUrl,
          memberSince: user.createdAt.toISOString(),
          totalGivenPesewas: null,
          badges: [],
        },
      };
    }
    const totals = await publicUserTotals(user.id);
    return {
      user: {
        displayName: user.displayName,
        username: user.username,
        avatarUrl: user.avatarUrl,
        memberSince: user.createdAt.toISOString(),
        totalGivenPesewas: totals.totalGivenPesewas,
        badges: computeBadges(
          totals.totalGivenPesewas,
          totals.contributionCount,
        ).filter((badge) => badge.earned),
      },
    };
  }

  // ---- Admin reads -------------------------------------------------
  if (path === "/admin/settings") {
    await authenticateAdmin(req);
    return { contributionsEnabled: await getContributionsEnabled() };
  }
  if (path === "/admin/campaigns") {
    await authenticateAdmin(req);
    const pagination = parsePagination(query);
    const [countRow] = await db
      .select({ total: sql<number>`count(*)::int` })
      .from(campaigns);
    const rows = await campaignQuery()
      .orderBy(desc(campaigns.createdAt))
      .limit(pagination.limit)
      .offset(pagination.offset);
    return {
      campaigns: rows.map(campaignToResponse),
      total: Number(countRow?.total ?? 0),
      limit: pagination.limit,
      offset: pagination.offset,
    };
  }
  if (
    seg.length === 4 && seg[0] === "admin" && seg[1] === "campaigns" &&
    seg[3] === "contributions"
  ) {
    await authenticateAdmin(req);
    if (!UUID_RE.test(seg[2])) throw notFound("Campaign not found");
    const pagination = parsePagination(query);
    const [campaign] = await db
      .select({ id: campaigns.id })
      .from(campaigns)
      .where(eq(campaigns.id, seg[2]))
      .limit(1);
    if (!campaign) throw notFound("Campaign not found");
    const { contributions: rows, total } = await adminContributions(
      campaign.id,
      pagination,
    );
    return {
      contributions: rows,
      total,
      limit: pagination.limit,
      offset: pagination.offset,
    };
  }
  if (path === "/admin/dashboard") {
    await authenticateAdmin(req);
    const [contributionTotals] = await db
      .select({
        totalRaisedPesewas: sql<
          number
        >`coalesce(sum(${contributions.amountPesewas}) filter (where ${contributions.status} = 'success'), 0)::bigint`,
        contributionsCount: sql<
          number
        >`count(*) filter (where ${contributions.status} = 'success')::int`,
      })
      .from(contributions);
    const [campaignTotals] = await db
      .select({
        activeCampaigns: sql<
          number
        >`count(*) filter (where ${campaigns.status} = 'active')::int`,
        totalCampaigns: sql<number>`count(*)::int`,
      })
      .from(campaigns);
    const [refundTotals] = await db
      .select({
        pendingRefundRequests: sql<
          number
        >`count(*) filter (where ${refunds.status} = 'pending')::int`,
      })
      .from(refunds);
    return {
      totalRaisedPesewas: Number(contributionTotals?.totalRaisedPesewas ?? 0),
      contributionsCount: Number(contributionTotals?.contributionsCount ?? 0),
      activeCampaigns: Number(campaignTotals?.activeCampaigns ?? 0),
      totalCampaigns: Number(campaignTotals?.totalCampaigns ?? 0),
      pendingRefundRequests: Number(
        refundTotals?.pendingRefundRequests ?? 0,
      ),
      contributionsEnabled: await getContributionsEnabled(),
    };
  }
  if (path === "/admin/audit") {
    await authenticateAdmin(req);
    const pagination = parsePagination(query);
    const [countRow] = await db
      .select({ total: sql<number>`count(*)::int` })
      .from(auditLog);
    const rows = await db
      .select({
        id: auditLog.id,
        actorEmail: admins.email,
        action: auditLog.action,
        targetType: auditLog.entityType,
        targetId: auditLog.entityId,
        details: auditLog.metadata,
        createdAt: auditLog.createdAt,
      })
      .from(auditLog)
      .leftJoin(admins, eq(admins.id, auditLog.adminId))
      .orderBy(desc(auditLog.createdAt))
      .limit(pagination.limit)
      .offset(pagination.offset);
    return {
      entries: rows.map((row) => ({
        id: row.id,
        actorEmail: row.actorEmail,
        action: row.action,
        targetType: row.targetType,
        targetId: row.targetId,
        details: row.details,
        createdAt: row.createdAt.toISOString(),
      })),
      total: Number(countRow?.total ?? 0),
      limit: pagination.limit,
      offset: pagination.offset,
    };
  }
  if (path === "/admin/reconciliation") {
    await authenticateAdmin(req);
    // Single-flight (A3 should-fix): reconciliation pages the whole
    // Paystack account; concurrent admin clicks + the daily cron
    // must not stack. Lease covers cron and admin alike.
    const token = await acquireLease("reconcile", 180);
    if (!token) {
      throw new ApiError(
        409,
        "RECONCILIATION_RUNNING",
        "Reconciliation is already running, please try again shortly",
      );
    }
    try {
      return await runReconciliation();
    } finally {
      await releaseLease("reconcile", token);
    }
  }
  if (
    seg.length === 4 && seg[0] === "admin" && seg[1] === "contributions" &&
    seg[3] === "reveal"
  ) {
    const admin = await authenticateAdmin(req);
    if (!UUID_RE.test(seg[2])) throw notFound("Contribution not found");
    const [contribution] = await db
      .select({
        id: contributions.id,
        reference: contributions.reference,
        contributorPhone: contributions.contributorPhone,
        contributorEmail: contributions.contributorEmail,
      })
      .from(contributions)
      .where(eq(contributions.id, seg[2]))
      .limit(1);
    if (!contribution) throw notFound("Contribution not found");
    // Fail closed: no audit record, no PII (Fastify parity).
    const audited = await writeAudit({
      adminId: admin.id,
      action: "contribution.reveal_pii",
      entityType: "contribution",
      entityId: contribution.id,
      metadata: { reference: contribution.reference },
      ipAddress: await resolveClientIp(req),
    });
    if (!audited) {
      throw new ApiError(
        500,
        "AUDIT_UNAVAILABLE",
        "Contact details could not be revealed right now. Please try again.",
      );
    }
    return {
      id: contribution.id,
      phone: contribution.contributorPhone,
      email: contribution.contributorEmail,
    };
  }
  if (path === "/admin/refund-requests") {
    await authenticateAdmin(req);
    const pagination = parsePagination(query);
    const { status } = z.object({
      status: z.enum([
        "pending",
        "approved",
        "processing",
        "processed",
        "rejected",
        "failed",
      ]).optional(),
    }).parse(query);
    const where = status ? eq(refunds.status, status) : undefined;
    const rows = await refundSelect()
      .where(where)
      .orderBy(desc(refunds.createdAt))
      .limit(pagination.limit)
      .offset(pagination.offset);
    const [countRow] = await db
      .select({ total: sql<number>`count(*)::int` })
      .from(refunds)
      .where(where);
    return {
      refundRequests: rows.map(refundToResponse),
      total: Number(countRow?.total ?? 0),
      limit: pagination.limit,
      offset: pagination.offset,
    };
  }

  return undefined;
}

// ---------------------------------------------------------- A4 money
// Money writes ported 1:1 from src/routes/contributions.ts,
// src/routes/webhooks.ts, src/routes/refunds.ts and
// src/lib/{money,paystack,credit,refunds,receipts,audit}.ts.
// Fastify stays source of truth until A6 cutover; any behavior
// difference here is a bug. Rate limits are DB-backed (A2 review)
// with Fastify's numbers: contribute 10/hr/IP + 5/hr/phone
// (env-tunable), webhook 300/min/IP.

const conflict = (code: string, message: string) =>
  new ApiError(409, code, message);
const badGateway = (code: string, message: string) =>
  new ApiError(502, code, message);
const serviceUnavailable = (code: string, message: string) =>
  new ApiError(503, code, message);

// lib/audit.ts: best-effort, never fails the request it describes.
async function writeAudit(entry: {
  adminId: string | null;
  action: string;
  entityType: string;
  entityId?: string;
  metadata?: Record<string, unknown>;
  ipAddress: string;
}): Promise<boolean> {
  try {
    await getDb().insert(auditLog).values({
      adminId: entry.adminId,
      action: entry.action,
      entityType: entry.entityType,
      entityId: entry.entityId,
      metadata: entry.metadata,
      ipAddress: entry.ipAddress,
    });
  } catch (error) {
    logError(error, `audit log write failed ${entry.action}`);
    return false;
  }
  return true;
}

// lib/auth.ts resolveOptionalUserId: valid active role-"user"
// token links the contribution; anything else is guest. Never
// throws: an account is an upgrade, not a wall in front of paying.
async function resolveOptionalUserId(req: Request): Promise<string | null> {
  const header = req.headers.get("authorization") ?? "";
  if (!/^Bearer\s+/i.test(header)) return null;
  const token = header.replace(/^Bearer\s+/i, "").trim();
  if (!token) return null;
  let payload: TokenPayload;
  try {
    const verified = await jwtVerify(token, jwtKey, {
      algorithms: ["HS256"],
      requiredClaims: ["exp"],
    });
    payload = verified.payload as TokenPayload;
  } catch {
    return null;
  }
  if (
    payload.role !== "user" || typeof payload.sub !== "string" ||
    !UUID_RE.test(payload.sub)
  ) {
    return null;
  }
  const tv = payload.tv ?? 0;
  if (typeof tv !== "number" || !Number.isInteger(tv)) return null;
  try {
    const [user] = await getDb()
      .select({
        id: users.id,
        isActive: users.isActive,
        tokenVersion: users.tokenVersion,
      })
      .from(users)
      .where(eq(users.id, payload.sub))
      .limit(1);
    return user && user.isActive && tv === user.tokenVersion ? user.id : null;
  } catch {
    return null;
  }
}

// lib/money.ts: integer pesewas, contributor covers the 1.95% fee,
// charge = ceil(amount / 0.9805) in integer arithmetic.
function grossUpPesewas(amountPesewas: number): number {
  const numerator = BigInt(amountPesewas) * 10_000n;
  const denominator = 9_805n;
  return Number((numerator + denominator - 1n) / denominator);
}

function formatGhs(amountPesewas: number): string {
  const sign = amountPesewas < 0 ? "-" : "";
  const abs = Math.abs(amountPesewas);
  const cedis = Math.floor(abs / 100);
  const pesewas = abs % 100;
  return `${sign}GHS ${cedis}.${String(pesewas).padStart(2, "0")}`;
}

// lib/receipts.ts: Arkesel SMS + Resend email, each only when
// fully configured; never throws, logs reference + channel only.
interface ReceiptInput {
  reference: string;
  amountPesewas: number;
  campaignTitle: string;
  contributorName: string;
  contributorPhone: string;
  contributorEmail: string | null;
  paidAt?: Date;
}

function formatReceiptDate(date: Date): string {
  return new Intl.DateTimeFormat("en-GB", {
    timeZone: "Africa/Accra",
    day: "numeric",
    month: "short",
    year: "numeric",
  }).format(date);
}

function buildSmsReceipt(input: ReceiptInput): string {
  const date = formatReceiptDate(input.paidAt ?? new Date());
  return `Star Legends: your contribution of ${
    formatGhs(input.amountPesewas)
  } ` +
    `to "${input.campaignTitle}" was received on ${date}. ` +
    `Ref: ${input.reference}. Thank you.`;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function buildEmailReceipt(input: ReceiptInput) {
  const date = formatReceiptDate(input.paidAt ?? new Date());
  const amount = formatGhs(input.amountPesewas);
  return {
    subject: `Contribution received: ${input.campaignTitle}`,
    text: `Hello ${input.contributorName},\n\n` +
      `Your contribution of ${amount} to "${input.campaignTitle}" ` +
      `was received on ${date}.\n` +
      `Reference: ${input.reference}\n\n` +
      `Thank you for supporting this cause.\nStar Legends`,
    html: `<p>Hello ${escapeHtml(input.contributorName)},</p>` +
      `<p>Your contribution of <strong>${escapeHtml(amount)}</strong> to ` +
      `&quot;${escapeHtml(input.campaignTitle)}&quot; was received on ` +
      `${escapeHtml(date)}.</p>` +
      `<p>Reference: ${escapeHtml(input.reference)}</p>` +
      `<p>Thank you for supporting this cause.<br>Star Legends</p>`,
  };
}

async function sendReceipts(input: ReceiptInput): Promise<void> {
  const jobs: Array<{ channel: string; run: () => Promise<void> }> = [];
  if (ARKESEL_API_KEY && ARKESEL_SENDER_ID) {
    jobs.push({
      channel: "sms",
      run: async () => {
        const response = await fetch(
          "https://sms.arkesel.com/api/v2/sms/send",
          {
            method: "POST",
            headers: {
              "api-key": ARKESEL_API_KEY,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              sender: ARKESEL_SENDER_ID,
              message: buildSmsReceipt(input),
              recipients: [input.contributorPhone],
            }),
            signal: AbortSignal.timeout(5_000),
            redirect: "error",
          },
        );
        if (!response.ok) {
          throw new Error(`Arkesel SMS rejected (HTTP ${response.status})`);
        }
      },
    });
  } else {
    console.log(JSON.stringify({
      level: "info",
      context: "receipt skipped, not configured",
      reference: input.reference,
      channel: "sms",
    }));
  }
  if (RESEND_API_KEY && RECEIPT_FROM_EMAIL && input.contributorEmail) {
    jobs.push({
      channel: "email",
      run: async () => {
        const email = buildEmailReceipt(input);
        const response = await fetch("https://api.resend.com/emails", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${RESEND_API_KEY}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            from: RECEIPT_FROM_EMAIL,
            to: [input.contributorEmail],
            subject: email.subject,
            text: email.text,
            html: email.html,
          }),
          signal: AbortSignal.timeout(5_000),
          redirect: "error",
        });
        if (!response.ok) {
          throw new Error(`Resend email rejected (HTTP ${response.status})`);
        }
      },
    });
  } else {
    console.log(JSON.stringify({
      level: "info",
      context: "receipt skipped, not configured",
      reference: input.reference,
      channel: "email",
    }));
  }
  const results = await Promise.allSettled(jobs.map((job) => job.run()));
  results.forEach((result, index) => {
    const channel = jobs[index]?.channel;
    if (result.status === "fulfilled") {
      console.log(JSON.stringify({
        level: "info",
        context: "receipt sent",
        reference: input.reference,
        channel,
      }));
    } else {
      console.error(JSON.stringify({
        level: "error",
        context: "receipt failed (payment success is unaffected)",
        reference: input.reference,
        channel,
        message: scrubLogText(
          result.reason instanceof Error
            ? result.reason.message
            : "unknown receipt error",
        ),
      }));
    }
  });
}

// lib/paystack.ts initialize/verify/refund calls.
async function initializeTransaction(input: {
  email: string;
  amountPesewas: number;
  reference: string;
  callbackUrl: string;
  metadata: { campaignId: string; contributionId: string };
}): Promise<{ authorizationUrl: string; accessCode: string | null }> {
  const body = (await paystackFetch("/transaction/initialize", {
    method: "POST",
    body: JSON.stringify({
      email: input.email,
      amount: input.amountPesewas,
      reference: input.reference,
      currency: "GHS",
      callback_url: input.callbackUrl,
      channels: ["mobile_money", "card"],
      metadata: input.metadata,
    }),
  })) as { data?: Record<string, unknown> };
  const data = body.data ?? {};
  const authorizationUrl = data.authorization_url;
  const reference = data.reference;
  if (typeof authorizationUrl !== "string" || authorizationUrl.length === 0) {
    throw new PaystackError(
      "Paystack initialize returned no authorization_url",
      { retryable: true },
    );
  }
  if (typeof reference !== "string" || reference !== input.reference) {
    throw new PaystackError(
      "Paystack initialize returned a mismatched reference",
      { retryable: true },
    );
  }
  return {
    authorizationUrl,
    accessCode: typeof data.access_code === "string" ? data.access_code : null,
  };
}

interface VerifyResult {
  status: string;
  amountPesewas: number;
  currency: string;
  reference: string;
  feesPesewas: number | null;
  channel: string | null;
  paidAt: string | null;
  gatewayResponse: string | null;
}

async function verifyTransaction(reference: string): Promise<VerifyResult> {
  const body = (await paystackFetch(
    `/transaction/verify/${encodeURIComponent(reference)}`,
  )) as { data?: Record<string, unknown> };
  const data = body.data ?? {};
  const amount = data.amount;
  const fees = data.fees;
  return {
    status: typeof data.status === "string" ? data.status : "",
    amountPesewas: typeof amount === "number" && Number.isSafeInteger(amount)
      ? amount
      : -1,
    currency: typeof data.currency === "string" ? data.currency : "",
    reference: typeof data.reference === "string" ? data.reference : "",
    feesPesewas:
      typeof fees === "number" && Number.isSafeInteger(fees) && fees >= 0
        ? fees
        : null,
    channel: typeof data.channel === "string" ? data.channel : null,
    paidAt: typeof data.paid_at === "string" ? data.paid_at : null,
    gatewayResponse: typeof data.gateway_response === "string"
      ? data.gateway_response
      : null,
  };
}

// x-paystack-signature: HMAC-SHA512 hex of the RAW body, keyed
// with the secret. Constant-time compare on decoded bytes.
async function verifyWebhookSignature(
  rawBody: Uint8Array,
  signatureHeader: string | null,
): Promise<boolean> {
  if (!PAYSTACK_SECRET_KEY) return false;
  if (!signatureHeader) return false;
  const signature = signatureHeader.trim().toLowerCase();
  if (!/^[0-9a-f]{128}$/.test(signature)) return false;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(PAYSTACK_SECRET_KEY),
    { name: "HMAC", hash: "SHA-512" },
    false,
    ["sign"],
  );
  const expected = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, rawBody as BufferSource),
  );
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    const provided = parseInt(signature.slice(i * 2, i * 2 + 2), 16);
    diff |= provided ^ expected[i];
  }
  return diff === 0;
}

async function createRefund(input: {
  reference: string;
  refundReference: string;
  amountPesewas: number;
}) {
  const body = (await paystackFetch("/refund", {
    method: "POST",
    body: JSON.stringify({
      transaction: input.reference,
      amount: input.amountPesewas,
      reference: input.refundReference,
    }),
  })) as { data?: Record<string, unknown> };
  return parsePaystackRefund(body.data ?? {});
}

async function fetchRefund(idOrReference: string) {
  const body = (await paystackFetch(
    `/refund/${encodeURIComponent(idOrReference)}`,
  )) as { data?: Record<string, unknown> };
  return parsePaystackRefund(body.data ?? {});
}

// lib/credit.ts: the ONE credit path. Verification must agree on
// status/amount/currency/reference/sane fee or nothing is marked
// paid; contribution + payment tx + ledger (+ webhook bookkeeping)
// move in ONE transaction behind an atomic status guard, so
// duplicates/concurrent deliveries credit exactly once. Late
// success honoured from failed/abandoned; refunded never
// re-credited. Receipts after commit, failure never rolls back.
async function creditVerifiedContribution(input: {
  // deno-lint-ignore no-explicit-any
  contribution: any;
  verified: VerifyResult | null;
  source: "webhook" | "sweeper";
  webhookEventId?: string;
  ipAddress?: string;
}): Promise<{ transitioned: boolean; mismatch: string | null }> {
  const { contribution, verified } = input;
  const reference = contribution.reference;
  const chargedPesewas = Number(contribution.chargedPesewas);

  const mismatch = verified === null
    ? "verify_rejected"
    : verified.status !== "success"
    ? `status_${verified.status || "missing"}`
    : verified.amountPesewas !== chargedPesewas
    ? "amount_mismatch"
    : verified.currency !== "GHS"
    ? "currency_mismatch"
    : verified.reference !== reference
    ? "reference_mismatch"
    : verified.feesPesewas === null || verified.feesPesewas >= chargedPesewas
    ? "invalid_fees"
    : null;

  if (mismatch || !verified || verified.feesPesewas === null) {
    console.warn(JSON.stringify({
      level: "warn",
      context: "paystack verify mismatch, contribution not marked paid",
      reference,
      reason: mismatch ?? "invalid_fees",
      source: input.source,
    }));
    // Sweeper runs every 5 minutes: one mismatch audit per
    // contribution per day is signal, 288/day is spam (A6 M3).
    let auditMismatch = true;
    if (input.source === "sweeper") {
      const recent = await getDb().execute(sql`
        select 1 from audit_log
        where action = 'payment.verify_mismatch'
          and entity_id = ${contribution.id}
          and created_at > now() - interval '1 day'
        limit 1
      `);
      auditMismatch = (recent as unknown as Array<unknown>).length === 0;
    }
    if (auditMismatch) {
      await getDb().insert(auditLog).values({
        adminId: null,
        action: "payment.verify_mismatch",
        entityType: "contribution",
        entityId: contribution.id,
        metadata: {
          reference,
          reason: mismatch ?? "invalid_fees",
          source: input.source,
          expectedChargedPesewas: chargedPesewas,
          verifiedAmountPesewas: verified?.amountPesewas ?? null,
          verifiedCurrency: verified?.currency ?? null,
          verifiedStatus: verified?.status ?? null,
        },
        ipAddress: input.ipAddress ?? null,
      });
    }
    if (input.webhookEventId) {
      await getDb()
        .update(webhookEvents)
        .set({
          processedAt: new Date(),
          processingError: `mismatch: ${mismatch ?? "invalid_fees"}`,
        })
        .where(eq(webhookEvents.id, input.webhookEventId));
    }
    return { transitioned: false, mismatch: mismatch ?? "invalid_fees" };
  }

  const feePesewas = verified.feesPesewas;
  const netPesewas = chargedPesewas - feePesewas;
  const amountPesewas = Number(contribution.amountPesewas);
  const feeDrift = Math.abs(netPesewas - amountPesewas) > 1;
  const parsedPaidAt = verified.paidAt ? new Date(verified.paidAt) : new Date();
  const paidAt = Number.isNaN(parsedPaidAt.getTime())
    ? new Date()
    : parsedPaidAt;

  const transitioned = await getDb().transaction(async (tx) => {
    const [updated] = await tx
      .update(contributions)
      .set({ status: "success", paidAt, updatedAt: new Date() })
      .where(
        and(
          eq(contributions.id, contribution.id),
          inArray(contributions.status, [
            "initiated",
            "pending",
            "failed",
            "abandoned",
          ]),
        ),
      )
      .returning({ id: contributions.id });

    if (input.webhookEventId) {
      await tx
        .update(webhookEvents)
        .set({ processedAt: new Date(), processingError: null })
        .where(eq(webhookEvents.id, input.webhookEventId));
    }

    if (!updated) return false;

    await tx
      .update(paymentTransactions)
      .set({
        status: "success",
        channel: verified.channel,
        providerFeePesewas: feePesewas,
        netPesewas,
        rawResponse: {
          status: verified.status,
          amount: verified.amountPesewas,
          currency: verified.currency,
          fees: feePesewas,
          channel: verified.channel,
          paid_at: verified.paidAt,
          gateway_response: verified.gatewayResponse,
          source: input.source,
        },
        verifiedAt: new Date(),
        updatedAt: new Date(),
      })
      .where(eq(paymentTransactions.contributionId, contribution.id));

    const entries: Array<{
      campaignId: string;
      contributionId: string;
      entryType: string;
      amountPesewas: number;
      currency: string;
      metadata: Record<string, unknown>;
    }> = [
      {
        campaignId: contribution.campaignId,
        contributionId: contribution.id,
        entryType: "gross",
        amountPesewas: chargedPesewas,
        currency: "GHS",
        metadata: { reference, source: input.source },
      },
    ];
    if (feePesewas > 0) {
      entries.push({
        campaignId: contribution.campaignId,
        contributionId: contribution.id,
        entryType: "provider_fee",
        amountPesewas: -feePesewas,
        currency: "GHS",
        metadata: { reference, source: input.source },
      });
    }
    entries.push({
      campaignId: contribution.campaignId,
      contributionId: contribution.id,
      entryType: "net",
      amountPesewas: netPesewas,
      currency: "GHS",
      metadata: { reference, source: input.source },
    });
    await tx
      .insert(ledgerEntries)
      .values(entries)
      .onConflictDoNothing({
        target: [ledgerEntries.contributionId, ledgerEntries.entryType],
      });

    if (feeDrift) {
      await tx.insert(auditLog).values({
        adminId: null,
        action: "payment.fee_drift",
        entityType: "contribution",
        entityId: contribution.id,
        metadata: {
          reference,
          amountPesewas,
          chargedPesewas,
          feePesewas,
          netPesewas,
          driftPesewas: netPesewas - amountPesewas,
          source: input.source,
        },
        ipAddress: input.ipAddress ?? null,
      });
    }

    return true;
  });

  if (transitioned) {
    const [campaign] = await getDb()
      .select({ title: campaigns.title })
      .from(campaigns)
      .where(eq(campaigns.id, contribution.campaignId))
      .limit(1);
    await sendReceipts({
      reference,
      amountPesewas,
      campaignTitle: campaign?.title ?? "Star Legends",
      contributorName: contribution.contributorName,
      contributorPhone: contribution.contributorPhone,
      contributorEmail: contribution.contributorEmail,
      paidAt,
    });
  }

  return { transitioned, mismatch: null };
}

async function markContributionTerminal(input: {
  contributionId: string;
  status: "failed" | "abandoned";
  webhookEventId?: string;
}): Promise<boolean> {
  return await getDb().transaction(async (tx) => {
    const [updated] = await tx
      .update(contributions)
      .set({ status: input.status, updatedAt: new Date() })
      .where(
        and(
          eq(contributions.id, input.contributionId),
          inArray(contributions.status, ["initiated", "pending"]),
        ),
      )
      .returning({ id: contributions.id });
    await tx
      .update(paymentTransactions)
      .set({ status: input.status, updatedAt: new Date() })
      .where(
        and(
          eq(paymentTransactions.contributionId, input.contributionId),
          inArray(paymentTransactions.status, ["initiated", "pending"]),
        ),
      );
    if (input.webhookEventId) {
      await tx
        .update(webhookEvents)
        .set({ processedAt: new Date(), processingError: null })
        .where(eq(webhookEvents.id, input.webhookEventId));
    }
    return updated !== undefined;
  });
}

// lib/refunds.ts write paths. Maker-checker, claim before provider
// call, finalize only on matched processed confirmation, full
// charge back, platform absorbs the fee. See Fastify lib header
// for the ledger accounting note; ported unchanged.

function generateRefundReference(): string {
  return `sl_refund_${crypto.randomUUID().replace(/-/g, "")}`;
}

async function getRefundResponse(refundId: string) {
  const rows = await refundSelect().where(eq(refunds.id, refundId)).limit(1);
  return rows[0] ? refundToResponse(rows[0]) : undefined;
}

function refundIdentityMatches(
  // deno-lint-ignore no-explicit-any
  refund: any,
  providerRefundId: string | null,
  providerRefundReference: string | null,
): boolean {
  if (
    providerRefundId &&
    refund.providerRefundId &&
    providerRefundId !== refund.providerRefundId
  ) {
    return false;
  }
  if (providerRefundId && providerRefundId === refund.providerRefundId) {
    return true;
  }
  if (!providerRefundReference) return false;
  return providerRefundReference === refund.providerReference ||
    providerRefundReference === refund.providerRefundReference;
}

async function insertRefundAudit(entry: {
  adminId: string | null;
  action: string;
  refundId: string;
  metadata: Record<string, unknown>;
  ipAddress?: string;
}): Promise<void> {
  await getDb().insert(auditLog).values({
    adminId: entry.adminId,
    action: entry.action,
    entityType: "refund",
    entityId: entry.refundId,
    metadata: entry.metadata,
    ipAddress: entry.ipAddress ?? null,
  });
}

async function recordRefundQueued(input: {
  refundId: string;
  providerRefundId: string | null;
  providerRefundReference: string | null;
  providerStatus: string;
  feeKeptPesewas: number | null;
  actorAdminId: string | null;
  ipAddress?: string;
}): Promise<boolean> {
  const [updated] = await getDb()
    .update(refunds)
    .set({
      providerRefundId: input.providerRefundId ?? undefined,
      providerRefundReference: input.providerRefundReference ?? undefined,
      providerStatus: input.providerStatus || "pending",
      feeKeptPesewas: input.feeKeptPesewas ?? undefined,
      failureReason: null,
      updatedAt: new Date(),
    })
    .where(
      and(eq(refunds.id, input.refundId), eq(refunds.status, "processing")),
    )
    .returning({ id: refunds.id });
  if (!updated) return false;
  await insertRefundAudit({
    adminId: input.actorAdminId,
    action: "refund.queued",
    refundId: input.refundId,
    metadata: {
      providerRefundId: input.providerRefundId,
      providerStatus: input.providerStatus || "pending",
    },
    ipAddress: input.ipAddress,
  });
  return true;
}

async function recordRefundProviderStatus(input: {
  refundId: string;
  providerRefundId: string | null;
  providerRefundReference: string | null;
  providerStatus: string;
  source: "webhook" | "sweeper";
  ipAddress?: string;
}): Promise<boolean> {
  const [updated] = await getDb()
    .update(refunds)
    .set({
      providerRefundId: input.providerRefundId ?? undefined,
      providerRefundReference: input.providerRefundReference ?? undefined,
      providerStatus: input.providerStatus,
      updatedAt: new Date(),
    })
    .where(
      and(eq(refunds.id, input.refundId), eq(refunds.status, "processing")),
    )
    .returning({ id: refunds.id });
  if (!updated) return false;
  await insertRefundAudit({
    adminId: null,
    action: "refund.provider_status",
    refundId: input.refundId,
    metadata: {
      providerRefundId: input.providerRefundId,
      providerStatus: input.providerStatus,
      source: input.source,
    },
    ipAddress: input.ipAddress,
  });
  return true;
}

async function markRefundFailed(input: {
  refundId: string;
  failureReason: string;
  providerRefundId?: string | null;
  providerRefundReference?: string | null;
  providerStatus?: string | null;
  actorAdminId: string | null;
  ipAddress?: string;
  source: "approve" | "webhook" | "sweeper" | "provider_fetch";
  metadata?: Record<string, unknown>;
}): Promise<boolean> {
  const [updated] = await getDb()
    .update(refunds)
    .set({
      status: "failed",
      failureReason: input.failureReason,
      providerRefundId: input.providerRefundId ?? undefined,
      providerRefundReference: input.providerRefundReference ?? undefined,
      providerStatus: input.providerStatus ?? undefined,
      updatedAt: new Date(),
    })
    .where(
      and(eq(refunds.id, input.refundId), eq(refunds.status, "processing")),
    )
    .returning({ id: refunds.id });
  if (!updated) return false;
  await insertRefundAudit({
    adminId: input.actorAdminId,
    action: "refund.failed",
    refundId: input.refundId,
    metadata: {
      failureReason: input.failureReason,
      providerRefundId: input.providerRefundId ?? null,
      source: input.source,
      ...(input.metadata ?? {}),
    },
    ipAddress: input.ipAddress,
  });
  return true;
}

async function finalizeRefundProcessed(input: {
  refundId: string;
  providerRefundId: string | null;
  providerRefundReference: string | null;
  amountPesewas: number | null;
  actorAdminId: string | null;
  ipAddress?: string;
  source: "webhook" | "sweeper" | "provider_fetch";
}): Promise<{ finalized: boolean }> {
  return await getDb().transaction(async (tx) => {
    const [refund] = await tx
      .select()
      .from(refunds)
      .where(eq(refunds.id, input.refundId))
      .limit(1);
    if (!refund || refund.status !== "processing") {
      return { finalized: false };
    }
    if (
      input.amountPesewas === null ||
      input.amountPesewas !== Number(refund.amountPesewas)
    ) {
      return { finalized: false };
    }
    if (
      !refundIdentityMatches(
        refund,
        input.providerRefundId,
        input.providerRefundReference,
      )
    ) {
      return { finalized: false };
    }

    const [contribution] = await tx
      .select()
      .from(contributions)
      .where(eq(contributions.id, refund.contributionId))
      .limit(1);
    if (!contribution) return { finalized: false };
    // Never book a reversal against a contribution that was not
    // credited (A4 review M1 related): only success (normal) or
    // refunded (reversal may already exist; ledger unique index
    // makes re-booking a no-op) may finalize.
    if (
      contribution.status !== "success" &&
      contribution.status !== "refunded"
    ) {
      return { finalized: false };
    }

    const [paymentTx] = await tx
      .select()
      .from(paymentTransactions)
      .where(eq(paymentTransactions.contributionId, contribution.id))
      .orderBy(desc(paymentTransactions.createdAt))
      .limit(1);

    const chargedPesewas = Number(contribution.chargedPesewas);
    const feePesewas = paymentTx?.providerFeePesewas === null ||
        paymentTx?.providerFeePesewas === undefined
      ? chargedPesewas - Number(contribution.amountPesewas)
      : Number(paymentTx.providerFeePesewas);
    const netPesewas =
      paymentTx?.netPesewas === null || paymentTx?.netPesewas === undefined
        ? chargedPesewas - feePesewas
        : Number(paymentTx.netPesewas);

    const [claimed] = await tx
      .update(refunds)
      .set({
        status: "processed",
        providerRefundId: input.providerRefundId ?? refund.providerRefundId,
        providerRefundReference: input.providerRefundReference ??
          refund.providerRefundReference,
        providerStatus: "processed",
        feeKeptPesewas: feePesewas,
        failureReason: null,
        decidedAt: refund.decidedAt ?? new Date(),
        completedAt: new Date(),
        updatedAt: new Date(),
      })
      .where(and(eq(refunds.id, refund.id), eq(refunds.status, "processing")))
      .returning({ id: refunds.id });
    if (!claimed) return { finalized: false };

    await tx
      .update(contributions)
      .set({ status: "refunded", updatedAt: new Date() })
      .where(
        and(
          eq(contributions.id, contribution.id),
          eq(contributions.status, "success"),
        ),
      );
    await tx
      .update(paymentTransactions)
      .set({ status: "refunded", updatedAt: new Date() })
      .where(eq(paymentTransactions.contributionId, contribution.id));

    const reversalEntries: Array<{
      campaignId: string;
      contributionId: string;
      entryType: string;
      amountPesewas: number;
      currency: string;
      metadata: Record<string, unknown>;
    }> = [
      {
        campaignId: contribution.campaignId,
        contributionId: contribution.id,
        entryType: "refund",
        amountPesewas: -chargedPesewas,
        currency: "GHS",
        metadata: {
          reference: contribution.reference,
          refundId: refund.id,
          source: input.source,
        },
      },
    ];
    if (netPesewas > 0) {
      reversalEntries.push({
        campaignId: contribution.campaignId,
        contributionId: contribution.id,
        entryType: "net_reversal",
        amountPesewas: -netPesewas,
        currency: "GHS",
        metadata: {
          reference: contribution.reference,
          refundId: refund.id,
          feeKeptPesewas: feePesewas,
          source: input.source,
        },
      });
    }
    await tx
      .insert(ledgerEntries)
      .values(reversalEntries)
      .onConflictDoNothing({
        target: [ledgerEntries.contributionId, ledgerEntries.entryType],
      });

    await tx.insert(auditLog).values({
      adminId: input.actorAdminId,
      action: "refund.processed",
      entityType: "refund",
      entityId: refund.id,
      metadata: {
        reference: contribution.reference,
        amountPesewas: chargedPesewas,
        feeKeptPesewas: feePesewas,
        source: input.source,
      },
      ipAddress: input.ipAddress ?? null,
    });

    return { finalized: true };
  });
}

function isUniqueViolation(error: unknown): boolean {
  // Drizzle wraps pg errors; the SQLSTATE lives on cause (spike).
  let current: unknown = error;
  for (let depth = 0; depth < 4; depth++) {
    if (typeof current !== "object" || current === null) return false;
    const record = current as Record<string, unknown>;
    if (record.code === "23505") return true;
    current = record.cause;
  }
  return false;
}

// routes/contributions.ts POST /campaigns/:slug/contributions.
const MIN_AMOUNT_PESEWAS = 100;
const MAX_AMOUNT_PESEWAS = 10_000_000;
const STALE_INIT_MS = 15 * 60 * 1000;

const ghanaPhone = z
  .string()
  .trim()
  .transform((value) => value.replace(/[\s-]/g, ""))
  .refine((value) => /^(\+233|233|0)\d{9}$/.test(value), {
    message: "phone must be a valid Ghana phone number",
  })
  .transform((value) => `233${value.slice(-9)}`);

const createContributionBody = z.object({
  amountPesewas: z
    .number()
    .int("amountPesewas must be an integer number of pesewas")
    .min(
      MIN_AMOUNT_PESEWAS,
      `amountPesewas must be at least ${MIN_AMOUNT_PESEWAS}`,
    )
    .max(
      MAX_AMOUNT_PESEWAS,
      `amountPesewas must be at most ${MAX_AMOUNT_PESEWAS}`,
    ),
  name: z.string().trim().min(1).max(100),
  phone: ghanaPhone,
  email: z.email().max(254).transform((value) => value.trim().toLowerCase()),
  anonymous: z.boolean().default(false),
  message: z.string().trim().max(500).optional(),
});

type CreateContributionInput = z.infer<typeof createContributionBody>;

interface ContributionWithCheckout {
  // deno-lint-ignore no-explicit-any
  contribution: any;
  authorizationUrl: string | null;
}

async function findByIdempotencyKey(
  idempotencyKey: string,
): Promise<ContributionWithCheckout | undefined> {
  const rows = await getDb()
    .select({
      contribution: contributions,
      authorizationUrl: paymentTransactions.authorizationUrl,
    })
    .from(contributions)
    .leftJoin(
      paymentTransactions,
      eq(paymentTransactions.contributionId, contributions.id),
    )
    .where(eq(contributions.idempotencyKey, idempotencyKey))
    .orderBy(desc(paymentTransactions.createdAt))
    .limit(1);
  return rows[0];
}

function creationResponse(row: ContributionWithCheckout) {
  const amountPesewas = Number(row.contribution.amountPesewas);
  const chargedPesewas = Number(row.contribution.chargedPesewas);
  return {
    reference: row.contribution.reference,
    authorizationUrl: row.authorizationUrl,
    amountPesewas,
    chargedPesewas,
    processingPesewas: chargedPesewas - amountPesewas,
    linkedToAccount: row.contribution.userId !== null,
  };
}

async function replayExisting(
  idempotencyKey: string,
  input: CreateContributionInput,
  userId: string | null,
): Promise<{ status: number; payload: unknown }> {
  const deadline = Date.now() + 5_000;
  for (;;) {
    const existing = await findByIdempotencyKey(idempotencyKey);
    if (!existing) {
      throw conflict(
        "IDEMPOTENCY_IN_PROGRESS",
        "A request with this Idempotency-Key is in progress, please retry",
      );
    }
    const { contribution } = existing;
    if (
      Number(contribution.amountPesewas) !== input.amountPesewas ||
      contribution.contributorEmail !== input.email ||
      contribution.contributorPhone !== input.phone ||
      contribution.isAnonymous !== input.anonymous
    ) {
      throw conflict(
        "IDEMPOTENCY_KEY_CONFLICT",
        "Idempotency-Key was already used with different contribution details",
      );
    }
    if (contribution.userId !== null && contribution.userId !== userId) {
      throw conflict(
        "IDEMPOTENCY_KEY_CONFLICT",
        "Idempotency-Key was already used with different contribution details",
      );
    }
    if (existing.authorizationUrl) {
      if (contribution.userId === null && userId !== null) {
        const [linked] = await getDb()
          .update(contributions)
          .set({ userId, updatedAt: new Date() })
          .where(
            and(
              eq(contributions.id, contribution.id),
              isNull(contributions.userId),
            ),
          )
          .returning();
        if (linked) {
          existing.contribution = linked;
        } else {
          const current = await findByIdempotencyKey(idempotencyKey);
          if (!current || current.contribution.userId !== userId) {
            throw conflict(
              "IDEMPOTENCY_KEY_CONFLICT",
              "Idempotency-Key was already used with different contribution details",
            );
          }
          existing.contribution = current.contribution;
        }
      }
      return { status: 201, payload: creationResponse(existing) };
    }
    if (
      (contribution.status === "initiated" ||
        contribution.status === "pending") &&
      Date.now() - contribution.createdAt.getTime() > STALE_INIT_MS
    ) {
      await getDb().transaction(async (tx) => {
        await tx
          .update(contributions)
          .set({ status: "abandoned", updatedAt: new Date() })
          .where(
            and(
              eq(contributions.id, contribution.id),
              eq(contributions.status, contribution.status),
            ),
          );
        await tx
          .update(paymentTransactions)
          .set({ status: "abandoned", updatedAt: new Date() })
          .where(
            and(
              eq(paymentTransactions.contributionId, contribution.id),
              eq(paymentTransactions.status, contribution.status),
            ),
          );
      });
      throw badGateway(
        "PAYMENT_INIT_FAILED",
        "Payment could not be started. Please try again with a new attempt.",
      );
    }
    if (
      contribution.status === "failed" ||
      contribution.status === "abandoned"
    ) {
      throw badGateway(
        "PAYMENT_INIT_FAILED",
        "Payment could not be started. Please try again with a new attempt.",
      );
    }
    if (Date.now() >= deadline) {
      throw conflict(
        "IDEMPOTENCY_IN_PROGRESS",
        "A request with this Idempotency-Key is in progress, please retry",
      );
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

async function createContribution(
  req: Request,
  slug: string,
  clientIp: string,
): Promise<{ status: number; payload: unknown }> {
  // Per-IP cap first, like @fastify/rate-limit onRequest.
  const ipCount = await countAttempt(
    `contribute-ip:${clientIp}`,
    3600,
  );
  if (ipCount > CONTRIBUTE_RATE_LIMIT_IP_PER_HOUR) throw rateLimited(3600);

  const body = await readJsonBody(req);
  const { slug: parsedSlug } = slugParams.parse({ slug });
  const input = createContributionBody.parse(body);

  if (!(await getContributionsEnabled())) {
    throw serviceUnavailable(
      "contributions_paused",
      "Contributions are temporarily paused. Please try again later.",
    );
  }

  const [campaign] = await getDb()
    .select()
    .from(campaigns)
    .where(eq(campaigns.slug, parsedSlug))
    .limit(1);
  if (!campaign || campaign.status !== "active") {
    throw notFound("Campaign not found");
  }
  if (campaign.deadline && campaign.deadline.getTime() <= Date.now()) {
    throw conflict(
      "CAMPAIGN_DEADLINE_PASSED",
      "This campaign has passed its deadline and no longer accepts contributions",
    );
  }

  if (!PAYSTACK_SECRET_KEY) {
    throw serviceUnavailable(
      "payments_not_configured",
      "Payments are not configured yet. Please try again later.",
    );
  }

  const phoneCount = await countAttempt(
    `contribute-phone:${await sha256Hex(input.phone)}`,
    3600,
  );
  if (phoneCount > CONTRIBUTE_RATE_LIMIT_PHONE_PER_HOUR) {
    const error = new ApiError(
      429,
      "RATE_LIMITED",
      "Too many contribution attempts for this phone number, please try again later",
    );
    error.retryAfterSeconds = 3600;
    throw error;
  }

  const userId = await resolveOptionalUserId(req);

  const headerKey = req.headers.get("idempotency-key");
  let idempotencyKey: string;
  if (headerKey !== null) {
    if (headerKey.trim().length < 8 || headerKey.trim().length > 200) {
      throw new ApiError(
        400,
        "BAD_REQUEST",
        "Idempotency-Key must be between 8 and 200 characters",
      );
    }
    idempotencyKey = `${campaign.id}:${headerKey.trim()}`;
    const existing = await findByIdempotencyKey(idempotencyKey);
    if (existing) {
      return replayExisting(idempotencyKey, input, userId);
    }
  } else {
    idempotencyKey = `auto:${crypto.randomUUID()}`;
  }

  const chargedPesewas = grossUpPesewas(input.amountPesewas);
  const referenceBytes = new Uint8Array(16);
  crypto.getRandomValues(referenceBytes);
  const reference = `sl_${
    Array.from(referenceBytes, (b) => b.toString(16).padStart(2, "0")).join("")
  }`;

  const created = await getDb().transaction(async (tx) => {
    const [contribution] = await tx
      .insert(contributions)
      .values({
        campaignId: campaign.id,
        userId,
        reference,
        idempotencyKey,
        contributorName: input.name,
        contributorPhone: input.phone,
        contributorEmail: input.email,
        isAnonymous: input.anonymous,
        message: input.message ? input.message : null,
        amountPesewas: input.amountPesewas,
        chargedPesewas,
        currency: "GHS",
        status: "initiated",
      })
      .onConflictDoNothing({ target: contributions.idempotencyKey })
      .returning();
    if (!contribution) return undefined;
    await tx.insert(paymentTransactions).values({
      contributionId: contribution.id,
      provider: "paystack",
      providerReference: reference,
      status: "initiated",
      chargedPesewas,
      currency: "GHS",
    });
    return contribution;
  });

  if (!created) {
    return replayExisting(idempotencyKey, input, userId);
  }

  let authorizationUrl: string;
  try {
    const initialized = await initializeTransaction({
      email: input.email,
      amountPesewas: chargedPesewas,
      reference,
      callbackUrl: `${PUBLIC_UI_URL.replace(/\/+$/, "")}/contribute/callback`,
      metadata: { campaignId: campaign.id, contributionId: created.id },
    });
    authorizationUrl = initialized.authorizationUrl;
    await getDb()
      .update(paymentTransactions)
      .set({
        authorizationUrl,
        rawResponse: {
          authorization_url: initialized.authorizationUrl,
          access_code: initialized.accessCode,
        },
        updatedAt: new Date(),
      })
      .where(eq(paymentTransactions.providerReference, reference));
  } catch (error) {
    console.error(JSON.stringify({
      level: "error",
      context: "paystack initialize failed",
      reference,
      message: error instanceof PaystackError
        ? error.message
        : "payment initialize failed",
    }));
    await getDb()
      .update(contributions)
      .set({ status: "failed", updatedAt: new Date() })
      .where(
        and(
          eq(contributions.id, created.id),
          eq(contributions.status, "initiated"),
        ),
      );
    await getDb()
      .update(paymentTransactions)
      .set({ status: "failed", updatedAt: new Date() })
      .where(
        and(
          eq(paymentTransactions.providerReference, reference),
          eq(paymentTransactions.status, "initiated"),
        ),
      );
    throw badGateway(
      "PAYMENT_INIT_FAILED",
      "Payment could not be started. Please try again.",
    );
  }

  return {
    status: 201,
    payload: creationResponse({ contribution: created, authorizationUrl }),
  };
}

// routes/webhooks.ts POST /webhooks/paystack. Notification, never
// proof: credit only after server-to-server verify agrees.
// Bad signature 401 nothing stored; duplicate byte-identical
// delivery 200 no-op (dedupe index + status guard + ledger unique
// index); mismatch audit + 200; transient verify 500 for retry;
// disputes recorded, never auto-reverse; refund.* finalizes only
// matched processing rows (maker-checker cannot be bypassed).
const RETRYABLE_VERIFY_STATUSES = new Set([
  "pending",
  "ongoing",
  "processing",
  "queued",
]);

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : null;
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function asPesewas(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value)
    ? value
    : null;
}

function extractTransactionReference(
  data: Record<string, unknown>,
): string | null {
  const transaction = asRecord(data.transaction);
  const nested = transaction ? asString(transaction.reference) : null;
  if (nested) return nested;
  return asString(data.transaction_reference);
}

function extractReference(data: Record<string, unknown>): string | null {
  const direct = asString(data.reference);
  if (direct) return direct;
  const transaction = asRecord(data.transaction);
  const nested = transaction ? asString(transaction.reference) : null;
  if (nested) return nested;
  return asString(data.transaction_reference);
}

async function markWebhookProcessed(
  webhookEventId: string,
  processingError: string | null,
): Promise<void> {
  await getDb()
    .update(webhookEvents)
    .set({ processedAt: new Date(), processingError })
    .where(eq(webhookEvents.id, webhookEventId));
}

async function findContributionId(
  reference: string | null,
): Promise<string | null> {
  if (!reference) return null;
  const [row] = await getDb()
    .select({ id: contributions.id })
    .from(contributions)
    .where(eq(contributions.reference, reference))
    .limit(1);
  return row?.id ?? null;
}

function disputeOutcome(
  data: Record<string, unknown>,
): "resolved_won" | "resolved_lost" | null {
  const resolution = (asString(data.resolution) ?? "").toLowerCase();
  const status = (asString(data.status) ?? "").toLowerCase();
  const text = `${resolution} ${status}`;
  if (text.includes("won") || resolution === "declined") {
    return "resolved_won";
  }
  if (text.includes("lost") || text.includes("accepted")) {
    return "resolved_lost";
  }
  return null;
}

async function handleDispute(
  clientIp: string,
  eventType: string,
  data: Record<string, unknown>,
  reference: string | null,
): Promise<void> {
  const providerDisputeId = data.id === undefined || data.id === null
    ? null
    : String(data.id);
  const contributionId = await findContributionId(reference);
  const amountPesewas = asPesewas(data.refund_amount) ?? asPesewas(data.amount);
  const reason = asString(data.reason) ?? asString(data.category) ?? null;
  const outcome = eventType === "charge.dispute.resolve"
    ? disputeOutcome(data)
    : null;

  if (providerDisputeId) {
    const [existing] = await getDb()
      .select({ id: disputes.id, status: disputes.status })
      .from(disputes)
      .where(eq(disputes.providerDisputeId, providerDisputeId))
      .limit(1);
    if (existing) {
      if (outcome && existing.status === "open") {
        await getDb()
          .update(disputes)
          .set({
            status: outcome,
            resolution: asString(data.resolution),
            resolvedAt: new Date(),
            raw: data,
            updatedAt: new Date(),
          })
          .where(eq(disputes.id, existing.id));
      }
    } else {
      await getDb()
        .insert(disputes)
        .values({
          provider: "paystack",
          providerDisputeId,
          transactionReference: reference,
          contributionId,
          amountPesewas,
          currency: asString(data.currency) ?? "GHS",
          reason,
          status: outcome ?? "open",
          resolution: asString(data.resolution),
          raw: data,
          resolvedAt: outcome ? new Date() : null,
        })
        .onConflictDoNothing({ target: disputes.providerDisputeId });
    }
  } else {
    await getDb().insert(disputes).values({
      provider: "paystack",
      providerDisputeId: null,
      transactionReference: reference,
      contributionId,
      amountPesewas,
      currency: asString(data.currency) ?? "GHS",
      reason,
      status: outcome ?? "open",
      resolution: asString(data.resolution),
      raw: data,
      resolvedAt: outcome ? new Date() : null,
    });
  }

  await writeAudit({
    adminId: null,
    action: eventType === "charge.dispute.resolve"
      ? "dispute.resolved"
      : "dispute.created",
    entityType: "contribution",
    entityId: contributionId ?? undefined,
    metadata: {
      reference,
      providerDisputeId,
      amountPesewas,
      outcome: outcome ?? "open",
    },
    ipAddress: clientIp,
  });
}

const REFUND_PROVIDER_STATUS_EVENTS: Record<string, string> = {
  "refund.pending": "pending",
  "refund.processing": "processing",
  "refund.needs-attention": "needs-attention",
};

async function handleRefundEvent(
  clientIp: string,
  eventType: string,
  data: Record<string, unknown>,
): Promise<void> {
  const providerRefundId = data.id === undefined || data.id === null
    ? null
    : String(data.id);
  const providerRefundReference = asString(data.reference);
  const transactionReference = extractTransactionReference(data);
  const amountPesewas = asPesewas(data.amount);

  const flagAnomaly = async (
    refundId: string | undefined,
    reason: string,
  ): Promise<void> => {
    await writeAudit({
      adminId: null,
      action: "refund.webhook_anomaly",
      entityType: refundId ? "refund" : "contribution",
      entityId: refundId ??
        (await findContributionId(transactionReference)) ??
        undefined,
      metadata: {
        reason,
        eventType,
        reference: transactionReference,
        providerRefundId,
        providerRefundReference,
        amountPesewas,
      },
      ipAddress: clientIp,
    });
  };

  const identityConditions = [
    providerRefundId
      ? eq(refunds.providerRefundId, providerRefundId)
      : undefined,
    providerRefundReference
      ? eq(refunds.providerReference, providerRefundReference)
      : undefined,
    providerRefundReference
      ? eq(refunds.providerRefundReference, providerRefundReference)
      : undefined,
  ].filter((condition) => condition !== undefined);
  if (identityConditions.length === 0) {
    await flagAnomaly(undefined, "missing_provider_identity");
    return;
  }
  const candidates = await getDb()
    .select()
    .from(refunds)
    .where(or(...identityConditions))
    .limit(2);
  if (candidates.length === 0) {
    await writeAudit({
      adminId: null,
      action: "refund.webhook_unmatched",
      entityType: "contribution",
      entityId: (await findContributionId(transactionReference)) ?? undefined,
      metadata: {
        reference: transactionReference,
        providerRefundId,
        providerRefundReference,
        eventType,
        amountPesewas,
      },
      ipAddress: clientIp,
    });
    return;
  }
  if (candidates.length > 1) {
    await flagAnomaly(undefined, "ambiguous_provider_identity");
    return;
  }
  const refund = candidates[0];
  const identityMatches = refundIdentityMatches(
    refund,
    providerRefundId,
    providerRefundReference,
  );

  const providerStatus = REFUND_PROVIDER_STATUS_EVENTS[eventType];
  if (providerStatus) {
    if (refund.status !== "processing" || !identityMatches) {
      await flagAnomaly(
        refund.id,
        refund.status !== "processing"
          ? `provider_status_for_${refund.status}_refund`
          : "identity_mismatch",
      );
      return;
    }
    await recordRefundProviderStatus({
      refundId: refund.id,
      providerRefundId,
      providerRefundReference,
      providerStatus,
      source: "webhook",
      ipAddress: clientIp,
    });
    return;
  }

  if (eventType === "refund.processed") {
    if (refund.status === "processed" && identityMatches) {
      if (amountPesewas !== Number(refund.amountPesewas)) {
        await flagAnomaly(refund.id, "amount_mismatch_after_processed");
      }
      return;
    }
    if (refund.status !== "processing") {
      await flagAnomaly(refund.id, `processed_for_${refund.status}_refund`);
      return;
    }
    if (!identityMatches) {
      await flagAnomaly(refund.id, "identity_mismatch");
      return;
    }
    if (amountPesewas !== Number(refund.amountPesewas)) {
      await flagAnomaly(refund.id, "amount_mismatch");
      return;
    }
    const { finalized } = await finalizeRefundProcessed({
      refundId: refund.id,
      providerRefundId,
      providerRefundReference,
      amountPesewas,
      actorAdminId: null,
      ipAddress: clientIp,
      source: "webhook",
    });
    if (!finalized) {
      await flagAnomaly(refund.id, "finalize_guard_refused");
    }
    return;
  }

  if (refund.status !== "processing") {
    await flagAnomaly(refund.id, `failed_for_${refund.status}_refund`);
    return;
  }
  if (!identityMatches) {
    await flagAnomaly(refund.id, "identity_mismatch");
    return;
  }
  if (
    amountPesewas !== null &&
    amountPesewas !== Number(refund.amountPesewas)
  ) {
    await flagAnomaly(refund.id, "amount_mismatch");
    return;
  }
  await markRefundFailed({
    refundId: refund.id,
    failureReason: "provider_refund_failed",
    providerRefundId,
    providerRefundReference,
    providerStatus: "failed",
    actorAdminId: null,
    ipAddress: clientIp,
    source: "webhook",
    metadata: { reference: transactionReference },
  });
}

// Fastify bodyLimit default 1MiB; stream with a hard cap and keep
// the exact bytes for HMAC.
const MAX_WEBHOOK_BYTES = 1024 * 1024;

async function readRawBody(req: Request): Promise<Uint8Array> {
  const declared = Number(req.headers.get("content-length") ?? "0");
  if (declared > MAX_WEBHOOK_BYTES) {
    throw new ApiError(413, "FILE_TOO_LARGE", "Uploaded file is too large");
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  if (req.body) {
    const reader = req.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_WEBHOOK_BYTES) {
        await reader.cancel().catch(() => {});
        throw new ApiError(413, "FILE_TOO_LARGE", "Uploaded file is too large");
      }
      chunks.push(value);
    }
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function paystackWebhook(
  req: Request,
  clientIp: string,
): Promise<{ status: number; payload: unknown }> {
  // Config/content-type/HMAC before any DB write (A4 review M3):
  // an unauthenticated flood costs CPU only, never DB writes, and
  // bad signatures answer 401 even if the DB is down. The counter
  // then sheds signed floods before event storage/verify.
  if (!PAYSTACK_SECRET_KEY) {
    throw new ApiError(
      503,
      "payments_not_configured",
      "Payments are not configured",
    );
  }

  const mediaType = (req.headers.get("content-type") ?? "")
    .split(";")[0]
    .trim()
    .toLowerCase();
  if (mediaType !== "application/json") {
    throw new ApiError(
      415,
      "UNSUPPORTED_MEDIA_TYPE",
      "Unsupported media type",
    );
  }

  const rawBody = await readRawBody(req);
  if (
    !(await verifyWebhookSignature(
      rawBody,
      req.headers.get("x-paystack-signature"),
    ))
  ) {
    throw unauthorized("Invalid webhook signature");
  }

  if ((await attemptCount(`webhook-ip:${clientIp}`, 60)) >= 300) {
    throw rateLimited(60);
  }
  const count = await countAttempt(`webhook-ip:${clientIp}`, 60);
  if (count > 300) throw rateLimited(60);

  let payload: { event?: unknown; data?: Record<string, unknown> };
  try {
    payload = JSON.parse(new TextDecoder().decode(rawBody));
  } catch {
    throw new ApiError(400, "BAD_REQUEST", "Malformed webhook payload");
  }
  const eventType = typeof payload.event === "string" ? payload.event : "";
  const data = asRecord(payload.data) ?? {};
  const reference = extractReference(data);
  const hashBuffer = await crypto.subtle.digest(
    "SHA-256",
    rawBody as BufferSource,
  );
  const payloadHash = Array.from(
    new Uint8Array(hashBuffer),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");

  const [inserted] = await getDb()
    .insert(webhookEvents)
    .values({
      provider: "paystack",
      eventType: eventType || "unknown",
      providerReference: reference,
      payloadHash,
      payload: payload as Record<string, unknown>,
      signatureValid: true,
    })
    .onConflictDoNothing({
      target: [
        webhookEvents.provider,
        webhookEvents.eventType,
        webhookEvents.payloadHash,
      ],
    })
    .returning({ id: webhookEvents.id });

  let webhookEventId: string;
  if (inserted) {
    webhookEventId = inserted.id;
  } else {
    const [existing] = await getDb()
      .select()
      .from(webhookEvents)
      .where(
        and(
          eq(webhookEvents.provider, "paystack"),
          eq(webhookEvents.eventType, eventType || "unknown"),
          eq(webhookEvents.payloadHash, payloadHash),
        ),
      )
      .limit(1);
    if (!existing) {
      return { status: 500, payload: { received: false } };
    }
    const retryable = existing.processingError?.startsWith("retryable:") ??
      false;
    if (existing.processedAt && !retryable) {
      return { status: 200, payload: { received: true, duplicate: true } };
    }
    webhookEventId = existing.id;
  }

  if (
    eventType === "charge.dispute.create" ||
    eventType === "charge.dispute.resolve"
  ) {
    await handleDispute(clientIp, eventType, data, reference);
    await markWebhookProcessed(webhookEventId, null);
    return { status: 200, payload: { received: true } };
  }
  if (
    eventType === "refund.processed" ||
    eventType === "refund.failed" ||
    Object.hasOwn(REFUND_PROVIDER_STATUS_EVENTS, eventType)
  ) {
    await handleRefundEvent(clientIp, eventType, data);
    await markWebhookProcessed(webhookEventId, null);
    return { status: 200, payload: { received: true } };
  }

  if (eventType !== "charge.success" && eventType !== "charge.failed") {
    await markWebhookProcessed(webhookEventId, null);
    return { status: 200, payload: { received: true, ignored: true } };
  }

  if (!reference) {
    await markWebhookProcessed(webhookEventId, "missing_reference");
    return { status: 200, payload: { received: true, ignored: true } };
  }

  const [contribution] = await getDb()
    .select()
    .from(contributions)
    .where(eq(contributions.reference, reference))
    .limit(1);

  if (!contribution) {
    console.warn(JSON.stringify({
      level: "warn",
      context: "webhook for unknown reference",
      reference,
    }));
    await markWebhookProcessed(webhookEventId, "unknown_reference");
    return { status: 200, payload: { received: true, ignored: true } };
  }

  if (eventType === "charge.failed") {
    await markContributionTerminal({
      contributionId: contribution.id,
      status: "failed",
      webhookEventId,
    });
    return { status: 200, payload: { received: true } };
  }

  if (contribution.status === "success") {
    await markWebhookProcessed(webhookEventId, null);
    return { status: 200, payload: { received: true, duplicate: true } };
  }
  if (contribution.status === "refunded") {
    await markWebhookProcessed(webhookEventId, "already_refunded");
    return { status: 200, payload: { received: true, ignored: true } };
  }

  let verified: VerifyResult | null;
  try {
    verified = await verifyTransaction(reference);
  } catch (error) {
    if (error instanceof PaystackError && error.retryable) {
      await getDb()
        .update(webhookEvents)
        .set({ processingError: `retryable: ${error.message}` })
        .where(eq(webhookEvents.id, webhookEventId));
      console.error(JSON.stringify({
        level: "error",
        context: "paystack verify unreachable",
        reference,
      }));
      return { status: 500, payload: { received: false } };
    }
    verified = null;
  }

  if (verified && RETRYABLE_VERIFY_STATUSES.has(verified.status)) {
    await getDb()
      .update(webhookEvents)
      .set({
        processingError: `retryable: verify_status_${verified.status}`,
      })
      .where(eq(webhookEvents.id, webhookEventId));
    console.warn(JSON.stringify({
      level: "warn",
      context: "paystack verify not final yet, asking for redelivery",
      reference,
      verifyStatus: verified.status,
    }));
    return { status: 500, payload: { received: false } };
  }

  const outcome = await creditVerifiedContribution({
    contribution,
    verified,
    source: "webhook",
    webhookEventId,
    ipAddress: clientIp,
  });

  if (outcome.mismatch) {
    return { status: 200, payload: { received: true, flagged: true } };
  }
  return { status: 200, payload: { received: true } };
}

// routes/refunds.ts write endpoints.
const idParams = z.object({ id: z.uuid() });
const reasonBody = z.object({
  reason: z.string().trim().min(3).max(500),
});

async function createRefundRequest(
  req: Request,
  contributionId: string,
  clientIp: string,
): Promise<{ status: number; payload: unknown }> {
  const body = await readJsonBody(req);
  const admin = await authenticateAdmin(req);
  const idParsed = idParams.safeParse({ id: contributionId });
  if (!idParsed.success) throw notFound("Contribution not found");
  const input = reasonBody.parse(body);

  const [contribution] = await getDb()
    .select()
    .from(contributions)
    .where(eq(contributions.id, idParsed.data.id))
    .limit(1);
  if (!contribution) throw notFound("Contribution not found");
  if (contribution.status !== "success") {
    throw conflict(
      "CONTRIBUTION_NOT_REFUNDABLE",
      "Only a successful contribution can be refunded",
    );
  }

  const [existing] = await getDb()
    .select({ id: refunds.id, status: refunds.status })
    .from(refunds)
    .where(
      and(
        eq(refunds.contributionId, contribution.id),
        inArray(refunds.status, [
          "pending",
          "approved",
          "processing",
          "processed",
          "failed",
        ]),
      ),
    )
    .limit(1);
  if (existing) {
    throw conflict(
      "REFUND_ALREADY_EXISTS",
      `A refund for this contribution already exists (${existing.status})`,
    );
  }

  const [paymentTx] = await getDb()
    .select({ id: paymentTransactions.id })
    .from(paymentTransactions)
    .where(eq(paymentTransactions.contributionId, contribution.id))
    .orderBy(desc(paymentTransactions.createdAt))
    .limit(1);

  let createdId: string;
  try {
    const [created] = await getDb()
      .insert(refunds)
      .values({
        contributionId: contribution.id,
        paymentTransactionId: paymentTx?.id ?? null,
        amountPesewas: Number(contribution.chargedPesewas),
        providerReference: generateRefundReference(),
        status: "pending",
        reason: input.reason,
        initiatedByAdminId: admin.id,
      })
      .returning({ id: refunds.id });
    if (!created) throw new Error("refund insert returned no row");
    createdId = created.id;
  } catch (error) {
    if (isUniqueViolation(error)) {
      throw conflict(
        "REFUND_ALREADY_EXISTS",
        "A refund for this contribution already exists",
      );
    }
    throw error;
  }

  await writeAudit({
    adminId: admin.id,
    action: "refund.requested",
    entityType: "refund",
    entityId: createdId,
    metadata: {
      reference: contribution.reference,
      amountPesewas: Number(contribution.chargedPesewas),
      reason: input.reason,
    },
    ipAddress: clientIp,
  });

  return {
    status: 201,
    payload: { refundRequest: await getRefundResponse(createdId) },
  };
}

async function approveRefundRequest(
  req: Request,
  refundIdParam: string,
  clientIp: string,
): Promise<{ status: number; payload: unknown }> {
  await readJsonBody(req);
  const admin = await authenticateAdmin(req);
  const idParsed = idParams.safeParse({ id: refundIdParam });
  if (!idParsed.success) throw notFound("Refund request not found");
  const refundId = idParsed.data.id;
  const approverId = admin.id;

  const [refund] = await getDb()
    .select()
    .from(refunds)
    .where(eq(refunds.id, refundId))
    .limit(1);
  if (!refund) throw notFound("Refund request not found");

  if (refund.initiatedByAdminId === approverId) {
    throw new ApiError(
      403,
      "MAKER_CHECKER_VIOLATION",
      "The admin who requested a refund cannot approve it; a second admin must approve",
    );
  }
  if (refund.status === "processed") {
    return {
      status: 200,
      payload: { refundRequest: await getRefundResponse(refundId) },
    };
  }
  if (refund.status === "rejected") {
    throw conflict(
      "REFUND_REJECTED",
      "This refund request was rejected and cannot be approved",
    );
  }
  if (!PAYSTACK_SECRET_KEY) {
    throw serviceUnavailable(
      "payments_not_configured",
      "Payments are not configured yet. Please try again later.",
    );
  }

  const refundReference = refund.providerReference ?? generateRefundReference();
  const [claimed] = await getDb()
    .update(refunds)
    .set({
      status: "processing",
      approvedByAdminId: approverId,
      decidedAt: new Date(),
      failureReason: null,
      providerReference: refundReference,
      updatedAt: new Date(),
    })
    .where(
      and(
        eq(refunds.id, refundId),
        inArray(refunds.status, ["pending", "failed"]),
      ),
    )
    .returning({ id: refunds.id });
  if (!claimed) {
    const current = await getRefundResponse(refundId);
    if (current?.status === "processed") {
      return { status: 200, payload: { refundRequest: current } };
    }
    throw conflict(
      "REFUND_IN_PROGRESS",
      "This refund is already being processed",
    );
  }

  await writeAudit({
    adminId: approverId,
    action: "refund.approved",
    entityType: "refund",
    entityId: refundId,
    metadata: { amountPesewas: Number(refund.amountPesewas) },
    ipAddress: clientIp,
  });

  const [contribution] = await getDb()
    .select()
    .from(contributions)
    .where(eq(contributions.id, refund.contributionId))
    .limit(1);
  if (!contribution || contribution.status !== "success") {
    // Guarded claim-back (A4 review M1): a concurrent
    // refund.processed webhook/sweeper may have finalized this
    // refund while we read the contribution. Only a still-
    // processing row may move to failed; a finalized row returns
    // the idempotent processed response, never processed->failed.
    const [failedRow] = await getDb()
      .update(refunds)
      .set({
        status: "failed",
        failureReason: "contribution_not_success",
        updatedAt: new Date(),
      })
      .where(
        and(eq(refunds.id, refundId), eq(refunds.status, "processing")),
      )
      .returning({ id: refunds.id });
    if (!failedRow) {
      const current = await getRefundResponse(refundId);
      if (current?.status === "processed") {
        return { status: 200, payload: { refundRequest: current } };
      }
      throw conflict(
        "REFUND_IN_PROGRESS",
        "This refund is already being processed",
      );
    }
    throw conflict(
      "CONTRIBUTION_NOT_REFUNDABLE",
      "This contribution is no longer in a refundable state",
    );
  }

  const refundAmountPesewas = Number(refund.amountPesewas);
  const [paymentTx] = await getDb()
    .select({ providerFeePesewas: paymentTransactions.providerFeePesewas })
    .from(paymentTransactions)
    .where(eq(paymentTransactions.contributionId, contribution.id))
    .orderBy(desc(paymentTransactions.createdAt))
    .limit(1);
  const feeKeptPesewas = paymentTx?.providerFeePesewas === null ||
      paymentTx?.providerFeePesewas === undefined
    ? Number(contribution.chargedPesewas) -
      Number(contribution.amountPesewas)
    : Number(paymentTx.providerFeePesewas);

  const adoptProviderState = async (
    // deno-lint-ignore no-explicit-any
    result: any,
    source: "approve" | "provider_fetch",
  ): Promise<"queued" | "finalized" | "failed"> => {
    if (
      result.transactionReference !== null &&
      result.transactionReference !== contribution.reference
    ) {
      await markRefundFailed({
        refundId,
        failureReason: "provider_transaction_mismatch",
        providerRefundId: result.providerRefundId,
        providerRefundReference: result.providerRefundReference,
        providerStatus: result.status || null,
        actorAdminId: approverId,
        ipAddress: clientIp,
        source,
        metadata: { reference: contribution.reference },
      });
      return "failed";
    }
    if (result.amountPesewas !== refundAmountPesewas) {
      await markRefundFailed({
        refundId,
        failureReason: "provider_amount_mismatch",
        providerRefundId: result.providerRefundId,
        providerRefundReference: result.providerRefundReference,
        providerStatus: result.status || null,
        actorAdminId: approverId,
        ipAddress: clientIp,
        source,
        metadata: {
          reference: contribution.reference,
          expectedAmountPesewas: refundAmountPesewas,
          providerAmountPesewas: result.amountPesewas,
        },
      });
      console.error(JSON.stringify({
        level: "error",
        context: "paystack refund amount mismatch",
        reference: contribution.reference,
        refundId,
      }));
      return "failed";
    }
    if (result.status === "failed") {
      await markRefundFailed({
        refundId,
        failureReason: "provider_refund_failed",
        providerRefundId: result.providerRefundId,
        providerRefundReference: result.providerRefundReference,
        providerStatus: "failed",
        actorAdminId: approverId,
        ipAddress: clientIp,
        source,
        metadata: { reference: contribution.reference },
      });
      return "failed";
    }
    if (result.status === "processed" && source === "provider_fetch") {
      const { finalized } = await finalizeRefundProcessed({
        refundId,
        providerRefundId: result.providerRefundId,
        providerRefundReference: result.providerRefundReference ??
          refundReference,
        amountPesewas: result.amountPesewas,
        actorAdminId: approverId,
        ipAddress: clientIp,
        source: "provider_fetch",
      });
      if (finalized) return "finalized";
      await recordRefundQueued({
        refundId,
        providerRefundId: result.providerRefundId,
        providerRefundReference: result.providerRefundReference,
        providerStatus: result.status,
        feeKeptPesewas,
        actorAdminId: approverId,
        ipAddress: clientIp,
      });
      return "queued";
    }
    await recordRefundQueued({
      refundId,
      providerRefundId: result.providerRefundId,
      providerRefundReference: result.providerRefundReference,
      providerStatus: result.status || "pending",
      feeKeptPesewas,
      actorAdminId: approverId,
      ipAddress: clientIp,
    });
    return "queued";
  };

  let outcome: "queued" | "finalized" | "failed";
  try {
    const providerResult = await createRefund({
      reference: contribution.reference,
      refundReference,
      amountPesewas: refundAmountPesewas,
    });
    outcome = await adoptProviderState(providerResult, "approve");
  } catch (error) {
    if (error instanceof PaystackError && error.status === 409) {
      try {
        const existing = await fetchRefund(refundReference);
        outcome = await adoptProviderState(existing, "provider_fetch");
      } catch {
        await writeAudit({
          adminId: approverId,
          action: "refund.provider_ambiguous",
          entityType: "refund",
          entityId: refundId,
          metadata: {
            reference: contribution.reference,
            refundReference,
            reason: "duplicate_409_fetch_failed",
          },
          ipAddress: clientIp,
        });
        return {
          status: 200,
          payload: { refundRequest: await getRefundResponse(refundId) },
        };
      }
    } else if (error instanceof PaystackError && error.retryable) {
      await writeAudit({
        adminId: approverId,
        action: "refund.provider_ambiguous",
        entityType: "refund",
        entityId: refundId,
        metadata: {
          reference: contribution.reference,
          refundReference,
          reason: "provider_call_ambiguous",
        },
        ipAddress: clientIp,
      });
      console.error(JSON.stringify({
        level: "error",
        context:
          "paystack refund outcome ambiguous, left processing for sweeper",
        reference: contribution.reference,
        refundId,
      }));
      return {
        status: 200,
        payload: { refundRequest: await getRefundResponse(refundId) },
      };
    } else {
      const failureReason = error instanceof PaystackError
        ? error.message
        : "refund provider call failed";
      await markRefundFailed({
        refundId,
        failureReason,
        actorAdminId: approverId,
        ipAddress: clientIp,
        source: "approve",
        metadata: { reference: contribution.reference },
      });
      console.error(JSON.stringify({
        level: "error",
        context: "paystack refund failed",
        reference: contribution.reference,
        refundId,
      }));
      throw badGateway(
        "REFUND_PROVIDER_FAILED",
        "The refund could not be processed by the payment provider. It can be retried.",
      );
    }
  }

  if (outcome === "failed") {
    throw badGateway(
      "REFUND_PROVIDER_FAILED",
      "The refund could not be processed by the payment provider. It can be retried.",
    );
  }
  return {
    status: 200,
    payload: { refundRequest: await getRefundResponse(refundId) },
  };
}

async function rejectRefundRequest(
  req: Request,
  refundIdParam: string,
  clientIp: string,
): Promise<{ status: number; payload: unknown }> {
  const body = await readJsonBody(req);
  const admin = await authenticateAdmin(req);
  const idParsed = idParams.safeParse({ id: refundIdParam });
  if (!idParsed.success) throw notFound("Refund request not found");
  const input = reasonBody.parse(body);

  const [updated] = await getDb()
    .update(refunds)
    .set({
      status: "rejected",
      rejectReason: input.reason,
      rejectedByAdminId: admin.id,
      decidedAt: new Date(),
      updatedAt: new Date(),
    })
    .where(
      and(
        eq(refunds.id, idParsed.data.id),
        eq(refunds.status, "pending"),
      ),
    )
    .returning({ id: refunds.id });
  if (!updated) {
    const [existing] = await getDb()
      .select({ status: refunds.status })
      .from(refunds)
      .where(eq(refunds.id, idParsed.data.id))
      .limit(1);
    if (!existing) throw notFound("Refund request not found");
    throw conflict(
      "REFUND_NOT_PENDING",
      `Only a pending refund request can be rejected (current: ${existing.status})`,
    );
  }

  await writeAudit({
    adminId: admin.id,
    action: "refund.rejected",
    entityType: "refund",
    entityId: updated.id,
    metadata: { reason: input.reason },
    ipAddress: clientIp,
  });

  return {
    status: 200,
    payload: { refundRequest: await getRefundResponse(updated.id) },
  };
}

// ---------------------------------------------------------- A5 writes
// Users/avatars/admin writes ported 1:1 from src/routes/users.ts,
// src/routes/campaigns.ts, src/routes/admin.ts, the reveal route in
// src/routes/contributions.ts and src/lib/{users,avatars,settings,
// campaigns}.ts. Avatar bytes move from local disk to a PRIVATE
// Supabase Storage bucket ("avatars", migration 0008): no anon or
// authenticated storage policies exist, writes happen only here with
// the service-role key, and bytes are served back through
// GET /uploads/avatars/:file with Fastify's exact headers, so the
// stored avatarUrl shape (/uploads/avatars/<32hex>.<ext>) and the UI
// are unchanged. Public bucket was rejected: it would bypass the
// CSP/nosniff serving headers and make objects enumerable/deletable
// policy surface for zero benefit.

const badRequest = (message: string) =>
  new ApiError(400, "BAD_REQUEST", message);

const SUPABASE_URL = (Deno.env.get("SUPABASE_URL") ?? "").replace(/\/+$/, "");
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ??
  "";
// Platform auto-injects both; name them if absent so /health fails
// loudly instead of avatars silently 500/404 (A5 review S1).
if (!SUPABASE_URL) configProblems.push("SUPABASE_URL: required");
if (!SUPABASE_SERVICE_ROLE_KEY) {
  configProblems.push("SUPABASE_SERVICE_ROLE_KEY: required");
}
const AVATAR_BUCKET = "avatars";
const CAMPAIGN_BUCKET = "campaigns";
const AVATAR_MAX_BYTES = 2 * 1024 * 1024;
const AVATAR_FILENAME_RE = /^[0-9a-f]{32}\.(jpg|png|webp)$/;

// lib/users.ts impersonation guard, identical normalization/terms.
const RESERVED_USERNAMES = new Set([
  "me",
  "login",
  "register",
  "admin",
  "leaderboard",
  "leaderboards",
  "users",
  "user",
  "campaigns",
  "contributions",
  "uploads",
  "settings",
  "health",
  "starlegends",
  "support",
]);
const IMPERSONATION_TERMS = [
  "starlegends",
  "admin",
  "support",
  "official",
  "moderator",
  "sprintelex",
  "paystack",
];
const LEET_FOLD: Record<string, string> = {
  "0": "o",
  "1": "i",
  "3": "e",
  "4": "a",
  "5": "s",
  "7": "t",
  "@": "a",
  "$": "s",
};
function normalizeForReservedCheck(value: string): string {
  return value
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9@$]+/g, "")
    .replace(/\d+$/g, "")
    .replace(/[013457@$]/g, (ch) => LEET_FOLD[ch] ?? ch)
    .replace(/[^a-z0-9]+/g, "");
}
function normalizedVariants(value: string): string[] {
  const base = value
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
  const stripFirst = normalizeForReservedCheck(value);
  const leetFirst = base
    .replace(/[013457@$]/g, (ch) => LEET_FOLD[ch] ?? ch)
    .replace(/[^a-z0-9]+/g, "")
    .replace(/\d+$/g, "");
  return [...new Set([stripFirst, leetFirst])];
}
function isImpersonatingName(value: string): boolean {
  return normalizedVariants(value).some((normalized) =>
    IMPERSONATION_TERMS.some((term) => normalized.includes(term))
  );
}
function isReservedUsername(value: string): boolean {
  if (
    normalizedVariants(value).some((normalized) =>
      RESERVED_USERNAMES.has(normalized)
    )
  ) {
    return true;
  }
  return isImpersonatingName(value);
}
const INVISIBLE_FORMAT_RE =
  // deno-lint-ignore no-control-regex
  /[\u0000-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/;

function randomHex(bytes: number): string {
  return [...crypto.getRandomValues(new Uint8Array(bytes))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
function usernameSlug(displayName: string): string {
  const folded = displayName
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/_+/g, "_")
    .replace(/^_+|_+$/g, "");
  let slug = folded.slice(0, 30).replace(/_+$/g, "");
  if (slug.length < 3) slug = slug ? `${slug}_user` : "user";
  if (isReservedUsername(slug)) slug = `user_${randomHex(4)}`;
  return slug;
}
function usernameCandidate(base: string, attempt: number): string {
  if (attempt <= 1) return base;
  const suffix = String(attempt);
  return `${base.slice(0, 30 - suffix.length).replace(/_+$/g, "")}${suffix}`;
}

// deno-lint-ignore no-explicit-any
function toPrivateUser(user: any) {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    username: user.username,
    avatarUrl: user.avatarUrl,
    leaderboardOptOut: user.leaderboardOptOut,
    createdAt: user.createdAt.toISOString(),
  };
}

function uniqueViolationConstraint(error: unknown): string | null {
  if (typeof error !== "object" || error === null) return null;
  const record = error as {
    code?: unknown;
    constraint?: unknown;
    cause?: unknown;
  };
  if (record.code === "23505") {
    return typeof record.constraint === "string" ? record.constraint : "";
  }
  return record.cause ? uniqueViolationConstraint(record.cause) : null;
}

const emailInput = z.string().trim().toLowerCase().pipe(z.email().max(254));
const passwordInput = z.string().min(8).max(200);
const displayNameInput = z
  .string()
  .trim()
  .min(1)
  .max(80)
  .refine((value) => !INVISIBLE_FORMAT_RE.test(value), {
    message:
      "displayName must not contain invisible or bidi control characters",
  })
  .refine((value) => !isImpersonatingName(value), {
    message: "That display name is not available",
  });
const registerBody = z.object({
  email: emailInput,
  password: passwordInput,
  displayName: displayNameInput,
});
const patchMeBody = z
  .object({
    displayName: displayNameInput.optional(),
    username: z
      .string()
      .regex(USERNAME_RE, "username must match ^[a-z0-9_]{3,30}$")
      .optional(),
    leaderboardOptOut: z.boolean().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: "at least one field must be provided",
  });
const passwordBody = z.object({
  currentPassword: z.string().min(1).max(200),
  newPassword: passwordInput,
});
const claimBody = z.object({
  reference: z.string().trim().min(1).max(100),
  phone: ghanaPhone,
});

async function hashPassword(password: string): Promise<string> {
  // Same params as node-argon2 defaults (m=65536,t=3,p=4); encoded
  // output cross-verified with Fastify's argon2 in A5 spike check.
  // Shares the verify semaphore: hashing allocates the same ~64MiB.
  return await runArgon(() =>
    argon2id({
      password,
      salt: crypto.getRandomValues(new Uint8Array(16)),
      parallelism: 4,
      iterations: 3,
      memorySize: 65536,
      hashLength: 32,
      outputType: "encoded",
    })
  );
}

async function registerUser(req: Request, clientIp: string) {
  const ipCount = await countAttempt(`register-ip:${clientIp}`);
  if (ipCount > 10) throw rateLimited();
  const input = registerBody.parse(await readJsonBody(req));
  const passwordHash = await hashPassword(input.password);
  const base = usernameSlug(input.displayName);
  for (let attempt = 1; attempt <= 100; attempt += 1) {
    const username = usernameCandidate(base, attempt);
    try {
      const [created] = await getDb()
        .insert(users)
        .values({
          email: input.email,
          passwordHash,
          displayName: input.displayName,
          username,
        })
        .returning();
      if (!created) throw new Error("user insert returned no row");
      const token = await signToken(
        {
          sub: created.id,
          email: created.email,
          role: "user",
          tv: created.tokenVersion,
        },
        "7d",
      );
      return { status: 201, payload: { token, user: toPrivateUser(created) } };
    } catch (error) {
      const constraint = uniqueViolationConstraint(error);
      if (constraint === null) throw error;
      if (constraint.includes("email")) {
        throw conflict(
          "EMAIL_TAKEN",
          "An account with this email already exists",
        );
      }
      if (constraint.includes("username")) continue;
      const [byEmail] = await getDb()
        .select({ id: users.id })
        .from(users)
        .where(sql`lower(${users.email}) = ${input.email}`)
        .limit(1);
      if (byEmail) {
        throw conflict(
          "EMAIL_TAKEN",
          "An account with this email already exists",
        );
      }
      continue;
    }
  }
  throw conflict(
    "USERNAME_TAKEN",
    "Could not allocate a username, please try a different display name",
  );
}

async function patchMe(req: Request, clientIp: string) {
  const before = await authenticateUser(req);
  const input = patchMeBody.parse(await readJsonBody(req));
  if (input.username !== undefined && isReservedUsername(input.username)) {
    throw badRequest("That username is not available");
  }
  try {
    const [updated] = await getDb()
      .update(users)
      .set({
        ...(input.displayName !== undefined
          ? { displayName: input.displayName }
          : {}),
        ...(input.username !== undefined ? { username: input.username } : {}),
        ...(input.leaderboardOptOut !== undefined
          ? { leaderboardOptOut: input.leaderboardOptOut }
          : {}),
        updatedAt: new Date(),
      })
      .where(eq(users.id, before.id))
      .returning();
    if (!updated) throw unauthorized("Invalid or expired token");
    const changes: Array<{
      action: string;
      metadata: Record<string, unknown>;
    }> = [];
    if (updated.username !== before.username) {
      changes.push({
        action: "user.username_change",
        metadata: {
          userId: updated.id,
          from: before.username,
          to: updated.username,
        },
      });
    }
    if (updated.displayName !== before.displayName) {
      changes.push({
        action: "user.display_name_change",
        metadata: {
          userId: updated.id,
          from: before.displayName,
          to: updated.displayName,
        },
      });
    }
    if (updated.leaderboardOptOut !== before.leaderboardOptOut) {
      changes.push({
        action: "user.leaderboard_opt_out_change",
        metadata: {
          userId: updated.id,
          from: before.leaderboardOptOut,
          to: updated.leaderboardOptOut,
        },
      });
    }
    for (const change of changes) {
      await writeAudit({
        adminId: null,
        action: change.action,
        entityType: "user",
        entityId: updated.id,
        metadata: change.metadata,
        ipAddress: clientIp,
      });
    }
    return { status: 200, payload: { user: toPrivateUser(updated) } };
  } catch (error) {
    const constraint = uniqueViolationConstraint(error);
    if (constraint !== null && input.username !== undefined) {
      throw conflict("USERNAME_TAKEN", "That username is already taken");
    }
    throw error;
  }
}

async function changePassword(req: Request, clientIp: string) {
  const ipCount = await countAttempt(`password-ip:${clientIp}`);
  if (ipCount > 10) throw rateLimited();
  const authUser = await authenticateUser(req);
  const input = passwordBody.parse(await readJsonBody(req));
  const throttleKey = `password:${authUser.id}`;
  if (await failureCount(throttleKey) >= 10) throw rateLimited();
  const [user] = await getDb()
    .select()
    .from(users)
    .where(eq(users.id, authUser.id))
    .limit(1);
  if (!user || !user.isActive) throw unauthorized("Invalid or expired token");
  const currentOk = await verifyPassword(
    user.passwordHash,
    input.currentPassword,
  );
  if (!currentOk) {
    await countAttempt(throttleKey);
    throw unauthorized("Current password is incorrect");
  }
  if (input.newPassword === input.currentPassword) {
    throw badRequest("New password must differ from the current password");
  }
  const [updated] = await getDb()
    .update(users)
    .set({
      passwordHash: await hashPassword(input.newPassword),
      tokenVersion: sql`${users.tokenVersion} + 1`,
      updatedAt: new Date(),
    })
    .where(eq(users.id, user.id))
    .returning();
  if (!updated) throw unauthorized("Invalid or expired token");
  await clearWindow(throttleKey);
  await writeAudit({
    adminId: null,
    action: "user.password_change",
    entityType: "user",
    entityId: user.id,
    metadata: { userId: user.id },
    ipAddress: clientIp,
  });
  const token = await signToken(
    {
      sub: updated.id,
      email: updated.email,
      role: "user",
      tv: updated.tokenVersion,
    },
    "7d",
  );
  return { status: 200, payload: { success: true, token } };
}

async function claimContribution(req: Request, clientIp: string) {
  const ipCount = await countAttempt(`claim-ip:${clientIp}`);
  if (ipCount > 10) throw rateLimited();
  const authUser = await authenticateUser(req);
  const input = claimBody.parse(await readJsonBody(req));
  const throttleKey = `claim:${authUser.id}`;
  if (await failureCount(throttleKey) >= 10) throw rateLimited();
  const generic = async () => {
    await countAttempt(throttleKey);
    return badRequest(
      "That contribution could not be claimed. Check the reference and phone number and try again.",
    );
  };
  const [contribution] = await getDb()
    .select()
    .from(contributions)
    .where(eq(contributions.reference, input.reference))
    .limit(1);
  if (
    !contribution ||
    contribution.status !== "success" ||
    contribution.userId !== null ||
    contribution.contributorPhone !== input.phone
  ) {
    throw await generic();
  }
  const [claimed] = await getDb()
    .update(contributions)
    .set({ userId: authUser.id, updatedAt: new Date() })
    .where(
      and(
        eq(contributions.id, contribution.id),
        isNull(contributions.userId),
        eq(contributions.status, "success"),
        eq(contributions.contributorPhone, input.phone),
      ),
    )
    .returning();
  if (!claimed) throw await generic();
  await clearWindow(throttleKey);
  await writeAudit({
    adminId: null,
    action: "contribution.claim",
    entityType: "contribution",
    entityId: claimed.id,
    metadata: { userId: authUser.id, reference: claimed.reference },
    ipAddress: clientIp,
  });
  const [campaign] = await getDb()
    .select({ title: campaigns.title, slug: campaigns.slug })
    .from(campaigns)
    .where(eq(campaigns.id, claimed.campaignId))
    .limit(1);
  return {
    status: 200,
    payload: {
      claimed: true,
      contribution: {
        reference: claimed.reference,
        campaign: campaign ?? { title: null, slug: null },
        amountPesewas: Number(claimed.amountPesewas),
        chargedPesewas: Number(claimed.chargedPesewas),
        status: claimed.status,
        anonymous: claimed.isAnonymous,
        createdAt: claimed.createdAt.toISOString(),
      },
    },
  };
}

// ---- Avatar: magic bytes + metadata strip, lib/avatars.ts port ----
type AvatarKind = "jpeg" | "png" | "webp";
const AVATAR_KIND_INFO: Record<
  AvatarKind,
  { ext: string; contentType: string }
> = {
  jpeg: { ext: "jpg", contentType: "image/jpeg" },
  png: { ext: "png", contentType: "image/png" },
  webp: { ext: "webp", contentType: "image/webp" },
};
function sniffAvatarKind(buffer: Uint8Array): AvatarKind | null {
  if (
    buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 &&
    buffer[2] === 0xff
  ) return "jpeg";
  if (
    buffer.length >= 8 && buffer[0] === 0x89 && buffer[1] === 0x50 &&
    buffer[2] === 0x4e && buffer[3] === 0x47 && buffer[4] === 0x0d &&
    buffer[5] === 0x0a && buffer[6] === 0x1a && buffer[7] === 0x0a
  ) return "png";
  const ascii = (start: number, end: number) =>
    String.fromCharCode(...buffer.subarray(start, end));
  if (
    buffer.length >= 12 && ascii(0, 4) === "RIFF" && ascii(8, 12) === "WEBP"
  ) return "webp";
  return null;
}
function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}
function stripJpeg(buffer: Uint8Array): Uint8Array | null {
  const parts: Uint8Array[] = [buffer.subarray(0, 2)];
  let offset = 2;
  const view = new DataView(
    buffer.buffer,
    buffer.byteOffset,
    buffer.byteLength,
  );
  while (offset + 4 <= buffer.length) {
    if (buffer[offset] !== 0xff) return null;
    const marker = buffer[offset + 1];
    if (marker === 0xda) {
      parts.push(buffer.subarray(offset));
      return concatBytes(parts);
    }
    if (marker === 0xd9) return null;
    const length = view.getUint16(offset + 2);
    if (length < 2 || offset + 2 + length > buffer.length) return null;
    const drop = marker === 0xe1 || marker === 0xed || marker === 0xfe;
    if (!drop) parts.push(buffer.subarray(offset, offset + 2 + length));
    offset += 2 + length;
  }
  return null;
}
const PNG_KEEP = new Set([
  "IHDR",
  "PLTE",
  "tRNS",
  "IDAT",
  "IEND",
  "gAMA",
  "cHRM",
  "sRGB",
  "iCCP",
  "sBIT",
  "bKGD",
  "pHYs",
]);
function stripPng(buffer: Uint8Array): Uint8Array | null {
  const parts: Uint8Array[] = [buffer.subarray(0, 8)];
  let offset = 8;
  let sawIdat = false;
  const view = new DataView(
    buffer.buffer,
    buffer.byteOffset,
    buffer.byteLength,
  );
  while (offset + 12 <= buffer.length) {
    const length = view.getUint32(offset);
    const type = String.fromCharCode(
      ...buffer.subarray(offset + 4, offset + 8),
    );
    const end = offset + 12 + length;
    if (end > buffer.length) return null;
    if (type === "IDAT") sawIdat = true;
    if (PNG_KEEP.has(type)) parts.push(buffer.subarray(offset, end));
    offset = end;
    if (type === "IEND") return sawIdat ? concatBytes(parts) : null;
  }
  return null;
}
function stripWebp(buffer: Uint8Array): Uint8Array | null {
  const chunks: Uint8Array[] = [];
  let offset = 12;
  let sawImage = false;
  const view = new DataView(
    buffer.buffer,
    buffer.byteOffset,
    buffer.byteLength,
  );
  while (offset + 8 <= buffer.length) {
    const id = String.fromCharCode(...buffer.subarray(offset, offset + 4));
    const size = view.getUint32(offset + 4, true);
    const end = offset + 8 + size + (size % 2);
    if (end > buffer.length) return null;
    if (id === "VP8 " || id === "VP8L" || id === "VP8X") sawImage = true;
    if (id !== "EXIF" && id !== "XMP ") {
      const chunk = new Uint8Array(buffer.subarray(offset, end));
      if (id === "VP8X" && size >= 1) chunk[8] = chunk[8] & ~0x08 & ~0x04;
      chunks.push(chunk);
    }
    offset = end;
  }
  if (!sawImage || offset !== buffer.length) return null;
  const body = concatBytes([new TextEncoder().encode("WEBP"), ...chunks]);
  const header = new Uint8Array(8);
  header.set(new TextEncoder().encode("RIFF"), 0);
  new DataView(header.buffer).setUint32(4, body.length, true);
  return concatBytes([header, body]);
}
function stripAvatarMetadata(
  buffer: Uint8Array,
  kind: AvatarKind,
): Uint8Array | null {
  if (kind === "jpeg") return stripJpeg(buffer);
  if (kind === "png") return stripPng(buffer);
  return stripWebp(buffer);
}

function avatarFilenameFromUrl(avatarUrl: string | null): string | null {
  if (!avatarUrl) return null;
  const prefix = "/uploads/avatars/";
  if (!avatarUrl.startsWith(prefix)) return null;
  const filename = avatarUrl.slice(prefix.length);
  return AVATAR_FILENAME_RE.test(filename) ? filename : null;
}

function storageHeaders(
  extra: Record<string, string> = {},
): Record<string, string> {
  return {
    Authorization: `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`,
    apikey: SUPABASE_SERVICE_ROLE_KEY,
    ...extra,
  };
}
async function storageUpload(
  filename: string,
  bytes: Uint8Array,
  contentType: string,
  bucket: string = AVATAR_BUCKET,
): Promise<void> {
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
    throw new Error("image storage is not configured");
  }
  const res = await fetch(
    `${SUPABASE_URL}/storage/v1/object/${bucket}/${filename}`,
    {
      method: "POST",
      headers: storageHeaders({
        "Content-Type": contentType,
        "x-upsert": "false",
      }),
      body: bytes as BodyInit,
      signal: AbortSignal.timeout(10_000),
    },
  );
  if (!res.ok) {
    await res.body?.cancel().catch(() => {});
    throw new Error(`image storage upload failed (${res.status})`);
  }
  await res.body?.cancel().catch(() => {});
}
async function storageDelete(
  filename: string,
  bucket: string = AVATAR_BUCKET,
): Promise<boolean> {
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) return false;
  try {
    const res = await fetch(
      `${SUPABASE_URL}/storage/v1/object/${bucket}/${filename}`,
      {
        method: "DELETE",
        headers: storageHeaders(),
        signal: AbortSignal.timeout(10_000),
      },
    );
    if (!res.ok && res.status !== 404) {
      logError(
        new Error(`image storage delete failed (${res.status})`),
        "image delete",
      );
    }
    await res.body?.cancel().catch(() => {});
    return res.ok || res.status === 404;
  } catch {
    // Best-effort, same as deleteAvatarFile: DB row is source of truth.
    return false;
  }
}
async function deleteAvatarObject(avatarUrl: string | null): Promise<void> {
  const filename = avatarFilenameFromUrl(avatarUrl);
  if (filename) await storageDelete(filename);
}

// Shared multipart image intake: streaming cap before parse, magic
// bytes decide type, metadata stripped. Returns cleaned bytes+kind.
async function readImageUpload(
  req: Request,
  label: string,
): Promise<{ cleaned: Uint8Array; kind: AvatarKind }> {
  const mediaType = (req.headers.get("content-type") ?? "")
    .split(";")[0].trim().toLowerCase();
  if (mediaType !== "multipart/form-data") {
    throw badRequest(`${label} upload must be multipart/form-data`);
  }
  const declared = Number(req.headers.get("content-length") ?? "0");
  if (declared > AVATAR_MAX_BYTES + 64 * 1024) {
    throw new ApiError(413, "FILE_TOO_LARGE", `${label} must be at most 2 MB`);
  }
  const cap = AVATAR_MAX_BYTES + 64 * 1024;
  const chunks: Uint8Array[] = [];
  let total = 0;
  if (req.body) {
    const reader = req.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > cap) {
        await reader.cancel().catch(() => {});
        throw new ApiError(
          413,
          "FILE_TOO_LARGE",
          `${label} must be at most 2 MB`,
        );
      }
      chunks.push(value);
    }
  }
  let form: FormData;
  try {
    form = await new Request(req.url, {
      method: "POST",
      headers: req.headers,
      body: concatBytes(chunks) as BodyInit,
    }).formData();
  } catch {
    throw badRequest(`${label} upload must be multipart/form-data`);
  }
  let file: File | null = null;
  let fileCount = 0;
  let fieldCount = 0;
  for (const value of form.values()) {
    if (value instanceof File) {
      fileCount += 1;
      file ??= value;
    } else {
      fieldCount += 1;
    }
  }
  if (fileCount > 1 || fieldCount > 5) {
    throw new ApiError(413, "FILE_TOO_LARGE", "Uploaded file is too large");
  }
  if (!file) throw badRequest(`No ${label.toLowerCase()} file was uploaded`);
  if (file.size > AVATAR_MAX_BYTES) {
    throw new ApiError(413, "FILE_TOO_LARGE", `${label} must be at most 2 MB`);
  }
  const buffer = new Uint8Array(await file.arrayBuffer());
  if (buffer.byteLength > AVATAR_MAX_BYTES) {
    throw new ApiError(413, "FILE_TOO_LARGE", `${label} must be at most 2 MB`);
  }
  const kind = sniffAvatarKind(buffer);
  const cleaned = kind ? stripAvatarMetadata(buffer, kind) : null;
  if (!kind || !cleaned) {
    throw new ApiError(
      415,
      "UNSUPPORTED_MEDIA_TYPE",
      `${label} must be a JPEG, PNG or WebP image`,
    );
  }
  return { cleaned, kind };
}

async function uploadAvatar(req: Request, clientIp: string) {
  const ipCount = await countAttempt(`avatar-ip:${clientIp}`, 3600);
  if (ipCount > 20) throw rateLimited(3600);
  const authUser = await authenticateUser(req);
  const { cleaned, kind } = await readImageUpload(req, "Avatar");
  const filename = `${randomHex(16)}.${AVATAR_KIND_INFO[kind].ext}`;
  const avatarUrl = `/uploads/avatars/${filename}`;
  const previous = authUser.avatarUrl;
  await storageUpload(filename, cleaned, AVATAR_KIND_INFO[kind].contentType);
  try {
    const [updated] = await getDb()
      .update(users)
      .set({ avatarUrl, updatedAt: new Date() })
      .where(eq(users.id, authUser.id))
      .returning();
    if (!updated) throw unauthorized("Invalid or expired token");
    if (previous && previous !== avatarUrl) {
      await deleteAvatarObject(previous);
    }
    await writeAudit({
      adminId: null,
      action: "user.avatar_update",
      entityType: "user",
      entityId: updated.id,
      metadata: { userId: updated.id },
      ipAddress: clientIp,
    });
    return { status: 200, payload: { user: toPrivateUser(updated) } };
  } catch (error) {
    await storageDelete(filename);
    throw error;
  }
}

async function deleteAvatar(req: Request, clientIp: string) {
  const authUser = await authenticateUser(req);
  const previous = authUser.avatarUrl;
  const [updated] = await getDb()
    .update(users)
    .set({ avatarUrl: null, updatedAt: new Date() })
    .where(eq(users.id, authUser.id))
    .returning();
  if (!updated) throw unauthorized("Invalid or expired token");
  await deleteAvatarObject(previous);
  await writeAudit({
    adminId: null,
    action: "user.avatar_delete",
    entityType: "user",
    entityId: updated.id,
    metadata: { userId: updated.id },
    ipAddress: clientIp,
  });
  return { status: 200, payload: { user: toPrivateUser(updated) } };
}

async function uploadCampaignImage(req: Request, clientIp: string) {
  const admin = await authenticateAdmin(req);
  const ipCount = await countAttempt(
    `campaign-image:${admin.id}:${clientIp}`,
    3600,
  );
  if (ipCount > 30) throw rateLimited(3600);
  const { cleaned, kind } = await readImageUpload(req, "Campaign image");
  const filename = `${randomHex(16)}.${AVATAR_KIND_INFO[kind].ext}`;
  await storageUpload(
    filename,
    cleaned,
    AVATAR_KIND_INFO[kind].contentType,
    CAMPAIGN_BUCKET,
  );
  const photoUrl = `/uploads/campaigns/${filename}`;
  await writeAudit({
    adminId: admin.id,
    action: "campaign.image_upload",
    entityType: "campaign_image",
    metadata: { photoUrl },
    ipAddress: clientIp,
  });
  return { status: 201, payload: { photoUrl } };
}

async function deleteCampaignImage(
  req: Request,
  filename: string,
  clientIp: string,
) {
  const admin = await authenticateAdmin(req);
  if (!AVATAR_FILENAME_RE.test(filename)) {
    throw notFound("Campaign image not found");
  }
  const photoUrl = `/uploads/campaigns/${filename}`;
  const [referenced] = await getDb()
    .select({ id: campaigns.id })
    .from(campaigns)
    .where(eq(campaigns.photoUrl, photoUrl))
    .limit(1);
  if (referenced) {
    throw new ApiError(
      409,
      "CONFLICT",
      "Image is in use by a contribution and cannot be deleted",
    );
  }
  if (!(await storageDelete(filename, CAMPAIGN_BUCKET))) {
    throw new ApiError(
      502,
      "STORAGE_ERROR",
      "Image could not be deleted. Please try again.",
    );
  }
  await writeAudit({
    adminId: admin.id,
    action: "campaign.image_delete",
    entityType: "campaign_image",
    metadata: { photoUrl },
    ipAddress: clientIp,
  });
  return { status: 200, payload: { deleted: true } };
}

async function serveStoredImage(
  req: Request,
  filename: string,
  bucket: string,
  label: string,
): Promise<Response> {
  const { file } = z.object({ file: z.string().min(1).max(100) })
    .parse({ file: filename });
  if (!AVATAR_FILENAME_RE.test(file)) throw notFound(`${label} not found`);
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
    throw notFound(`${label} not found`);
  }
  const res = await fetch(
    `${SUPABASE_URL}/storage/v1/object/${bucket}/${file}`,
    { headers: storageHeaders(), signal: AbortSignal.timeout(10_000) },
  );
  if (!res.ok || !res.body) {
    await res.body?.cancel().catch(() => {});
    throw notFound(`${label} not found`);
  }
  const ext = file.slice(file.lastIndexOf(".") + 1);
  const kind = (Object.keys(AVATAR_KIND_INFO) as AvatarKind[]).find(
    (key) => AVATAR_KIND_INFO[key].ext === ext,
  );
  return new Response(res.body, {
    status: 200,
    headers: {
      "Content-Type": kind
        ? AVATAR_KIND_INFO[kind].contentType
        : "application/octet-stream",
      "X-Content-Type-Options": "nosniff",
      "Content-Disposition": "inline",
      "Content-Security-Policy": "default-src 'none'; sandbox",
      "Cache-Control": "public, max-age=86400",
      // Browser cache parity with Fastify, but never CDN-cache:
      // a replaced/deleted avatar must retract immediately
      // (A5 live test: CDN served deleted bytes with 200).
      "CDN-Cache-Control": "no-store",
      ...corsHeaders(req),
    },
  });
}

// ---- Admin writes ---------------------------------------------------
const campaignStatusInput = z.enum(["draft", "active", "paused", "closed"]);
const deadlineInput = z
  .iso.datetime({ offset: true })
  .refine((value) => new Date(value).getTime() > Date.now(), {
    message: "deadline must be in the future",
  });
const campaignFields = z.object({
  title: z.string().trim().min(3).max(120),
  story: z.string().trim().min(20),
  targetAmountPesewas: z
    .number()
    .int("targetAmountPesewas must be an integer number of pesewas")
    .positive()
    .max(Number.MAX_SAFE_INTEGER),
  deadline: deadlineInput,
  status: campaignStatusInput.optional(),
  photoUrl: z
    .union([
      // External covers must be https and must not point at our own
      // uploads path: uploaded images are stored relative so the
      // delete-in-use check can match them exactly.
      z.url().refine(
        (value) =>
          value.startsWith("https://") &&
          !new URL(value).pathname.startsWith("/uploads/"),
        { message: "photoUrl must be an https URL or an uploaded image" },
      ),
      z.string().regex(/^\/uploads\/campaigns\/[0-9a-f]{32}\.(jpg|png|webp)$/),
    ])
    .nullable()
    .optional(),
  category: z.string().trim().min(1).max(80).nullable().optional(),
});
const createCampaignBody = campaignFields.extend({
  status: campaignStatusInput.default("draft"),
});
const patchCampaignBody = campaignFields.partial().refine(
  (value) => Object.keys(value).length > 0,
  { message: "at least one field must be provided" },
);

function slugifyTitle(title: string): string {
  const slug = title
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/['’]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80)
    .replace(/-+$/g, "");
  return slug || "campaign";
}
async function uniqueSlug(title: string): Promise<string> {
  const base = slugifyTitle(title);
  for (let attempt = 1; attempt <= 100; attempt++) {
    const candidate = attempt === 1 ? base : `${base}-${attempt}`;
    const existing = await getDb()
      .select({ id: campaigns.id })
      .from(campaigns)
      .where(eq(campaigns.slug, candidate))
      .limit(1);
    if (existing.length === 0) return candidate;
  }
  return `${base}-${Date.now()}`;
}
async function getCampaignById(id: string) {
  const rows = await campaignQuery().where(eq(campaigns.id, id));
  return rows[0] ? campaignToResponse(rows[0]) : undefined;
}

async function createCampaign(req: Request, clientIp: string) {
  const admin = await authenticateAdmin(req);
  // Fastify bodyLimit default 1MiB; story has no max (A5 review M2).
  const input = createCampaignBody.parse(
    await readJsonBody(req, 1024 * 1024),
  );
  // Slug race hardening vs Fastify (which 500s on a lost race): retry
  // with the next free slug on unique violation. Success shape same.
  for (let attempt = 0; attempt < 5; attempt++) {
    const slug = await uniqueSlug(input.title);
    try {
      const [created] = await getDb()
        .insert(campaigns)
        .values({
          slug,
          title: input.title,
          story: input.story,
          photoUrl: input.photoUrl ?? null,
          category: input.category ?? null,
          targetPesewas: input.targetAmountPesewas,
          deadline: new Date(input.deadline),
          status: input.status,
          createdByAdminId: admin.id,
          closedAt: input.status === "closed" ? new Date() : null,
        })
        .returning({ id: campaigns.id });
      if (!created) throw new Error("campaign insert returned no row");
      await writeAudit({
        adminId: admin.id,
        action: "campaign.create",
        entityType: "campaign",
        entityId: created.id,
        metadata: { slug, status: input.status },
        ipAddress: clientIp,
      });
      return {
        status: 201,
        payload: { campaign: await getCampaignById(created.id) },
      };
    } catch (error) {
      if (uniqueViolationConstraint(error) !== null && attempt < 4) continue;
      throw error;
    }
  }
  throw new Error("campaign insert failed");
}

async function patchCampaign(req: Request, id: string, clientIp: string) {
  const admin = await authenticateAdmin(req);
  if (!UUID_RE.test(id)) throw notFound("Campaign not found");
  const input = patchCampaignBody.parse(
    await readJsonBody(req, 1024 * 1024),
  );
  const [updated] = await getDb()
    .update(campaigns)
    .set({
      ...(input.title !== undefined ? { title: input.title } : {}),
      ...(input.story !== undefined ? { story: input.story } : {}),
      ...(input.photoUrl !== undefined ? { photoUrl: input.photoUrl } : {}),
      ...(input.category !== undefined ? { category: input.category } : {}),
      ...(input.targetAmountPesewas !== undefined
        ? { targetPesewas: input.targetAmountPesewas }
        : {}),
      ...(input.deadline !== undefined
        ? { deadline: new Date(input.deadline) }
        : {}),
      ...(input.status !== undefined
        ? {
          status: input.status,
          closedAt: input.status === "closed" ? new Date() : null,
        }
        : {}),
      updatedAt: new Date(),
    })
    .where(eq(campaigns.id, id))
    .returning({ id: campaigns.id });
  if (!updated) throw notFound("Campaign not found");
  await writeAudit({
    adminId: admin.id,
    action: "campaign.update",
    entityType: "campaign",
    entityId: updated.id,
    metadata: { fields: Object.keys(input) },
    ipAddress: clientIp,
  });
  return {
    status: 200,
    payload: { campaign: await getCampaignById(updated.id) },
  };
}

async function patchSettings(req: Request, clientIp: string) {
  const admin = await authenticateAdmin(req);
  const input = z.object({ contributionsEnabled: z.boolean() })
    .parse(await readJsonBody(req));
  const previous = await getContributionsEnabled();
  await getDb()
    .insert(platformSettings)
    .values({
      key: "contributions_enabled",
      value: input.contributionsEnabled,
      updatedByAdminId: admin.id,
    })
    .onConflictDoUpdate({
      target: platformSettings.key,
      set: {
        value: input.contributionsEnabled,
        updatedByAdminId: admin.id,
        updatedAt: new Date(),
      },
    });
  await writeAudit({
    adminId: admin.id,
    action: "settings.contributions_enabled",
    entityType: "platform_settings",
    metadata: { previous, contributionsEnabled: input.contributionsEnabled },
    ipAddress: clientIp,
  });
  return {
    status: 200,
    payload: { contributionsEnabled: input.contributionsEnabled },
  };
}

// ------------------------------------------------------------- router

// Login bodies are tiny; cap well under Fastify's 1MiB bodyLimit
// so one caller cannot buffer the worker's memory.
const MAX_BODY_BYTES = 16 * 1024;

async function readJsonBody(
  req: Request,
  cap: number = MAX_BODY_BYTES,
): Promise<unknown> {
  const mediaType = (req.headers.get("content-type") ?? "")
    .split(";")[0]
    .trim()
    .toLowerCase();
  const declared = Number(req.headers.get("content-length") ?? "0");
  if (declared > cap) {
    throw new ApiError(413, "FILE_TOO_LARGE", "Uploaded file is too large");
  }
  // Stream with a hard cap; never buffer unbounded input.
  const chunks: Uint8Array[] = [];
  let total = 0;
  if (req.body) {
    const reader = req.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > cap) {
        await reader.cancel().catch(() => {});
        throw new ApiError(
          413,
          "FILE_TOO_LARGE",
          "Uploaded file is too large",
        );
      }
      chunks.push(value);
    }
  }
  const text = new TextDecoder().decode(
    chunks.length === 1 ? chunks[0] : chunks.reduce((acc, chunk) => {
      const merged = new Uint8Array(acc.byteLength + chunk.byteLength);
      merged.set(acc);
      merged.set(chunk, acc.byteLength);
      return merged;
    }, new Uint8Array(0)),
  );
  if (!text.trim()) {
    // Fastify treats empty JSON body as {}; empty non-JSON is 415.
    if (mediaType && mediaType !== "application/json") {
      throw new ApiError(
        415,
        "UNSUPPORTED_MEDIA_TYPE",
        "Unsupported media type",
      );
    }
    return {};
  }
  if (mediaType !== "application/json") {
    throw new ApiError(
      415,
      "UNSUPPORTED_MEDIA_TYPE",
      "Unsupported media type",
    );
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new ApiError(400, "BAD_REQUEST", "Malformed request body");
  }
}

// ------------------------------------------------------------ A6 cron
// src/lib/sweep.ts ported 1:1 in behavior, adapted to Edge limits:
// batch capped and deadline-bounded (the next 5-minute tick
// continues), single-flight lease, counts/references only in logs
// and summaries, never PII or secrets. Credit/finalize go through
// the SAME guarded functions as the webhook, so a sweeper racing a
// late webhook credits/finalizes exactly once.

const SWEEP_BATCH_LIMIT = 50;
const SWEEP_DEADLINE_MS = 90_000;
const STILL_PENDING_STATUSES = new Set([
  "pending",
  "ongoing",
  "processing",
  "queued",
]);

interface SweepSummary {
  configured: boolean;
  checked: number;
  credited: number;
  markedFailed: number;
  markedAbandoned: number;
  stillPending: number;
  mismatches: number;
  errors: number;
  truncated: boolean;
}

async function sweepPendingContributions(
  deadline: number,
): Promise<SweepSummary> {
  const summary: SweepSummary = {
    configured: Boolean(PAYSTACK_SECRET_KEY),
    checked: 0,
    credited: 0,
    markedFailed: 0,
    markedAbandoned: 0,
    stillPending: 0,
    mismatches: 0,
    errors: 0,
    truncated: false,
  };
  if (!summary.configured) return summary;

  const cutoff = new Date(Date.now() - SWEEP_MIN_AGE_MINUTES * 60_000);
  const candidates = await getDb()
    .select()
    .from(contributions)
    .where(
      and(
        inArray(contributions.status, ["initiated", "pending"]),
        lt(contributions.createdAt, cutoff),
      ),
    )
    // Oldest-updated first + stuck rows touched after each check
    // (below) rotates the batch: >=50 stuck rows cannot starve
    // newer recoverable ones forever (A6 M3).
    .orderBy(asc(contributions.updatedAt))
    .limit(SWEEP_BATCH_LIMIT + 1);

  if (candidates.length > SWEEP_BATCH_LIMIT) summary.truncated = true;
  for (const contribution of candidates.slice(0, SWEEP_BATCH_LIMIT)) {
    if (Date.now() > deadline) {
      summary.truncated = true;
      break;
    }
    summary.checked += 1;
    // Per-item isolation (A6 M3): one poison row must not abort
    // the run or starve the refund sweep behind it.
    await (async () => {
      let verified;
      try {
        verified = await verifyTransaction(contribution.reference);
      } catch (error) {
        // Transient or not: leave the row for the next run (sweep.ts).
        summary.errors += 1;
        console.warn(JSON.stringify({
          level: "warn",
          context: "sweeper verify failed, leaving row for next run",
          reference: contribution.reference,
          err: error instanceof PaystackError ? error.message : "verify failed",
        }));
        return;
      }

      if (verified.status === "success") {
        const outcome = await creditVerifiedContribution({
          contribution,
          verified,
          source: "sweeper",
        });
        if (outcome.mismatch) summary.mismatches += 1;
        else if (outcome.transitioned) summary.credited += 1;
        else summary.stillPending += 1; // raced with webhook
      } else if (verified.status === "failed") {
        const moved = await markContributionTerminal({
          contributionId: contribution.id,
          status: "failed",
        });
        if (moved) summary.markedFailed += 1;
      } else if (verified.status === "abandoned") {
        const moved = await markContributionTerminal({
          contributionId: contribution.id,
          status: "abandoned",
        });
        if (moved) summary.markedAbandoned += 1;
      } else if (STILL_PENDING_STATUSES.has(verified.status)) {
        summary.stillPending += 1;
      } else {
        summary.mismatches += 1;
        console.warn(JSON.stringify({
          level: "warn",
          context: "sweeper saw unexpected verify status, row untouched",
          reference: contribution.reference,
          verifyStatus: verified.status,
        }));
      }
    })().catch((error) => {
      summary.errors += 1;
      logError(error, "sweeper contribution item failed");
    });
    // Rotate stuck rows to the back of the queue.
    await getDb()
      .update(contributions)
      .set({ updatedAt: new Date() })
      .where(
        and(
          eq(contributions.id, contribution.id),
          inArray(contributions.status, ["initiated", "pending"]),
        ),
      )
      .catch(() => {});
  }
  return summary;
}

interface RefundSweepSummary {
  configured: boolean;
  checked: number;
  finalized: number;
  markedFailed: number;
  stillProcessing: number;
  anomalies: number;
  errors: number;
  truncated: boolean;
}

async function sweepProcessingRefunds(
  deadline: number,
): Promise<RefundSweepSummary> {
  const summary: RefundSweepSummary = {
    configured: Boolean(PAYSTACK_SECRET_KEY),
    checked: 0,
    finalized: 0,
    markedFailed: 0,
    stillProcessing: 0,
    anomalies: 0,
    errors: 0,
    truncated: false,
  };
  if (!summary.configured) return summary;

  const cutoff = new Date(Date.now() - SWEEP_MIN_AGE_MINUTES * 60_000);
  const candidates = await getDb()
    .select()
    .from(refunds)
    .where(
      and(
        lt(refunds.updatedAt, cutoff),
        or(
          eq(refunds.status, "processing"),
          and(
            eq(refunds.status, "failed"),
            isNotNull(refunds.providerRefundId),
            or(
              eq(refunds.providerStatus, "pending"),
              eq(refunds.providerStatus, "processing"),
              eq(refunds.providerStatus, "needs-attention"),
            ),
          ),
        ),
      ),
    )
    .orderBy(asc(refunds.updatedAt))
    .limit(SWEEP_BATCH_LIMIT + 1);

  if (candidates.length > SWEEP_BATCH_LIMIT) summary.truncated = true;
  for (const refund of candidates.slice(0, SWEEP_BATCH_LIMIT)) {
    if (Date.now() > deadline) {
      summary.truncated = true;
      break;
    }
    summary.checked += 1;
    await (async () => {
      const identifier = refund.providerReference ?? refund.providerRefundId;
      if (!identifier) {
        summary.anomalies += 1;
        console.warn(JSON.stringify({
          level: "warn",
          context:
            "refund sweeper: processing refund has no provider reference",
          refundId: refund.id,
        }));
        return;
      }

      let remote;
      try {
        remote = await fetchRefund(identifier);
      } catch (error) {
        if (
          error instanceof PaystackError &&
          error.status === 404 &&
          refund.status === "processing" &&
          !refund.providerRefundId
        ) {
          const moved = await markRefundFailed({
            refundId: refund.id,
            failureReason: "provider_refund_not_found",
            providerStatus: null,
            actorAdminId: null,
            source: "sweeper",
          });
          if (moved) summary.markedFailed += 1;
          return;
        }
        summary.errors += 1;
        console.warn(JSON.stringify({
          level: "warn",
          context: "refund sweeper fetch failed, leaving row for next run",
          refundId: refund.id,
          err: error instanceof PaystackError ? error.message : "fetch failed",
        }));
        return;
      }

      const remoteReference = remote.providerRefundReference ??
        refund.providerReference;
      const identityMatches = refundIdentityMatches(
        refund,
        remote.providerRefundId,
        remoteReference,
      );
      const amountMatches =
        remote.amountPesewas === Number(refund.amountPesewas);

      if (
        !identityMatches || (remote.status === "processed" && !amountMatches)
      ) {
        // Money may have moved in a shape we did not approve: flag
        // once per provider-state change, never finalize, never fail
        // into a retry that could double-refund (sweep.ts).
        summary.anomalies += 1;
        if (refund.providerStatus !== remote.status) {
          const [flagged] = await getDb()
            .update(refunds)
            .set({
              providerStatus: remote.status || null,
              updatedAt: new Date(),
            })
            .where(
              and(eq(refunds.id, refund.id), eq(refunds.status, refund.status)),
            )
            .returning({ id: refunds.id });
          if (flagged) {
            await getDb().insert(auditLog).values({
              adminId: null,
              action: "refund.sweeper_anomaly",
              entityType: "refund",
              entityId: refund.id,
              metadata: {
                reason: !identityMatches
                  ? "identity_mismatch"
                  : "amount_mismatch",
                providerStatus: remote.status,
                providerRefundId: remote.providerRefundId,
                expectedAmountPesewas: Number(refund.amountPesewas),
                providerAmountPesewas: remote.amountPesewas,
              },
            });
          }
        }
        console.warn(JSON.stringify({
          level: "warn",
          context: "refund sweeper anomaly, leaving row untouched",
          refundId: refund.id,
          providerStatus: remote.status,
        }));
        return;
      }

      if (remote.status === "processed") {
        if (refund.status === "failed") {
          await getDb()
            .update(refunds)
            .set({
              status: "processing",
              failureReason: null,
              updatedAt: new Date(),
            })
            .where(
              and(eq(refunds.id, refund.id), eq(refunds.status, "failed")),
            );
        }
        const { finalized } = await finalizeRefundProcessed({
          refundId: refund.id,
          providerRefundId: remote.providerRefundId,
          providerRefundReference: remoteReference,
          amountPesewas: remote.amountPesewas,
          actorAdminId: null,
          source: "sweeper",
        });
        if (finalized) summary.finalized += 1;
        else summary.anomalies += 1;
      } else if (remote.status === "failed") {
        if (refund.status === "processing") {
          const moved = await markRefundFailed({
            refundId: refund.id,
            failureReason: "provider_refund_failed",
            providerRefundId: remote.providerRefundId,
            providerRefundReference: remote.providerRefundReference,
            providerStatus: "failed",
            actorAdminId: null,
            source: "sweeper",
          });
          if (moved) summary.markedFailed += 1;
        } else {
          await getDb()
            .update(refunds)
            .set({ providerStatus: "failed", updatedAt: new Date() })
            .where(
              and(eq(refunds.id, refund.id), eq(refunds.status, "failed")),
            );
          summary.markedFailed += 1;
        }
      } else if (
        remote.status === "pending" ||
        remote.status === "processing" ||
        remote.status === "needs-attention"
      ) {
        if (refund.status === "processing") {
          await recordRefundProviderStatus({
            refundId: refund.id,
            providerRefundId: remote.providerRefundId,
            providerRefundReference: remote.providerRefundReference,
            providerStatus: remote.status,
            source: "sweeper",
          });
        }
        summary.stillProcessing += 1;
      } else {
        summary.anomalies += 1;
        console.warn(JSON.stringify({
          level: "warn",
          context:
            "refund sweeper saw unexpected provider status, row untouched",
          refundId: refund.id,
          providerStatus: remote.status,
        }));
      }
    })().catch((error) => {
      summary.errors += 1;
      logError(error, "refund sweeper item failed");
    });
    await getDb()
      .update(refunds)
      .set({ updatedAt: new Date() })
      .where(
        and(
          eq(refunds.id, refund.id),
          inArray(refunds.status, ["processing", "failed"]),
        ),
      )
      .catch(() => {});
  }
  return summary;
}

/**
 * Daily housekeeping: prune expired rate-limit windows (the
 * probabilistic in-request prune is only a backstop) and delete
 * avatar objects no user row references anymore (concurrent
 * replace orphan, A5 accepted should-fix). Orphans younger than
 * an hour are kept: an upload writes the object before the DB row,
 * so a fresh unreferenced object may be mid-flight.
 */
async function runMaintenance(deadline: number) {
  // Batched prune (A6 S8): one unbounded DELETE can hit the 10s
  // statement timeout on a backlog and starve avatar maintenance.
  let rateWindowsPruned = 0;
  for (;;) {
    const pruned = await getDb().execute(sql`
      delete from rate_limit_windows
      where ctid in (
        select ctid from rate_limit_windows
        where window_start <= now() - interval '1 day'
        limit 5000
      )
      returning 1 as one
    `);
    const count = (pruned as unknown as Array<unknown>).length;
    rateWindowsPruned += count;
    if (count < 5000 || Date.now() > deadline) break;
  }

  let avatarObjectsChecked = 0;
  let avatarOrphansDeleted = 0;
  let avatarTruncated = false;
  let campaignObjectsChecked = 0;
  let campaignOrphansDeleted = 0;
  for (const bucketKind of ["avatars", "campaigns"] as const) {
  if (SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY) {
    const bucket = bucketKind === "avatars" ? AVATAR_BUCKET : CAMPAIGN_BUCKET;
    const referenced = new Set<string>();
    if (bucketKind === "avatars") {
      const rows = await getDb()
        .select({ avatarUrl: users.avatarUrl })
        .from(users)
        .where(isNotNull(users.avatarUrl));
      for (const row of rows) {
        const filename = avatarFilenameFromUrl(row.avatarUrl);
        if (filename) referenced.add(filename);
      }
    } else {
      const rows = await getDb()
        .select({ photoUrl: campaigns.photoUrl })
        .from(campaigns)
        .where(isNotNull(campaigns.photoUrl));
      for (const row of rows) {
        const match = row.photoUrl?.match(
          /\/uploads\/campaigns\/([0-9a-f]{32}\.(?:jpg|png|webp))$/,
        );
        if (match) referenced.add(match[1]);
      }
    }
    const cutoff = Date.now() - 60 * 60_000;
    // Collect first, delete after (A6 M2): deleting while paging by
    // offset shifts later objects into already-passed offsets.
    // Unknown/unparseable age means KEEP: the 1h grace is the only
    // in-flight-upload protection, so fail closed.
    const orphans: string[] = [];
    const PAGE = 100;
    const MAX_OBJECTS = 20_000;
    for (let offset = 0; offset < MAX_OBJECTS; offset += PAGE) {
      if (Date.now() > deadline) {
        avatarTruncated = true;
        break;
      }
      const res = await fetch(
        `${SUPABASE_URL}/storage/v1/object/list/${bucket}`,
        {
          method: "POST",
          headers: storageHeaders({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            prefix: "",
            limit: PAGE,
            offset,
            sortBy: { column: "created_at", order: "asc" },
          }),
          signal: AbortSignal.timeout(10_000),
        },
      );
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        throw new Error(`${bucketKind} storage list failed (${res.status})`);
      }
      const objects = await res.json() as Array<{
        name?: unknown;
        created_at?: unknown;
      }>;
      if (!Array.isArray(objects) || objects.length === 0) break;
      for (const object of objects) {
        if (typeof object.name !== "string") continue;
        if (!AVATAR_FILENAME_RE.test(object.name)) continue;
        if (bucketKind === "avatars") avatarObjectsChecked += 1;
        else campaignObjectsChecked += 1;
        if (referenced.has(object.name)) continue;
        const createdAt = typeof object.created_at === "string"
          ? Date.parse(object.created_at)
          : NaN;
        if (Number.isNaN(createdAt) || createdAt > cutoff) continue;
        orphans.push(object.name);
      }
      if (objects.length < PAGE) break;
      if (offset + PAGE >= MAX_OBJECTS) avatarTruncated = true;
    }
    for (const filename of orphans) {
      if (Date.now() > deadline) {
        avatarTruncated = true;
        break;
      }
      // Re-check reference at delete time: a user may have claimed
      // this filename (replace race) since the listing.
      const [stillReferenced] = bucketKind === "avatars"
        ? await getDb()
          .select({ id: users.id })
          .from(users)
          .where(eq(users.avatarUrl, `/uploads/avatars/${filename}`))
          .limit(1)
        : await getDb()
          .select({ id: campaigns.id })
          .from(campaigns)
          .where(eq(campaigns.photoUrl, `/uploads/campaigns/${filename}`))
          .limit(1);
      if (stillReferenced) continue;
      if (await storageDelete(filename, bucket)) {
        if (bucketKind === "avatars") avatarOrphansDeleted += 1;
        else campaignOrphansDeleted += 1;
      }
    }
  }
  }
  return {
    rateWindowsPruned,
    avatarObjectsChecked,
    avatarOrphansDeleted,
    avatarTruncated,
    campaignObjectsChecked,
    campaignOrphansDeleted,
  };
}

const CRON_JOBS = ["sweep", "reconcile", "maintenance"] as const;
type CronJob = typeof CRON_JOBS[number];

/**
 * POST /internal/cron/:job. Auth is the dedicated SL_CRON_SECRET
 * header only (constant-time via digests); no JWT, no UI secret.
 * Failures to authenticate are indistinguishable 401s and
 * rate-limited per platform IP so the endpoint cannot be used as a
 * secret-guessing oracle at volume. Body is ignored (pg_net sends
 * {}); job parameters are fixed server-side, never caller-chosen.
 */
async function handleCron(
  req: Request,
  job: string,
): Promise<{ status: number; payload: unknown }> {
  if (cronConfigProblems.length > 0) {
    console.error(JSON.stringify({
      level: "error",
      context: "invalid cron configuration",
      problems: cronConfigProblems,
    }));
    throw new ApiError(
      500,
      "INTERNAL_ERROR",
      "Something went wrong. Please try again.",
    );
  }
  // Auth before job-name check: no oracle for valid job names.
  const presented = req.headers.get("x-sl-cron-secret");
  if (!(await secretMatches(presented, SL_CRON_SECRET))) {
    const ip = resolvePlatformIp(req);
    const key = `cron-auth-fail:${ip}`;
    const existing = await attemptCount(key, 3600).catch(() => 0);
    if (existing > 30) throw rateLimited(3600);
    await countAttempt(key, 3600).catch(() => 0);
    throw unauthorized("Invalid or expired token");
  }
  await clearWindow(`cron-auth-fail:${resolvePlatformIp(req)}`)
    .catch(() => {});
  if (!(CRON_JOBS as readonly string[]).includes(job)) {
    throw new ApiError(404, "NOT_FOUND", "Not found");
  }
  const cronJob = job as CronJob;
  const leaseSeconds = cronJob === "sweep" ? 240 : 600;
  const token = await acquireLease(cronJob, leaseSeconds);
  if (!token) {
    return {
      status: 200,
      payload: { job: cronJob, skipped: true, reason: "already_running" },
    };
  }
  const startedAt = Date.now();
  try {
    let payload: Record<string, unknown>;
    if (cronJob === "sweep") {
      // Separate slices: pending contributions cannot eat the
      // refund sweep's whole budget (A6 M3).
      const sweep = await sweepPendingContributions(
        startedAt + SWEEP_DEADLINE_MS / 2,
      );
      const refundSweep = await sweepProcessingRefunds(
        startedAt + SWEEP_DEADLINE_MS,
      );
      if (
        !sweep.configured || !refundSweep.configured ||
        sweep.errors > 0 || refundSweep.errors > 0 ||
        sweep.mismatches > 0 || refundSweep.anomalies > 0
      ) {
        console.warn(JSON.stringify({
          level: "warn",
          context: "scheduled sweep needs attention",
          sweep,
          refundSweep,
        }));
      }
      payload = { job: cronJob, sweep, refundSweep };
    } else if (cronJob === "reconcile") {
      const report = await runReconciliation({ deadlineMs: 100_000 });
      // Summary only in the cron response/log: mismatch references
      // stay in the admin route, not in pg_net response storage.
      payload = {
        job: cronJob,
        configured: report.configured,
        truncated: report.truncated,
        mismatchCount: report.summary?.mismatchCount ?? null,
      };
      if ((report.summary?.mismatchCount ?? 0) > 0 || report.truncated) {
        console.warn(JSON.stringify({
          level: "warn",
          context: "scheduled reconciliation needs attention",
          truncated: report.truncated,
          mismatchCount: report.summary?.mismatchCount ?? null,
        }));
      }
    } else {
      payload = {
        job: cronJob,
        ...(await runMaintenance(startedAt + SWEEP_DEADLINE_MS)),
      };
    }
    console.log(JSON.stringify({
      level: "info",
      context: "cron job finished",
      job: cronJob,
      durationMs: Date.now() - startedAt,
      ...payload,
    }));
    return { status: 200, payload };
  } finally {
    await releaseLease(cronJob, token);
  }
}

function corsHeaders(req: Request): Record<string, string> {
  const origin = req.headers.get("origin");
  if (!origin || !CORS_ORIGINS.includes(origin)) {
    return { Vary: "Origin" };
  }
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET,HEAD,PUT,PATCH,POST,DELETE",
    // The UI calls server-side; x-sl-ui-secret must never be sent
    // from a browser, so it is not advertised in preflight.
    "Access-Control-Allow-Headers":
      "Authorization,Content-Type,Idempotency-Key",
    Vary: "Origin",
  };
}

function json(
  req: Request,
  status: number,
  payload: unknown,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...corsHeaders(req),
      ...extraHeaders,
    },
  });
}

Deno.serve(async (req: Request): Promise<Response> => {
  let path = "/";
  try {
    // Public URL is /functions/v1/api/<route>; inside the worker
    // the pathname is /api/<route>. Strip exactly one of those
    // anchored prefixes.
    const pathname = new URL(req.url).pathname;
    if (pathname.startsWith("/functions/v1/api/")) {
      path = pathname.slice("/functions/v1/api".length);
    } else if (pathname === "/functions/v1/api" || pathname === "/api") {
      path = "/";
    } else if (pathname.startsWith("/api/")) {
      path = pathname.slice("/api".length);
    } else {
      path = pathname;
    }
  } catch {
    return json(
      req,
      400,
      errorBody("BAD_REQUEST", "Malformed request"),
    );
  }
  const route = `${req.method} ${path}`;

  // Fastify default maxParamLength=100: any longer path segment is
  // a 414 with Fastify's own body shape, before routing. Mirror it
  // so clients see one contract across both stacks.
  const paramRoute = /^\/(campaigns|users|contributions|admin|uploads)\//.test(
    path,
  );
  if (
    req.method !== "OPTIONS" && paramRoute &&
    path.split("/").some((segment) => segment.length > 100)
  ) {
    return json(req, 414, {
      error: "Bad Request",
      code: "FST_ERR_MAX_PARAM_LENGTH",
      message: `'${path}' is exceeding the max param length`,
      statusCode: 414,
    });
  }

  try {
    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(req) });
    }

    if (route === "GET /health" || route === "HEAD /health") {
      if (configProblems.length > 0 || cronConfigProblems.length > 0) {
        console.error(JSON.stringify({
          level: "error",
          context: "invalid function configuration",
          problems: [...configProblems, ...cronConfigProblems],
        }));
        return json(
          req,
          500,
          errorBody(
            "INTERNAL_ERROR",
            "Something went wrong. Please try again.",
          ),
        );
      }
      return json(req, 200, { status: "ok" });
    }

    if (route === "POST /auth/login" || route === "POST /users/login") {
      if (configProblems.length > 0) {
        console.error(JSON.stringify({
          level: "error",
          context: "invalid function configuration",
          problems: configProblems,
        }));
        return json(
          req,
          500,
          errorBody(
            "INTERNAL_ERROR",
            "Something went wrong. Please try again.",
          ),
        );
      }
      // Per-route, per-IP login limit (DB-backed), same numbers as
      // @fastify/rate-limit config on each Fastify login route.
      const clientIp = await resolveClientIp(req);
      const ipCount = await countAttempt(`login-ip:${path}:${clientIp}`);
      if (ipCount > 10) throw rateLimited();
      const payload = route === "POST /auth/login"
        ? await adminLogin(req, clientIp)
        : await userLogin(req);
      return json(req, 200, payload, { "Cache-Control": "no-store" });
    }

    if (req.method === "POST") {
      if (configProblems.length > 0) {
        console.error(JSON.stringify({
          level: "error",
          context: "invalid function configuration",
          problems: configProblems,
        }));
        return json(
          req,
          500,
          errorBody(
            "INTERNAL_ERROR",
            "Something went wrong. Please try again.",
          ),
        );
      }
      const seg = path.split("/").slice(1).map((part) => {
        try {
          return decodeURIComponent(part);
        } catch {
          throw new ApiError(400, "BAD_REQUEST", "Malformed request");
        }
      });
      const hasEmptySegment = seg.some((s) => s === "");
      if (!hasEmptySegment) {
        const clientIp = await resolveClientIp(req);
        let result: { status: number; payload: unknown } | undefined;
        if (
          seg.length === 3 && seg[0] === "campaigns" &&
          seg[2] === "contributions"
        ) {
          result = await createContribution(req, seg[1], clientIp);
        } else if (path === "/webhooks/paystack") {
          result = await paystackWebhook(req, resolvePlatformIp(req));
        } else if (
          seg.length === 4 && seg[0] === "admin" &&
          seg[1] === "contributions" && seg[3] === "refund-requests"
        ) {
          result = await createRefundRequest(req, seg[2], clientIp);
        } else if (
          seg.length === 4 && seg[0] === "admin" &&
          seg[1] === "refund-requests" && seg[3] === "approve"
        ) {
          result = await approveRefundRequest(req, seg[2], clientIp);
        } else if (
          seg.length === 4 && seg[0] === "admin" &&
          seg[1] === "refund-requests" && seg[3] === "reject"
        ) {
          result = await rejectRefundRequest(req, seg[2], clientIp);
        } else if (path === "/users/register") {
          result = await registerUser(req, clientIp);
        } else if (path === "/users/me/password") {
          result = await changePassword(req, clientIp);
        } else if (path === "/users/me/avatar") {
          result = await uploadAvatar(req, clientIp);
        } else if (path === "/users/me/claim") {
          result = await claimContribution(req, clientIp);
        } else if (path === "/admin/campaigns/image") {
          result = await uploadCampaignImage(req, clientIp);
        } else if (path === "/admin/campaigns") {
          result = await createCampaign(req, clientIp);
        } else if (
          seg.length === 3 && seg[0] === "internal" && seg[1] === "cron"
        ) {
          result = await handleCron(req, seg[2]);
        }
        if (result) {
          return json(req, result.status, result.payload, {
            "Cache-Control": "no-store",
          });
        }
      }
    }

    if (req.method === "PATCH" || req.method === "DELETE") {
      if (configProblems.length > 0) {
        console.error(JSON.stringify({
          level: "error",
          context: "invalid function configuration",
          problems: configProblems,
        }));
        return json(
          req,
          500,
          errorBody(
            "INTERNAL_ERROR",
            "Something went wrong. Please try again.",
          ),
        );
      }
      const seg = path.split("/").slice(1).map((part) => {
        try {
          return decodeURIComponent(part);
        } catch {
          throw new ApiError(400, "BAD_REQUEST", "Malformed request");
        }
      });
      if (!seg.some((s) => s === "")) {
        const clientIp = await resolveClientIp(req);
        let result: { status: number; payload: unknown } | undefined;
        if (req.method === "PATCH" && path === "/users/me") {
          result = await patchMe(req, clientIp);
        } else if (req.method === "PATCH" && path === "/admin/settings") {
          result = await patchSettings(req, clientIp);
        } else if (
          req.method === "PATCH" && seg.length === 3 &&
          seg[0] === "admin" && seg[1] === "campaigns"
        ) {
          result = await patchCampaign(req, seg[2], clientIp);
        } else if (req.method === "DELETE" && path === "/users/me/avatar") {
          result = await deleteAvatar(req, clientIp);
        } else if (
          req.method === "DELETE" && seg.length === 4 &&
          seg[0] === "admin" && seg[1] === "campaigns" && seg[2] === "image"
        ) {
          result = await deleteCampaignImage(req, seg[3], clientIp);
        }
        if (result) {
          return json(req, result.status, result.payload, {
            "Cache-Control": "no-store",
          });
        }
      }
    }

    if (req.method === "GET" || req.method === "HEAD") {
      if (configProblems.length > 0) {
        console.error(JSON.stringify({
          level: "error",
          context: "invalid function configuration",
          problems: configProblems,
        }));
        return json(
          req,
          500,
          errorBody(
            "INTERNAL_ERROR",
            "Something went wrong. Please try again.",
          ),
        );
      }
      const imageMatch = path.match(
        /^\/uploads\/(avatars|campaigns)\/([^/]+)$/,
      );
      if (imageMatch) {
        let file = imageMatch[2];
        try {
          file = decodeURIComponent(file);
        } catch {
          throw new ApiError(400, "BAD_REQUEST", "Malformed request");
        }
        return imageMatch[1] === "avatars"
          ? await serveStoredImage(req, file, AVATAR_BUCKET, "Avatar")
          : await serveStoredImage(
            req,
            file,
            CAMPAIGN_BUCKET,
            "Campaign image",
          );
      }
      const payload = await handleRead(req, path, new URL(req.url));
      if (payload !== undefined) {
        const sensitive = path.startsWith("/admin/") ||
          path.startsWith("/users/me") || path === "/auth/me" ||
          /^\/contributions\/[^/]+\/status$/.test(path);
        return json(
          req,
          200,
          payload,
          sensitive ? { "Cache-Control": "no-store" } : {},
        );
      }
    }

    return json(req, 404, errorBody("NOT_FOUND", "Not found"));
  } catch (error) {
    if (error instanceof ApiError) {
      return json(
        req,
        error.statusCode,
        errorBody(error.code, error.message, error.details),
        error.statusCode === 429
          ? {
            "Retry-After": String(error.retryAfterSeconds ?? WINDOW_SECONDS),
          }
          : {},
      );
    }
    if (error instanceof z.ZodError) {
      const details = error.issues.map((issue) => ({
        field: issue.path.join(".") || "(body)",
        message: issue.message,
      }));
      return json(
        req,
        400,
        errorBody("VALIDATION_ERROR", "Request validation failed", details),
      );
    }
    logError(error, `unhandled error ${route}`);
    return json(
      req,
      500,
      errorBody("INTERNAL_ERROR", "Something went wrong. Please try again."),
    );
  }
});
