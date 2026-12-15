/**
 * Star Legends API, Supabase Edge Function port (Phases A2+A3).
 *
 * Single function `api`, verify_jwt off: this code does its own
 * HS256 role-claim auth, identical contract to the Fastify API in
 * src/ (which stays source of truth until cutover, Phase A6).
 *
 * A2: GET /health, POST /auth/login (admin), POST /users/login.
 * A3: every GET read route (campaigns, leaderboards, profiles,
 * settings, admin reads, refund list, reconciliation, status).
 * Paths, shapes, status codes and error bodies match the Fastify
 * routes exactly. Writes (A4 money, A5 users/admin) are not here;
 * reveal + avatar bytes defer to A5 (audit write / Storage).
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
import { argon2Verify } from "npm:hash-wasm@4.12.0";
import { jwtVerify, SignJWT } from "npm:jose@6.1.0";
import postgres from "npm:postgres@3.4.7";
import { drizzle } from "npm:drizzle-orm@0.45.4/postgres-js";
import { and, asc, desc, eq, inArray, sql } from "npm:drizzle-orm@0.45.4";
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
  createdAt: timestamp("created_at", { withTimezone: true }).notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull(),
});

const contributions = pgTable("contributions", {
  id: uuid("id").primaryKey().defaultRandom(),
  campaignId: uuid("campaign_id").notNull(),
  userId: uuid("user_id"),
  reference: text("reference").notNull(),
  contributorName: text("contributor_name").notNull(),
  contributorPhone: text("contributor_phone").notNull(),
  contributorEmail: text("contributor_email"),
  isAnonymous: boolean("is_anonymous").notNull().default(false),
  message: text("message"),
  amountPesewas: bigint("amount_pesewas", { mode: "number" }).notNull(),
  chargedPesewas: bigint("charged_pesewas", { mode: "number" }).notNull(),
  status: text("status").notNull(),
  paidAt: timestamp("paid_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull(),
});

const paymentTransactions = pgTable("payment_transactions", {
  id: uuid("id").primaryKey().defaultRandom(),
  contributionId: uuid("contribution_id").notNull(),
  providerFeePesewas: bigint("provider_fee_pesewas", { mode: "number" }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull(),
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
  createdAt: timestamp("created_at", { withTimezone: true }).notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull(),
});

const platformSettings = pgTable("platform_settings", {
  key: text("key").primaryKey(),
  value: jsonb("value").notNull(),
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
  // forever; indexed on window_start, one cheap delete per attempt.
  await getDb().execute(sql`
    delete from rate_limit_windows
    where window_start <= now() - interval '1 day'
  `).catch(() => {});
  return row?.count ?? 1;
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

async function secretMatches(presented: string | null): Promise<boolean> {
  if (!UI_PROXY_SECRET || !presented) return false;
  const [a, b] = await Promise.all([
    sha256Hex(presented),
    sha256Hex(UI_PROXY_SECRET),
  ]);
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function resolveClientIp(req: Request): Promise<string> {
  if (await secretMatches(req.headers.get("x-sl-ui-secret"))) {
    const claimed = req.headers.get("x-sl-client-ip")?.trim().toLowerCase();
    if (claimed && isIp(claimed)) return claimed;
  }
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    const first = forwarded.split(",")[0]?.trim().toLowerCase();
    if (first && isIp(first)) return first;
  }
  return "unknown";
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

async function verifyPassword(
  hash: string,
  password: string,
): Promise<boolean> {
  if (argonActive >= ARGON_MAX_CONCURRENT) {
    if (argonQueue.length >= ARGON_MAX_QUEUE) throw rateLimited();
    await new Promise<void>((resolve) => argonQueue.push(resolve));
  }
  argonActive += 1;
  try {
    return await argon2Verify({ password, hash });
  } catch {
    return false;
  } finally {
    argonActive -= 1;
    argonQueue.shift()?.();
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
// Fastify; see each Fastify lib for the rationale. Deferred to A5:
// GET /admin/contributions/:id/reveal (audit-log write + unmasked
// PII) and GET /uploads/avatars/:file (local disk; Storage in A5).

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
class PaystackError extends Error {}

async function paystackFetch(path: string): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch(`${PAYSTACK_API_BASE_URL}${path}`, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${PAYSTACK_SECRET_KEY}`,
        "Content-Type": "application/json",
      },
      signal: AbortSignal.timeout(10_000),
      redirect: "error",
    });
  } catch {
    throw new PaystackError("Paystack request failed (network or timeout)");
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new PaystackError("Paystack returned a non-JSON response");
  }
  const ok = response.ok && typeof body === "object" && body !== null &&
    (body as { status?: unknown }).status === true;
  if (!ok) {
    throw new PaystackError(
      `Paystack request rejected (HTTP ${response.status})`,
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

async function listPaystackTransactions(page: number, perPage: number) {
  const body = (await paystackFetch(
    `/transaction?page=${page}&perPage=${perPage}`,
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

async function listPaystackRefunds(page: number, perPage: number) {
  const body = (await paystackFetch(
    `/refund?page=${page}&perPage=${perPage}`,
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

async function runReconciliation() {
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
    const result = await listPaystackTransactions(page, PER_PAGE);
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
    const result = await listPaystackRefunds(page, PER_PAGE);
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
    return { contributionsEnabled: await getContributionsEnabled() };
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
    return runReconciliation();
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

// ------------------------------------------------------------- router

// Login bodies are tiny; cap well under Fastify's 1MiB bodyLimit
// so one caller cannot buffer the worker's memory.
const MAX_BODY_BYTES = 16 * 1024;

async function readJsonBody(req: Request): Promise<unknown> {
  const mediaType = (req.headers.get("content-type") ?? "")
    .split(";")[0]
    .trim()
    .toLowerCase();
  const declared = Number(req.headers.get("content-length") ?? "0");
  if (declared > MAX_BODY_BYTES) {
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
      if (total > MAX_BODY_BYTES) {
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
    "Access-Control-Allow-Headers": "Authorization,Content-Type",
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
