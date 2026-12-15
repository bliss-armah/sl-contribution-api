/**
 * Star Legends API, Supabase Edge Function port (Phase A2).
 *
 * Single function `api`, verify_jwt off: this code does its own
 * HS256 role-claim auth, identical contract to the Fastify API in
 * src/ (which stays source of truth until cutover, Phase A6).
 *
 * A2 scope ONLY: GET /health, POST /auth/login (admin),
 * POST /users/login (contributor). Paths, shapes, status codes and
 * error bodies match src/routes/auth.ts and src/routes/users.ts
 * exactly. Later phases port the remaining routes here.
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
import { SignJWT } from "npm:jose@6.1.0";
import postgres from "npm:postgres@3.4.7";
import { drizzle } from "npm:drizzle-orm@0.45.4/postgres-js";
import { eq, sql } from "npm:drizzle-orm@0.45.4";
import {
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

// ------------------------------------------------------------- schema
// Minimal table definitions for the A2 routes. Column names/types
// mirror src/db/schema.ts; the full shared schema port is Phase A3+.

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
const rateLimited = () =>
  new ApiError(
    429,
    "RATE_LIMITED",
    "Too many requests, please try again later",
  );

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
async function countAttempt(key: string): Promise<number> {
  const rows = await getDb().execute(sql`
    insert into rate_limit_windows (key, count, window_start)
    values (${key}, 1, now())
    on conflict (key) do update set
      count = case
        when rate_limit_windows.window_start
             <= now() - make_interval(secs => ${WINDOW_SECONDS})
        then 1
        else rate_limit_windows.count + 1
      end,
      window_start = case
        when rate_limit_windows.window_start
             <= now() - make_interval(secs => ${WINDOW_SECONDS})
        then now()
        else rate_limit_windows.window_start
      end
    returning count
  `);
  const row = (rows as unknown as Array<{ count: number }>)[0];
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
    chunks.length === 1
      ? chunks[0]
      : chunks.reduce((acc, chunk) => {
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
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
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

    return json(req, 404, errorBody("NOT_FOUND", "Not found"));
  } catch (error) {
    if (error instanceof ApiError) {
      return json(
        req,
        error.statusCode,
        errorBody(error.code, error.message, error.details),
        error.statusCode === 429
          ? { "Retry-After": String(WINDOW_SECONDS) }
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
