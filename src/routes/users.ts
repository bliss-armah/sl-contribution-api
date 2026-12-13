import argon2 from 'argon2';
import { and, desc, eq, isNull, sql } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { getDb } from '../db/index.js';
import { campaigns, contributions, users } from '../db/schema.js';
import {
  AVATAR_MAX_BYTES,
  deleteAvatarFile,
  readAvatar,
  sniffAvatarKind,
  storeAvatar,
  stripAvatarMetadata,
} from '../lib/avatars.js';
import { writeSystemAudit } from '../lib/audit.js';
import {
  ApiError,
  badRequest,
  conflict,
  notFound,
  unauthorized,
} from '../lib/errors.js';
import { rateLimitKey } from '../lib/client-ip.js';
import { parsePagination } from '../lib/pagination.js';
import {
  clearFailures,
  isFailureThrottled,
  recordFailure,
} from '../lib/rate-limit.js';
import {
  computeBadges,
  INVISIBLE_FORMAT_RE,
  isImpersonatingName,
  isReservedUsername,
  leaderboard,
  publicUserTotals,
  toPrivateUser,
  USERNAME_RE,
  usernameCandidate,
  usernameSlug,
  userStats,
  type LeaderboardPeriod,
} from '../lib/users.js';

/**
 * Contributor accounts, personal space and leaderboards (Phase 4).
 *
 * Contract summary (see README for the full table):
 * - POST /users/register { email, password (>=8), displayName }
 *     -> 201 { token, user }; duplicate email 409 EMAIL_TAKEN.
 *     Username is auto-generated from displayName (slug + numeric
 *     suffix on collision); the user can change it via PATCH.
 * - POST /users/login { email, password } -> { token, user };
 *     unknown email / wrong password / disabled all the same generic
 *     401 (no enumeration), dummy-hash verify like admin login.
 * - Tokens carry role "user" and live 7 days (contributors are not
 *   admins; a longer session is the personal-space feel). Admin
 *   tokens (role "admin") are rejected here and vice versa.
 * - Guest contribution stays: claiming links a past guest gift by
 *   reference + phone. The error for every mismatch is identical, so
 *   the endpoint is not an oracle for which references exist, which
 *   phone paid, or whether a gift was already claimed.
 * - No public response in this file contains an email or a phone.
 * - Rate limits key on the resolved client IP (trusted-UI headers,
 *   lib/client-ip.ts), and login/claim/password failures are also
 *   throttled per account. Display names/usernames that impersonate
 *   the platform are rejected (lib/users.ts). Password change bumps
 *   users.token_version, revoking older tokens, and returns a fresh
 *   token for the UI to rotate its cookie to.
 */

const USER_TOKEN_TTL = '7d';
const AUTH_RATE_LIMIT = {
  max: 10,
  timeWindow: '15 minutes',
  keyGenerator: rateLimitKey,
} as const;
// Per-account failure throttle: 10 failures / 15 min, then generic
// 429 until the window passes. Keyed by normalized email (login) or
// user id (claim/password), recorded for unknown emails too.
const FAILURE_MAX = 10;
const FAILURE_WINDOW_MS = 15 * 60 * 1000;
const throttled = (): ApiError =>
  new ApiError(
    429,
    'RATE_LIMITED',
    'Too many requests, please try again later',
  );

// Verified against when the email does not exist, so response timing
// does not reveal whether an account exists. Same dummy as admin
// login; not a real credential.
const DUMMY_HASH =
  '$argon2id$v=19$m=65536,t=3,p=4$QlyGSohBV5G15UVDEmE2aA$XCtAkDtYDF5F/u3VbKl+ckDZ3BrBfKo1ovgnnXUbvN0';

const emailInput = z
  .string()
  .trim()
  .toLowerCase()
  .pipe(z.email().max(254));
const passwordInput = z.string().min(8).max(200);
const displayNameInput = z
  .string()
  .trim()
  .min(1)
  .max(80)
  .refine((value) => !INVISIBLE_FORMAT_RE.test(value), {
    message: 'displayName must not contain invisible or bidi control characters',
  })
  .refine((value) => !isImpersonatingName(value), {
    message: 'That display name is not available',
  });

const registerBody = z.object({
  email: emailInput,
  password: passwordInput,
  displayName: displayNameInput,
});

const loginBody = z.object({
  email: emailInput,
  password: z.string().min(1).max(200),
});

const patchMeBody = z
  .object({
    displayName: displayNameInput.optional(),
    username: z
      .string()
      .regex(USERNAME_RE, 'username must match ^[a-z0-9_]{3,30}$')
      .optional(),
    leaderboardOptOut: z.boolean().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: 'at least one field must be provided',
  });

const passwordBody = z.object({
  currentPassword: z.string().min(1).max(200),
  newPassword: passwordInput,
});

// Same Ghana phone normalization as contribution creation: stored
// form is 233XXXXXXXXX however it was typed.
const ghanaPhone = z
  .string()
  .trim()
  .transform((value) => value.replace(/[\s-]/g, ''))
  .refine((value) => /^(\+233|233|0)\d{9}$/.test(value), {
    message: 'phone must be a valid Ghana phone number',
  })
  .transform((value) => `233${value.slice(-9)}`);

const claimBody = z.object({
  reference: z.string().trim().min(1).max(100),
  phone: ghanaPhone,
});

const periodQuery = z.object({
  period: z.enum(['all', 'month']).default('all'),
});
const slugParams = z.object({ slug: z.string().min(1).max(200) });
const usernameParams = z.object({ username: z.string().min(1).max(30) });
const fileParams = z.object({ file: z.string().min(1).max(100) });

/** Postgres unique-violation detail, when the driver surfaces it. */
function uniqueViolationConstraint(error: unknown): string | null {
  if (typeof error !== 'object' || error === null) return null;
  const record = error as { code?: unknown; constraint?: unknown; cause?: unknown };
  if (record.code === '23505') {
    return typeof record.constraint === 'string' ? record.constraint : '';
  }
  // Drizzle wraps driver errors; the pg error rides on `cause`.
  return record.cause ? uniqueViolationConstraint(record.cause) : null;
}

async function findUserById(id: string) {
  const [user] = await getDb()
    .select()
    .from(users)
    .where(eq(users.id, id))
    .limit(1);
  return user;
}

export async function userRoutes(app: FastifyInstance): Promise<void> {
  // ---- Register / login --------------------------------------------
  app.post(
    '/users/register',
    { config: { rateLimit: AUTH_RATE_LIMIT } },
    async (request, reply) => {
      const input = registerBody.parse(request.body);
      const passwordHash = await argon2.hash(input.password);
      const base = usernameSlug(input.displayName);

      // Username allocation: try base, base2, base3... The unique
      // indexes are the race guard; a collision on username moves to
      // the next suffix, a collision on email is a clean 409.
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
          if (!created) throw new Error('user insert returned no row');
          const token = app.jwt.sign(
            {
              sub: created.id,
              email: created.email,
              role: 'user',
              tv: created.tokenVersion,
            },
            { expiresIn: USER_TOKEN_TTL },
          );
          return reply
            .status(201)
            .send({ token, user: toPrivateUser(created) });
        } catch (error) {
          const constraint = uniqueViolationConstraint(error);
          if (constraint === null) throw error;
          if (constraint.includes('email')) {
            throw conflict(
              'EMAIL_TAKEN',
              'An account with this email already exists',
            );
          }
          if (constraint.includes('username')) continue;
          // Unknown unique constraint: check which field collided
          // rather than guessing (drivers do not always name it).
          const [byEmail] = await getDb()
            .select({ id: users.id })
            .from(users)
            .where(sql`lower(${users.email}) = ${input.email}`)
            .limit(1);
          if (byEmail) {
            throw conflict(
              'EMAIL_TAKEN',
              'An account with this email already exists',
            );
          }
          continue;
        }
      }
      throw conflict(
        'USERNAME_TAKEN',
        'Could not allocate a username, please try a different display name',
      );
    },
  );

  app.post(
    '/users/login',
    { config: { rateLimit: AUTH_RATE_LIMIT } },
    async (request) => {
      const input = loginBody.parse(request.body);
      const throttleKey = `login:${input.email}`;
      if (isFailureThrottled(throttleKey, FAILURE_MAX, FAILURE_WINDOW_MS)) {
        throw throttled();
      }
      const [user] = await getDb()
        .select()
        .from(users)
        .where(sql`lower(${users.email}) = ${input.email}`)
        .limit(1);
      const passwordOk = await argon2
        .verify(user?.passwordHash ?? DUMMY_HASH, input.password)
        .catch(() => false);
      // One generic message for unknown email, wrong password and
      // disabled accounts: no enumeration.
      if (!user || !user.isActive || !passwordOk) {
        recordFailure(throttleKey, FAILURE_WINDOW_MS);
        throw unauthorized('Invalid email or password');
      }
      clearFailures(throttleKey);
      const token = app.jwt.sign(
        { sub: user.id, email: user.email, role: 'user', tv: user.tokenVersion },
        { expiresIn: USER_TOKEN_TTL },
      );
      return { token, user: toPrivateUser(user) };
    },
  );

  // ---- Own profile ---------------------------------------------------
  app.get(
    '/users/me',
    { preHandler: [app.authenticateUser] },
    async (request) => {
      const user = await findUserById(request.appUser!.id);
      if (!user || !user.isActive) {
        throw unauthorized('Invalid or expired token');
      }
      return { user: toPrivateUser(user) };
    },
  );

  app.patch(
    '/users/me',
    { preHandler: [app.authenticateUser] },
    async (request) => {
      const input = patchMeBody.parse(request.body);
      if (
        input.username !== undefined &&
isReservedUsername(input.username)
      ) {
        throw badRequest('That username is not available');
      }
      const before = request.appUser!;
      try {
        const [updated] = await getDb()
          .update(users)
          .set({
            ...(input.displayName !== undefined
              ? { displayName: input.displayName }
              : {}),
            ...(input.username !== undefined
              ? { username: input.username }
              : {}),
            ...(input.leaderboardOptOut !== undefined
              ? { leaderboardOptOut: input.leaderboardOptOut }
              : {}),
            updatedAt: new Date(),
          })
          .where(eq(users.id, request.appUser!.id))
          .returning();
        if (!updated) throw unauthorized('Invalid or expired token');
        // Audit identity changes (username/display are public, the
        // opt-out flag is a boolean: no PII in metadata). Only fields
        // that actually changed get an entry.
        const changes: Array<{
          action: string;
          metadata: Record<string, unknown>;
        }> = [];
        if (updated.username !== before.username) {
          changes.push({
            action: 'user.username_change',
            metadata: {
              userId: updated.id,
              from: before.username,
              to: updated.username,
            },
          });
        }
        if (updated.displayName !== before.displayName) {
          changes.push({
            action: 'user.display_name_change',
            metadata: {
              userId: updated.id,
              from: before.displayName,
              to: updated.displayName,
            },
          });
        }
        if (updated.leaderboardOptOut !== before.leaderboardOptOut) {
          changes.push({
            action: 'user.leaderboard_opt_out_change',
            metadata: {
              userId: updated.id,
              from: before.leaderboardOptOut,
              to: updated.leaderboardOptOut,
            },
          });
        }
        for (const change of changes) {
          await writeSystemAudit(request, {
            action: change.action,
            entityType: 'user',
            entityId: updated.id,
            metadata: change.metadata,
          });
        }
        return { user: toPrivateUser(updated) };
      } catch (error) {
        const constraint = uniqueViolationConstraint(error);
        if (constraint !== null && input.username !== undefined) {
          throw conflict('USERNAME_TAKEN', 'That username is already taken');
        }
        throw error;
      }
    },
  );

  app.post(
    '/users/me/password',
    {
      preHandler: [app.authenticateUser],
      config: { rateLimit: AUTH_RATE_LIMIT },
    },
    async (request) => {
      const input = passwordBody.parse(request.body);
      const throttleKey = `password:${request.appUser!.id}`;
      if (isFailureThrottled(throttleKey, FAILURE_MAX, FAILURE_WINDOW_MS)) {
        throw throttled();
      }
      const user = await findUserById(request.appUser!.id);
      if (!user || !user.isActive) {
        throw unauthorized('Invalid or expired token');
      }
      const currentOk = await argon2
        .verify(user.passwordHash, input.currentPassword)
        .catch(() => false);
      if (!currentOk) {
        recordFailure(throttleKey, FAILURE_WINDOW_MS);
        throw unauthorized('Current password is incorrect');
      }
      if (input.newPassword === input.currentPassword) {
        throw badRequest('New password must differ from the current password');
      }
      // Bump token_version in the same UPDATE: every token issued
      // before this change (including the one that authorized it)
      // fails the tv check from the next request on.
      const [updated] = await getDb()
        .update(users)
        .set({
          passwordHash: await argon2.hash(input.newPassword),
          tokenVersion: sql`${users.tokenVersion} + 1`,
          updatedAt: new Date(),
        })
        .where(eq(users.id, user.id))
        .returning();
      if (!updated) throw unauthorized('Invalid or expired token');
      clearFailures(throttleKey);
      await writeSystemAudit(request, {
        action: 'user.password_change',
        entityType: 'user',
        entityId: user.id,
        metadata: { userId: user.id },
      });
      // Fresh token at the new tv so the UI can rotate its cookie
      // without logging the user out of the session they just proved.
      const token = app.jwt.sign(
        {
          sub: updated.id,
          email: updated.email,
          role: 'user',
          tv: updated.tokenVersion,
        },
        { expiresIn: USER_TOKEN_TTL },
      );
      return { success: true, token };
    },
  );

  // ---- Avatar --------------------------------------------------------
  app.post(
    '/users/me/avatar',
    {
      preHandler: [app.authenticateUser],
      config: {
        rateLimit: { max: 20, timeWindow: '1 hour', keyGenerator: rateLimitKey },
      },
    },
    async (request) => {
      if (!request.isMultipart()) {
        throw badRequest('Avatar upload must be multipart/form-data');
      }
      // limits.fileSize is enforced by @fastify/multipart (registered
      // in index.ts); an oversize file surfaces as 413 FILE_TOO_LARGE.
      const file = await request.file();
      if (!file) {
        throw badRequest('No avatar file was uploaded');
      }
      const buffer = await file.toBuffer();
      if (file.file.truncated || buffer.length > AVATAR_MAX_BYTES) {
        throw new ApiError(413, 'FILE_TOO_LARGE', 'Avatar must be at most 2 MB');
      }
      // Magic bytes decide, never the declared type or filename.
      const kind = sniffAvatarKind(buffer);
      // Strip EXIF/GPS/XMP/text metadata before storage: avatars are
      // public, phone-photo metadata must not ride along. A container
      // that does not parse cleanly is rejected, never stored raw.
      const cleaned = kind ? stripAvatarMetadata(buffer, kind) : null;
      if (!kind || !cleaned) {
        throw new ApiError(
          415,
          'UNSUPPORTED_MEDIA_TYPE',
          'Avatar must be a JPEG, PNG or WebP image',
        );
      }
      const previous = request.appUser!.avatarUrl;
      const avatarUrl = await storeAvatar(cleaned, kind);
      try {
        const [updated] = await getDb()
          .update(users)
          .set({ avatarUrl, updatedAt: new Date() })
          .where(eq(users.id, request.appUser!.id))
          .returning();
        if (!updated) throw unauthorized('Invalid or expired token');
        // Replace deletes the old file (only after the row points at
        // the new one, so a failed update never strands the profile).
        if (previous && previous !== avatarUrl) {
          await deleteAvatarFile(previous);
        }
        await writeSystemAudit(request, {
          action: 'user.avatar_update',
          entityType: 'user',
          entityId: updated.id,
          metadata: { userId: updated.id },
        });
        return { user: toPrivateUser(updated) };
      } catch (error) {
        await deleteAvatarFile(avatarUrl);
        throw error;
      }
    },
  );

  app.delete(
    '/users/me/avatar',
    { preHandler: [app.authenticateUser] },
    async (request) => {
      const previous = request.appUser!.avatarUrl;
      const [updated] = await getDb()
        .update(users)
        .set({ avatarUrl: null, updatedAt: new Date() })
        .where(eq(users.id, request.appUser!.id))
        .returning();
      if (!updated) throw unauthorized('Invalid or expired token');
      await deleteAvatarFile(previous);
      await writeSystemAudit(request, {
        action: 'user.avatar_delete',
        entityType: 'user',
        entityId: updated.id,
        metadata: { userId: updated.id },
      });
      return { user: toPrivateUser(updated) };
    },
  );

  // Public avatar bytes. Filename shape is strictly validated in
  // readAvatar, so this cannot be turned into a file-read primitive.
  app.get('/uploads/avatars/:file', async (request, reply) => {
    const { file } = fileParams.parse(request.params);
    const avatar = await readAvatar(file);
    if (!avatar) throw notFound('Avatar not found');
    return reply
      .header('Content-Type', avatar.contentType)
      .header('X-Content-Type-Options', 'nosniff')
      .header('Content-Disposition', 'inline')
      // User-uploaded bytes on the API origin: if a polyglot ever
      // slips past the magic-byte sniff + metadata strip, it must
      // not execute as a document here.
      .header('Content-Security-Policy', "default-src 'none'; sandbox")
      // Filenames are random per upload and never reused, but a
      // year-long immutable cache makes a bad upload unretractable;
      // a day is plenty for an avatar.
      .header('Cache-Control', 'public, max-age=86400')
      .send(avatar.buffer);
  });

  // ---- Claim a guest contribution ------------------------------------
  app.post(
    '/users/me/claim',
    {
      preHandler: [app.authenticateUser],
      config: {
        rateLimit: {
          max: 10,
          timeWindow: '15 minutes',
          keyGenerator: rateLimitKey,
        },
      },
    },
    async (request) => {
      const input = claimBody.parse(request.body);
      const throttleKey = `claim:${request.appUser!.id}`;
      if (isFailureThrottled(throttleKey, FAILURE_MAX, FAILURE_WINDOW_MS)) {
        throw throttled();
      }
      // One generic failure for: unknown reference, not successful,
      // already claimed (by anyone, including the caller), phone
      // mismatch. The endpoint must not become an oracle that tells
      // an attacker which references exist or which phone paid.
      const generic = () => {
        recordFailure(throttleKey, FAILURE_WINDOW_MS);
        return badRequest(
          'That contribution could not be claimed. Check the reference and phone number and try again.',
        );
      };
      const [contribution] = await getDb()
        .select()
        .from(contributions)
        .where(eq(contributions.reference, input.reference))
        .limit(1);
      if (
        !contribution ||
        contribution.status !== 'success' ||
        contribution.userId !== null ||
        contribution.contributorPhone !== input.phone
      ) {
        throw generic();
      }
      // Atomic claim: the WHERE re-checks unclaimed+successful, so two
      // racing claims cannot both win; the loser gets the generic
      // error, same as every other mismatch.
      const [claimed] = await getDb()
        .update(contributions)
        .set({ userId: request.appUser!.id, updatedAt: new Date() })
        .where(
          and(
            eq(contributions.id, contribution.id),
            isNull(contributions.userId),
            eq(contributions.status, 'success'),
            eq(contributions.contributorPhone, input.phone),
          ),
        )
        .returning();
      if (!claimed) throw generic();
      clearFailures(throttleKey);

      // Audit with no phone/email in metadata: who claimed which
      // reference is enough for an admin to investigate a dispute.
      await writeSystemAudit(request, {
        action: 'contribution.claim',
        entityType: 'contribution',
        entityId: claimed.id,
        metadata: { userId: request.appUser!.id, reference: claimed.reference },
      });

      const [campaign] = await getDb()
        .select({ title: campaigns.title, slug: campaigns.slug })
        .from(campaigns)
        .where(eq(campaigns.id, claimed.campaignId))
        .limit(1);
      return {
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
      };
    },
  );

  // ---- Personal space --------------------------------------------------
  app.get(
    '/users/me/contributions',
    { preHandler: [app.authenticateUser] },
    async (request) => {
      const pagination = parsePagination(request.query);
      const where = eq(contributions.userId, request.appUser!.id);
      const [countRow] = await getDb()
        .select({ total: sql<number>`count(*)::int` })
        .from(contributions)
        .where(where);
      const rows = await getDb()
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
    },
  );

  app.get(
    '/users/me/stats',
    { preHandler: [app.authenticateUser] },
    async (request) => {
      return userStats({
        id: request.appUser!.id,
        createdAt: request.appUser!.createdAt,
      });
    },
  );

  // ---- Leaderboards ----------------------------------------------------
  app.get('/leaderboards/global', async (request) => {
    const { period } = periodQuery.parse(request.query ?? {});
    return {
      period: period as LeaderboardPeriod,
      leaderboard: await leaderboard({ period }),
    };
  });

  app.get('/campaigns/:slug/leaderboard', async (request) => {
    const { slug } = slugParams.parse(request.params);
    const { period } = periodQuery.parse(request.query ?? {});
    // Same public rule as GET /campaigns/:slug: only active campaigns
    // are visible; anything else is indistinguishable from missing.
    const [campaign] = await getDb()
      .select({ id: campaigns.id, title: campaigns.title, slug: campaigns.slug })
      .from(campaigns)
      .where(and(eq(campaigns.slug, slug), eq(campaigns.status, 'active')))
      .limit(1);
    if (!campaign) throw notFound('Campaign not found');
    return {
      period: period as LeaderboardPeriod,
      campaign: { title: campaign.title, slug: campaign.slug },
      leaderboard: await leaderboard({ period, campaignId: campaign.id }),
    };
  });

  // ---- Public profile ----------------------------------------------------
  // Registered after /users/me* so the static routes win; reserved
  // usernames also keep "me" unassignable.
  app.get('/users/:username', async (request) => {
    const { username } = usernameParams.parse(request.params);
    const normalized = username.toLowerCase();
    if (!USERNAME_RE.test(normalized)) throw notFound('User not found');
    const [user] = await getDb()
      .select()
      .from(users)
      .where(eq(users.username, normalized))
      .limit(1);
    if (!user || !user.isActive) throw notFound('User not found');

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
        // Earned only, computed on non-anonymous giving.
        badges: computeBadges(
          totals.totalGivenPesewas,
          totals.contributionCount,
        ).filter((badge) => badge.earned),
      },
    };
  });
}
