import { eq } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { getDb } from '../db/index.js';
import { admins, users } from '../db/schema.js';
import { unauthorized } from './errors.js';

/**
 * Two token roles, never interchangeable (Phase 4):
 * - role "admin": issued by POST /auth/login, required by `authenticate`.
 * - role "user": issued by POST /users/register|login, required by
 *   `authenticateUser`.
 * A token with the wrong role, or with no role at all (admin tokens
 * minted before Phase 4), is rejected by both guards. Deploying Phase 4
 * therefore logs existing admins out once; they sign in again and get a
 * role-carrying token. That is deliberate: accepting role-less tokens as
 * admin would leave a permanent ambiguity.
 */
export interface TokenPayload {
  sub: string; // admin id or user id, per role
  email: string;
  role: 'admin' | 'user';
  /**
   * User tokens only: users.token_version at issue time. Password
   * change increments the column, so every older token fails the tv
   * check in authenticateUser / resolveOptionalUserId. A missing tv
   * (token minted before this claim existed) reads as 0, matching
   * the column default; it dies at the first password change.
   */
  tv?: number;
}

/** @deprecated name kept for importers; shape is TokenPayload. */
export type AdminTokenPayload = TokenPayload;

export interface AuthenticatedAdmin {
  id: string;
  email: string;
  displayName: string;
}

export interface AuthenticatedUser {
  id: string;
  email: string;
  displayName: string;
  username: string;
  avatarUrl: string | null;
  leaderboardOptOut: boolean;
  tokenVersion: number;
  createdAt: Date;
}

declare module '@fastify/jwt' {
  interface FastifyJWT {
    payload: TokenPayload;
    user: TokenPayload;
  }
}

declare module 'fastify' {
  interface FastifyInstance {
    authenticate: (
      request: FastifyRequest,
      reply: FastifyReply,
    ) => Promise<void>;
    authenticateUser: (
      request: FastifyRequest,
      reply: FastifyReply,
    ) => Promise<void>;
  }
  interface FastifyRequest {
    /** Set by authenticate after the active-admin DB check. */
    admin?: AuthenticatedAdmin;
    /** Set by authenticateUser after the active-user DB check. */
    appUser?: AuthenticatedUser;
  }
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

async function verifyRole(
  request: FastifyRequest,
  role: 'admin' | 'user',
): Promise<string> {
  try {
    await request.jwtVerify();
  } catch {
    throw unauthorized('Invalid or expired token');
  }
  const payload = request.user;
  if (!payload || payload.role !== role || !UUID_RE.test(payload.sub ?? '')) {
    throw unauthorized('Invalid or expired token');
  }
  return payload.sub;
}

/**
 * preHandler for admin routes: valid Bearer token with role "admin"
 * AND the admin still exists and is active in the database, checked on
 * EVERY request. A JWT alone is not enough: disabling an admin must
 * cut access immediately, not at token expiry (24h). One indexed PK
 * lookup per admin request is cheap insurance.
 */
export async function authenticate(
  request: FastifyRequest,
  _reply: FastifyReply,
): Promise<void> {
  const adminId = await verifyRole(request, 'admin');
  const [admin] = await getDb()
    .select({
      id: admins.id,
      email: admins.email,
      displayName: admins.displayName,
      isActive: admins.isActive,
    })
    .from(admins)
    .where(eq(admins.id, adminId))
    .limit(1);
  if (!admin || !admin.isActive) {
    throw unauthorized('Invalid or expired token');
  }
  request.admin = {
    id: admin.id,
    email: admin.email,
    displayName: admin.displayName,
  };
}

/**
 * preHandler for user routes: valid Bearer token with role "user" AND
 * the user still exists and is_active, checked on every request so a
 * disabled account's token dies immediately, not at expiry.
 */
export async function authenticateUser(
  request: FastifyRequest,
  _reply: FastifyReply,
): Promise<void> {
  const userId = await verifyRole(request, 'user');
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
    .where(eq(users.id, userId))
    .limit(1);
  if (
    !user ||
    !user.isActive ||
    (request.user.tv ?? 0) !== user.tokenVersion
  ) {
    throw unauthorized('Invalid or expired token');
  }
  request.appUser = {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    username: user.username,
    avatarUrl: user.avatarUrl,
    leaderboardOptOut: user.leaderboardOptOut,
    tokenVersion: user.tokenVersion,
    createdAt: user.createdAt,
  };
}

/**
 * Optional user identity for guest-allowed routes (contribute): returns
 * the user id only for a valid, unexpired role "user" token belonging
 * to an active user. Anything else (no header, malformed, expired,
 * admin token, disabled user) returns null and the request proceeds as
 * a guest. This must NEVER throw: an account is an upgrade, not a wall
 * in front of paying.
 */
export async function resolveOptionalUserId(
  app: FastifyInstance,
  request: FastifyRequest,
): Promise<string | null> {
  const header = request.headers.authorization;
  if (!header || !/^Bearer\s+/i.test(header)) return null;
  const token = header.replace(/^Bearer\s+/i, '').trim();
  if (!token) return null;
  let payload: TokenPayload;
  try {
    payload = app.jwt.verify<TokenPayload>(token);
  } catch {
    return null;
  }
  if (!payload || payload.role !== 'user' || !UUID_RE.test(payload.sub ?? '')) {
    return null;
  }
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
    // A revoked (pre-password-change) token contributes as guest,
    // exactly like an expired one: never blocks payment.
    return user && user.isActive && (payload.tv ?? 0) === user.tokenVersion
      ? user.id
      : null;
  } catch {
    // A DB hiccup here must not block a guest contribution; the
    // contribution insert itself will fail loudly if the DB is down.
    return null;
  }
}
