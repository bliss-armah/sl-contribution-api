import { eq } from 'drizzle-orm';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { getDb } from '../db/index.js';
import { admins } from '../db/schema.js';
import { unauthorized } from './errors.js';

export interface AdminTokenPayload {
  sub: string; // admin id
  email: string;
}

export interface AuthenticatedAdmin {
  id: string;
  email: string;
  displayName: string;
}

declare module '@fastify/jwt' {
  interface FastifyJWT {
    payload: AdminTokenPayload;
    user: AdminTokenPayload;
  }
}

declare module 'fastify' {
  interface FastifyInstance {
    authenticate: (
      request: FastifyRequest,
      reply: FastifyReply,
    ) => Promise<void>;
  }
  interface FastifyRequest {
    /** Set by authenticate after the active-admin DB check. */
    admin?: AuthenticatedAdmin;
  }
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * preHandler for admin routes: valid Bearer token AND the admin still
 * exists and is active in the database, checked on EVERY request
 * (Phase 3). A JWT alone is not enough: disabling an admin must cut
 * access immediately, not at token expiry (24h). One indexed PK lookup
 * per admin request is cheap insurance.
 */
export async function authenticate(
  request: FastifyRequest,
  _reply: FastifyReply,
): Promise<void> {
  try {
    await request.jwtVerify();
  } catch {
    throw unauthorized('Invalid or expired token');
  }
  const adminId = request.user?.sub;
  if (!adminId || !UUID_RE.test(adminId)) {
    throw unauthorized('Invalid or expired token');
  }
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
