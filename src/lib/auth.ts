import type { FastifyReply, FastifyRequest } from 'fastify';
import { unauthorized } from './errors.js';

export interface AdminTokenPayload {
  sub: string; // admin id
  email: string;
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
}

/** preHandler for admin routes: valid Bearer JWT or a clean 401. */
export async function authenticate(
  request: FastifyRequest,
  _reply: FastifyReply,
): Promise<void> {
  try {
    await request.jwtVerify();
  } catch {
    throw unauthorized('Invalid or expired token');
  }
}
