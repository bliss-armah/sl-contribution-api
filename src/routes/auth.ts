import argon2 from 'argon2';
import { eq } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { getDb } from '../db/index.js';
import { admins } from '../db/schema.js';
import { writeAudit } from '../lib/audit.js';
import { unauthorized } from '../lib/errors.js';

const loginBody = z.object({
  email: z.email(),
  password: z.string().min(1),
});

// Verified against when the email does not exist, so response timing
// does not reveal whether an admin account exists. Not a real credential.
const DUMMY_HASH =
  '$argon2id$v=19$m=65536,t=3,p=4$QlyGSohBV5G15UVDEmE2aA$XCtAkDtYDF5F/u3VbKl+ckDZ3BrBfKo1ovgnnXUbvN0';

export async function authRoutes(app: FastifyInstance): Promise<void> {
  app.post(
    '/auth/login',
    {
      config: {
        rateLimit: { max: 10, timeWindow: '15 minutes' },
      },
    },
    async (request) => {
      const { email, password } = loginBody.parse(request.body);
      const normalizedEmail = email.trim().toLowerCase();

      const [admin] = await getDb()
        .select()
        .from(admins)
        .where(eq(admins.email, normalizedEmail))
        .limit(1);

      const passwordOk = await argon2
        .verify(admin?.passwordHash ?? DUMMY_HASH, password)
        .catch(() => false);

      // One generic message for unknown email, wrong password, and
      // deactivated accounts: no user enumeration.
      if (!admin || !admin.isActive || !passwordOk) {
        throw unauthorized('Invalid email or password');
      }

      const token = app.jwt.sign(
        { sub: admin.id, email: admin.email, role: 'admin' },
        { expiresIn: '24h' },
      );

      await writeAudit(request, {
        adminId: admin.id,
        action: 'admin.login',
        entityType: 'admin',
        entityId: admin.id,
      });

      return {
        token,
        admin: { id: admin.id, email: admin.email, displayName: admin.displayName },
      };
    },
  );

  app.get(
    '/auth/me',
    { preHandler: [app.authenticate] },
    async (request) => {
      const [admin] = await getDb()
        .select()
        .from(admins)
        .where(eq(admins.id, request.user.sub))
        .limit(1);
      if (!admin || !admin.isActive) {
        throw unauthorized('Invalid or expired token');
      }
      return {
        admin: { id: admin.id, email: admin.email, displayName: admin.displayName },
      };
    },
  );
}
