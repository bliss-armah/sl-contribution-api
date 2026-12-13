import argon2 from 'argon2';
import { env } from '../config/env.js';
import { closeDb, getDb } from '../db/index.js';
import { admins } from '../db/schema.js';

/**
 * Create or update the admin account from ADMIN_EMAIL / ADMIN_PASSWORD.
 * Idempotent: re-running resets that admin's password hash and
 * reactivates the account. The password is never logged.
 *
 * Usage: set ADMIN_EMAIL and ADMIN_PASSWORD in .env, then
 *   npm run seed:admin
 */
async function main(): Promise<void> {
  const email = env.ADMIN_EMAIL?.trim().toLowerCase();
  const password = env.ADMIN_PASSWORD;

  if (!email || !password) {
    throw new Error(
      'ADMIN_EMAIL and ADMIN_PASSWORD must be set (in .env) to seed an admin',
    );
  }
  if (password.length < 8) {
    throw new Error('ADMIN_PASSWORD must be at least 8 characters');
  }
  if (!env.DATABASE_URL) {
    throw new Error('DATABASE_URL must be set to seed an admin');
  }

  const displayName =
    env.ADMIN_NAME?.trim() || email.split('@')[0] || 'Admin';
  const passwordHash = await argon2.hash(password);

  const [admin] = await getDb()
    .insert(admins)
    .values({ email, passwordHash, displayName, isActive: true })
    .onConflictDoUpdate({
      target: admins.email,
      set: { passwordHash, displayName, isActive: true, updatedAt: new Date() },
    })
    .returning({ id: admins.id, email: admins.email });

  console.log(`Admin seeded: ${admin?.email} (${admin?.id})`);
}

main()
  .then(async () => {
    await closeDb();
  })
  .catch(async (error: unknown) => {
    console.error(error instanceof Error ? error.message : error);
    await closeDb().catch(() => undefined);
    process.exit(1);
  });
