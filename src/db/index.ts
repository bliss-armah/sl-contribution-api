import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { env } from '../config/env.js';
import * as schema from './schema.js';

let db: NodePgDatabase<typeof schema> | undefined;

/**
 * Lazy database client. The service boots and serves /health without a
 * database; the first caller that actually needs one gets a loud error
 * if DATABASE_URL is not configured.
 */
export function getDb(): NodePgDatabase<typeof schema> {
  if (!env.DATABASE_URL) {
    throw new Error('DATABASE_URL is not configured');
  }
  if (!db) {
    const pool = new Pool({ connectionString: env.DATABASE_URL });
    db = drizzle(pool, { schema });
  }
  return db;
}

export { schema };
