import Fastify from 'fastify';
import cors from '@fastify/cors';
import jwt from '@fastify/jwt';
import rateLimit from '@fastify/rate-limit';
import { env, jwtSecret, usingDevJwtSecret } from './config/env.js';
import { closeDb } from './db/index.js';
import { authenticate } from './lib/auth.js';
import { errorHandler, notFoundHandler } from './lib/errors.js';
import { adminRoutes } from './routes/admin.js';
import { authRoutes } from './routes/auth.js';
import { campaignRoutes } from './routes/campaigns.js';
import { contributionRoutes } from './routes/contributions.js';
import { refundRoutes } from './routes/refunds.js';
import { webhookRoutes } from './routes/webhooks.js';

const SERVICE_NAME = 'sl-contribution-api';
const SERVICE_VERSION = '0.1.0';

async function main(): Promise<void> {
  const app = Fastify({
    logger: {
      level: env.NODE_ENV === 'production' ? 'info' : 'debug',
      redact: ['req.headers.authorization', 'req.headers.cookie'],
    },
    // Only behind a real proxy (TRUST_PROXY=true) may X-Forwarded-For
    // decide request.ip; otherwise clients could spoof it.
    trustProxy: env.TRUST_PROXY,
  });

  app.setErrorHandler(errorHandler);
  app.setNotFoundHandler(notFoundHandler);

  // Bodyless POSTs (e.g. refund approve) often still send
  // Content-Type: application/json with an empty body; Fastify's
  // default parser rejects that as malformed. Treat empty as {}.
  // The webhook route registers its own raw-buffer parser in an
  // encapsulated context, so signature verification is unaffected.
  app.removeContentTypeParser('application/json');
  app.addContentTypeParser(
    'application/json',
    { parseAs: 'string' },
    (_request, body, done) => {
      const text = typeof body === 'string' ? body.trim() : '';
      if (!text) {
        done(null, {});
        return;
      }
      try {
        done(null, JSON.parse(text));
      } catch {
        const error = new Error('Malformed JSON body') as Error & {
          statusCode: number;
        };
        error.statusCode = 400;
        done(error, undefined);
      }
    },
  );

  await app.register(cors, {
    origin: env.CORS_ORIGIN.split(',').map((origin) => origin.trim()),
  });

  if (usingDevJwtSecret) {
    app.log.warn(
      'JWT_SECRET is not set: using the public development fallback secret. ' +
        'Set JWT_SECRET in .env before deploying anywhere.',
    );
  }
  await app.register(jwt, { secret: jwtSecret });
  app.decorate('authenticate', authenticate);

  // Per-route limits only (login); no global limit yet.
  await app.register(rateLimit, { global: false });

  app.get('/', async () => ({
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
    status: 'ok',
  }));

  app.get('/health', async () => ({ status: 'ok' }));

  await app.register(authRoutes);
  await app.register(campaignRoutes);
  await app.register(contributionRoutes);
  await app.register(adminRoutes);
  await app.register(refundRoutes);
  await app.register(webhookRoutes);

  const shutdown = async (signal: string): Promise<void> => {
    app.log.info({ signal }, 'shutting down');
    await app.close();
    await closeDb();
    process.exit(0);
  };
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));

  await app.listen({ port: env.PORT, host: env.HOST });
}

main().catch((error: unknown) => {
  // Boot failures must be loud. Config errors name fields, never values.
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
});
