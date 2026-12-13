import Fastify from 'fastify';
import cors from '@fastify/cors';
import { env } from './config/env.js';

const SERVICE_NAME = 'sl-contribution-api';
const SERVICE_VERSION = '0.1.0';

async function main(): Promise<void> {
  const app = Fastify({
    logger: {
      level: env.NODE_ENV === 'production' ? 'info' : 'debug',
      redact: ['req.headers.authorization', 'req.headers.cookie'],
    },
  });

  await app.register(cors, {
    origin: env.CORS_ORIGIN.split(',').map((origin) => origin.trim()),
  });

  app.get('/', async () => ({
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
    status: 'ok',
  }));

  app.get('/health', async () => ({ status: 'ok' }));

  const shutdown = async (signal: string): Promise<void> => {
    app.log.info({ signal }, 'shutting down');
    await app.close();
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
