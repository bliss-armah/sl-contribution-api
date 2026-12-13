import { closeDb } from '../db/index.js';
import { sweepProcessingRefunds } from '../lib/sweep.js';

/**
 * npm run sweep:refunds
 * Refund sweeper: resolve stale 'processing' refunds (queued at
 * Paystack, webhook lost / approve timed out / API crashed) by
 * fetching them from Paystack by stable reference and finalizing or
 * failing through the same guarded path as the webhook
 * (lib/sweep.ts). Never creates a refund. Safe to run repeatedly /
 * from cron, e.g. alongside sweep:pending.
 * Exit codes: 0 = ran; 1 = not configured / error.
 * Summary carries counts only, no PII/secrets.
 */
const log = {
  info: (obj: unknown, msg?: string) => console.log(msg ?? '', obj),
  warn: (obj: unknown, msg?: string) => console.warn(msg ?? '', obj),
  error: (obj: unknown, msg?: string) => console.error(msg ?? '', obj),
  debug: () => undefined,
  trace: () => undefined,
  fatal: (obj: unknown, msg?: string) => console.error(msg ?? '', obj),
  child: () => log,
  level: 'info',
  silent: () => undefined,
};

async function main(): Promise<number> {
  const summary = await sweepProcessingRefunds({
    // Minimal pino-shaped logger; sweep only uses warn.
    log: log as never,
  });
  console.log(JSON.stringify({ refundSweep: summary }));
  if (!summary.configured) {
    console.error(
      'sweep:refunds: PAYSTACK_SECRET_KEY is not configured; nothing swept.',
    );
    return 1;
  }
  return 0;
}

main()
  .then(async (code) => {
    await closeDb();
    process.exit(code);
  })
  .catch(async (error: unknown) => {
    console.error(error instanceof Error ? error.message : error);
    await closeDb().catch(() => undefined);
    process.exit(1);
  });
