import { closeDb } from '../db/index.js';
import {
  sweepPendingContributions,
  sweepProcessingRefunds,
} from '../lib/sweep.js';

/**
 * npm run sweep:pending
 * Lost-webhook sweeper: re-verify stale initiated/pending
 * contributions and credit through the shared credit path, and
 * resolve stale 'processing' refunds by fetching them from
 * Paystack (lib/sweep.ts; also available alone as sweep:refunds).
 * Safe to run repeatedly / from cron.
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
  const summary = await sweepPendingContributions({
    // Minimal pino-shaped logger; sweep only uses warn.
    log: log as never,
  });
  const refundSummary = await sweepProcessingRefunds({
    log: log as never,
  });
  console.log(
    JSON.stringify({ sweep: summary, refundSweep: refundSummary }),
  );
  if (!summary.configured) {
    console.error(
      'sweep:pending: PAYSTACK_SECRET_KEY is not configured; nothing swept.',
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
