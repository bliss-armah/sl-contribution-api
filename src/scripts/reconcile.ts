import { closeDb } from '../db/index.js';
import { runReconciliation } from '../lib/reconciliation.js';

/**
 * npm run reconcile
 * Read-only comparison of credited contributions vs Paystack's
 * transaction list (lib/reconciliation.ts). Prints the JSON report.
 * Exit codes: 0 = configured, complete comparison, no mismatches;
 * 2 = mismatches found (alert-worthy for cron); 3 = comparison
 * TRUNCATED at the page cap (older Paystack rows not compared),
 * even with zero mismatches, so a partial comparison never reads
 * as clean; 1 = not configured / error. Truncation (3) takes
 * precedence over mismatches (2): the mismatch list itself is
 * incomplete when truncated.
 * The report carries references and amounts only, no PII/secrets.
 */
async function main(): Promise<number> {
  const report = await runReconciliation();
  console.log(JSON.stringify(report, null, 2));
  if (!report.configured) {
    console.error(
      'reconcile: PAYSTACK_SECRET_KEY is not configured; nothing compared.',
    );
    return 1;
  }
  const mismatchCount = report.summary?.mismatchCount ?? 0;
  if (report.truncated) {
    console.error(
      'reconcile: comparison TRUNCATED at page cap; older Paystack ' +
        `rows were not compared (${mismatchCount} mismatch(es) in the ` +
        'partial comparison).',
    );
    return 3;
  }
  if (mismatchCount > 0) {
    console.error(`reconcile: ${mismatchCount} mismatch(es) found.`);
    return 2;
  }
  console.error('reconcile: no mismatches.');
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
