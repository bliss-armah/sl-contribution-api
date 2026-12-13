import { desc, eq, inArray } from 'drizzle-orm';
import { env } from '../config/env.js';
import { getDb } from '../db/index.js';
import { contributions, paymentTransactions, refunds } from '../db/schema.js';
import {
  listRefunds,
  listTransactions,
  type PaystackRefund,
  type PaystackTransaction,
} from './paystack.js';

/**
 * Reconciliation (Phase 3): compare what we credited locally
 * (successful + refunded contributions, ledger actuals via the payment
 * transaction record) against Paystack's transaction list AND its
 * refund list. Read-only: this never writes, never "fixes" anything;
 * mismatches are for an admin to investigate.
 *
 * Scope notes:
 * - Only our references (sl_*) on the Paystack side are considered;
 *   other integrations on the same account are ignored.
 * - Both lists are paged at 100/page, capped at 20 pages (2,000
 *   rows each). `truncated: true` means older Paystack rows were
 *   not compared and local rows older than the window will show as
 *   missing; treat those with suspicion, not alarm. The reconcile
 *   script exits 3 when truncated, even with zero mismatches, so a
 *   partial comparison can never read as a clean one.
 * - Paystack marks a refunded transaction 'reversed' while the
 *   reversal is in flight. 'reversed' is ACCEPTED (compared on
 *   gross/fee like success) for a locally refunded contribution and
 *   for a successful contribution with a refund still processing
 *   locally (reversal pending is expected, not a mismatch).
 *   'reversed' against a local success with no processing refund
 *   means money went back at Paystack that we never recorded:
 *   refunded_in_paystack_not_local.
 * - Refund objects: processed Paystack refunds carrying our refund
 *   reference (or naming one of our transactions) must be reflected
 *   as a local processed refund (paystack_refund_not_local), and
 *   every local processed refund must appear processed at Paystack
 *   (local_refund_missing_in_paystack). Amount disagreement on a
 *   matched pair is refund_amount_mismatch.
 * - Fee tolerance is 1 pesewa (rounding), per the gross-up design.
 */

export const RECONCILE_PER_PAGE = 100;
export const RECONCILE_MAX_PAGES = 20;
const FEE_TOLERANCE_PESEWAS = 1;

export type MismatchType =
  | 'missing_in_paystack'
  | 'not_success_in_paystack'
  | 'amount_mismatch'
  | 'fee_mismatch'
  | 'uncredited_in_paystack'
  | 'local_missing_fee'
  | 'refunded_in_paystack_not_local'
  | 'paystack_refund_not_local'
  | 'local_refund_missing_in_paystack'
  | 'refund_amount_mismatch';

export interface ReconciliationMismatch {
  type: MismatchType;
  reference: string;
  localStatus: string | null;
  paystackStatus: string | null;
  localChargedPesewas: number | null;
  paystackAmountPesewas: number | null;
  localFeePesewas: number | null;
  paystackFeePesewas: number | null;
}

export interface ReconciliationReport {
  configured: boolean;
  generatedAt: string;
  truncated: boolean;
  pagesFetched: number;
  refundPagesFetched: number;
  summary: {
    local: {
      count: number;
      grossPesewas: number;
      feesPesewas: number;
      netPesewas: number;
      refundedCount: number;
      refundedPesewas: number;
    };
    paystack: {
      count: number;
      grossPesewas: number;
      feesPesewas: number;
      netPesewas: number;
      refundedCount: number;
      refundedPesewas: number;
    };
    mismatchCount: number;
  } | null;
  mismatches: ReconciliationMismatch[];
}

interface LocalRow {
  reference: string;
  status: string;
  chargedPesewas: number;
  feePesewas: number | null;
  refundStatus: string | null;
}

interface LocalRefund {
  contributionReference: string;
  contributionStatus: string;
  status: string;
  amountPesewas: number;
  providerRefundId: string | null;
  providerReference: string | null;
  providerRefundReference: string | null;
}

async function localCreditedRows(): Promise<LocalRow[]> {
  const rows = await getDb()
    .select({
      reference: contributions.reference,
      status: contributions.status,
      chargedPesewas: contributions.chargedPesewas,
      feePesewas: paymentTransactions.providerFeePesewas,
      txCreatedAt: paymentTransactions.createdAt,
    })
    .from(contributions)
    .leftJoin(
      paymentTransactions,
      eq(paymentTransactions.contributionId, contributions.id),
    )
    .where(inArray(contributions.status, ['success', 'refunded']))
    .orderBy(desc(paymentTransactions.createdAt));

  // One row per contribution: latest payment transaction wins.
  const byReference = new Map<string, LocalRow>();
  for (const row of rows) {
    if (byReference.has(row.reference)) continue;
    byReference.set(row.reference, {
      reference: row.reference,
      status: row.status,
      chargedPesewas: Number(row.chargedPesewas),
      feePesewas: row.feePesewas === null ? null : Number(row.feePesewas),
      refundStatus: null,
    });
  }

  // Live refund state per contribution (at most one live refund row
  // per contribution, DB-enforced; rejected rows are ignored).
  const refundRows = await getDb()
    .select({
      reference: contributions.reference,
      status: refunds.status,
    })
    .from(refunds)
    .innerJoin(contributions, eq(contributions.id, refunds.contributionId))
    .where(
      inArray(refunds.status, ['pending', 'processing', 'processed', 'failed']),
    );
  for (const row of refundRows) {
    const local = byReference.get(row.reference);
    if (local) local.refundStatus = row.status;
  }
  return [...byReference.values()];
}

async function localRefunds(): Promise<LocalRefund[]> {
  const rows = await getDb()
    .select({
      contributionReference: contributions.reference,
      contributionStatus: contributions.status,
      status: refunds.status,
      amountPesewas: refunds.amountPesewas,
      providerRefundId: refunds.providerRefundId,
      providerReference: refunds.providerReference,
      providerRefundReference: refunds.providerRefundReference,
    })
    .from(refunds)
    .innerJoin(contributions, eq(contributions.id, refunds.contributionId))
    .where(inArray(refunds.status, ['processing', 'processed', 'failed']));
  return rows.map((row) => ({
    ...row,
    amountPesewas: Number(row.amountPesewas),
  }));
}

export async function runReconciliation(): Promise<ReconciliationReport> {
  const generatedAt = new Date().toISOString();
  if (!env.PAYSTACK_SECRET_KEY) {
    return {
      configured: false,
      generatedAt,
      truncated: false,
      pagesFetched: 0,
      refundPagesFetched: 0,
      summary: null,
      mismatches: [],
    };
  }

  const local = await localCreditedRows();
  const localByReference = new Map(local.map((row) => [row.reference, row]));
  const refundsLocal = await localRefunds();

  // Walk Paystack's transaction list, keeping only our references.
  const paystackByReference = new Map<string, PaystackTransaction>();
  let pagesFetched = 0;
  let truncated = false;
  for (let page = 1; page <= RECONCILE_MAX_PAGES; page++) {
    const result = await listTransactions({
      page,
      perPage: RECONCILE_PER_PAGE,
    });
    pagesFetched = page;
    for (const tx of result.transactions) {
      if (tx.reference.startsWith('sl_')) {
        paystackByReference.set(tx.reference, tx);
      }
    }
    const pageCount = result.pageCount;
    if (pageCount !== null && page >= pageCount) break;
    if (result.transactions.length < RECONCILE_PER_PAGE) break;
    if (page === RECONCILE_MAX_PAGES) {
      truncated = pageCount === null || pageCount > RECONCILE_MAX_PAGES;
    }
  }

  // Walk Paystack's refund list, keeping refunds that are ours: our
  // stable refund reference, a stored provider id/reference, or a
  // transaction reference of ours.
  const localRefundKeys = new Set<string>();
  for (const refund of refundsLocal) {
    if (refund.providerRefundId) localRefundKeys.add(refund.providerRefundId);
    if (refund.providerReference) localRefundKeys.add(refund.providerReference);
    if (refund.providerRefundReference) {
      localRefundKeys.add(refund.providerRefundReference);
    }
  }
  const isOurRefund = (remote: PaystackRefund): boolean =>
    (remote.providerRefundReference?.startsWith('sl_refund_') ?? false) ||
    (remote.providerRefundId !== null &&
      localRefundKeys.has(remote.providerRefundId)) ||
    (remote.providerRefundReference !== null &&
      localRefundKeys.has(remote.providerRefundReference)) ||
    (remote.transactionReference?.startsWith('sl_') ?? false);

  const paystackRefunds: PaystackRefund[] = [];
  let refundPagesFetched = 0;
  for (let page = 1; page <= RECONCILE_MAX_PAGES; page++) {
    const result = await listRefunds({ page, perPage: RECONCILE_PER_PAGE });
    refundPagesFetched = page;
    for (const remote of result.refunds) {
      if (isOurRefund(remote)) paystackRefunds.push(remote);
    }
    const pageCount = result.pageCount;
    if (pageCount !== null && page >= pageCount) break;
    if (result.refunds.length < RECONCILE_PER_PAGE) break;
    if (page === RECONCILE_MAX_PAGES) {
      truncated =
        truncated || pageCount === null || pageCount > RECONCILE_MAX_PAGES;
    }
  }

  const mismatches: ReconciliationMismatch[] = [];

  for (const row of local) {
    const remote = paystackByReference.get(row.reference);
    const base = {
      reference: row.reference,
      localStatus: row.status,
      localChargedPesewas: row.chargedPesewas,
      localFeePesewas: row.feePesewas,
    };
    if (row.feePesewas === null) {
      mismatches.push({
        ...base,
        type: 'local_missing_fee',
        paystackStatus: remote?.status ?? null,
        paystackAmountPesewas: remote?.amountPesewas ?? null,
        paystackFeePesewas: remote?.feesPesewas ?? null,
      });
      continue;
    }
    if (!remote) {
      mismatches.push({
        ...base,
        type: 'missing_in_paystack',
        paystackStatus: null,
        paystackAmountPesewas: null,
        paystackFeePesewas: null,
      });
      continue;
    }
    if (remote.status === 'reversed') {
      // Reversal in flight at Paystack. Expected for a locally
      // refunded contribution and while a local refund is still
      // processing; anything else means money went back that we
      // never recorded.
      const expected =
        row.status === 'refunded' || row.refundStatus === 'processing';
      if (!expected) {
        mismatches.push({
          ...base,
          type: 'refunded_in_paystack_not_local',
          paystackStatus: remote.status,
          paystackAmountPesewas: remote.amountPesewas,
          paystackFeePesewas: remote.feesPesewas,
        });
        continue;
      }
      // Fall through: compare gross/fee like a success.
    } else if (remote.status !== 'success') {
      mismatches.push({
        ...base,
        type: 'not_success_in_paystack',
        paystackStatus: remote.status,
        paystackAmountPesewas: remote.amountPesewas,
        paystackFeePesewas: remote.feesPesewas,
      });
      continue;
    }
    if (remote.amountPesewas !== row.chargedPesewas) {
      mismatches.push({
        ...base,
        type: 'amount_mismatch',
        paystackStatus: remote.status,
        paystackAmountPesewas: remote.amountPesewas,
        paystackFeePesewas: remote.feesPesewas,
      });
      continue;
    }
    if (
      remote.feesPesewas === null ||
      Math.abs(remote.feesPesewas - row.feePesewas) > FEE_TOLERANCE_PESEWAS
    ) {
      mismatches.push({
        ...base,
        type: 'fee_mismatch',
        paystackStatus: remote.status,
        paystackAmountPesewas: remote.amountPesewas,
        paystackFeePesewas: remote.feesPesewas,
      });
    }
  }

  // Paystack successes/reversals with our reference that we never
  // credited: the lost-webhook case, or a credit that failed
  // verification. A reversal with no local credited row is money
  // returned outside our books.
  const uncredited = [...paystackByReference.values()].filter(
    (remote) =>
      (remote.status === 'success' || remote.status === 'reversed') &&
      !localByReference.has(remote.reference),
  );
  const uncreditedLocalStatus = new Map<string, string>();
  if (uncredited.length > 0) {
    const rows = await getDb()
      .select({
        reference: contributions.reference,
        status: contributions.status,
      })
      .from(contributions)
      .where(
        inArray(
          contributions.reference,
          uncredited.map((remote) => remote.reference),
        ),
      );
    for (const row of rows) uncreditedLocalStatus.set(row.reference, row.status);
  }
  for (const remote of uncredited) {
    mismatches.push({
      type:
        remote.status === 'reversed'
          ? 'refunded_in_paystack_not_local'
          : 'uncredited_in_paystack',
      reference: remote.reference,
      localStatus: uncreditedLocalStatus.get(remote.reference) ?? null,
      paystackStatus: remote.status,
      localChargedPesewas: null,
      paystackAmountPesewas: remote.amountPesewas,
      localFeePesewas: null,
      paystackFeePesewas: remote.feesPesewas,
    });
  }

  // Refund objects: processed at Paystack vs processed locally.
  const processedRemote = paystackRefunds.filter(
    (remote) => remote.status === 'processed',
  );
  const processedLocal = refundsLocal.filter(
    (refund) => refund.status === 'processed',
  );
  const localRefundFor = (remote: PaystackRefund): LocalRefund | undefined =>
    refundsLocal.find(
      (refund) =>
        (remote.providerRefundId !== null &&
          refund.providerRefundId === remote.providerRefundId) ||
        (remote.providerRefundReference !== null &&
          (refund.providerReference === remote.providerRefundReference ||
            refund.providerRefundReference ===
              remote.providerRefundReference)),
    );
  const remoteRefundFor = (
    refund: LocalRefund,
  ): PaystackRefund | undefined =>
    processedRemote.find(
      (remote) =>
        (refund.providerRefundId !== null &&
          remote.providerRefundId === refund.providerRefundId) ||
        (remote.providerRefundReference !== null &&
          (refund.providerReference === remote.providerRefundReference ||
            refund.providerRefundReference ===
              remote.providerRefundReference)),
    );

  for (const remote of processedRemote) {
    const localRefund = localRefundFor(remote);
    const reference =
      remote.transactionReference ??
      localRefund?.contributionReference ??
      remote.providerRefundReference ??
      remote.providerRefundId ??
      'unknown';
    if (!localRefund || localRefund.status !== 'processed') {
      mismatches.push({
        type: 'paystack_refund_not_local',
        reference,
        localStatus: localRefund
          ? `${localRefund.contributionStatus}/refund_${localRefund.status}`
          : null,
        paystackStatus: remote.status,
        localChargedPesewas: localRefund?.amountPesewas ?? null,
        paystackAmountPesewas: remote.amountPesewas,
        localFeePesewas: null,
        paystackFeePesewas: null,
      });
    } else if (remote.amountPesewas !== localRefund.amountPesewas) {
      mismatches.push({
        type: 'refund_amount_mismatch',
        reference,
        localStatus: `${localRefund.contributionStatus}/refund_processed`,
        paystackStatus: remote.status,
        localChargedPesewas: localRefund.amountPesewas,
        paystackAmountPesewas: remote.amountPesewas,
        localFeePesewas: null,
        paystackFeePesewas: null,
      });
    }
  }
  for (const refund of processedLocal) {
    if (!remoteRefundFor(refund)) {
      mismatches.push({
        type: 'local_refund_missing_in_paystack',
        reference: refund.contributionReference,
        localStatus: `${refund.contributionStatus}/refund_processed`,
        paystackStatus: null,
        localChargedPesewas: refund.amountPesewas,
        paystackAmountPesewas: null,
        localFeePesewas: null,
        paystackFeePesewas: null,
      });
    }
  }

  const localGross = local.reduce((sum, r) => sum + r.chargedPesewas, 0);
  const localFees = local.reduce((sum, r) => sum + (r.feePesewas ?? 0), 0);
  const refunded = local.filter((r) => r.status === 'refunded');
  // Reversed transactions were still charged gross + fee originally;
  // count them with successes so totals stay comparable.
  const paystackCredited = [...paystackByReference.values()].filter(
    (tx) => tx.status === 'success' || tx.status === 'reversed',
  );
  const paystackGross = paystackCredited.reduce(
    (sum, tx) => sum + tx.amountPesewas,
    0,
  );
  const paystackFees = paystackCredited.reduce(
    (sum, tx) => sum + (tx.feesPesewas ?? 0),
    0,
  );

  return {
    configured: true,
    generatedAt,
    truncated,
    pagesFetched,
    refundPagesFetched,
    summary: {
      local: {
        count: local.length,
        grossPesewas: localGross,
        feesPesewas: localFees,
        netPesewas: localGross - localFees,
        refundedCount: refunded.length,
        refundedPesewas: refunded.reduce(
          (sum, r) => sum + r.chargedPesewas,
          0,
        ),
      },
      paystack: {
        count: paystackCredited.length,
        grossPesewas: paystackGross,
        feesPesewas: paystackFees,
        netPesewas: paystackGross - paystackFees,
        refundedCount: processedRemote.length,
        refundedPesewas: processedRemote.reduce(
          (sum, remote) => sum + (remote.amountPesewas ?? 0),
          0,
        ),
      },
      mismatchCount: mismatches.length,
    },
    mismatches,
  };
}
