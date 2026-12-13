import { and, asc, eq, inArray, isNotNull, lt, or } from 'drizzle-orm';
import type { FastifyBaseLogger } from 'fastify';
import { env } from '../config/env.js';
import { getDb } from '../db/index.js';
import { auditLog, contributions, refunds } from '../db/schema.js';
import {
  creditVerifiedContribution,
  markContributionTerminal,
} from './credit.js';
import {
  fetchRefund,
  PaystackError,
  verifyTransaction,
} from './paystack.js';
import {
  finalizeRefundProcessed,
  markRefundFailed,
  recordRefundProviderStatus,
  refundIdentityMatches,
} from './refunds.js';

/**
 * Lost-webhook sweeper (Phase 3). A webhook can be lost (deploy,
 * outage, Paystack giving up retrying); the contribution then sits
 * initiated/pending forever even though money was taken. This
 * re-verifies stale rows server-to-server and credits through the
 * SAME shared credit function as the webhook (lib/credit.ts), so
 * ledger/receipt behaviour is identical. Idempotent and safe to run
 * repeatedly (cron): credited rows leave the candidate set, the
 * credit guard makes a double-run a no-op.
 *
 * - verified success -> credit (mismatch -> flagged, left for admins)
 * - verified failed/abandoned -> marked terminal
 * - verified pending/ongoing/processing/queued -> left alone
 * - transient verify error -> left for the next run
 * Logs/summary carry counts and references only, no PII or secrets.
 */

const SWEEP_BATCH_LIMIT = 200;
const STILL_PENDING_STATUSES = new Set([
  'pending',
  'ongoing',
  'processing',
  'queued',
]);

export interface SweepSummary {
  configured: boolean;
  checked: number;
  credited: number;
  markedFailed: number;
  markedAbandoned: number;
  stillPending: number;
  mismatches: number;
  errors: number;
}

export async function sweepPendingContributions(input: {
  minAgeMinutes?: number;
  log: FastifyBaseLogger;
}): Promise<SweepSummary> {
  const summary: SweepSummary = {
    configured: Boolean(env.PAYSTACK_SECRET_KEY),
    checked: 0,
    credited: 0,
    markedFailed: 0,
    markedAbandoned: 0,
    stillPending: 0,
    mismatches: 0,
    errors: 0,
  };
  if (!summary.configured) return summary;

  const minAgeMinutes = input.minAgeMinutes ?? env.SWEEP_MIN_AGE_MINUTES;
  const cutoff = new Date(Date.now() - minAgeMinutes * 60 * 1000);
  const candidates = await getDb()
    .select()
    .from(contributions)
    .where(
      and(
        inArray(contributions.status, ['initiated', 'pending']),
        lt(contributions.createdAt, cutoff),
      ),
    )
    .orderBy(asc(contributions.createdAt))
    .limit(SWEEP_BATCH_LIMIT);

  for (const contribution of candidates) {
    summary.checked += 1;
    let verified;
    try {
      verified = await verifyTransaction(contribution.reference);
    } catch (error) {
      // Transient or not: leave the row for the next run. A 404 for a
      // reference Paystack never saw stays retryable by design; the
      // stale-init abandonment in the contribute flow bounds how long
      // such rows can be created, and admins see them in the list.
      summary.errors += 1;
      input.log.warn(
        {
          reference: contribution.reference,
          err:
            error instanceof PaystackError
              ? error.message
              : 'verify failed',
        },
        'sweeper verify failed, leaving row for next run',
      );
      continue;
    }

    if (verified.status === 'success') {
      const outcome = await creditVerifiedContribution({
        contribution,
        verified,
        source: 'sweeper',
        log: input.log,
      });
      if (outcome.mismatch) summary.mismatches += 1;
      else if (outcome.transitioned) summary.credited += 1;
      else summary.stillPending += 1; // raced with webhook; already credited
    } else if (verified.status === 'failed') {
      const moved = await markContributionTerminal({
        contributionId: contribution.id,
        status: 'failed',
      });
      if (moved) summary.markedFailed += 1;
    } else if (verified.status === 'abandoned') {
      const moved = await markContributionTerminal({
        contributionId: contribution.id,
        status: 'abandoned',
      });
      if (moved) summary.markedAbandoned += 1;
    } else if (STILL_PENDING_STATUSES.has(verified.status)) {
      summary.stillPending += 1;
    } else {
      // reversed or anything unexpected: do not guess with money.
      summary.mismatches += 1;
      input.log.warn(
        { reference: contribution.reference, verifyStatus: verified.status },
        'sweeper saw unexpected verify status, leaving row untouched',
      );
    }
  }

  return summary;
}

/**
 * Refund sweeper. POST /refund only queues at Paystack, so a refund
 * can sit 'processing' locally when the refund.processed webhook is
 * lost, when the approve call timed out after Paystack acted, or
 * when the API crashed mid-approve. This fetches each stale row from
 * Paystack by its stable provider_reference (or provider refund id)
 * and resolves it through the SAME guarded finalize/fail functions
 * as the webhook: processed + identity match + amount match
 * finalizes once; failed becomes retryable; still-queued stays
 * processing. It never creates a refund, so recovery cannot
 * double-refund.
 *
 * Candidates: stale 'processing' rows, plus stale 'failed' rows that
 * carry a provider refund id whose provider state was never
 * confirmed failed (e.g. an amount-mismatch failure while the
 * provider refund later processed). A 404 for a processing row with
 * no provider id means Paystack never created it (crash/timeout
 * before it acted): the row becomes failed/retryable and the retry
 * reuses the same stable reference.
 */
export interface RefundSweepSummary {
  configured: boolean;
  checked: number;
  finalized: number;
  markedFailed: number;
  stillProcessing: number;
  anomalies: number;
  errors: number;
}

export async function sweepProcessingRefunds(input: {
  minAgeMinutes?: number;
  log: FastifyBaseLogger;
}): Promise<RefundSweepSummary> {
  const summary: RefundSweepSummary = {
    configured: Boolean(env.PAYSTACK_SECRET_KEY),
    checked: 0,
    finalized: 0,
    markedFailed: 0,
    stillProcessing: 0,
    anomalies: 0,
    errors: 0,
  };
  if (!summary.configured) return summary;

  const minAgeMinutes = input.minAgeMinutes ?? env.SWEEP_MIN_AGE_MINUTES;
  const cutoff = new Date(Date.now() - minAgeMinutes * 60 * 1000);
  const candidates = await getDb()
    .select()
    .from(refunds)
    .where(
      and(
        lt(refunds.updatedAt, cutoff),
        or(
          eq(refunds.status, 'processing'),
          and(
            eq(refunds.status, 'failed'),
            isNotNull(refunds.providerRefundId),
            or(
              eq(refunds.providerStatus, 'pending'),
              eq(refunds.providerStatus, 'processing'),
              eq(refunds.providerStatus, 'needs-attention'),
            ),
          ),
        ),
      ),
    )
    .orderBy(asc(refunds.updatedAt))
    .limit(SWEEP_BATCH_LIMIT);

  for (const refund of candidates) {
    summary.checked += 1;
    const identifier = refund.providerReference ?? refund.providerRefundId;
    if (!identifier) {
      // Processing with no provider identity at all (legacy row):
      // nothing to fetch by; leave for admins, count as anomaly.
      summary.anomalies += 1;
      input.log.warn(
        { refundId: refund.id },
        'refund sweeper: processing refund has no provider reference',
      );
      continue;
    }

    let remote;
    try {
      remote = await fetchRefund(identifier);
    } catch (error) {
      if (
        error instanceof PaystackError &&
        error.status === 404 &&
        refund.status === 'processing' &&
        !refund.providerRefundId
      ) {
        // Paystack never created it: safe to retry approve with the
        // same stable reference.
        const moved = await markRefundFailed({
          refundId: refund.id,
          failureReason: 'provider_refund_not_found',
          providerStatus: null,
          actorAdminId: null,
          source: 'sweeper',
        });
        if (moved) summary.markedFailed += 1;
        continue;
      }
      summary.errors += 1;
      input.log.warn(
        {
          refundId: refund.id,
          err:
            error instanceof PaystackError ? error.message : 'fetch failed',
        },
        'refund sweeper fetch failed, leaving row for next run',
      );
      continue;
    }

    // The fetch was by our stable reference (or provider id), so a
    // payload with no reference of its own still identifies as ours.
    const remoteReference =
      remote.providerRefundReference ?? refund.providerReference;
    const identityMatches = refundIdentityMatches(
      refund,
      remote.providerRefundId,
      remoteReference,
    );
    const amountMatches =
      remote.amountPesewas === Number(refund.amountPesewas);

    if (!identityMatches || (remote.status === 'processed' && !amountMatches)) {
      // Money may have moved in a shape we did not approve: flag
      // once per provider-state change, never finalize, never fail
      // into a retry that could double-refund.
      summary.anomalies += 1;
      if (refund.providerStatus !== remote.status) {
        await getDb()
          .update(refunds)
          .set({ providerStatus: remote.status || null, updatedAt: new Date() })
          .where(eq(refunds.id, refund.id));
        await getDb().insert(auditLog).values({
          adminId: null,
          action: 'refund.sweeper_anomaly',
          entityType: 'refund',
          entityId: refund.id,
          metadata: {
            reason: !identityMatches
              ? 'identity_mismatch'
              : 'amount_mismatch',
            providerStatus: remote.status,
            providerRefundId: remote.providerRefundId,
            expectedAmountPesewas: Number(refund.amountPesewas),
            providerAmountPesewas: remote.amountPesewas,
          },
        });
      }
      input.log.warn(
        { refundId: refund.id, providerStatus: remote.status },
        'refund sweeper anomaly, leaving row untouched',
      );
      continue;
    }

    if (remote.status === 'processed') {
      if (refund.status === 'failed') {
        // Provider processed a refund we had marked failed (e.g.
        // amount mismatch at queue time that later resolved): move
        // it back through processing so the guarded finalize, which
        // only accepts processing rows, can run.
        await getDb()
          .update(refunds)
          .set({ status: 'processing', failureReason: null, updatedAt: new Date() })
          .where(and(eq(refunds.id, refund.id), eq(refunds.status, 'failed')));
      }
      const { finalized } = await finalizeRefundProcessed({
        refundId: refund.id,
        providerRefundId: remote.providerRefundId,
        providerRefundReference: remoteReference,
        amountPesewas: remote.amountPesewas,
        actorAdminId: null,
        source: 'sweeper',
      });
      if (finalized) summary.finalized += 1;
      else summary.anomalies += 1;
    } else if (remote.status === 'failed') {
      if (refund.status === 'processing') {
        const moved = await markRefundFailed({
          refundId: refund.id,
          failureReason: 'provider_refund_failed',
          providerRefundId: remote.providerRefundId,
          providerRefundReference: remote.providerRefundReference,
          providerStatus: 'failed',
          actorAdminId: null,
          source: 'sweeper',
        });
        if (moved) summary.markedFailed += 1;
      } else {
        // Already failed locally; record the confirmed provider
        // state so the row leaves the candidate set.
        await getDb()
          .update(refunds)
          .set({ providerStatus: 'failed', updatedAt: new Date() })
          .where(eq(refunds.id, refund.id));
        summary.markedFailed += 1;
      }
    } else if (
      remote.status === 'pending' ||
      remote.status === 'processing' ||
      remote.status === 'needs-attention'
    ) {
      if (refund.status === 'processing') {
        await recordRefundProviderStatus({
          refundId: refund.id,
          providerRefundId: remote.providerRefundId,
          providerRefundReference: remote.providerRefundReference,
          providerStatus: remote.status,
          source: 'sweeper',
        });
      }
      summary.stillProcessing += 1;
    } else {
      summary.anomalies += 1;
      input.log.warn(
        { refundId: refund.id, providerStatus: remote.status },
        'refund sweeper saw unexpected provider status, leaving row untouched',
      );
    }
  }

  return summary;
}
