import { and, eq, inArray } from 'drizzle-orm';
import type { FastifyBaseLogger } from 'fastify';
import { getDb } from '../db/index.js';
import {
  auditLog,
  campaigns,
  contributions,
  ledgerEntries,
  paymentTransactions,
  webhookEvents,
  type Contribution,
} from '../db/schema.js';
import type { VerifyResult } from './paystack.js';
import { sendReceipts } from './receipts.js';

/**
 * The ONE credit path for a verified successful payment (Phase 3
 * extraction). The Paystack webhook and the lost-webhook sweeper both
 * come through here, so ledger logic can never diverge between them.
 *
 * Rules (unchanged from Phase 2):
 * - Verification must agree on status=success, amount (the grossed-up
 *   charge), currency, reference, and a sane fee, or nothing is
 *   marked paid and an audit entry flags it for admins.
 * - Contribution + payment transaction + ledger entries (+ optional
 *   webhook bookkeeping) move in ONE database transaction, guarded by
 *   an atomic status transition so duplicates/concurrent deliveries
 *   credit exactly once. The ledger unique index is a second defence.
 * - Ledger actuals: gross (+charged), provider_fee (-actual fee),
 *   net (+charged-fee). Campaign credit is the intended amount; any
 *   pesewa drift between the gross-up estimate and Paystack's actual
 *   fee shows up in net and, beyond 1 pesewa, in a fee_drift audit.
 * - Late success is honoured even for failed/abandoned rows: verified
 *   money taken is ground truth. Refunded rows are never re-credited.
 * - Receipts send after commit; failure never rolls back payment.
 */

export interface CreditOutcome {
  /** True when this call transitioned the contribution to success. */
  transitioned: boolean;
  /** Mismatch reason when verification disagreed; null on success/dup. */
  mismatch: string | null;
}

export async function creditVerifiedContribution(input: {
  contribution: Contribution;
  /** Null when verify was rejected non-retryably (terminal mismatch). */
  verified: VerifyResult | null;
  source: 'webhook' | 'sweeper';
  webhookEventId?: string;
  ipAddress?: string;
  log: FastifyBaseLogger;
}): Promise<CreditOutcome> {
  const { contribution, verified, log } = input;
  const reference = contribution.reference;
  const chargedPesewas = Number(contribution.chargedPesewas);

  const mismatch =
    verified === null
      ? 'verify_rejected'
      : verified.status !== 'success'
        ? `status_${verified.status || 'missing'}`
        : verified.amountPesewas !== chargedPesewas
          ? 'amount_mismatch'
          : verified.currency !== 'GHS'
            ? 'currency_mismatch'
            : verified.reference !== reference
              ? 'reference_mismatch'
              : verified.feesPesewas === null ||
                  verified.feesPesewas >= chargedPesewas
                ? 'invalid_fees'
                : null;

  if (mismatch || !verified || verified.feesPesewas === null) {
    // Do NOT mark paid. Flag for admins via audit_log; the
    // contribution stays non-success, visible in the admin list.
    log.warn(
      { reference, reason: mismatch ?? 'invalid_fees', source: input.source },
      'paystack verify mismatch, contribution not marked paid',
    );
    await getDb().insert(auditLog).values({
      adminId: null,
      action: 'payment.verify_mismatch',
      entityType: 'contribution',
      entityId: contribution.id,
      metadata: {
        reference,
        reason: mismatch ?? 'invalid_fees',
        source: input.source,
        expectedChargedPesewas: chargedPesewas,
        verifiedAmountPesewas: verified?.amountPesewas ?? null,
        verifiedCurrency: verified?.currency ?? null,
        verifiedStatus: verified?.status ?? null,
      },
      ipAddress: input.ipAddress ?? null,
    });
    if (input.webhookEventId) {
      await getDb()
        .update(webhookEvents)
        .set({
          processedAt: new Date(),
          processingError: `mismatch: ${mismatch ?? 'invalid_fees'}`,
        })
        .where(eq(webhookEvents.id, input.webhookEventId));
    }
    return { transitioned: false, mismatch: mismatch ?? 'invalid_fees' };
  }

  const feePesewas = verified.feesPesewas;
  const netPesewas = chargedPesewas - feePesewas;
  const amountPesewas = Number(contribution.amountPesewas);
  // Fee drift: the contributor is credited the intended amount
  // regardless, but if Paystack's actual fee left net more than a
  // pesewa away from it (including a zero fee), admins must see it,
  // not discover it at reconciliation.
  const feeDrift = Math.abs(netPesewas - amountPesewas) > 1;
  // A malformed paid_at must never poison the transaction; use now.
  const parsedPaidAt = verified.paidAt ? new Date(verified.paidAt) : new Date();
  const paidAt = Number.isNaN(parsedPaidAt.getTime())
    ? new Date()
    : parsedPaidAt;

  const transitioned = await getDb().transaction(async (tx) => {
    // Atomic guard: only a not-yet-success, not-refunded contribution
    // moves. A concurrent duplicate finds no row here and no-ops.
    const [updated] = await tx
      .update(contributions)
      .set({ status: 'success', paidAt, updatedAt: new Date() })
      .where(
        and(
          eq(contributions.id, contribution.id),
          inArray(contributions.status, [
            'initiated',
            'pending',
            'failed',
            'abandoned',
          ]),
        ),
      )
      .returning({ id: contributions.id });

    if (input.webhookEventId) {
      await tx
        .update(webhookEvents)
        .set({ processedAt: new Date(), processingError: null })
        .where(eq(webhookEvents.id, input.webhookEventId));
    }

    if (!updated) return false;

    await tx
      .update(paymentTransactions)
      .set({
        status: 'success',
        channel: verified.channel,
        providerFeePesewas: feePesewas,
        netPesewas,
        // Sanitized subset of the verify record; the full record
        // carries customer PII we already hold separately.
        rawResponse: {
          status: verified.status,
          amount: verified.amountPesewas,
          currency: verified.currency,
          fees: feePesewas,
          channel: verified.channel,
          paid_at: verified.paidAt,
          gateway_response: verified.gatewayResponse,
          source: input.source,
        },
        verifiedAt: new Date(),
        updatedAt: new Date(),
      })
      .where(eq(paymentTransactions.contributionId, contribution.id));

    // A zero fee writes no fee entry (ledger amounts are nonzero by
    // constraint).
    const entries: Array<{
      campaignId: string;
      contributionId: string;
      entryType: 'gross' | 'provider_fee' | 'net';
      amountPesewas: number;
      currency: string;
      metadata: Record<string, unknown>;
    }> = [
      {
        campaignId: contribution.campaignId,
        contributionId: contribution.id,
        entryType: 'gross',
        amountPesewas: chargedPesewas,
        currency: 'GHS',
        metadata: { reference, source: input.source },
      },
    ];
    if (feePesewas > 0) {
      entries.push({
        campaignId: contribution.campaignId,
        contributionId: contribution.id,
        entryType: 'provider_fee',
        amountPesewas: -feePesewas,
        currency: 'GHS',
        metadata: { reference, source: input.source },
      });
    }
    entries.push({
      campaignId: contribution.campaignId,
      contributionId: contribution.id,
      entryType: 'net',
      amountPesewas: netPesewas,
      currency: 'GHS',
      metadata: { reference, source: input.source },
    });
    await tx
      .insert(ledgerEntries)
      .values(entries)
      .onConflictDoNothing({
        target: [ledgerEntries.contributionId, ledgerEntries.entryType],
      });

    if (feeDrift) {
      // Same transaction as the credit: drift is recorded if and only
      // if the contribution was credited. Reference/amounts only.
      await tx.insert(auditLog).values({
        adminId: null,
        action: 'payment.fee_drift',
        entityType: 'contribution',
        entityId: contribution.id,
        metadata: {
          reference,
          amountPesewas,
          chargedPesewas,
          feePesewas,
          netPesewas,
          driftPesewas: netPesewas - amountPesewas,
          source: input.source,
        },
        ipAddress: input.ipAddress ?? null,
      });
    }

    return true;
  });

  if (transitioned) {
    // After commit only; receipt failure never rolls back payment.
    const [campaign] = await getDb()
      .select({ title: campaigns.title })
      .from(campaigns)
      .where(eq(campaigns.id, contribution.campaignId))
      .limit(1);
    await sendReceipts(
      {
        reference,
        amountPesewas,
        campaignTitle: campaign?.title ?? 'Star Legends',
        contributorName: contribution.contributorName,
        contributorPhone: contribution.contributorPhone,
        contributorEmail: contribution.contributorEmail,
        paidAt,
      },
      log,
    );
  }

  return { transitioned, mismatch: null };
}

/**
 * Mark an initiated/pending contribution failed/abandoned (charge.failed
 * webhook, sweeper). A success/refunded row is never overwritten.
 * Returns true when a row transitioned.
 */
export async function markContributionTerminal(input: {
  contributionId: string;
  status: 'failed' | 'abandoned';
  webhookEventId?: string;
}): Promise<boolean> {
  return getDb().transaction(async (tx) => {
    const [updated] = await tx
      .update(contributions)
      .set({ status: input.status, updatedAt: new Date() })
      .where(
        and(
          eq(contributions.id, input.contributionId),
          inArray(contributions.status, ['initiated', 'pending']),
        ),
      )
      .returning({ id: contributions.id });
    await tx
      .update(paymentTransactions)
      .set({ status: input.status, updatedAt: new Date() })
      .where(
        and(
          eq(paymentTransactions.contributionId, input.contributionId),
          inArray(paymentTransactions.status, ['initiated', 'pending']),
        ),
      );
    if (input.webhookEventId) {
      await tx
        .update(webhookEvents)
        .set({ processedAt: new Date(), processingError: null })
        .where(eq(webhookEvents.id, input.webhookEventId));
    }
    return updated !== undefined;
  });
}
