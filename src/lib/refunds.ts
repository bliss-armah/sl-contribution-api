import { randomUUID } from 'node:crypto';
import { and, desc, eq, sql } from 'drizzle-orm';
import { alias } from 'drizzle-orm/pg-core';
import { getDb } from '../db/index.js';
import {
  admins,
  auditLog,
  campaigns,
  contributions,
  ledgerEntries,
  paymentTransactions,
  refunds,
  type Refund,
} from '../db/schema.js';

/**
 * Maker-checker refunds (Phase 3). One admin requests, a DIFFERENT
 * admin approves; approval claims the row atomically
 * (pending|failed -> processing) before the Paystack call, so
 * concurrent approves cannot double-refund.
 *
 * POST /refund only QUEUES a refund at Paystack (status
 * pending/processing); it is not final. Approval therefore leaves
 * the row in 'processing' with the provider refund id + our stable
 * refund reference stored, and does NOT flip the contribution,
 * ledger, or campaign raised. Finalization happens only when the
 * provider confirms completion:
 *   - a refund.processed webhook that matches the stored provider
 *     id/reference AND the refund amount, on a 'processing' row; or
 *   - the refund sweeper fetching the refund from Paystack and
 *     finding it processed (same matching/amount guards).
 * A webhook for a pending/failed/rejected row, an unmatched webhook,
 * or an amount mismatch is audit-flagged only: it can never bypass
 * maker-checker or move money locally.
 *
 * Idempotency: every refund row carries a stable provider_reference
 * (sl_refund_...) generated at request time and sent as `reference`
 * on every POST /refund attempt. A 409 duplicate or a timeout after
 * Paystack acted resolves by fetching that reference (sweeper),
 * never by creating a second refund.
 *
 * Ledger representation (truthful cash accounting):
 *   Original credit:  gross +C, provider_fee -F, net +N   (N = C - F)
 *   Refund adds:      refund -C, net_reversal -N
 * The contributor gets the FULL charged amount C back (e.g. GHc101.99
 * on a GHc100 contribution). The provider_fee entry is NOT reversed:
 * Paystack keeps its processing fee on refunds, and Star Legends
 * absorbs that fee (also recorded on refunds.fee_kept_pesewas); it is
 * never deducted from the contributor. Cash truth: settlement
 * brought in N, the refund pays out C, the platform is out exactly
 * F. Campaign raised sums successful contributions only, so flipping
 * the contribution to 'refunded' at finalization drops the intended
 * amount from raised automatically; net + net_reversal = 0 shows the
 * drive credit fully unwound. The ledger unique index
 * (contribution, entry_type) makes a second reversal impossible.
 */

export interface RefundResponse {
  id: string;
  contributionId: string;
  reference: string;
  campaignId: string;
  campaignTitle: string;
  campaignSlug: string;
  amountPesewas: number;
  /** Fee Paystack keeps, absorbed by Star Legends (never deducted
   * from the contributor). Expected value before finalization. */
  feeKeptPesewas: number | null;
  status: Refund['status'];
  reason: string;
  rejectReason: string | null;
  failureReason: string | null;
  requestedByEmail: string | null;
  approvedByEmail: string | null;
  rejectedByEmail: string | null;
  providerRefundId: string | null;
  /** Our stable refund reference sent to Paystack on every attempt. */
  providerReference: string | null;
  /** Last provider-side state for a queued refund, when reported. */
  providerStatus: string | null;
  createdAt: string;
  updatedAt: string;
  decidedAt: string | null;
  completedAt: string | null;
}

/** Our stable per-refund idempotency reference for Paystack. */
export function generateRefundReference(): string {
  return `sl_refund_${randomUUID().replace(/-/g, '')}`;
}

const requester = alias(admins, 'refund_requester');
const approver = alias(admins, 'refund_approver');
const rejecter = alias(admins, 'refund_rejecter');

function refundSelect() {
  return getDb()
    .select({
      refund: refunds,
      reference: contributions.reference,
      chargedPesewas: contributions.chargedPesewas,
      intendedPesewas: contributions.amountPesewas,
      providerFeePesewas: paymentTransactions.providerFeePesewas,
      campaignId: campaigns.id,
      campaignTitle: campaigns.title,
      campaignSlug: campaigns.slug,
      requestedByEmail: requester.email,
      approvedByEmail: approver.email,
      rejectedByEmail: rejecter.email,
    })
    .from(refunds)
    .innerJoin(contributions, eq(contributions.id, refunds.contributionId))
    .innerJoin(campaigns, eq(campaigns.id, contributions.campaignId))
    .leftJoin(
      paymentTransactions,
      eq(paymentTransactions.id, refunds.paymentTransactionId),
    )
    .leftJoin(requester, eq(requester.id, refunds.initiatedByAdminId))
    .leftJoin(approver, eq(approver.id, refunds.approvedByAdminId))
    .leftJoin(rejecter, eq(rejecter.id, refunds.rejectedByAdminId));
}

type RefundRow = Awaited<ReturnType<typeof refundSelect>>[number];

function toResponse(row: RefundRow): RefundResponse {
  const r = row.refund;
  // Before finalization fee_kept_pesewas is not stored yet; show the
  // expected fee (payment actuals, else the grossed-up difference)
  // so the approve dialog can state the figures truthfully.
  const feeKeptPesewas =
    r.feeKeptPesewas !== null
      ? Number(r.feeKeptPesewas)
      : row.providerFeePesewas !== null
        ? Number(row.providerFeePesewas)
        : Number(row.chargedPesewas) - Number(row.intendedPesewas);
  return {
    id: r.id,
    contributionId: r.contributionId,
    reference: row.reference,
    campaignId: row.campaignId,
    campaignTitle: row.campaignTitle,
    campaignSlug: row.campaignSlug,
    amountPesewas: Number(r.amountPesewas),
    feeKeptPesewas,
    status: r.status,
    reason: r.reason,
    rejectReason: r.rejectReason,
    failureReason: r.failureReason,
    requestedByEmail: row.requestedByEmail,
    approvedByEmail: row.approvedByEmail,
    rejectedByEmail: row.rejectedByEmail,
    providerRefundId: r.providerRefundId,
    providerReference: r.providerReference,
    providerStatus: r.providerStatus,
    createdAt: r.createdAt.toISOString(),
    updatedAt: r.updatedAt.toISOString(),
    decidedAt: r.decidedAt ? r.decidedAt.toISOString() : null,
    completedAt: r.completedAt ? r.completedAt.toISOString() : null,
  };
}

export async function getRefundResponse(
  refundId: string,
): Promise<RefundResponse | undefined> {
  const rows = await refundSelect().where(eq(refunds.id, refundId)).limit(1);
  return rows[0] ? toResponse(rows[0]) : undefined;
}

export async function listRefundRequests(input: {
  limit: number;
  offset: number;
  status?: Refund['status'];
}): Promise<{ refundRequests: RefundResponse[]; total: number }> {
  const where = input.status ? eq(refunds.status, input.status) : undefined;
  const rows = await refundSelect()
    .where(where)
    .orderBy(desc(refunds.createdAt))
    .limit(input.limit)
    .offset(input.offset);
  const [countRow] = await getDb()
    .select({ total: sql<number>`count(*)::int` })
    .from(refunds)
    .where(where);
  return {
    refundRequests: rows.map(toResponse),
    total: Number(countRow?.total ?? 0),
  };
}

/**
 * Does a provider-reported refund identity match what we stored for
 * this row? Matched when the provider id equals the stored id OR the
 * reported reference equals our stable reference / the reference
 * Paystack returned at queue time. A conflicting provider id (same
 * reference, different refund) never matches; a new reference beside
 * a matching id is adopted, not a conflict.
 */
export function refundIdentityMatches(
  refund: Pick<
    Refund,
    'providerRefundId' | 'providerReference' | 'providerRefundReference'
  >,
  providerRefundId: string | null,
  providerRefundReference: string | null,
): boolean {
  if (
    providerRefundId &&
    refund.providerRefundId &&
    providerRefundId !== refund.providerRefundId
  ) {
    return false;
  }
  if (providerRefundId && providerRefundId === refund.providerRefundId) {
    return true;
  }
  if (!providerRefundReference) return false;
  return (
    providerRefundReference === refund.providerReference ||
    providerRefundReference === refund.providerRefundReference
  );
}

async function insertAudit(entry: {
  adminId: string | null;
  action: string;
  refundId: string;
  metadata: Record<string, unknown>;
  ipAddress?: string;
}): Promise<void> {
  await getDb().insert(auditLog).values({
    adminId: entry.adminId,
    action: entry.action,
    entityType: 'refund',
    entityId: entry.refundId,
    metadata: entry.metadata,
    ipAddress: entry.ipAddress ?? null,
  });
}

/**
 * Record that Paystack queued the refund (approve path). The row
 * STAYS 'processing': no contribution/ledger/raised change until
 * finalization. Stores the provider refund id/reference/status and
 * the expected fee kept (absorbed by the platform).
 */
export async function recordRefundQueued(input: {
  refundId: string;
  providerRefundId: string | null;
  providerRefundReference: string | null;
  providerStatus: string;
  feeKeptPesewas: number | null;
  actorAdminId: string | null;
  ipAddress?: string;
}): Promise<boolean> {
  const [updated] = await getDb()
    .update(refunds)
    .set({
      providerRefundId: input.providerRefundId ?? undefined,
      providerRefundReference: input.providerRefundReference ?? undefined,
      providerStatus: input.providerStatus || 'pending',
      feeKeptPesewas: input.feeKeptPesewas ?? undefined,
      failureReason: null,
      updatedAt: new Date(),
    })
    .where(and(eq(refunds.id, input.refundId), eq(refunds.status, 'processing')))
    .returning({ id: refunds.id });
  if (!updated) return false;
  await insertAudit({
    adminId: input.actorAdminId,
    action: 'refund.queued',
    refundId: input.refundId,
    metadata: {
      providerRefundId: input.providerRefundId,
      providerStatus: input.providerStatus || 'pending',
    },
    ipAddress: input.ipAddress,
  });
  return true;
}

/**
 * Record a non-final provider state (refund.pending /
 * refund.processing / refund.needs-attention webhook, or a sweeper
 * fetch that is still in flight). Processing rows only; never
 * finalizes, never fails.
 */
export async function recordRefundProviderStatus(input: {
  refundId: string;
  providerRefundId: string | null;
  providerRefundReference: string | null;
  providerStatus: string;
  source: 'webhook' | 'sweeper';
  ipAddress?: string;
}): Promise<boolean> {
  const [updated] = await getDb()
    .update(refunds)
    .set({
      providerRefundId: input.providerRefundId ?? undefined,
      providerRefundReference: input.providerRefundReference ?? undefined,
      providerStatus: input.providerStatus,
      updatedAt: new Date(),
    })
    .where(and(eq(refunds.id, input.refundId), eq(refunds.status, 'processing')))
    .returning({ id: refunds.id });
  if (!updated) return false;
  await insertAudit({
    adminId: null,
    action: 'refund.provider_status',
    refundId: input.refundId,
    metadata: {
      providerRefundId: input.providerRefundId,
      providerStatus: input.providerStatus,
      source: input.source,
    },
    ipAddress: input.ipAddress,
  });
  return true;
}

/**
 * Move a processing refund to 'failed' (retryable via approve again,
 * same stable reference). Processing rows only: a processed refund
 * can never be un-finalized by a late failure report. No ledger or
 * contribution change (none was made while processing).
 */
export async function markRefundFailed(input: {
  refundId: string;
  failureReason: string;
  providerRefundId?: string | null;
  providerRefundReference?: string | null;
  providerStatus?: string | null;
  actorAdminId: string | null;
  ipAddress?: string;
  source: 'approve' | 'webhook' | 'sweeper' | 'provider_fetch';
  metadata?: Record<string, unknown>;
}): Promise<boolean> {
  const [updated] = await getDb()
    .update(refunds)
    .set({
      status: 'failed',
      failureReason: input.failureReason,
      providerRefundId: input.providerRefundId ?? undefined,
      providerRefundReference: input.providerRefundReference ?? undefined,
      providerStatus: input.providerStatus ?? undefined,
      updatedAt: new Date(),
    })
    .where(and(eq(refunds.id, input.refundId), eq(refunds.status, 'processing')))
    .returning({ id: refunds.id });
  if (!updated) return false;
  await insertAudit({
    adminId: input.actorAdminId,
    action: 'refund.failed',
    refundId: input.refundId,
    metadata: {
      failureReason: input.failureReason,
      providerRefundId: input.providerRefundId ?? null,
      source: input.source,
      ...(input.metadata ?? {}),
    },
    ipAddress: input.ipAddress,
  });
  return true;
}

/**
 * Finalize a refund Paystack has confirmed processed (matched
 * refund.processed webhook, or the refund sweeper's fetch): refund
 * -> processed, contribution -> refunded, ledger reversal, audit,
 * ONE transaction.
 *
 * Guards, all enforced here as well as by callers: the row must be
 * 'processing' (a pending row can never finalize, so a webhook can
 * never bypass maker-checker), the provider identity must match the
 * stored id/reference, and the provider amount must equal the
 * refund amount. Anything else returns { finalized: false } and
 * writes nothing; callers audit-flag the anomaly.
 */
export async function finalizeRefundProcessed(input: {
  refundId: string;
  providerRefundId: string | null;
  providerRefundReference: string | null;
  /** Amount Paystack reports refunded; must equal the refund amount. */
  amountPesewas: number | null;
  actorAdminId: string | null;
  ipAddress?: string;
  source: 'webhook' | 'sweeper' | 'provider_fetch';
}): Promise<{ finalized: boolean }> {
  return getDb().transaction(async (tx) => {
    const [refund] = await tx
      .select()
      .from(refunds)
      .where(eq(refunds.id, input.refundId))
      .limit(1);
    if (!refund || refund.status !== 'processing') {
      return { finalized: false };
    }
    if (
      input.amountPesewas === null ||
      input.amountPesewas !== Number(refund.amountPesewas)
    ) {
      return { finalized: false };
    }
    if (
      !refundIdentityMatches(
        refund,
        input.providerRefundId,
        input.providerRefundReference,
      )
    ) {
      return { finalized: false };
    }

    const [contribution] = await tx
      .select()
      .from(contributions)
      .where(eq(contributions.id, refund.contributionId))
      .limit(1);
    if (!contribution) return { finalized: false };
    // Never book a reversal against a contribution that was not
    // credited (A4 review M1 related).
    if (
      contribution.status !== 'success' &&
      contribution.status !== 'refunded'
    ) {
      return { finalized: false };
    }

    const [paymentTx] = await tx
      .select()
      .from(paymentTransactions)
      .where(eq(paymentTransactions.contributionId, contribution.id))
      .orderBy(desc(paymentTransactions.createdAt))
      .limit(1);

    const chargedPesewas = Number(contribution.chargedPesewas);
    const feePesewas =
      paymentTx?.providerFeePesewas === null ||
      paymentTx?.providerFeePesewas === undefined
        ? chargedPesewas - Number(contribution.amountPesewas)
        : Number(paymentTx.providerFeePesewas);
    const netPesewas =
      paymentTx?.netPesewas === null || paymentTx?.netPesewas === undefined
        ? chargedPesewas - feePesewas
        : Number(paymentTx.netPesewas);

    // Claim the finalization atomically: only a processing refund
    // moves. A concurrent finalizer (webhook vs sweeper) finds no row.
    const [claimed] = await tx
      .update(refunds)
      .set({
        status: 'processed',
        providerRefundId:
          input.providerRefundId ?? refund.providerRefundId,
        providerRefundReference:
          input.providerRefundReference ?? refund.providerRefundReference,
        providerStatus: 'processed',
        feeKeptPesewas: feePesewas,
        failureReason: null,
        decidedAt: refund.decidedAt ?? new Date(),
        completedAt: new Date(),
        updatedAt: new Date(),
      })
      .where(
        and(eq(refunds.id, refund.id), eq(refunds.status, 'processing')),
      )
      .returning({ id: refunds.id });
    if (!claimed) return { finalized: false };

    await tx
      .update(contributions)
      .set({ status: 'refunded', updatedAt: new Date() })
      .where(
        and(
          eq(contributions.id, contribution.id),
          eq(contributions.status, 'success'),
        ),
      );
    await tx
      .update(paymentTransactions)
      .set({ status: 'refunded', updatedAt: new Date() })
      .where(eq(paymentTransactions.contributionId, contribution.id));

    // Ledger reversal. refund = full charge back to the contributor;
    // net_reversal unwinds the drive credit. The provider_fee entry
    // stays (Paystack keeps the fee, Star Legends absorbs it).
    // onConflictDoNothing + the unique index make a second reversal
    // a no-op.
    const reversalEntries: Array<{
      campaignId: string;
      contributionId: string;
      entryType: 'refund' | 'net_reversal';
      amountPesewas: number;
      currency: string;
      metadata: Record<string, unknown>;
    }> = [
      {
        campaignId: contribution.campaignId,
        contributionId: contribution.id,
        entryType: 'refund',
        amountPesewas: -chargedPesewas,
        currency: 'GHS',
        metadata: {
          reference: contribution.reference,
          refundId: refund.id,
          source: input.source,
        },
      },
    ];
    if (netPesewas > 0) {
      reversalEntries.push({
        campaignId: contribution.campaignId,
        contributionId: contribution.id,
        entryType: 'net_reversal',
        amountPesewas: -netPesewas,
        currency: 'GHS',
        metadata: {
          reference: contribution.reference,
          refundId: refund.id,
          feeKeptPesewas: feePesewas,
          source: input.source,
        },
      });
    }
    await tx
      .insert(ledgerEntries)
      .values(reversalEntries)
      .onConflictDoNothing({
        target: [ledgerEntries.contributionId, ledgerEntries.entryType],
      });

    await tx.insert(auditLog).values({
      adminId: input.actorAdminId,
      action: 'refund.processed',
      entityType: 'refund',
      entityId: refund.id,
      metadata: {
        reference: contribution.reference,
        amountPesewas: chargedPesewas,
        feeKeptPesewas: feePesewas,
        source: input.source,
      },
      ipAddress: input.ipAddress ?? null,
    });

    return { finalized: true };
  });
}
