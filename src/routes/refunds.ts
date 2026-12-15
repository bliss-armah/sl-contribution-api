import { and, desc, eq, inArray } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { env } from '../config/env.js';
import { getDb } from '../db/index.js';
import {
  contributions,
  paymentTransactions,
  refunds,
} from '../db/schema.js';
import { writeAudit } from '../lib/audit.js';
import {
  ApiError,
  badGateway,
  conflict,
  notFound,
  serviceUnavailable,
} from '../lib/errors.js';
import { parsePagination } from '../lib/pagination.js';
import {
  createRefund,
  fetchRefund,
  PaystackError,
  type RefundResult,
} from '../lib/paystack.js';
import {
  finalizeRefundProcessed,
  generateRefundReference,
  getRefundResponse,
  listRefundRequests,
  markRefundFailed,
  recordRefundQueued,
} from '../lib/refunds.js';

/**
 * Maker-checker refund endpoints (Phase 3):
 * - POST /admin/contributions/:id/refund-requests { reason }
 *     Maker. Successful contributions only; one live refund per
 *     contribution (409, also DB-enforced by partial unique index).
 * - POST /admin/refund-requests/:id/approve
 *     Checker, must differ from the maker (403). Claims the row
 *     atomically (pending|failed -> processing) BEFORE the Paystack
 *     call so concurrent approves cannot double-refund. POST /refund
 *     only QUEUES at Paystack: approval stores the provider refund
 *     id + our stable refund reference and returns the row still
 *     'processing' — contribution, ledger, and raised do not move
 *     until a matched refund.processed webhook or the refund
 *     sweeper finalizes. A definitive provider refusal marks the
 *     refund failed (retryable by approving again, same reference);
 *     a timeout/ambiguous outcome stays 'processing' for the
 *     sweeper; a 409 duplicate fetches the existing refund by our
 *     reference and adopts its state. Approving an already-processed
 *     refund is an idempotent 200 with no second Paystack call.
 * - POST /admin/refund-requests/:id/reject { reason }  (pending only)
 * - GET  /admin/refund-requests?limit&offset&status=
 * Every transition is audit-logged.
 */

const idParams = z.object({ id: z.uuid() });
const reasonBody = z.object({
  reason: z.string().trim().min(3).max(500),
});
const listQuery = z.object({
  status: z
    .enum(['pending', 'approved', 'processing', 'processed', 'rejected', 'failed'])
    .optional(),
});

function isUniqueViolation(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    (error as { code?: unknown }).code === '23505'
  );
}

export async function refundRoutes(app: FastifyInstance): Promise<void> {
  app.post(
    '/admin/contributions/:id/refund-requests',
    { preHandler: [app.authenticate] },
    async (request, reply) => {
      const idParsed = idParams.safeParse(request.params);
      if (!idParsed.success) throw notFound('Contribution not found');
      const input = reasonBody.parse(request.body);

      const [contribution] = await getDb()
        .select()
        .from(contributions)
        .where(eq(contributions.id, idParsed.data.id))
        .limit(1);
      if (!contribution) throw notFound('Contribution not found');
      if (contribution.status !== 'success') {
        throw conflict(
          'CONTRIBUTION_NOT_REFUNDABLE',
          'Only a successful contribution can be refunded',
        );
      }

      const [existing] = await getDb()
        .select({ id: refunds.id, status: refunds.status })
        .from(refunds)
        .where(
          and(
            eq(refunds.contributionId, contribution.id),
            inArray(refunds.status, [
              'pending',
              'approved',
              'processing',
              'processed',
              'failed',
            ]),
          ),
        )
        .limit(1);
      if (existing) {
        throw conflict(
          'REFUND_ALREADY_EXISTS',
          `A refund for this contribution already exists (${existing.status})`,
        );
      }

      const [paymentTx] = await getDb()
        .select({ id: paymentTransactions.id })
        .from(paymentTransactions)
        .where(eq(paymentTransactions.contributionId, contribution.id))
        .orderBy(desc(paymentTransactions.createdAt))
        .limit(1);

      let createdId: string;
      try {
        const [created] = await getDb()
          .insert(refunds)
          .values({
            contributionId: contribution.id,
            paymentTransactionId: paymentTx?.id ?? null,
            // Full charged amount back to the contributor.
            amountPesewas: Number(contribution.chargedPesewas),
            // Stable idempotency reference, sent on every attempt.
            providerReference: generateRefundReference(),
            status: 'pending',
            reason: input.reason,
            initiatedByAdminId: request.user.sub,
          })
          .returning({ id: refunds.id });
        if (!created) throw new Error('refund insert returned no row');
        createdId = created.id;
      } catch (error) {
        // Lost the race against the partial unique index.
        if (isUniqueViolation(error)) {
          throw conflict(
            'REFUND_ALREADY_EXISTS',
            'A refund for this contribution already exists',
          );
        }
        throw error;
      }

      await writeAudit(request, {
        adminId: request.user.sub,
        action: 'refund.requested',
        entityType: 'refund',
        entityId: createdId,
        metadata: {
          reference: contribution.reference,
          amountPesewas: Number(contribution.chargedPesewas),
          reason: input.reason,
        },
      });

      return reply
        .status(201)
        .send({ refundRequest: await getRefundResponse(createdId) });
    },
  );

  app.post(
    '/admin/refund-requests/:id/approve',
    { preHandler: [app.authenticate] },
    async (request) => {
      const idParsed = idParams.safeParse(request.params);
      if (!idParsed.success) throw notFound('Refund request not found');
      const refundId = idParsed.data.id;
      const approverId = request.user.sub;

      const [refund] = await getDb()
        .select()
        .from(refunds)
        .where(eq(refunds.id, refundId))
        .limit(1);
      if (!refund) throw notFound('Refund request not found');

      // Maker-checker: the requester can never approve their own
      // refund, on first attempt or on a retry.
      if (refund.initiatedByAdminId === approverId) {
        throw new ApiError(
          403,
          'MAKER_CHECKER_VIOLATION',
          'The admin who requested a refund cannot approve it; a second admin must approve',
        );
      }
      if (refund.status === 'processed') {
        // Idempotent: no second Paystack call, no second reversal.
        return { refundRequest: await getRefundResponse(refundId) };
      }
      if (refund.status === 'rejected') {
        throw conflict(
          'REFUND_REJECTED',
          'This refund request was rejected and cannot be approved',
        );
      }
      if (!env.PAYSTACK_SECRET_KEY) {
        throw serviceUnavailable(
          'payments_not_configured',
          'Payments are not configured yet. Please try again later.',
        );
      }

      // Atomic claim BEFORE the provider call: exactly one approver
      // moves pending|failed -> processing; a concurrent approve
      // finds no row and cannot reach Paystack.
      const refundReference =
        refund.providerReference ?? generateRefundReference();
      const [claimed] = await getDb()
        .update(refunds)
        .set({
          status: 'processing',
          approvedByAdminId: approverId,
          decidedAt: new Date(),
          failureReason: null,
          providerReference: refundReference,
          updatedAt: new Date(),
        })
        .where(
          and(
            eq(refunds.id, refundId),
            inArray(refunds.status, ['pending', 'failed']),
          ),
        )
        .returning({ id: refunds.id });
      if (!claimed) {
        const current = await getRefundResponse(refundId);
        if (current?.status === 'processed') {
          return { refundRequest: current };
        }
        throw conflict(
          'REFUND_IN_PROGRESS',
          'This refund is already being processed',
        );
      }

      await writeAudit(request, {
        adminId: approverId,
        action: 'refund.approved',
        entityType: 'refund',
        entityId: refundId,
        metadata: { amountPesewas: Number(refund.amountPesewas) },
      });

      const [contribution] = await getDb()
        .select()
        .from(contributions)
        .where(eq(contributions.id, refund.contributionId))
        .limit(1);
      if (!contribution || contribution.status !== 'success') {
        // Contribution left success by another path (e.g. webhook
        // finalized a dashboard refund). Do not call Paystack again.
        // Guarded claim-back (A4 review M1): a concurrent
        // refund.processed webhook/sweeper may have finalized
        // this refund; only a still-processing row may move to
        // failed, never processed -> failed.
        const [failedRow] = await getDb()
          .update(refunds)
          .set({
            status: 'failed',
            failureReason: 'contribution_not_success',
            updatedAt: new Date(),
          })
          .where(
            and(eq(refunds.id, refundId), eq(refunds.status, 'processing')),
          )
          .returning({ id: refunds.id });
        if (!failedRow) {
          const current = await getRefundResponse(refundId);
          if (current?.status === 'processed') {
            return { refundRequest: current };
          }
          throw conflict(
            'REFUND_IN_PROGRESS',
            'This refund is already being processed',
          );
        }
        throw conflict(
          'CONTRIBUTION_NOT_REFUNDABLE',
          'This contribution is no longer in a refundable state',
        );
      }

      const refundAmountPesewas = Number(refund.amountPesewas);
      // Expected fee Paystack keeps (absorbed by Star Legends, never
      // deducted from the contributor), from payment actuals.
      const [paymentTx] = await getDb()
        .select({ providerFeePesewas: paymentTransactions.providerFeePesewas })
        .from(paymentTransactions)
        .where(eq(paymentTransactions.contributionId, contribution.id))
        .orderBy(desc(paymentTransactions.createdAt))
        .limit(1);
      const feeKeptPesewas =
        paymentTx?.providerFeePesewas === null ||
        paymentTx?.providerFeePesewas === undefined
          ? Number(contribution.chargedPesewas) -
            Number(contribution.amountPesewas)
          : Number(paymentTx.providerFeePesewas);

      /**
       * Adopt a provider-reported refund state for the claimed row.
       * Queued states stay 'processing' (no ledger/contribution
       * change); a provider-confirmed 'processed' fetched after a
       * 409 finalizes through the same guarded function the webhook
       * and sweeper use; 'failed' is retryable. Amount mismatch is
       * failed + audit, never finalized.
       */
      const adoptProviderState = async (
        result: RefundResult,
        source: 'approve' | 'provider_fetch',
      ): Promise<'queued' | 'finalized' | 'failed'> => {
        if (result.amountPesewas !== refundAmountPesewas) {
          await markRefundFailed({
            refundId,
            failureReason: 'provider_amount_mismatch',
            providerRefundId: result.providerRefundId,
            providerRefundReference: result.providerRefundReference,
            providerStatus: result.status || null,
            actorAdminId: approverId,
            ipAddress: request.ip,
            source,
            metadata: {
              reference: contribution.reference,
              expectedAmountPesewas: refundAmountPesewas,
              providerAmountPesewas: result.amountPesewas,
            },
          });
          request.log.error(
            { reference: contribution.reference, refundId },
            'paystack refund amount mismatch',
          );
          return 'failed';
        }
        if (result.status === 'failed') {
          await markRefundFailed({
            refundId,
            failureReason: 'provider_refund_failed',
            providerRefundId: result.providerRefundId,
            providerRefundReference: result.providerRefundReference,
            providerStatus: 'failed',
            actorAdminId: approverId,
            ipAddress: request.ip,
            source,
            metadata: { reference: contribution.reference },
          });
          return 'failed';
        }
        if (result.status === 'processed' && source === 'provider_fetch') {
          // Fetched provider confirmation (409 recovery): finalize
          // through the guarded path. Identity: the fetch was by our
          // stable reference, so fall back to it when the payload
          // carries no reference of its own.
          const { finalized } = await finalizeRefundProcessed({
            refundId,
            providerRefundId: result.providerRefundId,
            providerRefundReference:
              result.providerRefundReference ?? refundReference,
            amountPesewas: result.amountPesewas,
            actorAdminId: approverId,
            ipAddress: request.ip,
            source: 'provider_fetch',
          });
          if (finalized) return 'finalized';
          // Guard refused (identity conflict): stay processing for
          // the sweeper/admins rather than guessing with money.
          await recordRefundQueued({
            refundId,
            providerRefundId: result.providerRefundId,
            providerRefundReference: result.providerRefundReference,
            providerStatus: result.status,
            feeKeptPesewas,
            actorAdminId: approverId,
            ipAddress: request.ip,
          });
          return 'queued';
        }
        // Queued (pending/processing/needs-attention, or a processed
        // status on the POST response itself): POST /refund only
        // queues, so approval does NOT finalize. The matched
        // refund.processed webhook or the refund sweeper does.
        await recordRefundQueued({
          refundId,
          providerRefundId: result.providerRefundId,
          providerRefundReference: result.providerRefundReference,
          providerStatus: result.status || 'pending',
          feeKeptPesewas,
          actorAdminId: approverId,
          ipAddress: request.ip,
        });
        return 'queued';
      };

      let outcome: 'queued' | 'finalized' | 'failed';
      try {
        const providerResult = await createRefund({
          reference: contribution.reference,
          refundReference,
          amountPesewas: refundAmountPesewas,
        });
        outcome = await adoptProviderState(providerResult, 'approve');
      } catch (error) {
        if (error instanceof PaystackError && error.status === 409) {
          // Duplicate reference: a previous attempt already created
          // this refund at Paystack. Fetch it by our stable
          // reference and adopt its state; never create a second.
          try {
            const existing = await fetchRefund(refundReference);
            outcome = await adoptProviderState(existing, 'provider_fetch');
          } catch {
            // Could not read the existing refund: stay processing,
            // the sweeper resolves it by the same reference.
            await writeAudit(request, {
              adminId: approverId,
              action: 'refund.provider_ambiguous',
              entityType: 'refund',
              entityId: refundId,
              metadata: {
                reference: contribution.reference,
                refundReference,
                reason: 'duplicate_409_fetch_failed',
              },
            });
            return { refundRequest: await getRefundResponse(refundId) };
          }
        } else if (error instanceof PaystackError && error.retryable) {
          // Timeout/network/5xx: Paystack may or may not have queued
          // the refund. Stay 'processing' (NOT failed) with our
          // stable reference stored; the refund sweeper fetches by
          // that reference and finalizes/fails without a second
          // refund creation.
          await writeAudit(request, {
            adminId: approverId,
            action: 'refund.provider_ambiguous',
            entityType: 'refund',
            entityId: refundId,
            metadata: {
              reference: contribution.reference,
              refundReference,
              reason: 'provider_call_ambiguous',
            },
          });
          request.log.error(
            { reference: contribution.reference, refundId },
            'paystack refund outcome ambiguous, left processing for sweeper',
          );
          return { refundRequest: await getRefundResponse(refundId) };
        } else {
          // Definitive provider refusal: failed and retryable via
          // approve again (same stable reference). NO ledger
          // reversal, the contribution stays success.
          const failureReason =
            error instanceof PaystackError
              ? error.message
              : 'refund provider call failed';
          await markRefundFailed({
            refundId,
            failureReason,
            actorAdminId: approverId,
            ipAddress: request.ip,
            source: 'approve',
            metadata: { reference: contribution.reference },
          });
          request.log.error(
            { reference: contribution.reference, refundId },
            'paystack refund failed',
          );
          throw badGateway(
            'REFUND_PROVIDER_FAILED',
            'The refund could not be processed by the payment provider. It can be retried.',
          );
        }
      }

      if (outcome === 'failed') {
        throw badGateway(
          'REFUND_PROVIDER_FAILED',
          'The refund could not be processed by the payment provider. It can be retried.',
        );
      }
      // 'queued': approved and processing at Paystack, not done yet.
      // 'finalized': only via the 409 provider-fetch recovery above.
      return { refundRequest: await getRefundResponse(refundId) };
    },
  );

  app.post(
    '/admin/refund-requests/:id/reject',
    { preHandler: [app.authenticate] },
    async (request) => {
      const idParsed = idParams.safeParse(request.params);
      if (!idParsed.success) throw notFound('Refund request not found');
      const input = reasonBody.parse(request.body);

      const [updated] = await getDb()
        .update(refunds)
        .set({
          status: 'rejected',
          rejectReason: input.reason,
          rejectedByAdminId: request.user.sub,
          decidedAt: new Date(),
          updatedAt: new Date(),
        })
        .where(
          and(
            eq(refunds.id, idParsed.data.id),
            eq(refunds.status, 'pending'),
          ),
        )
        .returning({ id: refunds.id });
      if (!updated) {
        const [existing] = await getDb()
          .select({ status: refunds.status })
          .from(refunds)
          .where(eq(refunds.id, idParsed.data.id))
          .limit(1);
        if (!existing) throw notFound('Refund request not found');
        throw conflict(
          'REFUND_NOT_PENDING',
          `Only a pending refund request can be rejected (current: ${existing.status})`,
        );
      }

      await writeAudit(request, {
        adminId: request.user.sub,
        action: 'refund.rejected',
        entityType: 'refund',
        entityId: updated.id,
        metadata: { reason: input.reason },
      });

      return { refundRequest: await getRefundResponse(updated.id) };
    },
  );

  app.get(
    '/admin/refund-requests',
    { preHandler: [app.authenticate] },
    async (request) => {
      const pagination = parsePagination(request.query);
      const { status } = listQuery.parse(request.query ?? {});
      const { refundRequests, total } = await listRefundRequests({
        ...pagination,
        status,
      });
      return {
        refundRequests,
        total,
        limit: pagination.limit,
        offset: pagination.offset,
      };
    },
  );
}
