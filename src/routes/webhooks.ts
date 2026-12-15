import { createHash } from 'node:crypto';
import { and, eq, or } from 'drizzle-orm';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { env } from '../config/env.js';
import { getDb } from '../db/index.js';
import {
  contributions,
  disputes,
  refunds,
  webhookEvents,
} from '../db/schema.js';
import { writeSystemAudit } from '../lib/audit.js';
import {
  creditVerifiedContribution,
  markContributionTerminal,
} from '../lib/credit.js';
import { ApiError, unauthorized } from '../lib/errors.js';
import {
  PaystackError,
  verifyTransaction,
  verifyWebhookSignature,
} from '../lib/paystack.js';
import {
  finalizeRefundProcessed,
  markRefundFailed,
  recordRefundProviderStatus,
  refundIdentityMatches,
} from '../lib/refunds.js';

/**
 * POST /webhooks/paystack
 *
 * The webhook is a notification, never proof of payment. A
 * contribution is marked paid only after server-to-server
 * verification agrees on status, amount (the grossed-up charge),
 * currency, and reference (lib/credit.ts, shared with the sweeper).
 *
 * Policies:
 * - Bad/missing signature: 401, nothing stored, nothing processed.
 * - No secret configured: 503 payments_not_configured.
 * - Duplicate delivery (same provider + event + payload hash):
 *   200 no-op. The contribution status guard and the ledger unique
 *   index are second and third lines of defence.
 * - Verified amount/currency/reference/status mismatch: do NOT mark
 *   paid, write an audit_log entry for admins, return 200 so
 *   Paystack stops retrying a payload that will never verify.
 * - Verification transiently unavailable or not yet final (network,
 *   Paystack 5xx/429/404, or verified status pending/ongoing/
 *   processing/queued): 500, so Paystack retries; the stored event
 *   stays unprocessed and the redelivery reprocesses it.
 * - charge.failed marks failed only from initiated/pending; a
 *   success is never overwritten. A later verified charge.success
 *   for a failed/abandoned contribution is still honored, because
 *   the server-to-server verification is ground truth that money
 *   was taken. Late success after a campaign deadline is honored.
 * - charge.dispute.create / .resolve (Phase 3): recorded in the
 *   disputes table + audit. A dispute NEVER auto-reverses the
 *   ledger; admins decide what happens next.
 * - refund.* (Phase 3): POST /refund only queues, so approval
 *   leaves the row 'processing' and this webhook (or the refund
 *   sweeper) finalizes. A refund.processed webhook may finalize
 *   ONLY a 'processing' row whose stored provider id/reference
 *   matches the webhook AND whose amount equals the webhook
 *   amount; matching by contribution reference alone is never
 *   enough (that would bypass maker-checker). Pending/failed/
 *   rejected rows, unmatched webhooks, identity conflicts, and
 *   amount mismatches are audit-flagged only, with no ledger or
 *   contribution change. refund.failed likewise transitions only
 *   matched processing rows; a processed row is untouched (anomaly
 *   audit). refund.pending/.processing/.needs-attention record the
 *   provider state on the matched processing row, never finalize.
 *   A refund with no local row (e.g. issued from the Paystack
 *   dashboard) is audit-flagged, not auto-reversed.
 * - Unknown events: 200 ignored.
 */

/** Verified statuses that are not final yet: ask for redelivery. */
const RETRYABLE_VERIFY_STATUSES = new Set([
  'pending',
  'ongoing',
  'processing',
  'queued',
]);

interface WebhookPayload {
  event?: unknown;
  data?: Record<string, unknown>;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null
    ? (value as Record<string, unknown>)
    : null;
}

function asString(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function asPesewas(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value)
    ? value
    : null;
}

/**
 * Transaction reference across event shapes: charge.* carry
 * data.reference; dispute/refund events nest it under
 * data.transaction.reference (or data.transaction_reference).
 */
/**
 * Transaction (contribution) reference only, ignoring data.reference:
 * on refund events data.reference is the REFUND's reference, and the
 * transaction nests under data.transaction.reference.
 */
function extractTransactionReference(
  data: Record<string, unknown>,
): string | null {
  const transaction = asRecord(data.transaction);
  const nested = transaction ? asString(transaction.reference) : null;
  if (nested) return nested;
  return asString(data.transaction_reference);
}

function extractReference(data: Record<string, unknown>): string | null {
  const direct = asString(data.reference);
  if (direct) return direct;
  const transaction = asRecord(data.transaction);
  const nested = transaction ? asString(transaction.reference) : null;
  if (nested) return nested;
  return asString(data.transaction_reference);
}

async function markWebhookProcessed(
  webhookEventId: string,
  processingError: string | null,
): Promise<void> {
  await getDb()
    .update(webhookEvents)
    .set({ processedAt: new Date(), processingError })
    .where(eq(webhookEvents.id, webhookEventId));
}

async function findContributionId(
  reference: string | null,
): Promise<string | null> {
  if (!reference) return null;
  const [row] = await getDb()
    .select({ id: contributions.id })
    .from(contributions)
    .where(eq(contributions.reference, reference))
    .limit(1);
  return row?.id ?? null;
}

/** Map a dispute resolve payload to won/lost; null = do not guess. */
function disputeOutcome(
  data: Record<string, unknown>,
): 'resolved_won' | 'resolved_lost' | null {
  const resolution = (asString(data.resolution) ?? '').toLowerCase();
  const status = (asString(data.status) ?? '').toLowerCase();
  const text = `${resolution} ${status}`;
  if (text.includes('won') || resolution === 'declined') {
    // 'declined': the bank declined the dispute, merchant keeps funds.
    return 'resolved_won';
  }
  if (text.includes('lost') || text.includes('accepted')) {
    // 'merchant-accepted' / 'auto-accepted': chargeback stands.
    return 'resolved_lost';
  }
  return null;
}

async function handleDispute(
  request: FastifyRequest,
  eventType: string,
  data: Record<string, unknown>,
  reference: string | null,
): Promise<void> {
  const providerDisputeId =
    data.id === undefined || data.id === null ? null : String(data.id);
  const contributionId = await findContributionId(reference);
  const amountPesewas =
    asPesewas(data.refund_amount) ?? asPesewas(data.amount);
  const reason =
    asString(data.reason) ?? asString(data.category) ?? null;
  const outcome =
    eventType === 'charge.dispute.resolve' ? disputeOutcome(data) : null;

  if (providerDisputeId) {
    const [existing] = await getDb()
      .select({ id: disputes.id, status: disputes.status })
      .from(disputes)
      .where(eq(disputes.providerDisputeId, providerDisputeId))
      .limit(1);
    if (existing) {
      if (outcome && existing.status === 'open') {
        await getDb()
          .update(disputes)
          .set({
            status: outcome,
            resolution: asString(data.resolution),
            resolvedAt: new Date(),
            raw: data,
            updatedAt: new Date(),
          })
          .where(eq(disputes.id, existing.id));
      }
    } else {
      await getDb()
        .insert(disputes)
        .values({
          provider: 'paystack',
          providerDisputeId,
          transactionReference: reference,
          contributionId,
          amountPesewas,
          currency: asString(data.currency) ?? 'GHS',
          reason,
          status: outcome ?? 'open',
          resolution: asString(data.resolution),
          raw: data,
          resolvedAt: outcome ? new Date() : null,
        })
        .onConflictDoNothing({ target: disputes.providerDisputeId });
    }
  } else {
    await getDb().insert(disputes).values({
      provider: 'paystack',
      providerDisputeId: null,
      transactionReference: reference,
      contributionId,
      amountPesewas,
      currency: asString(data.currency) ?? 'GHS',
      reason,
      status: outcome ?? 'open',
      resolution: asString(data.resolution),
      raw: data,
      resolvedAt: outcome ? new Date() : null,
    });
  }

  // Audit only; a dispute create never touches the ledger.
  await writeSystemAudit(request, {
    action:
      eventType === 'charge.dispute.resolve'
        ? 'dispute.resolved'
        : 'dispute.created',
    entityType: 'contribution',
    entityId: contributionId ?? undefined,
    metadata: {
      reference,
      providerDisputeId,
      amountPesewas,
      outcome: outcome ?? 'open',
    },
  });
}

const REFUND_PROVIDER_STATUS_EVENTS: Record<string, string> = {
  'refund.pending': 'pending',
  'refund.processing': 'processing',
  'refund.needs-attention': 'needs-attention',
};

async function handleRefundEvent(
  request: FastifyRequest,
  eventType: string,
  data: Record<string, unknown>,
): Promise<void> {
  const providerRefundId =
    data.id === undefined || data.id === null ? null : String(data.id);
  const providerRefundReference = asString(data.reference);
  const transactionReference = extractTransactionReference(data);
  const amountPesewas = asPesewas(data.amount);

  const flagAnomaly = async (
    refundId: string | undefined,
    reason: string,
  ): Promise<void> => {
    await writeSystemAudit(request, {
      action: 'refund.webhook_anomaly',
      entityType: refundId ? 'refund' : 'contribution',
      entityId:
        refundId ??
        (await findContributionId(transactionReference)) ??
        undefined,
      metadata: {
        reason,
        eventType,
        reference: transactionReference,
        providerRefundId,
        providerRefundReference,
        amountPesewas,
      },
    });
  };

  // Match ONLY by stored provider identity: provider refund id, our
  // stable refund reference, or the reference Paystack returned at
  // queue time. Never by contribution reference: a webhook naming a
  // contribution whose refund is still pending (not yet approved)
  // must not finalize it and bypass maker-checker.
  const identityConditions = [
    providerRefundId
      ? eq(refunds.providerRefundId, providerRefundId)
      : undefined,
    providerRefundReference
      ? eq(refunds.providerReference, providerRefundReference)
      : undefined,
    providerRefundReference
      ? eq(refunds.providerRefundReference, providerRefundReference)
      : undefined,
  ].filter((condition) => condition !== undefined);
  if (identityConditions.length === 0) {
    await flagAnomaly(undefined, 'missing_provider_identity');
    return;
  }
  const candidates = await getDb()
    .select()
    .from(refunds)
    .where(or(...identityConditions))
    .limit(2);
  if (candidates.length === 0) {
    // No local refund row: possibly issued from the Paystack
    // dashboard. Flag for admins; never auto-reverse the ledger on
    // an unmatched webhook.
    await writeSystemAudit(request, {
      action: 'refund.webhook_unmatched',
      entityType: 'contribution',
      entityId: (await findContributionId(transactionReference)) ?? undefined,
      metadata: {
        reference: transactionReference,
        providerRefundId,
        providerRefundReference,
        eventType,
        amountPesewas,
      },
    });
    return;
  }
  if (candidates.length > 1) {
    await flagAnomaly(undefined, 'ambiguous_provider_identity');
    return;
  }
  const refund = candidates[0]!;
  const identityMatches = refundIdentityMatches(
    refund,
    providerRefundId,
    providerRefundReference,
  );

  const providerStatus = REFUND_PROVIDER_STATUS_EVENTS[eventType];
  if (providerStatus) {
    // Queued/in-flight report: record state on the matched
    // processing row only. Never finalize, never fail.
    if (refund.status !== 'processing' || !identityMatches) {
      await flagAnomaly(
        refund.id,
        refund.status !== 'processing'
          ? `provider_status_for_${refund.status}_refund`
          : 'identity_mismatch',
      );
      return;
    }
    await recordRefundProviderStatus({
      refundId: refund.id,
      providerRefundId,
      providerRefundReference,
      providerStatus,
      source: 'webhook',
      ipAddress: request.ip,
    });
    return;
  }

  if (eventType === 'refund.processed') {
    if (refund.status === 'processed' && identityMatches) {
      // Duplicate confirmation of an already-finalized refund:
      // idempotent no-op, never a second reversal. A conflicting
      // amount on the duplicate is still worth flagging.
      if (amountPesewas !== Number(refund.amountPesewas)) {
        await flagAnomaly(refund.id, 'amount_mismatch_after_processed');
      }
      return;
    }
    if (refund.status !== 'processing') {
      await flagAnomaly(refund.id, `processed_for_${refund.status}_refund`);
      return;
    }
    if (!identityMatches) {
      await flagAnomaly(refund.id, 'identity_mismatch');
      return;
    }
    if (amountPesewas !== Number(refund.amountPesewas)) {
      await flagAnomaly(refund.id, 'amount_mismatch');
      return;
    }
    const { finalized } = await finalizeRefundProcessed({
      refundId: refund.id,
      providerRefundId,
      providerRefundReference,
      amountPesewas,
      actorAdminId: null,
      ipAddress: request.ip,
      source: 'webhook',
    });
    if (!finalized) {
      await flagAnomaly(refund.id, 'finalize_guard_refused');
    }
    return;
  }

  // refund.failed: only a matched processing row transitions (to
  // failed, retryable with the same stable reference). A processed
  // refund stays processed; pending/failed/rejected rows are
  // untouched. All non-transitions are audit-flagged anomalies.
  if (refund.status !== 'processing') {
    await flagAnomaly(refund.id, `failed_for_${refund.status}_refund`);
    return;
  }
  if (!identityMatches) {
    await flagAnomaly(refund.id, 'identity_mismatch');
    return;
  }
  if (
    amountPesewas !== null &&
    amountPesewas !== Number(refund.amountPesewas)
  ) {
    await flagAnomaly(refund.id, 'amount_mismatch');
    return;
  }
  await markRefundFailed({
    refundId: refund.id,
    failureReason: 'provider_refund_failed',
    providerRefundId,
    providerRefundReference,
    providerStatus: 'failed',
    actorAdminId: null,
    ipAddress: request.ip,
    source: 'webhook',
    metadata: { reference: transactionReference },
  });
}

export async function webhookRoutes(app: FastifyInstance): Promise<void> {
  // Encapsulated context: the raw-buffer JSON parser applies only to
  // routes registered inside it, so the signature is verified over
  // the exact bytes Paystack sent while every other route keeps
  // Fastify's normal JSON parsing.
  await app.register(async (scope) => {
    // Root registers a custom JSON parser (empty-body tolerant);
    // this scope replaces it with the raw-buffer parser.
    scope.removeContentTypeParser('application/json');
    scope.addContentTypeParser(
      'application/json',
      { parseAs: 'buffer' },
      (_request, body, done) => {
        done(null, body);
      },
    );

    scope.post(
      '/webhooks/paystack',
      // Generous per-IP cap: Paystack retries in bursts, but a flood
      // of signed-or-not posts should still be shed.
      { config: { rateLimit: { max: 300, timeWindow: '1 minute' } } },
      async (request, reply) => {
        if (!env.PAYSTACK_SECRET_KEY) {
          throw new ApiError(
            503,
            'payments_not_configured',
            'Payments are not configured',
          );
        }

        const rawBody = request.body as Buffer;
        if (
          !Buffer.isBuffer(rawBody) ||
          !verifyWebhookSignature(rawBody, request.headers['x-paystack-signature'])
        ) {
          throw unauthorized('Invalid webhook signature');
        }

        let payload: WebhookPayload;
        try {
          payload = JSON.parse(rawBody.toString('utf8')) as WebhookPayload;
        } catch {
          throw new ApiError(400, 'BAD_REQUEST', 'Malformed webhook payload');
        }
        const eventType = typeof payload.event === 'string' ? payload.event : '';
        const data = asRecord(payload.data) ?? {};
        const reference = extractReference(data);
        const payloadHash = createHash('sha256').update(rawBody).digest('hex');

        // Store first, idempotently. A byte-identical retry collides on
        // (provider, event_type, payload_hash).
        const [inserted] = await getDb()
          .insert(webhookEvents)
          .values({
            provider: 'paystack',
            eventType: eventType || 'unknown',
            providerReference: reference,
            payloadHash,
            payload: payload as Record<string, unknown>,
            signatureValid: true,
          })
          .onConflictDoNothing({
            target: [
              webhookEvents.provider,
              webhookEvents.eventType,
              webhookEvents.payloadHash,
            ],
          })
          .returning({ id: webhookEvents.id });

        let webhookEventId: string;
        if (inserted) {
          webhookEventId = inserted.id;
        } else {
          const [existing] = await getDb()
            .select()
            .from(webhookEvents)
            .where(
              and(
                eq(webhookEvents.provider, 'paystack'),
                eq(webhookEvents.eventType, eventType || 'unknown'),
                eq(webhookEvents.payloadHash, payloadHash),
              ),
            )
            .limit(1);
          if (!existing) {
            // Conflict row vanished (should not happen); ask for retry.
            return reply.status(500).send({ received: false });
          }
          const retryable =
            existing.processingError?.startsWith('retryable:') ?? false;
          if (existing.processedAt && !retryable) {
            return reply.status(200).send({ received: true, duplicate: true });
          }
          webhookEventId = existing.id;
        }

        // Phase 3 events first; they do not need a local contribution
        // to be recorded (disputes) or may match by provider id.
        if (
          eventType === 'charge.dispute.create' ||
          eventType === 'charge.dispute.resolve'
        ) {
          await handleDispute(request, eventType, data, reference);
          await markWebhookProcessed(webhookEventId, null);
          return reply.status(200).send({ received: true });
        }
        if (
          eventType === 'refund.processed' ||
          eventType === 'refund.failed' ||
          Object.hasOwn(REFUND_PROVIDER_STATUS_EVENTS, eventType)
        ) {
          await handleRefundEvent(request, eventType, data);
          await markWebhookProcessed(webhookEventId, null);
          return reply.status(200).send({ received: true });
        }

        if (eventType !== 'charge.success' && eventType !== 'charge.failed') {
          await markWebhookProcessed(webhookEventId, null);
          return reply.status(200).send({ received: true, ignored: true });
        }

        if (!reference) {
          await markWebhookProcessed(webhookEventId, 'missing_reference');
          return reply.status(200).send({ received: true, ignored: true });
        }

        const [contribution] = await getDb()
          .select()
          .from(contributions)
          .where(eq(contributions.reference, reference))
          .limit(1);

        if (!contribution) {
          // Signed, but not one of ours (e.g. another integration on
          // the same Paystack account). Acknowledge and move on.
          request.log.warn({ reference }, 'webhook for unknown reference');
          await markWebhookProcessed(webhookEventId, 'unknown_reference');
          return reply.status(200).send({ received: true, ignored: true });
        }

        if (eventType === 'charge.failed') {
          await markContributionTerminal({
            contributionId: contribution.id,
            status: 'failed',
            webhookEventId,
          });
          return reply.status(200).send({ received: true });
        }

        // charge.success
        if (contribution.status === 'success') {
          await markWebhookProcessed(webhookEventId, null);
          return reply.status(200).send({ received: true, duplicate: true });
        }
        if (contribution.status === 'refunded') {
          await markWebhookProcessed(webhookEventId, 'already_refunded');
          return reply.status(200).send({ received: true, ignored: true });
        }

        let verified;
        try {
          verified = await verifyTransaction(reference);
        } catch (error) {
          if (error instanceof PaystackError && error.retryable) {
            // Leave unprocessed and return 500 so Paystack retries.
            await getDb()
              .update(webhookEvents)
              .set({ processingError: `retryable: ${error.message}` })
              .where(eq(webhookEvents.id, webhookEventId));
            request.log.error({ reference }, 'paystack verify unreachable');
            return reply.status(500).send({ received: false });
          }
          // Non-retryable verify rejection: terminal mismatch, handled
          // by the shared credit function (audit + no credit).
          verified = null;
        }

        if (verified && RETRYABLE_VERIFY_STATUSES.has(verified.status)) {
          await getDb()
            .update(webhookEvents)
            .set({
              processingError: `retryable: verify_status_${verified.status}`,
            })
            .where(eq(webhookEvents.id, webhookEventId));
          request.log.warn(
            { reference, verifyStatus: verified.status },
            'paystack verify not final yet, asking for redelivery',
          );
          return reply.status(500).send({ received: false });
        }

        const outcome = await creditVerifiedContribution({
          contribution,
          verified,
          source: 'webhook',
          webhookEventId,
          ipAddress: request.ip,
          log: request.log,
        });

        if (outcome.mismatch) {
          return reply.status(200).send({ received: true, flagged: true });
        }
        return reply.status(200).send({ received: true });
      },
    );
  });
}
