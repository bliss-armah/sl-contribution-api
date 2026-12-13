import { createHash } from 'node:crypto';
import { and, eq, inArray } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { env } from '../config/env.js';
import { getDb } from '../db/index.js';
import {
  auditLog,
  campaigns,
  contributions,
  ledgerEntries,
  paymentTransactions,
  webhookEvents,
} from '../db/schema.js';
import { writeSystemAudit } from '../lib/audit.js';
import { ApiError, unauthorized } from '../lib/errors.js';
import {
  PaystackError,
  verifyTransaction,
  verifyWebhookSignature,
} from '../lib/paystack.js';
import { sendReceipts } from '../lib/receipts.js';

/**
 * POST /webhooks/paystack
 *
 * The webhook is a notification, never proof of payment. A
 * contribution is marked paid only after server-to-server
 * verification agrees on status, amount (the grossed-up charge),
 * currency, and reference, and then contribution + payment
 * transaction + ledger entries + webhook bookkeeping move in ONE
 * database transaction.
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
 *   stays unprocessed and the redelivery reprocesses it. A paid
 *   contribution is never stranded by a verify that raced ahead of
 *   Paystack's own record.
 * - Verified status failed/abandoned/reversed on charge.success, or
 *   amount/currency/reference/fees disagreement: terminal mismatch,
 *   200 + audit, never marked paid.
 * - Late success: a contribution initiated before the deadline that
 *   Paystack confirms after it is still honored. The money was
 *   taken; refusing to credit it would strand the contributor.
 *   (New initiations after the deadline are rejected at creation.)
 * - charge.failed marks failed only from initiated/pending; a
 *   success is never overwritten. A later verified charge.success
 *   for a failed/abandoned contribution is still honored, because
 *   the server-to-server verification is ground truth that money
 *   was taken.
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
  data?: { reference?: unknown };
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

export async function webhookRoutes(app: FastifyInstance): Promise<void> {
  // Encapsulated context: the raw-buffer JSON parser applies only to
  // routes registered inside it, so the signature is verified over
  // the exact bytes Paystack sent while every other route keeps
  // Fastify's normal JSON parsing.
  await app.register(async (scope) => {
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
        const reference =
          typeof payload.data?.reference === 'string'
            ? payload.data.reference
            : null;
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
          // Unprocessed (or a retryable failure): process it now. The
          // status guard + ledger unique index keep this safe even if
          // the original delivery is still in flight concurrently.
          webhookEventId = existing.id;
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
          await getDb().transaction(async (tx) => {
            await tx
              .update(contributions)
              .set({ status: 'failed', updatedAt: new Date() })
              .where(
                and(
                  eq(contributions.id, contribution.id),
                  inArray(contributions.status, ['initiated', 'pending']),
                ),
              );
            await tx
              .update(paymentTransactions)
              .set({ status: 'failed', updatedAt: new Date() })
              .where(
                and(
                  eq(paymentTransactions.contributionId, contribution.id),
                  inArray(paymentTransactions.status, ['initiated', 'pending']),
                ),
              );
            await tx
              .update(webhookEvents)
              .set({ processedAt: new Date(), processingError: null })
              .where(eq(webhookEvents.id, webhookEventId));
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
          // Non-retryable verify rejection (e.g. auth/validation):
          // terminal mismatch, flagged below. (404/429/5xx/network are
          // retryable above and never reach here.)
          verified = null;
        }

        if (verified && RETRYABLE_VERIFY_STATUSES.has(verified.status)) {
          // Paystack has not finalized this charge yet. Same handling
          // as an unreachable verify: leave the event unprocessed and
          // 500 so redelivery reprocesses once the status settles.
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
          // Do NOT mark paid. Flag for admins via audit_log (the
          // contribution also stays non-success, visible in the admin
          // list) and return 200 to stop retries of a payload that
          // will never verify.
          request.log.warn(
            { reference, reason: mismatch ?? 'invalid_fees' },
            'paystack verify mismatch, contribution not marked paid',
          );
          await writeSystemAudit(request, {
            action: 'payment.verify_mismatch',
            entityType: 'contribution',
            entityId: contribution.id,
            metadata: {
              reference,
              reason: mismatch ?? 'invalid_fees',
              expectedChargedPesewas: chargedPesewas,
              verifiedAmountPesewas: verified?.amountPesewas ?? null,
              verifiedCurrency: verified?.currency ?? null,
              verifiedStatus: verified?.status ?? null,
            },
          });
          await markWebhookProcessed(
            webhookEventId,
            `mismatch: ${mismatch ?? 'invalid_fees'}`,
          );
          return reply.status(200).send({ received: true, flagged: true });
        }

        const feePesewas = verified.feesPesewas;
        const netPesewas = chargedPesewas - feePesewas;
        const amountPesewas = Number(contribution.amountPesewas);
        // Fee drift: the contributor is credited the intended amount
        // regardless, but if Paystack's actual fee left net more than
        // a pesewa away from it (including a zero fee), admins must
        // see it, not discover it at reconciliation.
        const feeDrift = Math.abs(netPesewas - amountPesewas) > 1;
        // A malformed paid_at must never poison the transaction into
        // an endless 500 retry loop; fall back to now.
        const parsedPaidAt = verified.paidAt
          ? new Date(verified.paidAt)
          : new Date();
        const paidAt = Number.isNaN(parsedPaidAt.getTime())
          ? new Date()
          : parsedPaidAt;

        const transitioned = await getDb().transaction(async (tx) => {
          // Atomic guard: only a not-yet-success contribution moves.
          // A concurrent duplicate finds no row here and no-ops.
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

          await tx
            .update(webhookEvents)
            .set({ processedAt: new Date(), processingError: null })
            .where(eq(webhookEvents.id, webhookEventId));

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
              },
              verifiedAt: new Date(),
              updatedAt: new Date(),
            })
            .where(eq(paymentTransactions.contributionId, contribution.id));

          // Ledger actuals: gross charged, actual provider fee, net.
          // Campaign credit is the intended amount (contributions
          // .amount_pesewas); any pesewa drift between the gross-up
          // estimate and Paystack's actual fee shows up here, in net.
          // A zero fee writes no fee entry (ledger amounts are nonzero
          // by constraint).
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
              metadata: { reference },
            },
          ];
          if (feePesewas > 0) {
            entries.push({
              campaignId: contribution.campaignId,
              contributionId: contribution.id,
              entryType: 'provider_fee',
              amountPesewas: -feePesewas,
              currency: 'GHS',
              metadata: { reference },
            });
          }
          entries.push({
            campaignId: contribution.campaignId,
            contributionId: contribution.id,
            entryType: 'net',
            amountPesewas: netPesewas,
            currency: 'GHS',
            metadata: { reference },
          });
          await tx
            .insert(ledgerEntries)
            .values(entries)
            .onConflictDoNothing({
              target: [ledgerEntries.contributionId, ledgerEntries.entryType],
            });

          if (feeDrift) {
            // Same transaction as the credit: drift is recorded if and
            // only if the contribution was credited. Reference and
            // amounts only, no contributor PII.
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
              },
              ipAddress: request.ip,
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
              amountPesewas: Number(contribution.amountPesewas),
              campaignTitle: campaign?.title ?? 'Star Legends',
              contributorName: contribution.contributorName,
              contributorPhone: contribution.contributorPhone,
              contributorEmail: contribution.contributorEmail,
            },
            request.log,
          );
        }

        return reply.status(200).send({ received: true });
      },
    );
  });
}

