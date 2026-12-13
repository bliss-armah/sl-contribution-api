import { randomBytes, randomUUID } from 'node:crypto';
import { and, desc, eq, isNull } from 'drizzle-orm';
import type { FastifyInstance, FastifyReply } from 'fastify';
import { z } from 'zod';
import { env } from '../config/env.js';
import { getDb } from '../db/index.js';
import {
  campaigns,
  contributions,
  paymentTransactions,
  type Contribution,
} from '../db/schema.js';
import { writeAudit } from '../lib/audit.js';
import { rateLimitKey } from '../lib/client-ip.js';
import { resolveOptionalUserId } from '../lib/auth.js';
import { adminContributions } from '../lib/contributions.js';
import {
  ApiError,
  badGateway,
  conflict,
  notFound,
  serviceUnavailable,
} from '../lib/errors.js';
import { grossUpPesewas } from '../lib/money.js';
import { parsePagination } from '../lib/pagination.js';
import { recordAttempt } from '../lib/rate-limit.js';
import { getContributionsEnabled } from '../lib/settings.js';
import { initializeTransaction, PaystackError } from '../lib/paystack.js';

/**
 * Public contribution creation (no account), public status lookup,
 * and the admin contribution list.
 *
 * Error-code choices:
 * - Campaign missing or not active (draft/paused/closed/cancelled):
 *   404 NOT_FOUND, matching the public GET /campaigns/:slug, so
 *   non-public campaigns stay indistinguishable from missing ones.
 * - Campaign active but deadline passed: 409 CAMPAIGN_DEADLINE_PASSED.
 *   The campaign page is public, so there is nothing to hide and the
 *   contributor gets a clear reason.
 * - Paystack not configured: 503 payments_not_configured, checked
 *   before any row is created.
 */

const MIN_AMOUNT_PESEWAS = 100; // GHS 1.00
const MAX_AMOUNT_PESEWAS = 10_000_000; // GHS 100,000.00
// An initiated contribution with no checkout URL after this long is
// stale: its initialize request is gone and replay must not 409 forever.
const STALE_INIT_MS = 15 * 60 * 1000;

const slugParams = z.object({ slug: z.string().min(1).max(200) });
const idParams = z.object({ id: z.uuid() });
const referenceParams = z.object({ reference: z.string().min(1).max(100) });

// Loose Ghana phone: 0XXXXXXXXX, 233XXXXXXXXX, or +233XXXXXXXXX,
// ignoring spaces and dashes. Deliberately not a strict network-prefix
// check; Paystack/MoMo is the real validator at payment time. Stored
// normalized to 233XXXXXXXXX so one number has one representation
// (receipts, admin list, dedupe) however it was typed.
const ghanaPhone = z
  .string()
  .trim()
  .transform((value) => value.replace(/[\s-]/g, ''))
  .refine((value) => /^(\+233|233|0)\d{9}$/.test(value), {
    message: 'phone must be a valid Ghana phone number',
  })
  .transform((value) => `233${value.slice(-9)}`);

const createContributionBody = z.object({
  // Intended amount. Integer pesewas only; floats rejected.
  amountPesewas: z
    .number()
    .int('amountPesewas must be an integer number of pesewas')
    .min(MIN_AMOUNT_PESEWAS, `amountPesewas must be at least ${MIN_AMOUNT_PESEWAS}`)
    .max(MAX_AMOUNT_PESEWAS, `amountPesewas must be at most ${MAX_AMOUNT_PESEWAS}`),
  name: z.string().trim().min(1).max(100),
  phone: ghanaPhone,
  // Paystack requires an email per transaction.
  email: z.email().max(254).transform((value) => value.trim().toLowerCase()),
  anonymous: z.boolean().default(false),
  message: z.string().trim().max(500).optional(),
});

type CreateContributionInput = z.infer<typeof createContributionBody>;

interface ContributionWithCheckout {
  contribution: Contribution;
  authorizationUrl: string | null;
}

async function findByIdempotencyKey(
  idempotencyKey: string,
): Promise<ContributionWithCheckout | undefined> {
  const rows = await getDb()
    .select({
      contribution: contributions,
      authorizationUrl: paymentTransactions.authorizationUrl,
    })
    .from(contributions)
    .leftJoin(
      paymentTransactions,
      eq(paymentTransactions.contributionId, contributions.id),
    )
    .where(eq(contributions.idempotencyKey, idempotencyKey))
    .orderBy(desc(paymentTransactions.createdAt))
    .limit(1);
  return rows[0];
}

function creationResponse(row: ContributionWithCheckout) {
  const amountPesewas = Number(row.contribution.amountPesewas);
  const chargedPesewas = Number(row.contribution.chargedPesewas);
  return {
    reference: row.contribution.reference,
    authorizationUrl: row.authorizationUrl,
    amountPesewas,
    chargedPesewas,
    processingPesewas: chargedPesewas - amountPesewas,
    // Phase 4 review: the UI must be able to tell the contributor
    // whether this gift landed in their personal space (valid user
    // token at creation, or linked on replay) or went in as guest.
    linkedToAccount: row.contribution.userId !== null,
  };
}

/**
 * Idempotency-Key replay: the same key (scoped to the campaign)
 * returns the original contribution and checkout URL without a second
 * Paystack initialize and without new rows. A concurrent duplicate
 * that arrives while the first request is still initializing waits
 * briefly for its outcome instead of double-initializing.
 */
async function replayExisting(
  idempotencyKey: string,
  input: CreateContributionInput,
  reply: FastifyReply,
  userId: string | null,
): Promise<FastifyReply> {
  const deadline = Date.now() + 5_000;
  for (;;) {
    const existing = await findByIdempotencyKey(idempotencyKey);
    if (!existing) {
      // The conflicting insert rolled back; ask the client to retry.
      throw conflict(
        'IDEMPOTENCY_IN_PROGRESS',
        'A request with this Idempotency-Key is in progress, please retry',
      );
    }
    const { contribution } = existing;
    // The key is bound to the full attempt identity: amount, email,
    // phone and anonymous flag. Any difference is a conflict, never
    // a silent replay of someone else's attempt.
    if (
      Number(contribution.amountPesewas) !== input.amountPesewas ||
      contribution.contributorEmail !== input.email ||
      contribution.contributorPhone !== input.phone ||
      contribution.isAnonymous !== input.anonymous
    ) {
      throw conflict(
        'IDEMPOTENCY_KEY_CONFLICT',
        'Idempotency-Key was already used with different contribution details',
      );
    }
    // Ownership (Phase 4 review): a contribution already linked to
    // an account only replays to that same account. A different
    // signed-in user, or a guest (no/invalid/expired token), gets a
    // generic 409 and never the checkout URL: the URL is bearer-like
    // and knowing the key + email + phone must not hand it over.
    // The original contributor whose token merely expired signs in
    // again and replays, or starts a fresh attempt with a fresh key
    // (nothing is charged until a checkout is actually paid).
    if (contribution.userId !== null && contribution.userId !== userId) {
      throw conflict(
        'IDEMPOTENCY_KEY_CONFLICT',
        'Idempotency-Key was already used with different contribution details',
      );
    }
    if (existing.authorizationUrl) {
      // Guest-created, now replayed by a signed-in user with the
      // identical attempt details: link it atomically (the WHERE
      // re-checks unclaimed, so a racing claim/link wins cleanly)
      // and report linkedToAccount true. Losing that race to a
      // different account is the generic conflict above.
      if (contribution.userId === null && userId !== null) {
        const [linked] = await getDb()
          .update(contributions)
          .set({ userId, updatedAt: new Date() })
          .where(
            and(
              eq(contributions.id, contribution.id),
              isNull(contributions.userId),
            ),
          )
          .returning();
        if (linked) {
          existing.contribution = linked;
        } else {
          // Lost the race: re-read who owns it now. Same user (a
          // concurrent replay of our own) still replays; anyone else
          // is the generic conflict, with no checkout URL.
          const current = await findByIdempotencyKey(idempotencyKey);
          if (!current || current.contribution.userId !== userId) {
            throw conflict(
              'IDEMPOTENCY_KEY_CONFLICT',
              'Idempotency-Key was already used with different contribution details',
            );
          }
          existing.contribution = current.contribution;
        }
      }
      return reply.status(201).send(creationResponse(existing));
    }
    if (
      (contribution.status === 'initiated' ||
        contribution.status === 'pending') &&
      Date.now() - contribution.createdAt.getTime() > STALE_INIT_MS
    ) {
      // No checkout URL after 15 minutes: the original initialize
      // died with its request (crash/deploy) and will never produce
      // one. Abandon the rows and answer terminally so the client
      // rotates its Idempotency-Key and a fresh attempt proceeds,
      // instead of replaying into an endless 409. If Paystack did
      // take money for this reference, a later verified
      // charge.success still credits an abandoned contribution.
      await getDb().transaction(async (tx) => {
        await tx
          .update(contributions)
          .set({ status: 'abandoned', updatedAt: new Date() })
          .where(
            and(
              eq(contributions.id, contribution.id),
              eq(contributions.status, contribution.status),
            ),
          );
        await tx
          .update(paymentTransactions)
          .set({ status: 'abandoned', updatedAt: new Date() })
          .where(
            and(
              eq(paymentTransactions.contributionId, contribution.id),
              eq(paymentTransactions.status, contribution.status),
            ),
          );
      });
      throw badGateway(
        'PAYMENT_INIT_FAILED',
        'Payment could not be started. Please try again with a new attempt.',
      );
    }
    if (
      contribution.status === 'failed' ||
      contribution.status === 'abandoned'
    ) {
      // The original attempt failed to initialize; replaying the key
      // must not silently start a second charge. A fresh attempt
      // needs a fresh key.
      throw badGateway(
        'PAYMENT_INIT_FAILED',
        'Payment could not be started. Please try again with a new attempt.',
      );
    }
    if (Date.now() >= deadline) {
      throw conflict(
        'IDEMPOTENCY_IN_PROGRESS',
        'A request with this Idempotency-Key is in progress, please retry',
      );
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

export async function contributionRoutes(app: FastifyInstance): Promise<void> {
  app.post(
    '/campaigns/:slug/contributions',
    {
      config: {
        // Per-IP cap, env-tunable (default 10/hour). Ghana mobile
        // traffic sits behind shared NAT, so if real contributors hit
        // this, raise CONTRIBUTE_RATE_LIMIT_IP_PER_HOUR; the per-phone
        // limit below is the tighter abuse control. In-memory
        // (per-process) like the phone limiter; see lib/rate-limit.ts.
        rateLimit: {
          max: env.CONTRIBUTE_RATE_LIMIT_IP_PER_HOUR,
          timeWindow: '1 hour',
          keyGenerator: rateLimitKey,
        },
      },
    },
    async (request, reply) => {
      const { slug } = slugParams.parse(request.params);
      const input = createContributionBody.parse(request.body);

      // Kill switch (Phase 3): checked before anything else that
      // could create rows, so a paused platform creates zero
      // contribution/payment rows and makes zero Paystack calls.
      if (!(await getContributionsEnabled())) {
        throw serviceUnavailable(
          'contributions_paused',
          'Contributions are temporarily paused. Please try again later.',
        );
      }

      const [campaign] = await getDb()
        .select()
        .from(campaigns)
        .where(eq(campaigns.slug, slug))
        .limit(1);
      if (!campaign || campaign.status !== 'active') {
        throw notFound('Campaign not found');
      }
      if (campaign.deadline && campaign.deadline.getTime() <= Date.now()) {
        throw conflict(
          'CAMPAIGN_DEADLINE_PASSED',
          'This campaign has passed its deadline and no longer accepts contributions',
        );
      }

      // Before creating any rows: unconfigured payments are a clean
      // 503, never a half-created contribution.
      if (!env.PAYSTACK_SECRET_KEY) {
        throw serviceUnavailable(
          'payments_not_configured',
          'Payments are not configured yet. Please try again later.',
        );
      }

      // Per-phone abuse limit (default 5/hour, env-tunable). Checked
      // after the kill switch and payments-configured guards so a
      // paused/unconfigured platform does not burn contributor quota.
      // Idempotent replays below return before creating rows but do
      // count as attempts; the limit is generous enough for retries.
      if (
        !recordAttempt(
          `contribute:phone:${input.phone}`,
          env.CONTRIBUTE_RATE_LIMIT_PHONE_PER_HOUR,
        )
      ) {
        throw new ApiError(
          429,
          'RATE_LIMITED',
          'Too many contribution attempts for this phone number, please try again later',
        );
      }

      // Optional account linking (Phase 4): a valid role "user"
      // token links the contribution to that account. No token, an
      // invalid/expired/revoked token, an admin token, or a disabled
      // user all mean guest. This never blocks payment. Resolved
      // before the idempotency replay so replay ownership/linking
      // can use it (see replayExisting).
      const userId = await resolveOptionalUserId(app, request);

      const headerKey = request.headers['idempotency-key'];
      let idempotencyKey: string;
      if (headerKey !== undefined) {
        if (
          typeof headerKey !== 'string' ||
          headerKey.trim().length < 8 ||
          headerKey.trim().length > 200
        ) {
          throw new ApiError(
            400,
            'BAD_REQUEST',
            'Idempotency-Key must be between 8 and 200 characters',
          );
        }
        // Scoped to the campaign so the same client key can be reused
        // across campaigns without colliding.
        idempotencyKey = `${campaign.id}:${headerKey.trim()}`;
        const existing = await findByIdempotencyKey(idempotencyKey);
        if (existing) {
          return replayExisting(idempotencyKey, input, reply, userId);
        }
      } else {
        idempotencyKey = `auto:${randomUUID()}`;
      }

      const chargedPesewas = grossUpPesewas(input.amountPesewas);
      const reference = `sl_${randomBytes(16).toString('hex')}`;

      // Contribution + payment transaction first, in one DB
      // transaction, so the webhook can always find our record of
      // what was supposed to be charged. The unique idempotency key
      // is the concurrent-duplicate guard.
      const created = await getDb().transaction(async (tx) => {
        const [contribution] = await tx
          .insert(contributions)
          .values({
            campaignId: campaign.id,
            userId,
            reference,
            idempotencyKey,
            contributorName: input.name,
            contributorPhone: input.phone,
            contributorEmail: input.email,
            isAnonymous: input.anonymous,
            message: input.message ? input.message : null,
            amountPesewas: input.amountPesewas,
            chargedPesewas,
            currency: 'GHS',
            status: 'initiated',
          })
          .onConflictDoNothing({ target: contributions.idempotencyKey })
          .returning();
        if (!contribution) return undefined;
        await tx.insert(paymentTransactions).values({
          contributionId: contribution.id,
          provider: 'paystack',
          providerReference: reference,
          status: 'initiated',
          chargedPesewas,
          currency: 'GHS',
        });
        return contribution;
      });

      if (!created) {
        // Lost the concurrent-insert race on the idempotency key.
        return replayExisting(idempotencyKey, input, reply, userId);
      }

      let authorizationUrl: string;
      try {
        const initialized = await initializeTransaction({
          email: input.email,
          amountPesewas: chargedPesewas,
          reference,
          callbackUrl: `${env.PUBLIC_UI_URL.replace(/\/+$/, '')}/contribute/callback`,
          metadata: { campaignId: campaign.id, contributionId: created.id },
        });
        authorizationUrl = initialized.authorizationUrl;
        await getDb()
          .update(paymentTransactions)
          .set({
            authorizationUrl,
            rawResponse: {
              authorization_url: initialized.authorizationUrl,
              access_code: initialized.accessCode,
            },
            updatedAt: new Date(),
          })
          .where(eq(paymentTransactions.providerReference, reference));
      } catch (error) {
        // Mark both rows failed so nothing dangles as payable, log
        // without secrets/PII, and return a clean generic error.
        request.log.error(
          {
            reference,
            err:
              error instanceof PaystackError
                ? error.message
                : 'payment initialize failed',
          },
          'paystack initialize failed',
        );
        await getDb()
          .update(contributions)
          .set({ status: 'failed', updatedAt: new Date() })
          .where(
            and(
              eq(contributions.id, created.id),
              eq(contributions.status, 'initiated'),
            ),
          );
        await getDb()
          .update(paymentTransactions)
          .set({ status: 'failed', updatedAt: new Date() })
          .where(
            and(
              eq(paymentTransactions.providerReference, reference),
              eq(paymentTransactions.status, 'initiated'),
            ),
          );
        throw badGateway(
          'PAYMENT_INIT_FAILED',
          'Payment could not be started. Please try again.',
        );
      }

      return reply.status(201).send(
        creationResponse({ contribution: created, authorizationUrl }),
      );
    },
  );

  // Public status for the callback page. Minimal by design: the
  // reference is unguessable, but this still returns no name, phone,
  // email, or message.
  app.get(
    '/contributions/:reference/status',
    { config: { rateLimit: { max: 60, timeWindow: '1 minute', keyGenerator: rateLimitKey } } },
    async (request) => {
      const { reference } = referenceParams.parse(request.params);
      const [row] = await getDb()
        .select({
          status: contributions.status,
          amountPesewas: contributions.amountPesewas,
          createdAt: contributions.createdAt,
          campaignTitle: campaigns.title,
          campaignSlug: campaigns.slug,
        })
        .from(contributions)
        .innerJoin(campaigns, eq(campaigns.id, contributions.campaignId))
        .where(eq(contributions.reference, reference))
        .limit(1);
      if (!row) throw notFound('Contribution not found');
      return {
        status: row.status,
        amountPesewas: Number(row.amountPesewas),
        campaign: { title: row.campaignTitle, slug: row.campaignSlug },
        createdAt: row.createdAt.toISOString(),
      };
    },
  );

  // ---- Admin --------------------------------------------------------
  // Paginated, phone/email masked by default (Phase 3).
  app.get(
    '/admin/campaigns/:id/contributions',
    { preHandler: [app.authenticate] },
    async (request) => {
      const idParsed = idParams.safeParse(request.params);
      if (!idParsed.success) throw notFound('Campaign not found');
      const pagination = parsePagination(request.query);
      const [campaign] = await getDb()
        .select({ id: campaigns.id })
        .from(campaigns)
        .where(eq(campaigns.id, idParsed.data.id))
        .limit(1);
      if (!campaign) throw notFound('Campaign not found');
      const { contributions: rows, total } = await adminContributions(
        campaign.id,
        pagination,
      );
      return {
        contributions: rows,
        total,
        limit: pagination.limit,
        offset: pagination.offset,
      };
    },
  );

  // Full phone/email for one contribution. Every reveal is
  // audit-logged with the admin who asked; the list never carries
  // unmasked PII.
  app.get(
    '/admin/contributions/:id/reveal',
    { preHandler: [app.authenticate] },
    async (request) => {
      const idParsed = idParams.safeParse(request.params);
      if (!idParsed.success) throw notFound('Contribution not found');
      const [contribution] = await getDb()
        .select({
          id: contributions.id,
          reference: contributions.reference,
          contributorPhone: contributions.contributorPhone,
          contributorEmail: contributions.contributorEmail,
        })
        .from(contributions)
        .where(eq(contributions.id, idParsed.data.id))
        .limit(1);
      if (!contribution) throw notFound('Contribution not found');
      // Fail closed: no audit record, no PII. A reveal that cannot be
      // attributed must not happen.
      const audited = await writeAudit(request, {
        adminId: request.user.sub,
        action: 'contribution.reveal_pii',
        entityType: 'contribution',
        entityId: contribution.id,
        metadata: { reference: contribution.reference },
      });
      if (!audited) {
        throw new ApiError(
          500,
          'AUDIT_UNAVAILABLE',
          'Contact details could not be revealed right now. Please try again.',
        );
      }
      return {
        id: contribution.id,
        phone: contribution.contributorPhone,
        email: contribution.contributorEmail,
      };
    },
  );
}
