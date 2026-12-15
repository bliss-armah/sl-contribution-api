import {
  bigint,
  boolean,
  check,
  index,
  integer,
  jsonb,
  pgEnum,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';
import { sql } from 'drizzle-orm';

/**
 * Core schema for the Star Legends contribution platform.
 *
 * Money rules baked in:
 * - Every amount is integer pesewas (bigint). Never floats, never cedis.
 * - contributions.amount_pesewas is what the contributor intends to give;
 *   charged_pesewas is the grossed-up amount actually charged
 *   (contributor covers Paystack's 1.95%: ceil(amount / 0.9805)).
 *   Campaign progress counts amount_pesewas, never the grossed-up charge.
 * - ledger_entries is append-only; campaign totals are sums over it,
 *   never a hand-incremented counter.
 * - One Star Legends account receives everything: no subaccounts/splits.
 */

export const campaignStatus = pgEnum('campaign_status', [
  'draft',
  'active',
  'paused',
  'closed',
  'cancelled',
]);

export const contributionStatus = pgEnum('contribution_status', [
  'initiated',
  'pending',
  'success',
  'failed',
  'abandoned',
  'refunded',
]);

export const paymentTransactionStatus = pgEnum('payment_transaction_status', [
  'initiated',
  'pending',
  'success',
  'failed',
  'abandoned',
  'refunded',
]);

export const ledgerEntryType = pgEnum('ledger_entry_type', [
  'gross', // full charged amount, positive
  'provider_fee', // Paystack fee, negative
  'net', // amount credited to the drive, positive
  'refund', // money returned to contributor, negative (full charged amount)
  // Reversal of the 'net' credit when a contribution is refunded,
  // negative. A refund writes refund (-charged) + net_reversal (-net);
  // the provider_fee entry stays: Paystack keeps its fee on refunds, so
  // the fee is a sunk cost and the platform is out exactly that fee.
  // See lib/refunds.ts for the full accounting note.
  'net_reversal',
]);

/**
 * Maker-checker refund lifecycle (Phase 3):
 * pending (requested, awaiting a second admin) -> processing (claimed
 * by the approver; POST /refund only QUEUES at Paystack, so the row
 * stays processing until a matched refund.processed webhook or the
 * refund sweeper confirms) -> processed | failed.
 * failed is retryable: approve again re-claims it. rejected is terminal
 * (the checker said no). 'approved' is kept for parity with the state
 * machine spec; the claim transition goes straight pending->processing
 * so approval and the provider call cannot drift apart.
 */
export const refundStatus = pgEnum('refund_status', [
  'pending',
  'approved',
  'processing',
  'processed',
  'rejected',
  'failed',
]);

export const disputeStatus = pgEnum('dispute_status', [
  'open',
  'resolved_won',
  'resolved_lost',
]);

const timestamps = {
  createdAt: timestamp('created_at', { withTimezone: true })
    .notNull()
    .defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true })
    .notNull()
    .defaultNow(),
};

export const admins = pgTable('admins', {
  id: uuid('id').primaryKey().defaultRandom(),
  email: text('email').notNull().unique(),
  passwordHash: text('password_hash').notNull(),
  displayName: text('display_name').notNull(),
  totpSecret: text('totp_secret'),
  isActive: boolean('is_active').notNull().default(true),
  ...timestamps,
});

/**
 * Contributor accounts (Phase 4). Separate from admins: a user token
 * (role "user") can never act as an admin and vice versa. Email is
 * stored lowercased by the API and unique case-insensitively via the
 * lower(email) index below; username is a lowercase slug
 * (^[a-z0-9_]{3,30}$), unique, shown on leaderboards/public profile.
 * leaderboard_opt_out defaults false: presence is visible by default,
 * opting out hides the user from boards and nulls their public total.
 * Anonymous contributions never appear on boards regardless.
 */
export const users = pgTable(
  'users',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    email: text('email').notNull(),
    passwordHash: text('password_hash').notNull(),
    displayName: text('display_name').notNull(),
    username: text('username').notNull(),
    avatarUrl: text('avatar_url'),
    leaderboardOptOut: boolean('leaderboard_opt_out').notNull().default(false),
    isActive: boolean('is_active').notNull().default(true),
    // Bumped on password change; user JWTs carry it as the `tv`
    // claim and authenticateUser rejects a stale tv, so changing a
    // password revokes every previously issued token (Phase 4
    // review). Tokens minted before tv existed read as tv=0.
    tokenVersion: integer('token_version').notNull().default(0),
    ...timestamps,
  },
  (table) => [
    uniqueIndex('users_email_lower_uidx').on(sql`lower(${table.email})`),
    uniqueIndex('users_username_uidx').on(table.username),
    check(
      'users_username_format',
      sql`${table.username} ~ '^[a-z0-9_]{3,30}$'`,
    ),
    check('users_email_lowercase', sql`${table.email} = lower(${table.email})`),
  ],
);

export const campaigns = pgTable(
  'campaigns',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    slug: text('slug').notNull().unique(),
    title: text('title').notNull(),
    story: text('story').notNull(),
    photoUrl: text('photo_url'),
    category: text('category'),
    targetPesewas: bigint('target_pesewas', { mode: 'number' }).notNull(),
    currency: text('currency').notNull().default('GHS'),
    status: campaignStatus('status').notNull().default('draft'),
    deadline: timestamp('deadline', { withTimezone: true }),
    // Who the drive is publicly for, when it names a beneficiary.
    // Settlement still goes to the single Star Legends account.
    beneficiaryName: text('beneficiary_name'),
    createdByAdminId: uuid('created_by_admin_id')
      .notNull()
      .references(() => admins.id),
    closedAt: timestamp('closed_at', { withTimezone: true }),
    ...timestamps,
  },
  (table) => [
    index('campaigns_status_idx').on(table.status),
    check('campaigns_target_positive', sql`${table.targetPesewas} > 0`),
    check('campaigns_currency_ghs', sql`${table.currency} = 'GHS'`),
  ],
);

export const campaignUpdates = pgTable(
  'campaign_updates',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    campaignId: uuid('campaign_id')
      .notNull()
      .references(() => campaigns.id, { onDelete: 'cascade' }),
    authorAdminId: uuid('author_admin_id')
      .notNull()
      .references(() => admins.id),
    title: text('title').notNull(),
    body: text('body').notNull(),
    ...timestamps,
  },
  (table) => [index('campaign_updates_campaign_idx').on(table.campaignId)],
);

export const contributions = pgTable(
  'contributions',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    campaignId: uuid('campaign_id')
      .notNull()
      .references(() => campaigns.id),
    // Phase 4: set when the contributor was logged in (or later claimed
    // the guest contribution). Null = guest; guest contribution stays
    // a first-class path, an account is an upgrade, never a wall.
    userId: uuid('user_id').references(() => users.id),
    // Our reference, sent to Paystack. Unique so a retry or duplicate
    // webhook can never double-count toward the target.
    reference: text('reference').notNull().unique(),
    idempotencyKey: text('idempotency_key').notNull().unique(),
    contributorName: text('contributor_name').notNull(),
    contributorPhone: text('contributor_phone').notNull(),
    contributorEmail: text('contributor_email'),
    // Anonymous = hidden from the public contributor list.
    isAnonymous: boolean('is_anonymous').notNull().default(false),
    message: text('message'),
    amountPesewas: bigint('amount_pesewas', { mode: 'number' }).notNull(),
    chargedPesewas: bigint('charged_pesewas', { mode: 'number' }).notNull(),
    currency: text('currency').notNull().default('GHS'),
    status: contributionStatus('status').notNull().default('initiated'),
    paidAt: timestamp('paid_at', { withTimezone: true }),
    ...timestamps,
  },
  (table) => [
    index('contributions_campaign_status_idx').on(
      table.campaignId,
      table.status,
    ),
    index('contributions_user_status_idx').on(table.userId, table.status),
    check('contributions_amount_positive', sql`${table.amountPesewas} > 0`),
    check(
      'contributions_charged_covers_amount',
      sql`${table.chargedPesewas} >= ${table.amountPesewas}`,
    ),
    check('contributions_currency_ghs', sql`${table.currency} = 'GHS'`),
  ],
);

export const paymentTransactions = pgTable(
  'payment_transactions',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    contributionId: uuid('contribution_id')
      .notNull()
      .references(() => contributions.id),
    provider: text('provider').notNull().default('paystack'),
    providerReference: text('provider_reference').notNull().unique(),
    channel: text('channel'), // mobile_money, card, bank, ...
    // Paystack hosted-checkout URL from transaction/initialize. Stored
    // so an Idempotency-Key replay returns the same checkout instead
    // of initializing (and charging) a second transaction.
    authorizationUrl: text('authorization_url'),
    status: paymentTransactionStatus('status').notNull().default('initiated'),
    chargedPesewas: bigint('charged_pesewas', { mode: 'number' }).notNull(),
    // Actuals from Paystack's transaction record, never our estimate.
    providerFeePesewas: bigint('provider_fee_pesewas', { mode: 'number' }),
    netPesewas: bigint('net_pesewas', { mode: 'number' }),
    currency: text('currency').notNull().default('GHS'),
    rawResponse: jsonb('raw_response'),
    verifiedAt: timestamp('verified_at', { withTimezone: true }),
    ...timestamps,
  },
  (table) => [
    index('payment_transactions_contribution_idx').on(table.contributionId),
    check(
      'payment_transactions_charged_positive',
      sql`${table.chargedPesewas} > 0`,
    ),
  ],
);

export const ledgerEntries = pgTable(
  'ledger_entries',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    campaignId: uuid('campaign_id')
      .notNull()
      .references(() => campaigns.id),
    contributionId: uuid('contribution_id').references(() => contributions.id),
    entryType: ledgerEntryType('entry_type').notNull(),
    // Signed pesewas: gross/net positive, provider_fee/refund negative.
    amountPesewas: bigint('amount_pesewas', { mode: 'number' }).notNull(),
    currency: text('currency').notNull().default('GHS'),
    metadata: jsonb('metadata'),
    // Append-only: created_at only, no updated_at, rows are never edited.
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (table) => [
    index('ledger_entries_campaign_idx').on(table.campaignId, table.entryType),
    index('ledger_entries_contribution_idx').on(table.contributionId),
    // One entry of each type per contribution: a duplicate webhook can
    // never double-write gross/fee/net. (contribution_id is nullable
    // for future campaign-level entries; Postgres treats NULLs as
    // distinct, so those are not constrained by this index.)
    uniqueIndex('ledger_entries_contribution_type_uidx').on(
      table.contributionId,
      table.entryType,
    ),
    check('ledger_entries_amount_nonzero', sql`${table.amountPesewas} <> 0`),
  ],
);

export const refunds = pgTable(
  'refunds',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    contributionId: uuid('contribution_id')
      .notNull()
      .references(() => contributions.id),
    paymentTransactionId: uuid('payment_transaction_id').references(
      () => paymentTransactions.id,
    ),
    // Full charged amount returned to the contributor (contributor
    // covered the fee on top, so they get the whole charge back; the
    // fee Paystack keeps comes out of the platform, see feeKeptPesewas).
    amountPesewas: bigint('amount_pesewas', { mode: 'number' }).notNull(),
    // Original provider fee Paystack kept on the refund (sunk cost),
    // recorded at processing time from the payment transaction actuals.
    feeKeptPesewas: bigint('fee_kept_pesewas', { mode: 'number' }),
    providerRefundId: text('provider_refund_id'),
    // OUR stable idempotency reference for this refund row, generated
    // at request time and sent as `reference` on every POST /refund
    // attempt (including retries after a failure). Paystack dedupes /
    // 409s on it, and the refund sweeper fetches by it, so a timeout
    // after Paystack acted can never become a second refund.
    providerReference: text('provider_reference').unique(),
    // Reference Paystack returned for the refund, when it sends one
    // (may echo providerReference). Webhooks must match the stored
    // provider id and/or one of these references to finalize.
    providerRefundReference: text('provider_refund_reference').unique(),
    // Last provider-side state reported for a queued refund
    // (pending | processing | needs-attention | processed | failed).
    // Informational: local `status` stays 'processing' until a
    // matched refund.processed webhook or the refund sweeper
    // finalizes; POST /refund only queues.
    providerStatus: text('provider_status'),
    status: refundStatus('status').notNull().default('pending'),
    reason: text('reason').notNull(),
    rejectReason: text('reject_reason'),
    // Generic provider failure note (no secrets/PII); status 'failed'
    // is retryable via approve again.
    failureReason: text('failure_reason'),
    // Maker-checker: one admin requests, a DIFFERENT admin approves
    // (enforced in the route and by the check constraint below).
    initiatedByAdminId: uuid('initiated_by_admin_id')
      .notNull()
      .references(() => admins.id),
    approvedByAdminId: uuid('approved_by_admin_id').references(
      () => admins.id,
    ),
    rejectedByAdminId: uuid('rejected_by_admin_id').references(
      () => admins.id,
    ),
    decidedAt: timestamp('decided_at', { withTimezone: true }),
    completedAt: timestamp('completed_at', { withTimezone: true }),
    ...timestamps,
  },
  (table) => [
    index('refunds_contribution_idx').on(table.contributionId),
    index('refunds_status_idx').on(table.status),
    check('refunds_amount_positive', sql`${table.amountPesewas} > 0`),
    check(
      'refunds_maker_checker_differ',
      sql`${table.approvedByAdminId} IS NULL OR ${table.approvedByAdminId} <> ${table.initiatedByAdminId}`,
    ),
    // At most one live/completed refund per contribution, enforced by
    // the database so two admins racing a request cannot both create
    // one. 'failed' blocks too: it is retryable through approve, so a
    // second request beside it would be a double-refund hazard. Only
    // 'rejected' frees the contribution for a fresh request.
    uniqueIndex('refunds_one_live_per_contribution_uidx')
      .on(table.contributionId)
      .where(
        sql`${table.status} IN ('pending', 'approved', 'processing', 'processed', 'failed')`,
      ),
  ],
);

/**
 * Platform-wide settings (Phase 3 kill switch). Key/value jsonb so new
 * toggles do not need a migration each. Known keys:
 * - 'contributions_enabled': boolean. Absent row = enabled (default).
 */
export const platformSettings = pgTable('platform_settings', {
  key: text('key').primaryKey(),
  value: jsonb('value').notNull(),
  updatedByAdminId: uuid('updated_by_admin_id').references(() => admins.id),
  ...timestamps,
});

/**
 * Paystack charge disputes (chargebacks), recorded from webhooks.
 * Recording only: a dispute create never auto-reverses the ledger;
 * admins decide, and resolved_lost is reconciled by hand/refund flow.
 */
export const disputes = pgTable(
  'disputes',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    provider: text('provider').notNull().default('paystack'),
    providerDisputeId: text('provider_dispute_id').unique(),
    transactionReference: text('transaction_reference'),
    contributionId: uuid('contribution_id').references(
      () => contributions.id,
    ),
    amountPesewas: bigint('amount_pesewas', { mode: 'number' }),
    currency: text('currency').notNull().default('GHS'),
    reason: text('reason'),
    status: disputeStatus('status').notNull().default('open'),
    resolution: text('resolution'),
    raw: jsonb('raw'),
    resolvedAt: timestamp('resolved_at', { withTimezone: true }),
    ...timestamps,
  },
  (table) => [
    index('disputes_reference_idx').on(table.transactionReference),
    index('disputes_status_idx').on(table.status),
  ],
);

export const webhookEvents = pgTable(
  'webhook_events',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    provider: text('provider').notNull().default('paystack'),
    eventId: text('event_id').unique(),
    eventType: text('event_type').notNull(),
    providerReference: text('provider_reference'),
    // SHA-256 of the raw request body. With provider + event_type this
    // is the dedupe key: Paystack retries deliver byte-identical
    // payloads, so a retry collides here instead of reprocessing.
    payloadHash: text('payload_hash'),
    payload: jsonb('payload').notNull(),
    signatureValid: boolean('signature_valid'),
    processedAt: timestamp('processed_at', { withTimezone: true }),
    processingError: text('processing_error'),
    receivedAt: timestamp('received_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (table) => [
    index('webhook_events_reference_idx').on(table.providerReference),
    index('webhook_events_unprocessed_idx').on(table.processedAt),
    uniqueIndex('webhook_events_dedupe_uidx').on(
      table.provider,
      table.eventType,
      table.payloadHash,
    ),
  ],
);

export const auditLog = pgTable(
  'audit_log',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    adminId: uuid('admin_id').references(() => admins.id),
    action: text('action').notNull(),
    entityType: text('entity_type').notNull(),
    entityId: uuid('entity_id'),
    metadata: jsonb('metadata'),
    ipAddress: text('ip_address'),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (table) => [
    index('audit_log_admin_idx').on(table.adminId),
    index('audit_log_entity_idx').on(table.entityType, table.entityId),
  ],
);

/**
 * DB-backed fixed-window rate limits (Edge port Phase A2 review).
 * Edge isolates recycle per request, so in-memory limiters reset
 * constantly; the window state lives here and is incremented
 * atomically. Keys are namespaced strings (route+IP, account
 * failure keys); no PII beyond the email/IP already in the key.
 */
export const rateLimitWindows = pgTable(
  'rate_limit_windows',
  {
    key: text('key').primaryKey(),
    count: integer('count').notNull().default(0),
    windowStart: timestamp('window_start', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (table) => [index('rate_limit_windows_start_idx').on(table.windowStart)],
);

export type Admin = typeof admins.$inferSelect;
export type User = typeof users.$inferSelect;
export type Campaign = typeof campaigns.$inferSelect;
export type CampaignUpdate = typeof campaignUpdates.$inferSelect;
export type Contribution = typeof contributions.$inferSelect;
export type PaymentTransaction = typeof paymentTransactions.$inferSelect;
export type LedgerEntry = typeof ledgerEntries.$inferSelect;
export type Refund = typeof refunds.$inferSelect;
export type PlatformSetting = typeof platformSettings.$inferSelect;
export type Dispute = typeof disputes.$inferSelect;
export type WebhookEvent = typeof webhookEvents.$inferSelect;
export type AuditLogEntry = typeof auditLog.$inferSelect;
