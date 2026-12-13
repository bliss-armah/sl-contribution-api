import {
  bigint,
  boolean,
  check,
  index,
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
  'refund', // money returned to contributor, negative
]);

export const refundStatus = pgEnum('refund_status', [
  'pending',
  'processing',
  'success',
  'failed',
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
    amountPesewas: bigint('amount_pesewas', { mode: 'number' }).notNull(),
    providerRefundReference: text('provider_refund_reference').unique(),
    status: refundStatus('status').notNull().default('pending'),
    reason: text('reason').notNull(),
    // Maker-checker: one admin initiates, another approves.
    initiatedByAdminId: uuid('initiated_by_admin_id')
      .notNull()
      .references(() => admins.id),
    approvedByAdminId: uuid('approved_by_admin_id').references(
      () => admins.id,
    ),
    completedAt: timestamp('completed_at', { withTimezone: true }),
    ...timestamps,
  },
  (table) => [
    index('refunds_contribution_idx').on(table.contributionId),
    check('refunds_amount_positive', sql`${table.amountPesewas} > 0`),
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

export type Admin = typeof admins.$inferSelect;
export type Campaign = typeof campaigns.$inferSelect;
export type CampaignUpdate = typeof campaignUpdates.$inferSelect;
export type Contribution = typeof contributions.$inferSelect;
export type PaymentTransaction = typeof paymentTransactions.$inferSelect;
export type LedgerEntry = typeof ledgerEntries.$inferSelect;
export type Refund = typeof refunds.$inferSelect;
export type WebhookEvent = typeof webhookEvents.$inferSelect;
export type AuditLogEntry = typeof auditLog.$inferSelect;
