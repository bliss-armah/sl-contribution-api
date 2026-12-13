-- Stable per-refund idempotency reference (sent as `reference` on
-- every POST /refund attempt) + last provider-side state for queued
-- refunds. Existing rows are backfilled from their id so a retry or
-- sweeper fetch always has a reference; the value only needs to be
-- unique and stable, never reused for another refund.
ALTER TABLE "refunds" ADD COLUMN "provider_reference" text;--> statement-breakpoint
ALTER TABLE "refunds" ADD COLUMN "provider_status" text;--> statement-breakpoint
ALTER TABLE "refunds" ADD CONSTRAINT "refunds_provider_reference_unique" UNIQUE("provider_reference");
--> statement-breakpoint
UPDATE "refunds" SET "provider_reference" = 'sl_refund_' || replace("id"::text, '-', '') WHERE "provider_reference" IS NULL;
