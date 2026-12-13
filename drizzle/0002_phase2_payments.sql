ALTER TABLE "payment_transactions" ADD COLUMN "authorization_url" text;--> statement-breakpoint
ALTER TABLE "webhook_events" ADD COLUMN "payload_hash" text;--> statement-breakpoint
CREATE UNIQUE INDEX "ledger_entries_contribution_type_uidx" ON "ledger_entries" USING btree ("contribution_id","entry_type");--> statement-breakpoint
CREATE UNIQUE INDEX "webhook_events_dedupe_uidx" ON "webhook_events" USING btree ("provider","event_type","payload_hash");