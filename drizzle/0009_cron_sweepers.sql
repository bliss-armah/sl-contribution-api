-- Edge port Phase A6: pg_cron sweepers + cutover.
--
-- cron_leases is the single-flight lock for internal jobs: Edge
-- isolates recycle and pg_cron can overlap a manual invoke, so each
-- job atomically claims a lease row before doing work and releases
-- it after; a crashed run's lease simply expires. Same Supabase
-- hardening as 0006/0007: RLS on, no client-role grants.
CREATE TABLE IF NOT EXISTS public.cron_leases (
  job text PRIMARY KEY,
  token text NOT NULL,
  locked_until timestamptz NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
--> statement-breakpoint
DO $$
DECLARE
  r text;
BEGIN
  EXECUTE 'ALTER TABLE public.cron_leases ENABLE ROW LEVEL SECURITY';
  EXECUTE 'REVOKE ALL ON TABLE public.cron_leases FROM PUBLIC';
  FOREACH r IN ARRAY ARRAY['anon', 'authenticated']
  LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('REVOKE ALL ON TABLE public.cron_leases FROM %I', r);
    END IF;
  END LOOP;
END $$;
--> statement-breakpoint
-- Schedules + invoke function, Supabase only. Guarded so plain local
-- Postgres (no vault/net/cron schemas, extensions unavailable)
-- migrates as a no-op, same pattern as 0008.
--
-- The cron secret itself is NOT in this migration: it is generated
-- operationally, stored as the Edge Function secret SL_CRON_SECRET
-- and as the Vault secret 'sl_cron_secret'. sl_cron_invoke reads it
-- from Vault at call time, so cron.job rows never carry the value.
-- EXECUTE is revoked from PUBLIC/anon/authenticated: PostgREST must
-- not be able to trigger jobs; only pg_cron (postgres) calls it.
DO $$
DECLARE
  r text;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'vault') THEN
    RETURN;
  END IF;

  IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'pg_net') THEN
    CREATE EXTENSION IF NOT EXISTS pg_net;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'pg_cron') THEN
    CREATE EXTENSION IF NOT EXISTS pg_cron;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'net')
     OR NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'cron') THEN
    RETURN;
  END IF;

  CREATE OR REPLACE FUNCTION public.sl_cron_invoke(job text)
  RETURNS bigint
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path = ''
  AS $fn$
  DECLARE
    secret text;
    request_id bigint;
  BEGIN
    IF job NOT IN ('sweep', 'reconcile', 'maintenance') THEN
      RAISE EXCEPTION 'unknown cron job';
    END IF;
    SELECT decrypted_secret INTO secret
    FROM vault.decrypted_secrets
    WHERE name = 'sl_cron_secret'
    LIMIT 1;
    IF secret IS NULL OR length(secret) < 32 THEN
      -- Secret not provisioned yet: no-op rather than calling the
      -- endpoint unauthenticated or failing the cron run loudly
      -- every five minutes.
      RETURN NULL;
    END IF;
    SELECT net.http_post(
      url := 'https://iyoigzaozvtdvdrqdicb.supabase.co/functions/v1/api/internal/cron/' || job,
      headers := jsonb_build_object(
        'Content-Type', 'application/json',
        'x-sl-cron-secret', secret
      ),
      body := '{}'::jsonb,
      timeout_milliseconds := 120000
    ) INTO request_id;
    RETURN request_id;
  END;
  $fn$;

  EXECUTE 'REVOKE ALL ON FUNCTION public.sl_cron_invoke(text) FROM PUBLIC';
  FOREACH r IN ARRAY ARRAY['anon', 'authenticated']
  LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format(
        'REVOKE ALL ON FUNCTION public.sl_cron_invoke(text) FROM %I', r);
    END IF;
  END LOOP;

  -- Idempotent (re)scheduling: drop our jobs by name, re-add.
  PERFORM cron.unschedule(jobid)
  FROM cron.job
  WHERE jobname IN ('sl-sweep', 'sl-reconcile', 'sl-maintenance');

  -- Lost-webhook + refund recovery every 5 minutes; the sweeper
  -- itself only touches rows at least SWEEP_MIN_AGE_MINUTES old
  -- (default 10), so cadence bounds recovery latency, not safety.
  PERFORM cron.schedule(
    'sl-sweep', '*/5 * * * *', 'SELECT public.sl_cron_invoke(''sweep'')');
  -- Daily reconciliation report (read-only; mismatches surface in
  -- function logs + admin reconciliation route).
  PERFORM cron.schedule(
    'sl-reconcile', '17 3 * * *',
    'SELECT public.sl_cron_invoke(''reconcile'')');
  -- Daily housekeeping: rate-window prune + avatar orphan sweep.
  PERFORM cron.schedule(
    'sl-maintenance', '43 3 * * *',
    'SELECT public.sl_cron_invoke(''maintenance'')');
END $$;
