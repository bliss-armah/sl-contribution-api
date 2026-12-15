-- DB-backed fixed-window rate limits for the Edge Functions port:
-- isolates recycle, so in-memory windows reset per request. Same
-- Supabase hardening as 0006: RLS on, no client-role grants.
CREATE TABLE IF NOT EXISTS public.rate_limit_windows (
  key text PRIMARY KEY,
  count integer NOT NULL DEFAULT 0,
  window_start timestamptz NOT NULL DEFAULT now()
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS rate_limit_windows_start_idx
  ON public.rate_limit_windows (window_start);
--> statement-breakpoint
DO $$
DECLARE
  r text;
BEGIN
  EXECUTE 'ALTER TABLE public.rate_limit_windows ENABLE ROW LEVEL SECURITY';
  EXECUTE 'REVOKE ALL ON TABLE public.rate_limit_windows FROM PUBLIC';
  FOREACH r IN ARRAY ARRAY['anon', 'authenticated']
  LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format(
        'REVOKE ALL ON TABLE public.rate_limit_windows FROM %I', r);
    END IF;
  END LOOP;
END $$;
