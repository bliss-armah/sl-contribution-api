-- Supabase hardening: the public schema is exposed through PostgREST,
-- so every app table gets RLS enabled with no policies (deny all for
-- anon/authenticated) and all client-role privileges revoked. The
-- Fastify API connects as the table owner (postgres on Supabase) and
-- bypasses RLS; it is the only data path. Role revokes are guarded so
-- this migration also runs on plain local Postgres, where the
-- Supabase anon/authenticated roles do not exist.
DO $$
DECLARE
  t text;
  r text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'admins', 'users', 'campaigns', 'campaign_updates',
    'contributions', 'payment_transactions', 'ledger_entries',
    'refunds', 'platform_settings', 'disputes', 'webhook_events',
    'audit_log'
  ]
  LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC', t);
    FOREACH r IN ARRAY ARRAY['anon', 'authenticated']
    LOOP
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
        EXECUTE format('REVOKE ALL ON TABLE public.%I FROM %I', t, r);
      END IF;
    END LOOP;
  END LOOP;

  FOREACH r IN ARRAY ARRAY['anon', 'authenticated']
  LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format(
        'REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %I', r);
      EXECUTE format(
        'ALTER DEFAULT PRIVILEGES IN SCHEMA public '
        'REVOKE ALL ON TABLES FROM %I', r);
      EXECUTE format(
        'ALTER DEFAULT PRIVILEGES IN SCHEMA public '
        'REVOKE ALL ON SEQUENCES FROM %I', r);
    END IF;
  END LOOP;
END $$;
