-- Avatar storage (Edge port Phase A5): private Supabase Storage
-- bucket. No storage.objects policies are created, so anon and
-- authenticated roles have no read/write access at all; the Edge
-- Function uploads/deletes/serves with the service-role key and
-- keeps Fastify's /uploads/avatars/:file shape + serving headers.
-- Guarded so local (non-Supabase) Postgres migrates as a no-op.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'storage') THEN
    INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
    VALUES (
      'avatars',
      'avatars',
      false,
      2097152,
      ARRAY['image/jpeg', 'image/png', 'image/webp']
    )
    ON CONFLICT (id) DO UPDATE SET
      public = false,
      file_size_limit = 2097152,
      allowed_mime_types = ARRAY['image/jpeg', 'image/png', 'image/webp'];
  END IF;
END $$;
