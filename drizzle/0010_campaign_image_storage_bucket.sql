-- Campaign image storage: private Supabase Storage bucket, same
-- discipline as avatars (0008). No storage.objects policies, so anon
-- and authenticated have no access; the Edge Function uploads and
-- serves with the service-role key via /uploads/campaigns/:file.
-- Guarded so local (non-Supabase) Postgres migrates as a no-op.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'storage') THEN
    INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
    VALUES (
      'campaigns',
      'campaigns',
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
