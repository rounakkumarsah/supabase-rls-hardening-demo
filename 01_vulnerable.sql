-- 01_vulnerable.sql
-- Simulates a common multi-tenant Supabase setup with broken RLS policies.

-- Minimal local emulation of Supabase auth roles & auth.uid()
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    CREATE ROLE anon NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN;
  END IF;
END $$;

CREATE SCHEMA IF NOT EXISTS auth;
CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('request.jwt.claim.sub', true), '')::uuid;
$$;

GRANT USAGE ON SCHEMA auth TO anon, authenticated;
GRANT EXECUTE ON FUNCTION auth.uid() TO anon, authenticated;
GRANT USAGE ON SCHEMA public TO anon, authenticated;

-- Multi-tenant tables
DROP TABLE IF EXISTS public.client_invoices CASCADE;
DROP TABLE IF EXISTS public.org_members CASCADE;
DROP TABLE IF EXISTS public.organizations CASCADE;

CREATE TABLE public.organizations (
  id uuid PRIMARY KEY,
  name text NOT NULL
);

CREATE TABLE public.org_members (
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  role text NOT NULL CHECK (role IN ('owner', 'member')),
  PRIMARY KEY (org_id, user_id)
);

CREATE TABLE public.client_invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  amount_cents integer NOT NULL CHECK (amount_cents > 0),
  customer_email text NOT NULL,
  created_by uuid NOT NULL
);

-- Overly broad table grants (common default misconfiguration)
GRANT SELECT, INSERT, UPDATE, DELETE ON public.organizations TO authenticated, anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.org_members TO authenticated, anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.client_invoices TO authenticated, anon;

-- Seed two isolated tenants
INSERT INTO public.organizations (id, name) VALUES
  ('11111111-1111-1111-1111-111111111111', 'Org Alpha'),
  ('22222222-2222-2222-2222-222222222222', 'Org Beta');

INSERT INTO public.org_members (org_id, user_id, role) VALUES
  ('11111111-1111-1111-1111-111111111111', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'owner'),
  ('22222222-2222-2222-2222-222222222222', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'owner');

INSERT INTO public.client_invoices (id, org_id, amount_cents, customer_email, created_by) VALUES
  ('10000000-0000-0000-0000-000000000001', '11111111-1111-1111-1111-111111111111', 25000, 'billing@alpha.test', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'),
  ('20000000-0000-0000-0000-000000000002', '22222222-2222-2222-2222-222222222222', 99000, 'cfo@beta.test', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb');

-- VULNERABILITY 1: RLS enabled on invoices, but policies only check "is logged in", not tenant membership.
ALTER TABLE public.client_invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY "broken_read_any_authenticated"
  ON public.client_invoices
  FOR SELECT
  TO authenticated
  USING (auth.uid() IS NOT NULL);

CREATE POLICY "broken_write_any_authenticated"
  ON public.client_invoices
  FOR ALL
  TO authenticated
  USING (auth.uid() IS NOT NULL)
  WITH CHECK (auth.uid() IS NOT NULL);

-- VULNERABILITY 2: org_members and organizations have NO RLS enabled.
-- Any authenticated user can read all memberships or insert themselves into Org Beta.