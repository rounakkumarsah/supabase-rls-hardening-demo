-- 02_fixed_rls.sql
-- Hardens multi-tenant isolation with least-privilege grants, FORCE RLS,
-- a search_path-locked membership helper, and supporting indexes.

-- 1. Drop overly permissive policies
DROP POLICY IF EXISTS "broken_read_any_authenticated" ON public.client_invoices;
DROP POLICY IF EXISTS "broken_write_any_authenticated" ON public.client_invoices;

-- 2. Revoke default/anon access and apply least-privilege grants
REVOKE ALL ON public.organizations, public.org_members, public.client_invoices FROM PUBLIC, anon, authenticated;

GRANT SELECT ON public.organizations TO authenticated;
GRANT SELECT ON public.org_members TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.client_invoices TO authenticated;

-- 3. Performance indexes for RLS predicates (prevents sequential scans under load)
CREATE INDEX IF NOT EXISTS idx_org_members_user_org
  ON public.org_members (user_id, org_id);

CREATE INDEX IF NOT EXISTS idx_client_invoices_org_id
  ON public.client_invoices (org_id);

-- 4. Private SECURITY DEFINER helper (avoids RLS recursion & search_path hijacking)
CREATE SCHEMA IF NOT EXISTS private;
REVOKE ALL ON SCHEMA private FROM PUBLIC, anon;
GRANT USAGE ON SCHEMA private TO authenticated;

CREATE OR REPLACE FUNCTION private.is_org_member(target_org_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.org_members m
    WHERE m.org_id = target_org_id
      AND m.user_id = auth.uid()
  );
$$;

REVOKE ALL ON FUNCTION private.is_org_member(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION private.is_org_member(uuid) TO authenticated;

-- 5. Enable and FORCE RLS on all tenant tables
ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organizations FORCE ROW LEVEL SECURITY;

ALTER TABLE public.org_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.org_members FORCE ROW LEVEL SECURITY;

ALTER TABLE public.client_invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.client_invoices FORCE ROW LEVEL SECURITY;

-- 6. Strict tenant-scoped policies
CREATE POLICY "organizations_select_member_only"
  ON public.organizations
  FOR SELECT
  TO authenticated
  USING (private.is_org_member(id));

CREATE POLICY "org_members_select_own_rows"
  ON public.org_members
  FOR SELECT
  TO authenticated
  USING (user_id = auth.uid());

CREATE POLICY "invoices_select_member_only"
  ON public.client_invoices
  FOR SELECT
  TO authenticated
  USING (private.is_org_member(org_id));

CREATE POLICY "invoices_insert_member_and_creator"
  ON public.client_invoices
  FOR INSERT
  TO authenticated
  WITH CHECK (
    private.is_org_member(org_id)
    AND created_by = auth.uid()
  );

CREATE POLICY "invoices_update_member_no_tenant_hop"
  ON public.client_invoices
  FOR UPDATE
  TO authenticated
  USING (private.is_org_member(org_id))
  WITH CHECK (private.is_org_member(org_id));

CREATE POLICY "invoices_delete_member_only"
  ON public.client_invoices
  FOR DELETE
  TO authenticated
  USING (private.is_org_member(org_id));