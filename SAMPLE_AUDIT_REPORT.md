# Sample Multi-Tenant RLS Audit Report (Demo Schema)

**Target:** `public.client_invoices`, `public.org_members`, `public.organizations`  
**Environment:** PostgreSQL 17 (isolated staging container)

## 1. Findings & Impact
1. **Cross-Tenant Read/Write Leak (`client_invoices`):** Policies checked `auth.uid() IS NOT NULL` instead of org membership. Any authenticated user in Org Alpha could read, insert, or reassign Org Beta invoices.
2. **Self-Escalation (`org_members`):** Missing RLS and broad table grants allowed authenticated users to enumerate tenants or insert themselves into other organizations.
3. **Anonymous Exposure:** Default `PUBLIC`/`anon` grants exposed tenant tables without authentication.

## 2. Hardening Applied (`02_fixed_rls.sql`)
- Revoked `PUBLIC` and `anon` privileges; restricted `authenticated` to least-privilege reads on `organizations` and `org_members`.
- Added `private.is_org_member(uuid)` (`SECURITY DEFINER` with `SET search_path = ''`) to prevent RLS recursion and `search_path` hijacking.
- Enforced `FORCE ROW LEVEL SECURITY` with strict `USING` + `WITH CHECK` policies and composite indexes on `(user_id, org_id)` and `(org_id)`.

## 3. Automated Verification (`03_verify_isolation.sql`)
- **Before fix:** `ERROR: FAIL [Test 1 - Cross-tenant SELECT]: visible=2, beta_leaked=1`
- **After fix:**
  - `PASS [Test 1]: User A sees only Org Alpha (1 row, 0 leaked).`
  - `PASS [Test 2]: Cross-tenant INSERT blocked (42501).`
  - `PASS [Test 3]: Tenant-hopping UPDATE blocked (42501).`
  - `PASS [Test 4]: Self-escalation on org_members blocked (42501).`
  - `PASS [Test 5]: Anon read blocked (42501).`

## 4. Rollback & Scope Limits
- **Rollback:** Re-apply prior policy/grant migration snapshot (`01_vulnerable.sql` in demo) inside a single transaction.
- **Not Checked:** Storage bucket policies, Edge Function JWT handling, and application-layer `service_role` key usage.
