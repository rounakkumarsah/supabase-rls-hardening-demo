# Supabase Multi-Tenant RLS Hardening Demo

A minimal, reproducible PostgreSQL / Supabase Row-Level Security (RLS) hardening pattern showing how common "authenticated-only" policies leak tenant data, how to lock them down without breaking performance, and how to prove isolation with automated SQL tests.

![RLS Verification Demo](./demo.gif)

## Vulnerabilities Demonstrated (`01_vulnerable.sql`)
1. **Authentication != Authorization:** RLS is enabled on `client_invoices`, but policies only check `auth.uid() IS NOT NULL`. Any logged-in user in **Org Alpha** can read, modify, or insert invoices belonging to **Org Beta**.
2. **Unprotected Membership Table:** `org_members` has no RLS and broad table grants, allowing any authenticated user to enumerate tenants or insert themselves into another organization.
3. **Anonymous Exposure:** Broad default `GRANT` statements expose tenant tables to the `anon` role.

## Hardening Applied (`02_fixed_rls.sql`)
- **Least-Privilege Grants:** Revokes all privileges from `PUBLIC` and `anon`; restricts `authenticated` to read-only on `organizations` and `org_members` (membership mutations stay server-side via service role).
- **Safe Membership Check:** Uses a `private.is_org_member(uuid)` `SECURITY DEFINER` function with `SET search_path = ''` to prevent both RLS infinite recursion and `search_path` hijacking.
- **Strict `USING` + `WITH CHECK`:** Blocks cross-tenant reads, IDOR inserts, and tenant-hopping updates (`org_id` reassignment).
- **FORCE RLS + Indexing:** Enforces RLS on all tenant tables and adds `(user_id, org_id)` and `(org_id)` indexes so policy checks don't degrade into full table scans.

## Run Locally (PostgreSQL 17 via Docker)

```bash
# 1. Start a disposable Postgres container
docker run --name rls-demo -e POSTGRES_PASSWORD=postgres -d -p 5439:5432 postgres:17

# 2. Load vulnerable schema and watch the isolation test FAIL
psql postgres://postgres:postgres@localhost:5439/postgres -v ON_ERROR_STOP=1 -f 01_vulnerable.sql
psql postgres://postgres:postgres@localhost:5439/postgres -v ON_ERROR_STOP=1 -f 03_verify_isolation.sql
# Expected: ERROR: FAIL [Test 1 - Cross-tenant SELECT]: visible=2, beta_leaked=1

# 3. Apply hardening migration and re-run verification
psql postgres://postgres:postgres@localhost:5439/postgres -v ON_ERROR_STOP=1 -f 02_fixed_rls.sql
psql postgres://postgres:postgres@localhost:5439/postgres -v ON_ERROR_STOP=1 -f 03_verify_isolation.sql
# Expected: PASS [Test 1] through PASS [Test 5]

# 4. Clean up
docker rm -f rls-demo
