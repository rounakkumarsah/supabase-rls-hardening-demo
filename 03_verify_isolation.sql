-- 03_verify_isolation.sql
-- Automated negative/positive RLS verification suite.
-- Fails immediately with an exception if any tenant boundary leaks.

-- TEST 1: User A (Org Alpha) must only see Org Alpha invoices (0 rows from Org Beta)
DO $$
DECLARE
  visible_count integer;
  beta_count integer;
BEGIN
  PERFORM set_config('request.jwt.claim.sub', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
  SET LOCAL ROLE authenticated;

  SELECT count(*) INTO visible_count FROM public.client_invoices;
  SELECT count(*) INTO beta_count
  FROM public.client_invoices
  WHERE org_id = '22222222-2222-2222-2222-222222222222';

  RESET ROLE;

  IF visible_count <> 1 OR beta_count <> 0 THEN
    RAISE EXCEPTION 'FAIL [Test 1 - Cross-tenant SELECT]: visible=%, beta_leaked=%', visible_count, beta_count;
  END IF;
  RAISE NOTICE 'PASS [Test 1]: User A sees only Org Alpha (1 row, 0 leaked).';
END $$;

-- TEST 2: User A must NOT be able to INSERT an invoice into Org Beta (IDOR)
DO $$
BEGIN
  PERFORM set_config('request.jwt.claim.sub', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
  SET LOCAL ROLE authenticated;

  BEGIN
    INSERT INTO public.client_invoices (id, org_id, amount_cents, customer_email, created_by)
    VALUES (
      '30000000-0000-0000-0000-000000000003',
      '22222222-2222-2222-2222-222222222222',
      50000,
      'attacker@alpha.test',
      'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
    );
    RESET ROLE;
    RAISE EXCEPTION 'FAIL [Test 2 - Cross-tenant INSERT]: Insert into Org Beta unexpectedly succeeded.';
  EXCEPTION
    WHEN insufficient_privilege THEN
      RESET ROLE;
      RAISE NOTICE 'PASS [Test 2]: Cross-tenant INSERT blocked (42501).';
  END;
END $$;

-- TEST 3: User A must NOT be able to UPDATE their invoice's org_id to Org Beta (Tenant Hopping)
DO $$
BEGIN
  PERFORM set_config('request.jwt.claim.sub', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
  SET LOCAL ROLE authenticated;

  BEGIN
    UPDATE public.client_invoices
    SET org_id = '22222222-2222-2222-2222-222222222222'
    WHERE id = '10000000-0000-0000-0000-000000000001';
    RESET ROLE;
    RAISE EXCEPTION 'FAIL [Test 3 - Tenant-hopping UPDATE]: Moving invoice to Org Beta succeeded.';
  EXCEPTION
    WHEN insufficient_privilege THEN
      RESET ROLE;
      RAISE NOTICE 'PASS [Test 3]: Tenant-hopping UPDATE blocked (42501).';
  END;
END $$;

-- TEST 4: User A must NOT be able to self-insert into Org Beta in org_members
DO $$
BEGIN
  PERFORM set_config('request.jwt.claim.sub', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
  SET LOCAL ROLE authenticated;

  BEGIN
    INSERT INTO public.org_members (org_id, user_id, role)
    VALUES ('22222222-2222-2222-2222-222222222222', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'owner');
    RESET ROLE;
    RAISE EXCEPTION 'FAIL [Test 4 - Membership Escalation]: User A added themselves to Org Beta.';
  EXCEPTION
    WHEN insufficient_privilege THEN
      RESET ROLE;
      RAISE NOTICE 'PASS [Test 4]: Self-escalation on org_members blocked (42501).';
  END;
END $$;

-- TEST 5: Anonymous role must have zero access to client_invoices
DO $$
BEGIN
  SET LOCAL ROLE anon;

  BEGIN
    PERFORM 1 FROM public.client_invoices;
    RESET ROLE;
    RAISE EXCEPTION 'FAIL [Test 5 - Anon Access]: anon role was able to query client_invoices.';
  EXCEPTION
    WHEN insufficient_privilege THEN
      RESET ROLE;
      RAISE NOTICE 'PASS [Test 5]: Anon read blocked (42501).';
  END;
END $$;