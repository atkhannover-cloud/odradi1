-- Odradi public-data security migration
-- Apply this entire script in Supabase SQL Editor before deploying the matching index.html.
-- The script is transactional: any error rolls back all changes.

BEGIN;

-- Public-safe profile projection. The base table remains restricted by RLS.
CREATE OR REPLACE VIEW public.profiles_public
WITH (security_barrier = true) AS
SELECT id, nickname
FROM public.profiles;

GRANT SELECT ON public.profiles_public TO anon, authenticated;

-- Public bids expose a project-scoped pseudonym, not the bidder UUID.
-- Only bids belonging to approved projects are visible through this view.
CREATE OR REPLACE VIEW public.bids_public
WITH (security_barrier = true) AS
SELECT
  b.id,
  b.project_id,
  md5(b.bidder::text || ':' || b.project_id::text) AS bidder_token,
  pr.nickname AS bidder_nickname,
  (b.bidder = auth.uid()) AS is_mine,
  (SELECT AVG(r.stars)::numeric(3,1) FROM public.ratings AS r WHERE r.rated = b.bidder) AS bidder_rating_avg,
  (SELECT COUNT(*)::integer FROM public.ratings AS r WHERE r.rated = b.bidder) AS bidder_rating_count,
  b.price,
  b.created_at
FROM public.bids AS b
JOIN public.projects AS p ON p.id = b.project_id
LEFT JOIN public.profiles AS pr ON pr.id = b.bidder
WHERE p.approved IS TRUE;

GRANT SELECT ON public.bids_public TO anon, authenticated;

-- Public ratings omit the identity of the person who submitted each rating.
CREATE OR REPLACE VIEW public.ratings_public
WITH (security_barrier = true) AS
SELECT r.project_id, r.rated, r.stars
FROM public.ratings AS r
JOIN public.projects AS p ON p.id = r.project_id
WHERE p.approved IS TRUE;

GRANT SELECT ON public.ratings_public TO anon, authenticated;

-- PROFILES: remove the unrestricted public row policy.
DROP POLICY IF EXISTS read_all ON public.profiles;
REVOKE SELECT ON TABLE public.profiles FROM anon, authenticated;
REVOKE SELECT (id, nickname, active, role) ON TABLE public.profiles FROM anon, authenticated;
-- Authenticated users can read only their own profile (or admin rows via the
-- existing own_or_admin policy). Public visitors use profiles_public.
GRANT SELECT (id, nickname, active, role) ON TABLE public.profiles TO authenticated;

-- BIDS: no direct table reads. The public-safe view is the read interface.
DROP POLICY IF EXISTS read_all ON public.bids;
REVOKE SELECT ON TABLE public.bids FROM anon, authenticated;
REVOKE SELECT (id, project_id, bidder, price, created_at) ON TABLE public.bids FROM anon, authenticated;

-- RATINGS: public visitors use ratings_public. Signed-in users can read only
-- ratings they submitted, ratings about themselves, or rows for admins.
DROP POLICY IF EXISTS read_all ON public.ratings;
DROP POLICY IF EXISTS personal_or_admin_read ON public.ratings;
CREATE POLICY personal_or_admin_read
ON public.ratings
FOR SELECT
TO authenticated
USING (
  rater = (SELECT auth.uid())
  OR rated = (SELECT auth.uid())
  OR private.is_admin()
);
REVOKE SELECT ON TABLE public.ratings FROM anon, authenticated;
REVOKE SELECT (project_id, rater, rated, stars) ON TABLE public.ratings FROM anon, authenticated;
GRANT SELECT ON TABLE public.ratings TO authenticated;

-- WITHDRAWALS: remove anonymous access; signed-in users can see only their
-- own withdrawal records, while administrators retain oversight.
DROP POLICY IF EXISTS read_all ON public.withdrawals;
DROP POLICY IF EXISTS own_or_admin_read ON public.withdrawals;
CREATE POLICY own_or_admin_read
ON public.withdrawals
FOR SELECT
TO authenticated
USING (
  bidder = (SELECT auth.uid())
  OR private.is_admin()
);
REVOKE SELECT ON TABLE public.withdrawals FROM anon, authenticated;
REVOKE SELECT (project_id, bidder, created_at) ON TABLE public.withdrawals FROM anon, authenticated;
GRANT SELECT ON TABLE public.withdrawals TO authenticated;

COMMIT;

-- Verification: views and grants
SELECT table_name, grantee, privilege_type
FROM information_schema.role_table_grants
WHERE table_schema = 'public'
  AND table_name IN ('profiles_public','bids_public','ratings_public','profiles','bids','ratings','withdrawals')
  AND grantee IN ('anon','authenticated')
ORDER BY table_name, grantee, privilege_type;

-- Verification: relevant SELECT policies
SELECT tablename, policyname, roles, cmd, qual
FROM pg_policies
WHERE schemaname = 'public'
  AND tablename IN ('profiles','bids','ratings','withdrawals')
ORDER BY tablename, policyname;
