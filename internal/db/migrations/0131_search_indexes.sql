-- stackurity:no-transaction
-- Global search (store/search.go) matches finding keys and open finding
-- titles by substring (ILIKE '%q%'). Under row-level security PostgreSQL
-- never uses such a match as an index condition (ILIKE is not leakproof),
-- so on a workspace with 280,000 findings each match read the whole
-- findings table (about 3 s cold) and the search hit its statement timeout.
-- These narrow indexes hold everything the matching step reads (the
-- workspace and asset row-level security checks, key, status, title), so
-- it is an index-only scan of a few tens of megabytes; the details of the
-- few matches are then read by key.
--
-- An index entry is limited to about 2.7 kB, so titles are capped at 500
-- characters (the matcher clips them too; store/intel.go).
DO $$ BEGIN PERFORM set_config('stackurity.scope', 'system', true); UPDATE findings SET title = left(title, 500) WHERE length(title) > 500; END $$;

CREATE INDEX CONCURRENTLY IF NOT EXISTS findings_search_keys ON findings (workspace_id, key) INCLUDE (asset_id, status);

CREATE INDEX CONCURRENTLY IF NOT EXISTS findings_search_open ON findings (workspace_id) INCLUDE (asset_id, key, title) WHERE status = 'open';
