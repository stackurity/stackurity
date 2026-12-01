-- stackurity:no-transaction
-- Indexes for plans that include some assets only (0128), built without
-- blocking writes. Partial: almost every row is outside them, so a
-- workspace without plan limits is skipped with one index probe each
-- (store applyPlan) and the indexes stay small.

CREATE INDEX CONCURRENTLY IF NOT EXISTS assets_plan_excluded_ws ON assets (workspace_id) WHERE plan_excluded;
CREATE INDEX CONCURRENTLY IF NOT EXISTS integrations_plan_paused_ws ON integrations (workspace_id) WHERE plan_paused;
CREATE INDEX CONCURRENTLY IF NOT EXISTS github_app_repositories_ws_name ON github_app_repositories (workspace_id, lower(full_name)) WHERE removed_at IS NULL;
