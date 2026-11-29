-- Plans that include some kinds of asset, or some repositories, only
-- (docs/asset-limits.md, "Plan limits"; the Open Source plan on Stackurity
-- Cloud). Additive only.
--
-- github_app_repositories.private: whether GitHub said the repository is
-- private (or internal) at the last sync or repository event. NULL until
-- the next sync: not known, so a plan that includes public repositories
-- only does not include it yet.
--
-- refused_assets.reason: why an asset was refused when it was not the
-- monitored-asset limit (the plan does not include its kind, or that
-- repository). Empty for a refusal at the limit.

SET LOCAL lock_timeout = '10s';
SELECT set_config('stackurity.scope', 'system', true);

ALTER TABLE github_app_repositories ADD COLUMN private boolean;
CREATE INDEX github_app_repositories_ws_name ON github_app_repositories (workspace_id, lower(full_name)) WHERE removed_at IS NULL;

ALTER TABLE refused_assets ADD COLUMN reason text NOT NULL DEFAULT '' CHECK (length(reason) <= 1000);
