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

-- github_app_repositories.visibility_at: when the visibility in private was
-- last learnt (a sync's listing, fetched at that time, or a repository
-- event). A sync never overwrites a newer visibility with an older listing.
ALTER TABLE github_app_repositories ADD COLUMN visibility_at timestamptz;

-- assets.plan_excluded: the organisation's plan does not include this
-- asset (its kind, or that repository). While set, nothing new is
-- collected, it is not evaluated, not alerted on, not marked stale and not
-- counted; its data is kept, and clearing it (the plan changes) resumes it.
ALTER TABLE assets ADD COLUMN plan_excluded boolean NOT NULL DEFAULT false;

-- integrations.plan_paused: the plan does not include what it collects;
-- it is not run and takes no room under the asset limit until the plan
-- includes it again. Separate from enabled, which people set.
ALTER TABLE integrations ADD COLUMN plan_paused boolean NOT NULL DEFAULT false;

-- api_tokens: a GitHub Actions job's token keeps the repository id and
-- visibility its OIDC token stated (repository_id, repository_visibility).
ALTER TABLE api_tokens ADD COLUMN ci_repository_id bigint;
ALTER TABLE api_tokens ADD COLUMN ci_repository_visibility text NOT NULL DEFAULT '' CHECK (length(ci_repository_visibility) <= 20);
