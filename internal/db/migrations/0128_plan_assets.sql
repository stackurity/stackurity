-- Plans that include some kinds of asset, or some repositories, only
-- (docs/asset-limits.md, "Plan limits"; the Open Source plan on Stackurity
-- Cloud). Additive only: new columns with constant defaults (no rewrite),
-- and CHECK constraints added NOT VALID so no table is scanned under the
-- ALTER's lock; 0129 validates them, 0130 builds the indexes concurrently.
--
-- github_app_repositories.private: whether GitHub said the repository is
-- private (or internal) at the last sync or repository event. NULL until
-- the next sync: not known, so a plan that includes public repositories
-- only does not include it yet. visibility_at: when that was learnt (the
-- database's time a sync's listing was fetched, or a repository event); a
-- sync never overwrites a newer visibility with an older listing.
--
-- refused_assets.reason: why an asset was refused when it was not the
-- monitored-asset limit (the plan does not include its kind, or that
-- repository). Empty for a refusal at the limit.
--
-- assets.plan_excluded: the plan does not include this asset. While set,
-- nothing new is collected, it is not evaluated, not alerted on, not marked
-- stale and not counted; its data is kept, and clearing it resumes it.
--
-- integrations.plan_paused: the plan does not include what it collects; it
-- is not run and takes no room under the asset limit until the plan
-- includes it again. Separate from enabled, which people set.
--
-- api_tokens.ci_repository_id, ci_repository_visibility: what a GitHub
-- Actions job's OIDC token said of its repository (repository_id,
-- repository_visibility).

SET LOCAL lock_timeout = '10s';
SELECT set_config('stackurity.scope', 'system', true);

ALTER TABLE github_app_repositories ADD COLUMN private boolean;
ALTER TABLE github_app_repositories ADD COLUMN visibility_at timestamptz;

ALTER TABLE refused_assets ADD COLUMN reason text NOT NULL DEFAULT '';
ALTER TABLE refused_assets ADD CONSTRAINT refused_assets_reason_length CHECK (length(reason) <= 1000) NOT VALID;

ALTER TABLE assets ADD COLUMN plan_excluded boolean NOT NULL DEFAULT false;

ALTER TABLE integrations ADD COLUMN plan_paused boolean NOT NULL DEFAULT false;

ALTER TABLE api_tokens ADD COLUMN ci_repository_id bigint;
ALTER TABLE api_tokens ADD COLUMN ci_repository_visibility text NOT NULL DEFAULT '';
ALTER TABLE api_tokens ADD CONSTRAINT api_tokens_ci_repository_visibility_length CHECK (length(ci_repository_visibility) <= 20) NOT VALID;
