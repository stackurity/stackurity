-- Leaked keys found only in a repository's Git history (docs/leaked-keys.md):
-- a key deleted from the files is still in an earlier version of one, on
-- some branch, and every clone has it. Such a leak has the exposure
-- 'git_history'. leak_scans records whether a scan read the whole history,
-- since only such a scan may resolve these leaks as gone. Additive only.

SET LOCAL lock_timeout = '10s';
SELECT set_config('stackurity.scope', 'system', true);

ALTER TABLE leaks DROP CONSTRAINT leaks_exposure_check;
ALTER TABLE leaks ADD CONSTRAINT leaks_exposure_check CHECK (exposure IN ('', 'served', 'world_readable', 'git_history'));

ALTER TABLE leak_scans ADD COLUMN history_checked boolean NOT NULL DEFAULT false;
ALTER TABLE leak_scans ADD COLUMN history_reason text NOT NULL DEFAULT '' CHECK (length(history_reason) <= 2048);
