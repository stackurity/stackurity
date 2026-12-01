-- Validates 0128's CHECK constraints. VALIDATE CONSTRAINT takes SHARE UPDATE
-- EXCLUSIVE, so reads and writes carry on while the rows are checked (every
-- existing row has the default, which passes).

SET LOCAL lock_timeout = '10s';
SELECT set_config('stackurity.scope', 'system', true);

ALTER TABLE refused_assets VALIDATE CONSTRAINT refused_assets_reason_length;
ALTER TABLE api_tokens VALIDATE CONSTRAINT api_tokens_ci_repository_visibility_length;
