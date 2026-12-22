### Fixed

- **Composer credentials are found when another section of `auth.json` is empty.** Composer writes a section it emptied as `[]` (after `composer config --global --unset`), and the check for `composer-auth-plaintext` then skipped the whole file, so the `http-basic`, `github-oauth` and other credentials in it were not reported. Each section is now read on its own.
