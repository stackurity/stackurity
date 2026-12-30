### Added

- **Risky settings: PHP planted in a WordPress site's uploads folder and WP Rocket's config folder.** WP Rocket before 3.24.2 lets an unauthenticated attacker write and run PHP (CVE-2026-125812, exploited since 25 November 2026), and updating does not remove what was planted. WordPress never keeps PHP in `wp-content/uploads`, so the host agent now reports a PHP file there as `wp-uploads-php` (high), leaving out files that run nothing (comment-only `index.php` stubs, data files guarded by `exit`). It reports `wp-media-*.php` in `wp-content` and `wp-content/wp-rocket-config` as `wp-rocket-planted-php` (high), and any other PHP file in `wp-rocket-config` that is not a WP Rocket configuration as medium. Only folder listings and the first 4 KB of those PHP files are read; nothing is run. The second check confirms both rules on servers. See [Risky settings](docs/config-checks.md#php-planted-in-wordpress).

### Fixed

- **WordPress plugin files over 8 KB are checked for the ExtendThemes fake plugin.** The check read a plugin file's header only when the whole file was under 8 KB, so most main plugin files were skipped, and each one marked the server's risky-settings scan as incomplete ("is larger than 0 MiB"). It now reads the first 8 KB of a file of any size. The Movable Type wizard check reads `mt-wizard.cgi` the same way.
