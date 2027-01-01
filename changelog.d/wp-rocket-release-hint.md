### Added

- **Planted-PHP findings name the site's WP Rocket release.** When a WordPress site with a `wp-uploads-php` or `wp-rocket-planted-php` finding has WP Rocket installed, the finding now gives its release and says whether it is before 3.24.2 (still open to CVE-2026-125812: update first, or deleted files can be planted again) or has the fix (the file may predate the update). A release that cannot be read is reported as unknown, never as fixed. See [Risky settings](docs/config-checks.md#php-planted-in-wordpress).
