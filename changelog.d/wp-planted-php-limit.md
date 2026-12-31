### Fixed

- **The planted-PHP check keeps to its 200 findings per server in every folder it reads.** The bound applied only to `wp-content/uploads`, so `wp-media-*.php` files sprayed into `wp-content` or `wp-content/wp-rocket-config` were all reported and could fill the server's list of risky settings (1,000 at most), pushing out every other finding. Past 200 the server is now reported as not fully checked, as it already was for uploads.
