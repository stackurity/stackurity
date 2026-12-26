### Fixed

- **The audit evidence pack no longer calls a leaked key verified gone just because it left its file** (licensed edition). A key a complete scan no longer found but that nobody had marked rotated by the end of the period is now `removed_not_rotated` in `pack.json`, `leaked-keys.csv` and the PDF, and is counted apart (`leaked_keys.removed_not_rotated`), as on the Leaked keys page: deleting a key from a file does not revoke it. `verified_gone` counts only keys that were marked rotated.
