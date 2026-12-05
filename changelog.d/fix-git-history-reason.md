### Fixed

- **A repository scan no longer fails with "leaks.history_reason is over-long or has control characters".** When the Git history scan stopped on a git error, git's multi-line message was sent as the reason and the server refused the whole scan. The reason is now one line within the limit, and the scan's other results are stored as before (#690).
