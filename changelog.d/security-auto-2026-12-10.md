### Security

- **PostgreSQL driver updated.** `github.com/jackc/pgx/v5` 5.11.0 → 5.13.0 (and `github.com/jackc/puddle/v2` 2.2.2 → 2.2.3), fixing [GHSA-w9rp-vfrh-q8vv](https://github.com/jackc/pgx/security/advisories/GHSA-w9rp-vfrh-q8vv) (low): a malformed response from the database server could make `Rows.Values` panic.
