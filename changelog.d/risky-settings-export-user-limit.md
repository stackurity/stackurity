### Changed

- **Risky settings exports are also limited per user.** `GET /api/v1/reports/risky-settings` (licensed edition) allowed 30 exports an hour per organisation, so one member could use them all and leave everyone else, administrators included, with 429 for the hour. Each user or API token now has 10 an hour within the organisation's 30.
