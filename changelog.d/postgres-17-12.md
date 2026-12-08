### Changed

- The example `deploy/docker-compose.yml` uses PostgreSQL 17.12 (was 17.11), and CI and the upgrade checks run on it. PostgreSQL 17.12 is a minor update: replace the image and restart, no dump or restore.
