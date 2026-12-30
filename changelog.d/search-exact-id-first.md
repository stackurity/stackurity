### Fixed

- **Searching for a CVE no longer comes back empty on a busy server.** Search matched a full id (`CVE-2026-145930`, a GHSA, a distribution's advisory) also as part of every other finding's key, which reads all of them. On a loaded database that ran out of time and lost the exact match too, and the groups after it were skipped, so an affected workspace looked unaffected. A known id is now looked up by key alone (milliseconds), part of an id still matches as before, and the title match, the slowest group, runs last so assets, packages, teams and people always get their turn.
