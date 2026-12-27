### Added

- **Files shaped like the anacron backdoor's trigger are flagged on Linux servers.** anacron 2.3-46 to 2.3-53 (CVE-2026-159651) run a 4096-byte `/tmp/anacron-*` file as root when its hash matches. A new high risky setting, `anacron-backdoor-trigger`, reports such a file, which shows a local user may have tried to become root. Only the file's name, type and size are checked; it is never read or run. The anacron threat check now reports it as found. See [Risky settings](docs/config-checks.md#anacron-backdoor-trigger-file).
