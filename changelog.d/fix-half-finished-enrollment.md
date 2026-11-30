### Fixed

- **A failed enrollment no longer makes the next install run report success.** `stackurity enroll` now writes `agent.env` before the token, so a token on disk always means enrollment finished. A host left with a token but no settings by an older agent is no longer mistaken for a manual install: the Linux, macOS and Windows install scripts stop with a clear error, and enroll again when given a new code. See [Install](docs/install.md#linux-hosts). (#574)
