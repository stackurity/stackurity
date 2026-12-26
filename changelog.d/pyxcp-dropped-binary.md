### Added

- **The binary the compromised pyxcp releases download is flagged on Linux servers.** pyxcp 0.31.1 and 0.31.2 (OSV `MAL-2026-22224`) download a Linux binary to `/tmp/pyxcp-tcg.bin` on import and run it as `python3-config`. A new high risky setting, `pyxcp-dropped-binary`, reports that file, also in systemd's private `/tmp` folders, which shows the payload ran and stays after the package is removed. The file is never read or run. The pyxcp threat check now reports it as found. See [Risky settings](docs/config-checks.md#pyxcp-downloaded-binary).
