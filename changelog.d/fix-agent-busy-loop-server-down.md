### Fixed

- **The agent no longer uses a full CPU core when the server is unreachable at start.** If the agent's first report failed (for example after a fleet restart, before the server or DNS was up), its loop stopped sleeping between turns and spun until the next collection, up to `--interval` (6 hours by default) later, even once the server was back. It now waits for the next collection as intended. (#734)
