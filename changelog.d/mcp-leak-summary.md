### Added

- **MCP's `list_leaks` gives the leaked-key counts with the list.** Its answer has a `summary`: the counts of `GET /leaks/summary` for the same asset and severity (needs rotation, still found, overdue, waiting for a check, verified gone and removed without being marked rotated in the last 30 days, unassigned, likely false positives). An assistant asked "what do I still need to do about leaked keys?" sees keys that left their file without being revoked, without having to ask for every state in turn. See [AI assistants](docs/ai-assistants.md).
