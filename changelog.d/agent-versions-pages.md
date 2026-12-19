### Added

- Agent versions report (licensed edition): pages. `GET /reports/agent-versions` returns `next`, and `after=<next>` lists the assets after the previous page, so an estate of more than 10,000 servers can be read in full; CSV downloads carry it in `X-Stackurity-Next`. With `outdated=true`, `limit` now counts outdated rows, so a small limit no longer hides outdated agents on servers that sort later. The `agent_versions` MCP tool takes `after`.
