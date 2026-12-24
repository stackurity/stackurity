### Fixed

- **An orchestrator named `constructor` is labelled as sent.** A collector plugin that set a cluster's or workload's `orchestrator` attribute to `constructor` (or another name every JavaScript object has) got the badge "function Object() { [native code] } workload" on the asset page and in the Assets list.
