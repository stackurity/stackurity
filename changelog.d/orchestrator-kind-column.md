### Fixed

- **The Assets list names a cluster's or workload's own orchestrator in the Kind column.** A cluster or workload whose collector plugin sets the `orchestrator` attribute (for example `nomad`) was still shown there as Kubernetes, with the Kubernetes mark. It now shows the orchestrator's name ("Nomad", or the value as sent) with a plain icon (#832).
