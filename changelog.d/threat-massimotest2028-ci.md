### Added

- **Threat catalogue: the massimotest2028 pull request CI attack.** On 18 and 19 December 2026 one GitHub account used 20 pull requests across 11 projects to run code in CI with secrets loaded, through `workflow_run` jobs in gemini-cli and genesis-world. The attack is in the threat catalogue, so `threat_check` and threat notices cover it. Connected repositories are checked by `gha-workflow-run-checkout` and `gha-pull-request-target-checkout`. Vercel and Netlify preview build settings are not read. See [Threat notices](docs/threat-notices.md).
