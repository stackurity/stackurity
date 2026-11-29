### Added

- **Plans that monitor some kinds of asset, or some GitHub repositories, only.** The plan limits `allowed_asset_kinds` and `allowed_repositories` (`"owner/name#<GitHub repository id>"`) refuse every other upload, for assets monitored before too: nothing new is collected for them, what was collected is kept, and **Settings → Usage** lists each refused asset with the reason. A repository is matched by its GitHub numeric id through the Stackurity GitHub App, must be public at its last sync, and must be collected by the server or by a CI job's token for that repository. Without `host`, enrollment codes cannot be made or redeemed (`403 plan_required`), also from the `create_enrollment` assistant tool. `no_evidence_pack` leaves out the evidence report and pack. See [Plan limits](docs/asset-limits.md#plan-limits).
- **Open Source plan on Stackurity Cloud.** Plan and billing has an Open Source plan panel: the organisation's GitHub repositories with whether each can be included and why not, apply, renew, change the repositories or end it, with exactly what stops being collected said first (and confirmed again when servers or other assets would stop). Instance administrators see every grant under **Admin → Open Source plan** and can revoke one.
- The GitHub App records each repository's visibility, and handles GitHub's `repository` events (made private, renamed, archived, transferred, deleted) at once. See [GitHub App](docs/github-app.md).

### Upgrading

- Migration `0128_plan_assets` adds `github_app_repositories.private` (unknown until the next sync of each installation) and `refused_assets.reason`.
- A GitHub App made from the manifest before this release should also subscribe to the **Repository** event in its settings on GitHub; without it, visibility changes are recorded at the next sync.
