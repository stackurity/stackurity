# Releasing

How a Stackurity release is cut. The version is the newest `## X.Y.Z` heading in [CHANGELOG.md](CHANGELOG.md); a tag `vX.Y.Z` on `main` publishes it through [.github/workflows/release.yml](.github/workflows/release.yml). Maintainers of the hosted service follow the production steps in the private `stackurity-pro` repository's `RELEASING.md`, which starts from this one.

## The steps

| Step | Command | Time |
| --- | --- | --- |
| 1. Prepare | `go run ./tools/release prepare vX.Y.Z` | 1–2 min |
| 2. CI | the pull request's checks | 20–30 min |
| 3. Merge and tag | merge the pull request, then `git tag -a vX.Y.Z -m "Stackurity X.Y.Z" <merge commit> && git push origin vX.Y.Z` | 2 min |
| 4. Release workflow | runs on the tag: upgrade, restore and rollback checks, isolation suite, vulnerability gate, then binaries, images, charts, release notes | about 20 min |
| 5. Next | `go run ./tools/release next vX.Y.Z` once the release is published | 1 min |

### 1. Prepare: `tools/release prepare`

From a clean checkout of this repository:

```sh
go run ./tools/release prepare v0.15.0            # creates release-0.15.0 from origin/main and opens the pull request
go run ./tools/release prepare -dry-run v0.15.0   # only prints what it would change
go run ./tools/release prepare -no-pr v0.15.0     # commits on the branch; push and open the PR yourself
```

It does every file change a release needs, in one commit:

- **CHANGELOG.md**: the `## Unreleased` section becomes `## 0.15.0`, the entries of the fragments in `changelog.d/` are merged into it in the standard subsection order (after anything written directly under Unreleased), the fragment files are deleted, and a fresh, empty `## Unreleased` goes above it. It refuses a missing Unreleased section, nothing to release (an empty one and no fragments), two of them, a fragment it cannot parse, or a version that is not newer than the last release. `go run ./tools/changelog -unreleased` shows the notes beforehand.
- **Charts**: `version` and `appVersion` in `deploy/helm/stackurity/Chart.yaml` and `deploy/helm/stackurity-reporter/Chart.yaml`.
- **server.json** (the MCP Registry entry): `version`.
- **Docs**: every image and chart reference that `tools/releaselint` checks in `README.md`, `docs/install.md` and `docs/kubernetes.md`.
- **Upgrade matrix**: adds the previous release to `from:` in `.github/workflows/release-checks.yml` if it is not there yet.

Then it runs what the release workflow runs before it publishes anything: `tools/changelog -check`, the release notes for the tag, and the `releaselint` and `docslint` tests with `STACKURITY_RELEASE_TAG` set (which also requires every official pack to be built and signed). Only then does it commit, push and open the pull request with `gh`. The pull request body lists the entries of the release notes, the migrations added since the previous tag and the gates below.

### 2–4. CI, tag, release workflow

Merge when CI is green. Tag the merge commit (the tag must be on `main`). The release workflow refuses to publish unless:

- `tools/changelog` finds the tag's section and `releaselint` passes with the tag,
- the newest release of each database schema in the upgrade matrix upgrades, restores from backup and rolls back cleanly to the new build (`tools/release-checks/upgrade.sh`; releases with the same migrations upgrade through the same steps, so `tools/release-checks/select.sh` picks one of each), and the workspace isolation suite passes. Pull requests that change no migration and nothing in `tools/release-checks/` test only the oldest and the two newest releases,
- `govulncheck`, `npm audit` and an image scan find no fixable HIGH or CRITICAL vulnerability.

Then it publishes the binaries with signed checksums, the images on GHCR and Docker Hub (signed, with SBOM and provenance), the Helm charts, and the release notes from CHANGELOG.md, and tells the Homebrew tap and the licensed-edition image build. The website picks up the new version from its hourly update job on work-1.

### 5. Next: `tools/release next`

Once the release is published:

```sh
go run ./tools/release next v0.15.0
```

adds it to the upgrade matrix and opens a small pull request, so every later release is tested as an upgrade from it. Feature pull requests do not wait for it: until it is merged, `releaselint` holds them to the release before (the newest cannot be added before its GitHub release is published), and `tools/release prepare` adds the newest to the next release's pull request in any case, where `releaselint` runs with the tag.

### 6. Feedback: `/feedback release`

Once the release is deployed to Stackurity Cloud, run `/feedback release v0.15.0` (the project skill in `.claude/skills/feedback`). It moves feedback items marked `fixed` whose pull request is in the tag to `released` with `fixed_in`, so the people who sent them see it under **My feedback** ([feedback-queue.md](docs/feedback-queue.md)).

## Host locks

On the Stackurity team's server, jobs that need a lot of memory or CPU take turns through one convention (stackurity-pro `ops/release-lock.sh`):

- **Release:** `release-lock.sh begin` / `end` / `status`. While a release runs, `/run/stackurity-release.flag` holds its start time (epoch, first field); a flag over six hours old is stale. Background jobs skip while it is fresh.
- **Builds and other heavy jobs:** `flock` on `/run/lock/stackurity-build.lock` (staging builds, release image builds via `release-lock.sh build -- …`, the feedback virus scan and signature update in `deploy/feedback-scan`). Whoever holds it writes one line to `/run/lock/stackurity-build.holder` saying what it is and since when, and removes it when done. Background jobs use `flock -n` and try again later; `release-lock.sh begin` waits up to five minutes for it.
- **Backups:** `backup.sh` holds `/run/stackurity-backup.lock`; heavy jobs skip while it is held.

Do not add another lock file for a new job: take the build lock.

## Gates that stay

Nothing here skips a check; it only stops people from doing by hand what a command does:

- CI green on the release pull request.
- The release workflow's upgrade, restore, rollback, isolation and vulnerability gates (above), on the tag itself.
- Release notes exist for the tag and every versioned reference names it.
- **Stackurity Cloud's GitHub App subscribes to every event in `docs/github-app-manifest.json`** (currently `push` and `repository`). Check the production app's settings on GitHub (Permissions & events → Subscribe to events) before deploying a release that adds one. Without `repository`, a public repository made private keeps its Open Source plan visibility until the next sync of its installation (the cloud's daily re-check drops it from the grant).

## A patch release

Same steps with the next patch version (`prepare v0.15.1`). The tag must be on `main`, so a patch release ships what is on `main`.
