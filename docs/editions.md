# Editions

What Community, Pro and Enterprise include, their limits and what each capability needs before it works. Detection, intelligence, prioritisation and alerting are never limited by edition. How licences are installed is in [install.md](install.md#editions-and-licences); where the code lives is in [design/open-core.md](design/open-core.md).

## Capabilities

| Capability | Community | Pro | Enterprise | Limits and prerequisites |
|---|:-:|:-:|:-:|---|
| Inventory: Linux and Windows agents, repositories, CI scans, container images, SBOM import and export, VEX import (with approval) and export, code scanner findings import (deepsec, SARIF; [code findings](code-findings.md)), AWS and Kubernetes plugins | ✓ | ✓ | ✓ | What each source can assess: [compatibility.md](compatibility.md) |
| Vulnerability, known-exploitation, exploit-prediction (EPSS), release and end-of-life intelligence | ✓ | ✓ | ✓ | Outbound access to the sources or mirrors ([network.md](network.md)) |
| Priorities (P1 to P4, SOS), incidents, coverage ledger, Action plan, upgrade recommendations | ✓ | ✓ | ✓ | |
| Notifications: email, Slack, Teams, webhooks, Jira; urgent messages and daily or weekly summaries; routing by priority, kind and environment, quiet hours, hourly limits | ✓ | ✓ | ✓ | |
| CI gates, MCP server for AI assistants, API and CLI, audit log | ✓ | ✓ | ✓ | |
| Two-factor sign-in: passkeys and security keys, authenticator app, recovery codes; an organisation policy (optional, everyone, or admins and security; allowed methods) | ✓ | ✓ | ✓ | Passkeys need `STACKURITY_BASE_URL` with a domain name over https ([install.md](install.md#two-factor-sign-in)) |
| Ask Stackurity, the in-app assistant | ✓ | ✓ | ✓ | Off unless the server has a model provider (your own Anthropic, Bedrock or Vertex AI account, [install.md](install.md#ask-stackurity-in-app-assistant)) and an organisation admin turns it on |
| Workspaces (several organisations on one installation, isolated by row-level security) | ✓ | ✓ | ✓ | Each workspace has a plan; it gets the lower of its plan and the licence |
| Official stack packs (Java, Cargo, Swift, Hex, C/C++) | ✓ | ✓ | ✓ | Installed by an instance admin ([packs.md](packs.md)) |
| Teams | One | Any number | Any number | Community: creating a second team answers `402 plan_required` |
| Routing alerts by team | | ✓ | ✓ | Community: a route with teams answers `402 plan_required` |
| Escalation of overdue incidents (overdue reminders: summary section, daily overdue message, Jira comments) | | ✓ | ✓ | Licensed build only. Community: an escalation route answers `402 plan_required` |
| Evidence report (patch-management evidence for audits) | | ✓ | ✓ | Licensed build only. Periods of up to a year, default the last 30 days |
| Audit evidence pack: SOC 2 and ISO 27001:2022 (PDF, ZIP of CSV tables, JSON) | | ✓ | ✓ | Licensed build only ([api.md](api.md#audit-evidence-pack)). On Stackurity Cloud: Team and Business |
| Compliance add-on: PCI DSS 4.0 and EU Cyber Resilience Act evidence, SBOM and VEX files in the pack, Vanta and Drata connectors | | Add-on | ✓ | A Pro licence with `"addons": ["compliance_addon"]`; on Stackurity Cloud, a plan that lists `compliance_addon`. Connectors: [evidence-connectors.md](evidence-connectors.md) |
| Reachability downgrade: findings in packages not imported or not running drop one priority level; the reachability filter on All issues and `GET /findings` (Reachable and Not reached presets) | | ✓ | ✓ | Licensed build only. Every edition shows the reachability status and evidence ([reachability.md](reachability.md)) |
| Single sign-on (OpenID Connect or SAML) | | | ✓ | Licensed build only. Enterprise only since 27 Nov 2026: a Pro licence issued before then keeps it until it expires. The `STACKURITY_OIDC_*` or `STACKURITY_SAML_*` settings ([install.md](install.md#single-sign-on)), one provider of each kind per installation; people join `STACKURITY_OIDC_WORKSPACE` or `STACKURITY_SAML_WORKSPACE`, whose plan must include it. On Stackurity Cloud each organisation connects its own SAML provider instead (on plans that include it; [install.md](install.md#your-organisations-own-single-sign-on-stackurity-cloud)) |
| Automatic fixing on hosts | | ✓ | ✓ | Licensed build only. See [prerequisites](#automatic-fixing-prerequisites) below |
| Renovate pull requests for repositories | | ✓ | ✓ | Licensed build only. npm and Composer; you run Renovate, which reads the configuration from Stackurity with a token |
| Requiring phishing-resistant sign-in (passkeys only) for admins | | | ✓ | Either build. Community and Pro: turning it on answers `402 plan_required`; once on, it stays enforced if the plan lapses and can always be turned off |
| Enterprise stack packs | | | ✓ | Packs whose manifest says `"edition": "enterprise"`; installing one needs an Enterprise licence. None ship in this repository |

Where a workspace's plan does not include a feature, its API answers `402 plan_required` with a message naming Stackurity Pro (so clients can tell it from a permissions error), and agents polling for changes receive none.

## Builds and licences

| | Community | Pro and Enterprise |
|---|---|---|
| Build | The public image, `ghcr.io/stackurity/stackurity`, built from this repository | The licensed build, `ghcr.io/stackurity/stackurity-pro`: this repository plus the private `stackurity-pro` repository, compiled with the `ee` build tag. Public, for linux/amd64 and linux/arm64, signed ([below](#the-self-hosted-licensed-image)) |
| Licence | A free key from a sign-up ([install.md](install.md#the-free-key)), installed the same way | A signed key installed under **Admin → Licence**, with `stackurity admin set-license`, or with `STACKURITY_LICENSE` / `STACKURITY_LICENSE_FILE` (which then wins) |
| Licence checks | Offline, as for paid licences; the key does not expire | Offline (Ed25519 signature), never phone home; air-gapped installs work |
| Expiry | | Paid features keep working for 30 days after expiry, then the installation behaves as Community. Detection and alerts are never affected |
| Asset limit | None | A licence may state a number of assets. Above it, the licence page shows a warning; nothing stops working |
| Per-workspace plan | | **Admin → Workspaces**: As licensed, Community, Pro or Enterprise. A workspace gets the lower of its plan and the licence; plan changes reach every replica within 30 seconds |

The licence and the build are separate: several teams, routing by team, passkeys required for admins and Enterprise stack packs are checked against the licence and the workspace's plan in either build, but escalation, the evidence report, single sign-on and automatic fixing are only compiled into the licensed build. A licence installed on the Community image therefore enables only the first group.

## The self-hosted licensed image

Pro and Enterprise customers who run Stackurity on their own servers use `ghcr.io/stackurity/stackurity-pro`, tagged like the Community image (`vX.Y.Z`, `X.Y.Z`, `latest`) and published for linux/amd64 and linux/arm64 (so it runs natively on Graviton servers and, under Colima or Docker Desktop, on Apple silicon Macs). Anyone can pull it: without a paid licence it behaves exactly like Community. It does not contain the code of Stackurity Cloud.

Each release is signed with cosign. Check an image before you run it:

```sh
cosign verify --key https://raw.githubusercontent.com/stackurity/stackurity/main/docs/cosign-selfhosted.pub \
  ghcr.io/stackurity/stackurity-pro:vX.Y.Z
```

The key is [cosign-selfhosted.pub](cosign-selfhosted.pub) in this repository.

### Upgrading from Community

Your data stays where it is: the licensed image uses the same database and settings.

1. Back up the database (`docker compose exec postgres pg_dump -U stackurity -Fc stackurity > stackurity.dump`).
2. Set the image in `.env` to the licensed build of the same or a newer version, for example `STACKURITY_IMAGE=ghcr.io/stackurity/stackurity-pro:vX.Y.Z`, and run `docker compose pull && docker compose up -d`. With Helm, set `image.repository` to `ghcr.io/stackurity/stackurity-pro`.
3. Install the licence under **Admin → Licence** (it replaces the free key).

Users, organisations, assets, inventory, findings, teams and settings carry over unchanged. Going back works the same way: set the Community image again; the data stays and the paid features switch off.

## Support

A Pro or Enterprise licence includes every release and security update during its term, and email support from the people who build Stackurity:

| | Pro | Enterprise |
|---|---|---|
| Channel | Email, in English, on business days (Monday to Friday, India time) | Email, plus rollout help |
| First response, urgent (the server is down, a security problem, an upgrade that went wrong) | Within 1 business day | Agreed in the contract |
| First response, everything else | Within 2 business days | Agreed in the contract |
| Covers | Installing and upgrading, licence questions, bugs (fixed in a release) | Pro, plus priority support |

We support the latest release; security fixes ship as new releases, so plan to upgrade within about a month of each one. Phone or chat support, round-the-clock cover, uptime guarantees and work on your own servers are not included in Pro.

## Automatic fixing prerequisites

Automatic fixing is off until all of these are in place ([remediation.md](remediation.md)):

- **A policy** that covers the finding: ecosystems and components, environments, teams and asset tags, and change types (`distro`, `patch`, `minor`; `major` only with `allow_major`).
- **Approval** of each plan by a security or admin user, unless the policy approves automatically. Major upgrades always need an admin's approval.
- **The host enrolled for remediation:** an admin creates a remediation token bound to that host (**Assets → Enable remediation**), and the agent runs with `--remediate` and a local allowlist file. A host with only an inventory token receives no changes.
- **A supported package manager**, chosen from the host's OS:

  | OS | Manager | Rollback |
  |---|---|---|
  | Debian, Ubuntu | apt | Best effort, if a repository or cache still has the previous version |
  | RHEL, CentOS, Oracle Linux 8+, Rocky, AlmaLinux, Fedora, Amazon Linux 2023 | dnf | Best effort |
  | Amazon Linux 2, RHEL, CentOS and Oracle Linux 7 | yum | Best effort |
  | SLES, SLES for SAP, SLED, openSUSE Leap | zypper | Best effort |
  | Alpine | apk | Manual |

  rpm hosts with any other OS, including openSUSE Tumbleweed and Amazon Linux 1, get findings and fix plans but no automatic fixing. Kernels and other packages installed side by side in several versions are not upgraded automatically on rpm systems.
- **Repositories** (npm, Composer): a Renovate runner of your own, configured to fetch `GET /api/v1/remediation/renovate.json` with a Stackurity token. Stackurity never edits code or runs package managers on the server.
