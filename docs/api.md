# API v1

Base path: `/api/v1`. Requests and responses are JSON.

- **Reference:** every operation, with its parameters, role and authentication, is in the [rendered API reference](https://stackurity.ai/api.html) and in the OpenAPI 3.1 document each server serves at `GET /api/v1/openapi.json` (no sign-in needed; the source is [internal/api/openapi.json](../internal/api/openapi.json)). Load it into Swagger UI, Postman or a client generator.
- **This page** lists every route the server serves, grouped by area, and describes what the answers contain.

Contents: [Authentication](#authentication) · [Projects and access](#projects-and-access) · [Conventions](#conventions) · Endpoints: [Account](#account), [Setup](#setup), [Agents and uploads](#agents-and-uploads), [Inventory](#inventory), [Findings and fixes](#findings-and-fixes), [Projects and people](#projects-and-people), [Notifications](#notifications), [Integrations](#integrations), [Intelligence](#intelligence), [Reports](#reports), [Automatic fixes](#automatic-fixes), [Instance administration](#instance-administration), [AI assistants, OAuth and MCP](#ai-assistants-oauth-and-mcp), [Health and discovery](#health-and-discovery) · Topics: [Inventory coverage](#inventory-coverage), [Uploads into a project](#uploads-into-a-project), [Onboarding](#onboarding), [Invitations](#invitations), [Search](#search), [ObservationBatch](#observationbatch), [Findings](#findings), [Upgrade recommendations](#upgrade-recommendations), [Remediation outcomes](#remediation-outcomes), [Workflow](#workflow), [Check again](#check-again), [Priority and SOS](#priority-and-sos), [Incidents and notifications](#incidents-and-notifications)

## Authentication

- **API tokens** (`Authorization: Bearer stk_...`) for the CLI, agents and integrations. User tokens carry a role no higher than their owner's *current* role. Collector tokens can only submit observations and SBOMs.
- **Session cookie** for the dashboard (`POST /auth/login`). Requests that use cookie authentication and change state must send `X-Stackurity-CSRF: 1`.
- **AI assistants** connect to `/mcp` (outside `/api/v1`) and sign in with OAuth 2.1; their access tokens (`stka_...`) work only there, not on this API. See [AI assistants, OAuth and MCP](#ai-assistants-oauth-and-mcp) and [ai-assistants.md](ai-assistants.md).

Roles, from least to most access: `viewer` (read, including the audit log; ask to ignore issues), `engineer` (edit assets, trigger scans, check again; ask to ignore issues), `security` (snooze, ignore and risk acceptance, deciding ignore requests, notification channels and routes, remediation policies, plan approval), `admin` (users, teams, tokens, integrations, conflicts, deletion). An **instance admin** operates the whole installation (workspaces, licence, stack packs, feeds, platform health), whatever their role in a workspace.

## Projects and access

A workspace (shown as the organisation in the dashboard) groups its assets into **projects**; one asset can be in several. The roles above apply either to the whole workspace (organisation-wide) or, through **access grants**, to chosen projects or single assets only. See [docs/design/projects.md](design/projects.md).

- **Members with project access only** (`GET /auth/me` returns `"access": "projects"` and an empty `role`) see only the assets of their projects and asset grants, and everything that hangs off them: findings, fix groups, incidents (their counts, names and priority recomputed from what they can see), components and their counts, search hits, reports, audit events about those objects, and exports. Routes for organisation data (users, teams, integrations, channels, routes, deliveries, jobs, secrets, enrollments, remediation plans and policies, ingest) answer 403. A project's or asset's own notifications ([Notifications of projects and assets](#notifications-of-projects-and-assets)) are the exception. The database enforces this with row-level security, not only the API.
- **Roles from grants act per asset.** `GET /auth/me` returns `project_role`, the highest role from any grant. A change (`PATCH /assets/{id}`, relations, finding and incident actions) needs that role on each asset it touches; otherwise 403. An organisation-wide viewer with `engineer` on one project can act on that project's findings only.
- **Choosing a project.** Send `X-Stackurity-Project: <id>` (the dashboard does) or `?project_id=<id>` on any request; `0` or nothing means all projects. Project-scoped routes (the reading routes above, `GET /reports/evidence`, `GET /assets/{id}/sbom`, search, audit) then return only that project's assets and what hangs off them; other routes ignore it. A project the caller cannot see answers 404 with the header `X-Stackurity-Project-Unknown: <id>` (a missing record's 404 has no such header, so a client can tell a stale project choice apart and drop it), a value that is not a number 400. The CLI sends the header for `--project` (or `STACKURITY_PROJECT`).
- **People and links.** Someone who assigns through a project role (their organisation role alone may not assign) can assign only to the people and teams of their projects (400 otherwise), and `GET /users/directory` gives them only those people. Grants are audited as object type `access_grant` and asset merges as `asset_merge`, which project-only members never see. Incidents shown to them carry no tracker `issues`, no `notified_priority`, and priority, SOS and escalation from their findings; `priority=`, `sos=` and `escalated=` filter on those.
- **Checks, ignore rules and requests** follow their assets. Ignoring an issue on every asset (`scope: everywhere`), approving such a request and ending such a rule need an organisation-wide `security` or `admin` role (403 otherwise). With `security` through a project grant, `GET /ignore-requests` lists the caller's own requests and those whose issues are all on assets where they hold it (`can_decide` is true), and they decide only those.
- **Tokens** of a member with project access only act as that member, never above their highest grant. Collector and host-bound agent tokens belong to the workspace and are not limited by projects.

## Conventions

- **Errors** look like this:

  ```json
  {"error": {"code": "invalid", "message": "validation failed", "details": ["observations[3].purl \"x\" is not a valid purl"]}}
  ```

- **Passwords.** Every request that sets a password (`POST /setup`, `POST /auth/password`, `POST /auth/password-reset/confirm`, `POST /invitations/accept`, `POST /users`, `PATCH /users/{id}`, adding a project member with a password, `POST /admin/workspaces`, and `POST /signup` on Stackurity Cloud) needs 12 to 256 characters with at least one lowercase letter, one uppercase letter, one digit and one symbol (see [Passwords](install.md#passwords)). A password that breaks them answers `400 password_too_weak`; the message says what is missing and `details` lists the rules missed (`length`, `lowercase`, `uppercase`, `digit`, `symbol`):

  ```json
  {"error": {"code": "password_too_weak", "message": "Add an uppercase letter and a symbol.", "details": ["uppercase", "symbol"]}}
  ```

  A password found in known data breaches answers `400 bad_request`. Passwords set before the rules keep working.
- **Lists** return `{"items": [...], "total": N, "limit": L, "offset": O}`. Routes that page take `?limit=` (default 100, at most 500) and `?offset=`.
- **Limits and read-only organisations.** A request that would create an asset past the organisation's limit answers `402 asset_limit`, a new project past its limit `402 project_limit`, and a new rule, channel, team, API token, member or SBOM import past the plan's limits `402 plan_limit`; a Check again within the plan's cooldown answers `429 check_cooldown`, and requests past the plan's hourly cap `429 rate_limited` ([Plan limits](asset-limits.md#plan-limits)). While an organisation is read-only, uploads, enrollment, integrations, checks and notifications answer `402 read_only`. See [asset-limits.md](asset-limits.md).
- **Editions.** Routes marked **licensed build** exist only in Stackurity Pro and Enterprise; in the Community build some answer `402` with the plan they need, and the others are not served. Routes marked **Stackurity Cloud** exist only on the hosted service. See [editions.md](editions.md).
- **`402 plan_required`.** A paid feature the organisation's plan does not include answers `{"error": {"code": "plan_required", "message", "feature", "feature_name", "hosted", "included_in", "plan", "addon", "trial_available", "trial_days", "plans_url"}}`. `message` is a fixed sentence per feature. `feature` is the licence feature (such as `reachability` or `compliance_addon`) and `feature_name` what was asked for (such as `PCI DSS 4.0 evidence`). `included_in` names the plans (Stackurity Cloud, `hosted` true) or licence editions (self-hosted) that include it, smallest first. On Stackurity Cloud, `plan` is the smallest plan that includes an edition feature (`name`, `price` as a decimal in the main unit, `currency`, `interval`) and `addon` an add-on's price on top of the plans in `on`, both in the organisation's currency from the server's plan configuration; self-hosted servers give names only. `trial_available` is true only when the organisation can still start a free trial that includes the feature. `plans_url` is the informational plans page, never a checkout.
- **Rate limits** answer `429` with `Retry-After`. Routes that need no sign-in are limited per address (an IPv6 address counts by its /64). Every signed-in request also has default limits, whatever the plan: 600 a minute per person, API token or assistant connection; 60 a minute for searches, exports, reports, `GET /dashboard/trend`, `GET /findings/verify` and SBOM downloads; 3,000 a minute per organisation; and, for uploads and collection polls (`/ingest`, `/sbom/import`, `/code-findings/import`, `/kubernetes/report`, `/collections/`), 120 a minute per token and 3,000 a minute per organisation. Actions that start shared or outside work have their own: refreshing a feed once per 15 minutes per feed (feeds are shared by every organisation) and 10 an hour per organisation; a full evaluation 6 an hour per organisation; running an integration 6 an hour each and 30 an hour per organisation; testing a channel 5 per 10 minutes each and 20 an hour per organisation; retrying deliveries 60 an hour per organisation.
- **The free key.** A self-hosted server without its free key or a licence ([install.md](install.md#the-free-key)) answers `403 key_required` on every route except: `GET /meta`, `GET /openapi.json`, `POST /setup`, everything under `/auth/` and the single sign-on routes, `/admin/license` (with `POST /admin/license/link` and `/admin/license/link/claim`), the email confirmation, unsubscribe and preference routes, `POST /client-errors`, and what agents and uploads use (`POST /enroll`, `POST /ci/token`, `POST /ingest`, `POST /sbom/import`, `POST /code-findings/import`, `GET /collections/{id}/result`, `GET /agent/check`, `/agent/actions`, `GET /remediation/renovate.json`; with an API token also `GET /projects`, `GET /projects/{id}` and `POST /vex/import`). The signed webhooks and callbacks of the Slack, Teams, GitHub and GitLab apps and of AWS Launch Stack are never held back. `/mcp` and the assistants' OAuth endpoints answer `403 key_required` too. An upgraded server gets 30 days first. Stackurity Cloud never answers it.

## Account

### `POST /auth/login`

**Who:** anyone

Signs in with `email` and `password` and starts a session (cookie). Limited per address and per account; 401 for a wrong email or password. When the account has a second factor, the answer is `{"mfa_required": true, "methods": [...]}` with a short-lived challenge cookie instead: `methods` lists, strongest first, `passkey`, `totp` and `recovery_code` (or `email` alone for an account with nothing else). `POST /auth/mfa/verify` (a code) or `POST /auth/mfa/passkey/begin` and `/finish` (a passkey) finish the sign-in.

### `POST /auth/passkey/begin`

**Who:** anyone (20 a minute per address)

"Sign in with a passkey", without an email or password: answers `options` for the browser's `navigator.credentials.get()` (any passkey the browser has for this server; user verification required) and sets a short-lived cookie. 409 `passkeys_unavailable` when the server cannot use passkeys (it needs `STACKURITY_BASE_URL` with a domain name over https). See [Two-factor sign-in](install.md#two-factor-sign-in).

### `POST /auth/passkey/finish`

**Who:** anyone with the cookie from `POST /auth/passkey/begin`

`{"credential": ...}`, the `PublicKeyCredential` as JSON (`toJSON()`): starts the session and answers the user, as `POST /auth/login` does. The passkey counts as both factors. 401 `passkey_invalid` for a credential that does not check out, or one without user verification; 401 `passkey_clone_warning` when its signature counter went backwards (refused and recorded); 400 `passkey_expired` after five minutes or when used twice. Audited as `auth.login` with `"method": "passkey"`. An organisation that requires its own single sign-on refuses such a session as it refuses a password session.

### `POST /auth/password-reset`

**Who:** anyone (5 per 15 minutes per address, 3 an hour per email address)

`{"email": "..."}`: emails a link to choose a new password when an account uses the address. Always 202 with the same answer. 404 `password_reset_unavailable` when the server cannot send email (`GET /meta` says `password_reset: "admin"`). See [Forgotten passwords](install.md#forgotten-passwords).

### `POST /auth/password-reset/preview`

**Who:** anyone with a reset link's token

`{"token": "pwr_..."}`: the account's `email`, and how many API `tokens` and `assistants` it has. 410 `reset_invalid` for an unknown, used or expired link.

### `POST /auth/password-reset/confirm`

**Who:** anyone with a reset link's token

`{"token": "pwr_...", "new_password": "...", "revoke_tokens": true}`: sets the password, spends the link, ends every session and disconnects AI assistants; with `revoke_tokens`, revokes the account's API tokens too. Answers `revoked` (`sessions`, `tokens`, `assistants`). 410 `reset_invalid` as above.

### `POST /auth/mfa/verify`

**Who:** anyone with the challenge cookie from `POST /auth/login`

`{"code": "123456"}`, or a recovery code: starts the session and answers the user, as `POST /auth/login` does. 401 `mfa_invalid` for a wrong or already-used code; after five, or after five minutes, 401 `mfa_expired` (sign in again). Limited per address and to ten codes per account in 15 minutes. See [Two-factor sign-in](install.md#two-factor-sign-in).

### `POST /auth/mfa/email/send`

**Who:** anyone with the challenge cookie from `POST /auth/login`

For an account that uses email codes (`methods` is `["email"]`): emails a six-digit code, valid for 10 minutes and once, with the subject "Someone is signing in to Stackurity"; `POST /auth/mfa/verify` takes it. 204. One code every 30 seconds and five per sign-in (409), six per account in 15 minutes and limited per address (429); 409 `no_email_codes` for other accounts; 503 `email_failed` when the mail cannot be sent. Every sign-in with an email code is followed by an email saying so. Audited as `auth.mfa_email_sent`.

### `POST /auth/mfa/passkey/begin`

**Who:** anyone with the challenge cookie from `POST /auth/login`

The second step with a passkey: answers `options` for `navigator.credentials.get()`, listing the account's passkeys. 409 `no_passkey` when it has none.

### `POST /auth/mfa/passkey/finish`

**Who:** anyone with the challenge cookie and the cookie from `POST /auth/mfa/passkey/begin`

`{"credential": ...}`: starts the session and answers the user. Failures count towards the five that end the sign-in, and towards the ten per account in 15 minutes; errors as for `POST /auth/passkey/finish`.

### `POST /auth/logout`

**Who:** any signed-in user

Ends the session; audited as `auth.logout`.

### `GET /auth/me`

**Who:** any signed-in user or token

The caller: `user`, `role`, `workspace`, `workspaces`, `edition` and `features`, `access` (`organisation` or `projects`), `project_role`, `projects`, `default_project_id`, `read_only`, `report_mode`, `feedback_enabled`, `feedback_queue` (only for instance administrators of the server that runs the feedback queue: shows Admin → Feedback), `password_change_required` (an administrator set a temporary password: until it is changed with `POST /auth/password`, other routes answer 403 `password_change_required`) `mfa_enrolment_required` (the organisation requires a second factor that this account does not have: until one is set up, other routes answer 403 `mfa_enrolment_required`), `mfa_step_up_required` (the account has one, but this session was not signed in with it: until it is confirmed with `POST /auth/mfa/step-up`, other routes answer 403 `mfa_step_up_required`), `mfa_accepted` (the methods that count there), `mfa_recovery_accepted` (whether a recovery code lets this session go on), `passkey_offer` (this session signed in with a password in the last five minutes, the account has no passkey and the server can use them: the dashboard offers to add one), and `invite_only` (people join by invitation, as on Stackurity Cloud: `POST /users` answers 403 `invite_only`, and the dashboard offers Invite instead of Add user). Each user has `mfa_enabled` and `mfa_methods` (`passkey`, `totp`, `email`). On a self-hosted server, `license_key` says whether it has its [free key](install.md#the-free-key): `state` (`installed`, `grace` with `grace_ends`, or `required`), `upgraded`, and `signup_url`.

### `PUT /auth/default-project`

**Who:** any signed-in user

`{"project_id": N}` (0: all projects): the project the dashboard opens with. `GET /auth/me` returns it as `default_project_id`.

### `POST /auth/password`

**Who:** any signed-in user

Changes your own password (`current_password`, `new_password`). Your other sessions are signed out and this one gets a new session cookie. `revoke_assistants` (default `true`) disconnects your AI assistants; `revoke_tokens` (default `false`) revokes your API tokens. Answers 200 with `revoked` (`sessions`, `tokens`, `assistants`) and `tokens_kept`.

### `GET /auth/sessions`

**Who:** any signed-in user (browser session; an API token gets 403)

Your browser sessions that are still signed in, newest sign-in first: `items`, each with `id` (names the session here, and stays the same when it gets a new cookie; it is not its cookie and signs nothing in), `current` (the session making this request), `login_method` (`password`, `passkey`, `invite`, `signup`, `social` or `sso`; empty for a session from an older release), `mfa_method` (the second factor it was confirmed with, if any), `user_agent` and `ip` (the browser and client address at sign-in; behind a trusted proxy the address it forwarded, see [install.md](install.md#client-addresses-behind-a-proxy)), `organisation` (for a session pinned by an organisation's single sign-on), `signed_in_at`, `last_seen_at` (updated at most once a minute) and `expires_at`. A session pinned by an organisation's single sign-on lists only the sessions pinned to that organisation (`pinned` is `true`). API tokens are not sessions: see `GET /tokens`.

### `DELETE /auth/sessions/{id}`

**Who:** any signed-in user (browser session)

Signs out one of your other sessions at once: its next request is signed out. 404 for an ID that is not one of your sessions (or not one a pinned session may see), or that has ended; 409 `current_session` for the session making the request (use `POST /auth/logout`). Audited as `auth.session_revoked` with the session's `id`.

### `POST /auth/sessions/revoke-others`

**Who:** any signed-in user (browser session)

Signs out all your sessions except this one (from a pinned session: the others pinned to the same organisation). Answers `sessions_ended`. API tokens and AI assistants keep working. Audited as `auth.other_sessions_revoked` in each of your organisations.

### `GET /auth/mfa`

**Who:** any signed-in user (browser session)

Your two-factor methods: `enabled` (any), `methods`, `passkeys` (each with `id`, `name`, `backed_up` for a synced passkey, `discoverable`, `created_at`, `last_used_at` and `clone_warning_at`), `totp` and `enabled_at` (the app), `email` (email codes are on), `email_offered` (you may turn them on; `email_unavailable` says why not), `recovery_codes_left`; `required` and `accepted` (what the current organisation asks of you), `need` (`enrol` or `step_up` for this session), `required_by` (organisations whose policy your factors must keep meeting); `available` (the server has `STACKURITY_SECRET_KEY`, which the app needs), `passkeys_available` (with `passkeys_unavailable` saying why not, and `rp_id`, the domain passkeys are registered for), `confirm_first` (present when this session must confirm with a factor you have, `POST /auth/mfa/step-up…`, before it adds or removes one: a session whose sign-in never asked for your factors, such as single sign-on, or one an organisation of yours asks to confirm; such changes answer 403 `mfa_step_up_required`), and how many `tokens` and `assistants` you have (they are not asked for a second factor).

### `POST /auth/mfa/totp`

**Who:** any signed-in user (browser session)

`{"password": "..."}`: starts setting up an authenticator app. Answers `secret` (base32), `otpauth_url` and `qr_png` (a `data:` URL). Nothing changes until it is confirmed. 409 when it is already on.

### `POST /auth/mfa/totp/confirm`

**Who:** any signed-in user (browser session)

`{"code": "123456"}` from the app: turns it on and answers `recovery_codes` (ten, shown only now, when it is your first passkey or app; otherwise `null`), `status` and `other_sessions_ended`. Your other sessions end, and this one gets a new session cookie.

### `DELETE /auth/mfa/totp`

**Who:** any signed-in user (browser session)

`{"password": "..."}`: removes the authenticator app. 409 `mfa_required` when your remaining factors would no longer meet the policy of one of your organisations. Your other sessions end. Audited as `auth.mfa_disabled`.

### `POST /auth/mfa/passkeys/begin`

**Who:** any signed-in user (browser session)

`{"password": "..."}`: starts registering a passkey or security key. The password may be left out within five minutes of signing this session in with it (the dashboard's passkey offer after a password sign-in, `passkey_offer` in `GET /auth/me`); otherwise 400 `bad_password`. Answers `options` for `navigator.credentials.create()` (attestation `none`, a discoverable credential preferred, your existing passkeys excluded). 409 `passkeys_unavailable` as above; 409 at 20 passkeys.

### `POST /auth/mfa/passkeys/finish`

**Who:** any signed-in user (browser session)

`{"name": "MacBook Touch ID", "credential": ...}` (1 to 64 characters): registers it and answers `passkey`, `recovery_codes` (when it is your first passkey or app), `status` and `other_sessions_ended`. Your other sessions end, and this one gets a new session cookie that counts as signed in with a passkey. Audited as `auth.passkey_added` in each of your organisations.

### `PATCH /auth/mfa/passkeys/{id}`

**Who:** any signed-in user (browser session)

`{"name": "..."}`: renames one of your passkeys. Audited as `auth.passkey_renamed`.

### `DELETE /auth/mfa/passkeys/{id}`

**Who:** any signed-in user (browser session)

`{"password": "..."}`: removes one of your passkeys. 409 `mfa_required` when your remaining factors would no longer meet the policy of one of your organisations. The recovery codes go with your last passkey or app. Your other sessions end. Audited as `auth.passkey_removed`.

### `POST /auth/mfa/email`

**Who:** any signed-in user (browser session)

`{"password": "..."}`: emails a code that turns email codes on (204), the fallback second factor. 409 `email_codes_unavailable` (with why) unless the server can send email, you have no passkey or authenticator app, you are not an instance administrator, and one of your organisations allows email codes for your role (never for security or admin).

### `POST /auth/mfa/email/confirm`

**Who:** any signed-in user (browser session)

`{"code": "123456"}` from that email (only in the session that asked for it): turns email codes on and answers `status` and `other_sessions_ended`. Your other sessions end, and this one gets a new session cookie. 400 `mfa_invalid` for a wrong or expired code; five wrong codes spend it. Setting up a passkey or the app later turns email codes off. Audited as `auth.mfa_enabled` with `"method": "email"`.

### `DELETE /auth/mfa/email`

**Who:** any signed-in user (browser session)

`{"password": "..."}`: turns email codes off. 409 `mfa_required` when your organisation's policy needs them. Audited as `auth.mfa_disabled`.

### `POST /auth/mfa/step-up/email/send`

**Who:** any signed-in user (browser session)

For an account that uses email codes: emails a code for `POST /auth/mfa/step-up`, which works only in this session. 204.

### `POST /auth/mfa/step-up`

**Who:** any signed-in user (browser session)

`{"code": "123456"}`, a recovery code, or for an account that uses email codes the code emailed by `POST /auth/mfa/step-up/email/send`: this session counts as signed in with it from now on (a new session cookie), for an organisation whose policy asks for it (`mfa_step_up_required`), or before changing factors (`confirm_first`). A recovery code is refused (409 `recovery_code_not_accepted`, not used up) where only a passkey counts for an admin who has one (`mfa_recovery_accepted` false on `GET /auth/me`): another admin resets a lost passkey. Audited as `auth.mfa_step_up`.

### `POST /auth/mfa/step-up/passkey/begin`

**Who:** any signed-in user (browser session)

Answers `options` for `navigator.credentials.get()` with your passkeys.

### `POST /auth/mfa/step-up/passkey/finish`

**Who:** any signed-in user (browser session)

`{"credential": ...}`: this session counts as signed in with a passkey from now on (a new session cookie). Audited as `auth.mfa_step_up`.

### `POST /auth/mfa/recovery-codes`

**Who:** any signed-in user (browser session)

`{"password": "..."}`: ten new `recovery_codes`; the old ones stop working.

### `DELETE /auth/mfa`

**Who:** any signed-in user (browser session)

`{"password": "..."}`: removes every second factor (passkeys, the app, email codes) and the recovery codes. 409 `mfa_required` while one of your organisations requires a second factor of you.

### `GET /auth/email-preferences`

**Who:** any signed-in user · hosted installations that send bulk email (`email_preferences` in `GET /meta`), else 404

Your choices for bulk email: `categories`, one per category (`marketing`, `vulnerability_news`) with `subscribed` (true unless you unsubscribed), `source` and `changed_at` of the last change (`link`, `header`, `settings` or `support`; absent when never changed), `label` and `description`; and `locked`, the email that cannot be turned off here, each with `label` and `description`.

### `PUT /auth/email-preferences`

**Who:** any signed-in user · as above

`{"marketing": false}`, `{"vulnerability_news": true}` or both: changes your choices at once and answers as `GET`. Subscribing again lifts a suppression of your address for that category. Any other field is a 400.

### `GET /auth/oidc/login`

**Who:** anyone · licensed build

Starts single sign-on with the configured OpenID Connect provider ([install.md](install.md#single-sign-on)).

### `GET /auth/oidc/callback`

**Who:** anyone · licensed build

Where the identity provider sends the browser back: signs the person in and starts a session.

### `GET /saml/metadata`

**Who:** anyone · licensed build · outside `/api/v1`

This service provider's SAML metadata (`application/samlmetadata+xml`; `?download=1` as a file), for setting up the identity provider ([install.md](install.md#saml)). 404 when SAML is not configured.

### `GET /saml/login`

**Who:** anyone · licensed build · outside `/api/v1`

Starts single sign-on with the configured SAML identity provider. Optional `return_to`, a page on this server to open afterwards (anything else opens the dashboard).

### `POST /saml/acs`

**Who:** the identity provider, through the browser (a signed response) · licensed build · outside `/api/v1`

The Assertion Consumer Service: verifies the provider's response (`SAMLResponse`, `RelayState`), signs the person in and starts a session.


### `POST /auth/sso/discover`

**Who:** anyone · Stackurity Cloud

Finds where someone signs in from their `email`: the organisation that verified the address's domain, if its single sign-on is on. Answers `login_url` and `label`, or 404.

### `GET /sso`

**Who:** admin · Stackurity Cloud

The organisation's own single sign-on: `available` (the plan includes it), `config` (provider, attribute mapping, `version` and `tested_version`, `test_result`, `enabled`, `require_sso`, `link_existing`), `service_provider` (`entity_id`, `acs_url`, `metadata_url`, `login_url`), `domains` and `owner_id`.

While single sign-on is required, only the owner's API token may use the `/sso` requests below that change something (`PUT`, `POST`, `DELETE`); another person's token gets 403 `sso_required`. Sessions are not affected by this rule: a session that did not come from the organisation's single sign-on cannot work in it at all, except the owner's.

### `PUT /sso`

**Who:** admin · Stackurity Cloud

Saves the identity provider (`idp_metadata_url` or `idp_metadata`; neither keeps the saved one), `label`, `email_attribute`, `name_attribute`, `groups_attribute`, `role_map`, `default_role` and `link_existing`. The metadata is checked at once. A save is a new version and switches single sign-on off until a test passes. 402 without the plan.

### `PUT /sso/state`

**Who:** admin · Stackurity Cloud

Switches single sign-on (`enabled`) and requiring it (`require_sso`) on or off. Switching on needs a passed test of the current version and a verified domain.

When `require_sso` goes from false to true, `existing_tokens` is required (400 without it):

- `keep`: API tokens and AI assistant connections made before keep working.
- `revoke`: members' API tokens and AI assistant connections in this organisation are revoked and their Slack accounts unlinked, in the same transaction as the change. Agents' and CI jobs' tokens stay, and so do the owner's. Slack link requests not yet confirmed are used up. The response adds `revoked` (`api_tokens`, `assistant_connections`, `slack_links`).

`existing_tokens` sent at any other time is refused (400). The `sso.state` audit event records the choice and the counts.

### `DELETE /sso`

**Who:** admin · Stackurity Cloud

Removes the organisation's single sign-on.

### `POST /sso/domains`

**Who:** admin · Stackurity Cloud

Claims an email `domain`; the answer has the TXT `record_name` and `record_value` that prove it.

### `POST /sso/domains/{id}/verify`

**Who:** admin · Stackurity Cloud

Looks for the domain's TXT record and marks it verified. 409 when another organisation verified it first.

### `DELETE /sso/domains/{id}`

**Who:** admin · Stackurity Cloud

Removes a domain; sign-ins with its addresses stop.

### `GET /sso/{key}/metadata`

**Who:** anyone · Stackurity Cloud · outside `/api/v1`

The organisation's service provider metadata (`?download=1` as a file).

### `GET /sso/{key}/login`

**Who:** anyone · Stackurity Cloud · outside `/api/v1`

Starts a sign-in through the organisation's identity provider (`return_to` as for `/saml/login`).

### `GET /sso/{key}/test`

**Who:** admin of the organisation, a browser session · Stackurity Cloud · outside `/api/v1`

Starts a test sign-in; the result is shown under Settings → Single sign-on and signs nobody in.

### `POST /sso/{key}/acs`

**Who:** the organisation's identity provider, through the browser (a signed response) · Stackurity Cloud · outside `/api/v1`

The organisation's Assertion Consumer Service. A session it starts is pinned to the organisation.

### `GET /auth/social/{provider}/start`

**Who:** anyone · Stackurity Cloud · outside `/api/v1`

"Continue with Google / Microsoft / GitHub" (`provider` is `google`, `microsoft` or `github`; only those in `GET /meta`'s `social` are configured). Sends the browser to the provider with a `state`, a PKCE challenge (S256) and, for Google and Microsoft, a `nonce`, stored for 10 minutes and bound to the browser by a cookie. Optional `return_to` as for `/saml/login`. Limited per address with the other sign-in steps.

### `GET /auth/social/{provider}/callback`

**Who:** the provider, through the browser that started · Stackurity Cloud · outside `/api/v1`

The redirect address registered with the provider. Uses the `state` once, in the browser that started it, redeems the `code` with the PKCE verifier and checks the ID token (signature, issuer, audience, expiry, nonce) or, for GitHub, reads `/user` and `/user/emails`. Only a verified address is used (Google `email_verified`, Microsoft `xms_edov` from a work or school account, GitHub's verified primary address). Then: an identity already connected signs in to its account (its second factor first, when it has one: the page continues to `/?mfa=` and the methods the account can use, such as `/?mfa=passkey,totp,recovery_code`; the session is held to the two-factor policy, never treated as single sign-on); an address that has an account is **not** connected by itself: a link is emailed to that address (`auth.social_link_emailed`); a new address continues to `/signup/social#<token>`. Disposable addresses are refused as at sign-up.

### `POST /signup/social/preview`

**Who:** anyone, in the browser that signed in with the provider · Stackurity Cloud

`{"token"}` from `/signup/social#<token>`: `provider`, `provider_label`, `email`, `name`, `login` (GitHub) and `colleagues_domain` when people at the address's domain already use the service. 410 when it expired (30 minutes), was used, or is another browser's.

### `POST /signup/social`

**Who:** anyone, in the browser that signed in with the provider · Stackurity Cloud

Finishes a sign-up through a provider: `token`, `name`, `organisation`, `accept_terms`, `email_notice_version` and optional `ref` (where the sign-up came from, as on the email form: a lower-case tag such as `blog-cve-2026-1234`, anything else is dropped), checked as on the email form (no password, no challenge). Creates the account (without a password), the organisation on its trial and its cloud record exactly as `POST /signup/verify` does, connects the identity, and starts a session. Answers `workspace_id` and `next` (`/welcome/repositories` after a GitHub sign-up when the GitHub App is set up, otherwise `/`). The same per-address and service-wide limits as `POST /signup`.

### `POST /auth/social/confirm`

**Who:** anyone with the emailed link, in the browser that signed in with the provider · Stackurity Cloud

`{"token"}` from the link emailed to an existing account's address: connects the provider's identity to that account and signs in, answering like `POST /auth/login` (`mfa_required` when the account has a second factor). 410 when expired (30 minutes), used, or opened in another browser. Audited as `auth.social_linked`.

### `GET /auth/social`

**Who:** a browser session · Stackurity Cloud

The caller's sign-ins through providers: `providers` (each configured one with `connected`, and when connected its `email`, `login`, `created_at`, `last_used_at`) and `has_password`.

### `POST /auth/social/{provider}/link`

**Who:** a browser session · Stackurity Cloud

Starts connecting a provider to the caller's account: `{"password"}` when the account has one. Answers `redirect_url` (the provider); its callback connects the identity it vouches for to this account (409 when that identity is connected to another account). Never for an instance administrator.

### `DELETE /auth/social/{provider}`

**Who:** a browser session · Stackurity Cloud

Disconnects that provider. 409 when it is the only way into an account without a password. Audited as `auth.social_unlinked`.

### `POST /feedback`

**Who:** any signed-in user (10 an hour)

Sends feedback to the Stackurity team: `kind` (`issue`, `feature`, `question`; `bug` and `idea` still work), `message` (up to 5000 characters), optional `email`, `page` and `viewport` (`1280x800`). JSON, or `multipart/form-data` with those fields first and then up to three files named `attachment`: PNG, JPEG, WebP or GIF images and PDFs up to 10 MB each, MP4 or WebM videos up to 50 MB, 90 MB together. Files are checked by their content, not their name (400 otherwise, 413 when too large), and images lose their metadata (EXIF, location, comments) before anything is sent. 202 with `ref` (FB-123) when the feedback service gives one, 502 when it cannot be reached, 404 when feedback is turned off (`feedback_enabled: false`). See [network.md](network.md#feedback).

### `GET /feedback/mine`

**Who:** any signed-in user

What the caller sent from this installation, newest first: `ref`, `kind`, `summary` (the first line), `attachments`, `status` (`received`, `reviewing`, `needs_info`, `in_progress`, `fixed`, `released`, `wont_fix`, `duplicate`, `unknown`), `status_note` (the team's note, e.g. why it won't be changed), `fixed_in`, `status_at`, `created_at`, and `thread`: the team's questions and updates and the caller's replies (`at`, `from` `agent`, `team` or `sender`, `kind` `comment`, `question` or `reply`, `body`; the newest 20). Statuses of open items older than five minutes are asked again from the feedback service, sending only each item's reference and status token; `check_failed` is true when that did not work.

### `POST /feedback/mine/{ref}/reply`

**Who:** any signed-in user, for an item they sent (20 replies an hour)

`{"message"}` (1 to 2000 characters): answers the team's questions, or adds a detail, on an open item. It goes to the feedback service with the item's status token, through the same `/status` address as the status checks. An item waiting for the caller's details (`needs_info`) goes back to the team's queue. 200 with the item as in `GET /feedback/mine`; 409 `reply_refused` when the item is closed or has 30 replies; 404 for an item the caller did not send.

## Saved views

A person's own named filters on a dashboard page (the Fixes page's **Views** menu). A view is the page's query string, as the page puts it in its address; nobody else lists or deletes it.

### `GET /saved-views`

**Who:** any signed-in user

The caller's views on `page` (default `fixes`, the only page with views for now), by name: `id`, `page`, `name`, `query`, `created_at`, `updated_at`.

### `POST /saved-views`

**Who:** any signed-in user

`{"page", "name", "query"}`: saves the query string under a name (1 to 60 characters, query at most 2,000). Saving a name again replaces its query. At most 50 views per page; `400` past that.

### `DELETE /saved-views/{id}`

**Who:** any signed-in user

Deletes one of the caller's views. `404` for another person's.

## Feedback queue

Only on the server that runs the Stackurity team's queue (`STACKURITY_FEEDBACK_QUEUE_DIR`); everywhere else these answer 404 or 403. See [feedback-queue.md](feedback-queue.md).

### `POST /feedback-queue/intake`

**Who:** the website relay, with `X-Stackurity-Feedback-Key`

`multipart/form-data`: an `item` part (JSON: `kind`, `description`, `email`, `page`, `browser`, `viewport`, `version`, `edition`, `hosting`, `source`) and up to three `attachment` parts, checked by content and size and stored under random names (images without metadata). 201 with `ref` and the sender's status `token`; 401 without the key, 413 too large, 415 not an accepted type, 413 an image over 40 megapixels, 507 when attachment storage is full (feedback without attachments is still taken). Above 80% of the storage cap the answer has `storage_warning`, which the relay posts to the team.

### `POST /feedback-queue/status`

**Who:** the website relay, with `X-Stackurity-Feedback-Key`

`{"items": [{"ref", "token"}]}` (up to 50). Each item's public `status` (as in `GET /feedback/mine`), `resolution` once the team decided, `fixed_in`, `updated_at` and `comments` (the newest 20 of the thread, each body cut to 1500 characters; left out when the answer would pass 56 KB, and the installation keeps the thread it had); `unknown` when the reference and token do not match. One item may carry `reply` (1 to 2000 characters, 30 an hour per sender address): the sender's answer, stored in the thread (`replied: true`), which puts a `needs_info` item back to `new`; `reply_error` says why it was not (closed, too many replies).

### `GET /admin/feedback`

**Who:** instance admin, or a feedback triage token

Items newest first: `status` (comma-separated: `new`, `triaged`, `in_progress`, `needs_owner`, `needs_info`, `fixed`, `released`, `wont_fix`, `duplicate`), `before` (a reference), `limit` (up to 200) and `order=attention` (needs approval first, then waiting for the sender, then new). Each item has `owner_reason`, `approved_at`, `approved_by`, `approval_note` and `comment_count`. Also `counts` per status and `storage` (`used_bytes`, `max_bytes`).

### `GET /admin/feedback/email-templates`

**Who:** instance admin, or a feedback triage token

The emails a sender gets, rendered with sample text (`name`, `subject`, `body`, `approved`): when their item is released or will not be fixed (`enabled`: `STACKURITY_FEEDBACK_EMAILS=on` and mail configured), and the feedback agent's received and needs-more-details emails (`agent_enabled`: `STACKURITY_FEEDBACK_AGENT_EMAILS=on`). For approving the wording before turning them on.

### `GET /admin/feedback/scan/pending`

**Who:** instance admin, or a feedback token with scope `scanner`

Attachments waiting for the virus scan (`STACKURITY_FEEDBACK_SCAN=required`): `id`, `storage_key` (the file's name in the queue's directory), `size`, `sha256`; at most 100, oldest first.

### `POST /admin/feedback/scan/{aid}`

**Who:** instance admin, or a feedback token with scope `scanner`

`{"result":"clean"}` makes the attachment available; `{"result":"infected","signature":"…"}` deletes the file, records the signature and moves the item to `needs_owner`. 404 when the attachment is not pending. 204.

### `GET /admin/feedback/{id}`

**Who:** instance admin, or a feedback triage token

`{id}` is `FB-123` or `123`. The `item` (with `triage_notes`, `owner_reason`, the approval, `contact_email`, `source`, `version`, `edition`, `page`, `browser`, `viewport`, `link`, timestamps), its `attachments` (name, type, size, `scan`, `purged_at`), `events` and `comments` (the thread the sender reads: `at`, `author_kind` `agent`, `team` or `sender`, `author`, `kind`, `body`).

### `PATCH /admin/feedback/{id}`

**Who:** instance admin, or a feedback triage token

Moving an item to `released` or `wont_fix` emails the sender once, if they left an address and `STACKURITY_FEEDBACK_EMAILS=on`. Any of `status` (not `needs_info`: ask with a comment, below), `resolution` (shown to the sender; required for `wont_fix`), `triage_notes` (replaces) or `note` (appends a dated paragraph with who wrote it), `owner_reason` (why it needs the owner; internal), `link` (a pull request or issue under `https://github.com/stackurity/`), `duplicate_of` (a reference; required for `duplicate`), `fixed_in` (a version). Moving an item to `needs_owner` emails `STACKURITY_FEEDBACK_APPROVERS`. Every change is kept in the item's `events`.

### `POST /admin/feedback/{id}/comments`

**Who:** instance admin, or a feedback triage token

`{"body", "ask"}`: adds a comment (1 to 5000 characters) to the thread the sender reads in My feedback, from the agent (a triage token) or the team (an administrator). With `"ask": true` it is a question: the item moves to `needs_info` and, with `STACKURITY_FEEDBACK_AGENT_EMAILS=on`, the sender is emailed the questions (409 on a closed item). 201 with the `item` and its `comments`.

### `POST /admin/feedback/{id}/approve`

**Who:** instance admin signed in to the dashboard (not an API token or a triage token)

`{"note"}` (optional, for the agent): approves an item that waits for the owner (`needs_owner`). It moves to `triaged` with `approved_at` and `approved_by`, and the feedback agent builds it on its next run. 409 when the item is not `needs_owner`. Recorded as an `approved` event.

### `POST /admin/feedback/{id}/decline`

**Who:** instance admin signed in to the dashboard (not an API token or a triage token)

`{"resolution"}` (required; the sender reads it): declines an item that waits for the owner. It is closed as `wont_fix`, and the sender gets the won't-fix email under the same conditions as `PATCH`. 409 when the item is not `needs_owner`. Recorded as a `declined` event.

### `DELETE /admin/feedback/{id}`

**Who:** instance admin (not a triage token)

Deletes an item (spam, abuse) with its attachment files and history. 204.

### `POST /admin/feedback/{id}/attachments/{aid}/link`

**Who:** instance admin, or a feedback triage token

A download link signed with a key the website relay never holds (`STACKURITY_FEEDBACK_LINK_KEY`), valid for ten minutes: `url`, `expires_at`, `name`, `content_type`, `size`. 410 when the retention rules deleted the file.

### `GET /feedback-attachments/{id}`

**Who:** anyone with a signed link from the route above

The file, as a download (`Content-Disposition: attachment`, `Content-Security-Policy: sandbox`, `nosniff`): it is never shown inside the dashboard. 403 when the link is wrong or has expired.

### `GET /admin/feedback-tokens`

**Who:** instance admin

The triage agent's tokens: `name`, `prefix`, `created_at`, `expires_at`, `last_used_at`, `revoked_at`.

### `POST /admin/feedback-tokens`

**Who:** instance admin (not a triage token)

`name`, `days` (1–90, default 30) and `scope`: `triage` (default; list and read items, fetch attachment links, change status and notes) or `scanner` (the two scan routes only). The answer has the secret (`stkfb_…`) once. It works only on `/admin/feedback` routes of its scope.

### `DELETE /admin/feedback-tokens/{id}`

**Who:** instance admin

Revokes the token at once.

### `GET /tokens`

**Who:** any user

Your API tokens; admins see every token, including collector tokens.

### `POST /tokens`

**Who:** any user

Creates a token; the secret is returned once. A collector token can name a `project_id`: assets it creates are added to that project. On Stackurity Cloud, while the organisation requires single sign-on, an API token of anyone but the owner cannot create tokens (403 `sso_required`).

### `DELETE /tokens/{id}`

**Who:** any user (admins: any token)

Revokes a token.

### `GET /workspaces`

**Who:** any signed-in user

The organisations the caller belongs to, each with `workspace_id`, `name`, `slug`, `role` and `access`.

### `POST /workspaces/{id}/activate`

**Who:** a browser session

Switches the session to another of the caller's organisations and answers the caller as in that organisation. Tokens belong to one organisation and get 403. Audited as `workspace.enter`.

### `GET /slack/links`

**Who:** any signed-in user

The caller's linked Slack accounts in the current organisation (`team_id`, `team_name`, `slack_user_id`, `slack_user_name`, `created_at`, `last_used_at`).

### `DELETE /slack/links/{id}`

**Who:** any signed-in user

Unlinks one of the caller's Slack accounts (404 for anyone else's). Audited as `slack_link.delete`.

### `POST /slack/links/preview`

**Who:** a browser session

`{"token"}` from the link offered in Slack: the Slack account it would link, `linked_to_you`, `linked_to_other` and `signed_in_as`. 410 when the link was used, expired (15 minutes) or belongs to another organisation.

### `POST /slack/links/confirm`

**Who:** a browser session

`{"token"}`: links that Slack account to the caller (single use). 410 as above; 409 when it is linked to another account, which has to unlink it first. Audited as `slack_link.create`.

### `POST /signup`

**Who:** anyone · Stackurity Cloud

Starts a sign-up: email, name, organisation, password, challenge token (action `signup`) and `accept_terms`. Answers `202 check_email` whatever the address's state.

### `POST /signup/verify`

**Who:** anyone · Stackurity Cloud

Uses the emailed token once: creates the account and the organisation on its trial, and starts a session.

### `POST /community-keys`

**Who:** anyone · Stackurity Cloud

Asks for a free key for a self-hosted server ([The free key](install.md#the-free-key)): `email`, `name`, `company` (optional), challenge token (action `signup`) and `accept_terms`. Limited per address (5 an hour), per email (3 an hour) and for the service. Disposable and mail-less domains answer `400 email_not_accepted`; otherwise `202 check_email`, and the link `/self-hosted-key/verify#ckr_...` is emailed (valid 24 hours). 404 where the server issues no free keys.

### `POST /community-keys/verify`

**Who:** anyone · Stackurity Cloud

`{"token"}` from the emailed link, once: issues a Community key and answers `key`, `key_id` and `email`; the key is emailed too. 410 for a used or expired link. Who got a key (email, name, company, when, key id) is recorded; nothing about anyone's servers is received.

### `POST /community-keys/link/preview`

**Who:** a signed-in browser session · Stackurity Cloud

`{"return", "state", "server_id"}` as a self-hosted server's **Get a free key** sent them: answers the checked address (`return`, normalised), `host` (shown to the person) and `insecure` (plain http on a private address). Nothing is issued. 400 `bad_return` for an address that cannot receive a key: anything but `https`, or `http` to `localhost` and private addresses; user info, a query, fragment, percent-encoding, backslash or non-ASCII characters; a host that is not plain letters, digits and hyphens (`xn--` for internationalised names) or a standard-form IP address; a path with `.` or `..`; Stackurity Cloud itself. 401 without a browser session (API tokens are refused).

### `POST /community-keys/link/confirm`

**Who:** a signed-in browser session · Stackurity Cloud

The same body and checks: issues a Community key to the signed-in person (their email and name; the organisation as customer), emails it, and answers `redirect` (`<return>/setup/community-key#key=…&state=…`), `host`, `return`, `insecure` and `key_id`. The address is not stored; the key is recorded with the person and `server_id`. 5 keys an hour per person, 10 per address. Audited as `community_key.issue`.

The assistants a person has connected (`/assistants`) and the OAuth consent page are under [AI assistants, OAuth and MCP](#ai-assistants-oauth-and-mcp).

## Setup

### `GET /meta`

**Who:** anyone

Version, whether first-time setup is required, and `features`: what this server supports that an older one would silently ignore. `upload_project` means `POST /ingest` and `POST /sbom/import` honour `project_id` (0.10); `stackurity` checks it before an upload with `--project`. `app_list` means `POST /ingest` takes a host batch's `apps` (see [ObservationBatch](#observationbatch)); agents send it only to servers that list it (0.14). `host_images` means `POST /ingest` scopes `host-image` identities to their host and takes a host batch's `images`; the agent's `--docker` sends container images only to servers that list it. `kubernetes_report` means [`POST /kubernetes/report`](#post-kubernetesreport) exists; the Kubernetes reporter falls back to `POST /ingest` without it. `leaks` means `POST /ingest` stores a batch's `leaks` ([leaked keys](leaked-keys.md)); collectors send them only to servers that list it. `leak_value_checks` means it takes each leak's `value_check`; collectors send it only to servers that list it. `config_findings` means `POST /ingest` stores a batch's `config_findings` ([risky settings](config-checks.md)); collectors send them only to servers that list it. `code_findings` means [`POST /code-findings/import`](#post-code-findingsimport) exists ([code findings](code-findings.md)); `stackurity import code-findings` checks it before uploading. `reachability` means `POST /ingest` takes observations' `reachability` ([ObservationBatch](#observationbatch)); collectors send it only to servers that list it. `device_login` means a command-line tool can sign in from the browser ([`POST /device/code`](#post-devicecode), [device-login.md](device-login.md)); it is listed only with `STACKURITY_BASE_URL` set. `email_preferences: true` means this server sends bulk email (product updates, vulnerability news), so people have email preferences. `client_errors: true` means the dashboard reports the errors people hit to this server ([`POST /client-errors`](#post-client-errors)); it is absent with `STACKURITY_CLIENT_ERRORS=off`. On Stackurity Cloud, `social` lists the configured sign-in providers (`providers`: `id`, `label`, `start_url`) and, when the GitHub App is set up, `github_install_url`.

### `GET /openapi.json`

**Who:** anyone

This API as an OpenAPI 3.1 document.

### `POST /client-errors`

**Who:** browser sessions, and pages before sign-in (API tokens get 403)

How the dashboard reports the errors people hit, to this server only. Takes `{"reports": [...]}`, at most 16 KB (413 beyond) and 20 reports; each report has `source` (`api`: an API error shown to the person; `error`: an uncaught error; `rejection`: an unhandled promise rejection; `render`: an error a React error boundary caught), `route` (the route pattern, such as `/assets/:id`) and optionally `method` and `api_route` (the API call), `status`, `code`, `name`, `message` (at most 300 characters), `stack` (up to 8 frames of the dashboard's own bundle as `static/file.js:line:col`), `version`, `browser` (family and major version, `Chrome 131`) and `page_id` (random, per page load). Anything else is ignored, and a report that cannot be read is dropped without failing the others.

The server checks every field and scrubs again: identifiers in paths become `:id` or `{id}` (the API route becomes the router's pattern when one matches), query strings and fragments are removed, and messages lose URLs, email addresses, UUIDs, tokens, IP addresses, quoted text and runs of five or more digits. Each report is counted under its fingerprint (kind, route, API route and method, status, code, error name and top frame), per day and organisation, with the latest report as the sample. Answers 204, also when reports are off (`STACKURITY_CLIENT_ERRORS=off`), which keeps and counts nothing. At most 30 requests a minute per address before sign-in and 60 a minute per person (429). The dashboard sends the last reports with `navigator.sendBeacon` as the page closes, which cannot set `X-Stackurity-CSRF`; such a request is accepted when the browser sends `Sec-Fetch-Site: same-origin`. See [install.md](install.md#error-reports).

### `POST /usage-counts`

**Who:** browser sessions (API tokens get 403)

How the dashboard reports what only the browser sees, for the server's [usage counts](install.md#usage-counts): `{"event": "teaser_view" | "teaser_click", "key": "<feature>"}` when a notice that a feature needs a paid plan is shown or a link in it is followed, and `{"event": "export", "key": "evidence_json" | "evidence_print" | "outcomes_print"}` for exports made in the browser. Adds one to the organisation's count for the day; nothing about the person or the page is kept. Answers 204, also for a key the server does not know (nothing is counted); 400 for another event. It is not counted against a plan's API requests an hour. Only a signed-in dashboard session may send it (403 for API tokens and assistants), at most 120 a minute per user (429 after that).

### `POST /setup`

**Who:** the setup token

Creates the first admin (`setup_token` from the server log, `email`, `name`, `password`) and signs them in.

## Agents and uploads

### `POST /enroll`

**Who:** anyone (rate limited)

Exchanges a one-time enrollment code (`{"code", "hostname"}`) for a collector token and the agent settings chosen with it, including the code's `project_id`. Refusals do not say why. An optional `project_id` (`stackurity enroll --project`) is a check, not a choice: when the code adds hosts to another project or none, the answer is 403 and the code keeps its use.

Each use is recorded (hostname, client address, the token issued) in the code's usage list. Rate limits: 10 failed attempts a minute per client address (refused codes; what stops guessing), 120 attempts a minute per address in all (so a fleet behind one NAT address can enroll), and 60 enrollments a minute per code (so a leaked fleet code cannot be used up in a burst). Over a limit the answer is `429` with `Retry-After`, and nothing is used up; `stackurity enroll` waits and tries again (`--wait`).


### `POST /ci/token`

**Who:** anyone (rate limited: 30 a minute per address)

Exchanges a CI job's OpenID Connect ID token (`{"token", "trust_id"}`; `trust_id` optional) for a collector token that expires after 15 minutes, belongs to the matching CI trust's organisation and project, and may report only the job's repository (`repository_url`, its `git-url` identity). Send it with `X-Stackurity-CSRF: 1`, as every POST without `Authorization`. Answers `{"token", "expires_at", "repository_url", "project_id", "trust_id"}`. The token must be signed with an asymmetric key the issuer publishes (discovery and JWKS of an issuer a trust names exactly), carry `aud` equal to the server's CI audience (`ci_audience` in `GET /meta`), and be within `exp`, `nbf` and `iat` (one minute's allowance). 401 `invalid_token` when it does not verify, 403 when no trust accepts the job (the message names the ref, environment or workflow that differed), 400 `trust_required` without `trust_id` on a server with several organisations, 409 when trusts of different organisations or projects accept it (send `trust_id`), 503 `not_configured` without `STACKURITY_BASE_URL` or `STACKURITY_CI_AUDIENCE`. Audited as `ci.token` or `ci.token_refused`. See [install.md](install.md#scans-in-ci-without-a-stored-secret).

### `POST /device/code`

**Who:** anyone (rate limited: 10 a minute and 60 an hour per address)

Starts signing in a command-line tool from the browser, the OAuth 2.0 Device Authorization Grant (RFC 8628; see [device-login.md](device-login.md)). Form-encoded or JSON, with no credentials and no `X-Stackurity-CSRF` header: `client_id` (`stackurity-scan` or `stackurity`), optional `host` (a host name, at most 63 letters, digits, dots, hyphens or underscores, shown on the approval page and in the token's name) and optional `scope` (`upload`, the only one). Answers `{"device_code", "user_code", "verification_uri", "verification_uri_complete", "expires_in", "interval"}`: the user code is eight letters shown as `XXXX-XXXX`, the verification URI is the dashboard's `/device` under `STACKURITY_BASE_URL`, the codes last 600 seconds and the tool polls every 5. Only hashes of the two codes are stored. Errors are OAuth errors (`{"error", "error_description"}`): 401 `invalid_client`, 400 `invalid_request` or `invalid_scope`; 404 `not_configured` without `STACKURITY_BASE_URL` (then `GET /meta` does not list `device_login`).

### `POST /device/token`

**Who:** anyone (rate limited: 120 a minute per address, answered `slow_down`)

The tool's poll: `grant_type` `urn:ietf:params:oauth:grant-type:device_code`, `device_code` and `client_id`, form-encoded or JSON. Until the person decides, 400 `authorization_pending`; sooner than `interval` seconds after the last poll, 400 `slow_down` with the new, longer `interval`; denied (or the token revoked before it was collected), 400 `access_denied`; past its 10 minutes, 400 `expired_token` (an approved code's token is then revoked); unknown, another client's or already collected, 400 `invalid_grant`. Once approved, the next poll answers 200 `{"access_token", "token_type": "Bearer", "scope": "upload", "expires_in", "token": {"id", "name", "prefix", "expires_at"}, "workspace": {"id", "name", "slug"}, "project", "user": {"email"}, "server_url"}`, once. The token belongs to the person who approved it, has the collector role and lasts 90 days: it may `POST /ingest`, `POST /sbom/import` and `POST /code-findings/import`, read `GET /collections/{id}/result` of its own uploads and `GET /meta`, and nothing else (403), and it works only while that person is an engineer or above in the organisation. Audited as `device.token_collected`.

### `GET /ci-trusts`

**Who:** admin

CI trusts, with `audience` (what CI ID tokens must carry; empty when keyless CI scans are off) and `server`.

### `POST /ci-trusts`

**Who:** admin

Creates a CI trust: `provider` (`github` or `gitlab`), `issuer` (default `https://token.actions.githubusercontent.com` or `https://gitlab.com`; https only, matched exactly), `repository` (`owner/repo` or a GitLab project path), `owner_wildcard` (with `repository` `owner/*`: every repository of the owner or group; a `*` anywhere else is refused), and optional `ref` (a branch name means `refs/heads/<name>`), `environment`, `workflow_ref` (GitHub `job_workflow_ref`, GitLab `ci_config_ref_uri`), `name` and `project_id`.

### `DELETE /ci-trusts/{id}`

**Who:** admin

Deletes a CI trust and revokes the tokens issued under it.

### `GET /enrollments`

**Who:** admin

Enrollment codes that can still be used. With `?fleet=1`, fleet codes made in the last 180 days in every state (usable, used up, expired, revoked), so a rollout's usage stays visible. Each code has `fleet`, `uses_left` and `max_uses` (how many servers it could enroll when made; `null` for codes made before this was recorded).

### `POST /enrollments`

**Who:** admin

Creates an enrollment code, returned once: `label`, `environment`, `app_dirs`, `discover_apps`, `uses` (1–500, default 1), `ttl_hours` (1–720, default 24) and `project_id` (hosts enrolled with it, and the assets their agent reports, join that project when first created).

On a plan that does not include servers (`allowed_asset_kinds` without `host`, such as Stackurity Cloud's Open Source plan) it is refused with `403 plan_required`, and so is redeeming a code made before (`POST /enroll`; the code is not used up).

With `"fleet": true` it creates a **fleet code** for many servers: `uses` up to 1,000 and `ttl_hours` up to 2,160 (90 days), both required (no defaults). It is stored and redeemed like any other code (only its SHA-256 hash is kept) and is exchanged for one collector token per host. Creation, each use and revocation are in the audit log (`enrollment.create`, `enrollment.redeem`, `enrollment.revoke`, with `fleet` in the details).

### `GET /enrollments/{id}/uses`

**Who:** admin

The hosts that used a code, newest first: `hostname` (as the host reported it), `remote_addr`, `used_at`, and the `token_prefix` of the collector token it received (under **Integrations → API tokens**; empty once that token is deleted) with `token_revoked`.

### `DELETE /enrollments/{id}`

**Who:** admin

Revokes an enrollment code. Hosts that already enrolled keep their tokens; revoke those under **Integrations → API tokens** (the usage list gives their prefixes).

### `GET /integrations/digitalocean`

**Who:** admin

Whether a DigitalOcean API token is stored (`connected`, `connected_at`) and whether stored secrets are available (`secrets_enabled`, which needs `STACKURITY_SECRET_KEY`). The token is never returned.

### `PUT /integrations/digitalocean/token`

**Who:** admin

Stores a DigitalOcean API token (`{"token"}`) as the encrypted workspace secret `digitalocean-token`, after checking that it can list droplets (a read-only token with the `droplet:read` scope is enough; nothing else is used). A token DigitalOcean refuses answers 400 and is not stored; without `STACKURITY_SECRET_KEY` the answer is 409. Audit: `digitalocean.connect`.

### `DELETE /integrations/digitalocean/token`

**Who:** admin

Deletes the stored token. Audit: `digitalocean.disconnect`.

### `GET /integrations/digitalocean/droplets`

**Who:** admin

Lists the account's droplets (optionally `?tag=`) with, for each, `name`, `region`, `status`, `image`, `tags`, `public_ipv4`, `private_ipv4`, `public_ipv6` and `coverage`: `reporting` (a host asset reports the droplet's name as its hostname, ignoring case and a domain on either side; `asset_id`, `asset_name`, `last_seen`), `enrolled` (an agent enrolled from one of the droplet's addresses, `enrolled_as` the hostname it gave, but no host with the droplet's name reports), or `not_covered`. Droplets not covered come first. Also `total`, `covered` and `truncated` (more than 5,000 droplets: 25 pages of 200). Requests go to DigitalOcean's API only, through the outbound address guard, without following redirects. `409 not_connected` without a token, `409 token_refused` when DigitalOcean no longer accepts it, `502` when DigitalOcean cannot be reached. Stackurity does not install anything on droplets: see [Many servers at once](install.md#many-servers-at-once).

### `GET /install/agent.sh`

**Who:** anyone · outside `/api/v1`

The agent installer script for Linux for Linux hosts, with the server's URL filled in: `STACKURITY_BASE_URL`, or without it the URL the request came in on. In that case a `Host` header that is not a hostname or IP address with an optional port gets `400` instead of a script. Served with `Cache-Control: no-store` and `Vary: Host`.

### `GET /install/agent-macos.sh`

**Who:** anyone · outside `/api/v1`

The agent installer script for Macs (a LaunchDaemon; see [Macs](install.md#macs)). Without `STACKURITY_BASE_URL` the URL in it comes from the request's Host header, which must be a hostname or IP address with an optional port (400 otherwise); it is served with `Cache-Control: no-store`.

### `GET /install/agent.ps1`

**Who:** anyone · outside `/api/v1`

The agent installer script for Windows (`text/plain`), run with `irm .../install/agent.ps1 | iex`; see [Windows hosts](install.md#windows-hosts). The server's public URL is filled in; the enrollment code never is.

### `GET /install/kubernetes.yaml`

**Who:** anyone · outside `/api/v1`

The Kubernetes reporter's manifest for this server ([kubernetes.md](kubernetes.md#connect-with-the-reporter)): namespace, service account, read-only RBAC and Deployment, with this server's URL and release image. `cluster` names the cluster asset; `namespaces` (comma separated) gives Roles in those namespaces instead of the ClusterRole. It holds no secret, and any other parameter is refused (400), so an enrollment code is never put in its address.

### `GET /download/agent/{platform}`

**Who:** anyone · outside `/api/v1`

The agent builds the installers download: `linux-amd64`, `linux-arm64`, `windows-amd64`, `darwin-amd64` and `darwin-arm64`, each with a `.sha256`. They are bundled in the server image (`STACKURITY_AGENT_DIR`).

### `POST /kubernetes/report`

**Who:** collector token, engineer and above

One collection of a Kubernetes cluster from the in-cluster reporter (`stackurity kubernetes-reporter`): `{"batches": [...], "image_scans": 25}`, gzip accepted. The batches are [ObservationBatch](#observationbatch)es, the cluster first, then images and workloads, with the identity schemes of the kubernetes collection (`k8s-cluster`, `k8s-cluster-name`, `k8s-workload`, `image-ref`); any other kind or scheme is refused (400) and nothing is stored. Each is stored under the `plugin:kubernetes` collector, as an agent's report. The images are queued for the image scanner in the order given, at most `image_scans` (default 25, 0 to 500), as for a plugin run. The answer: `cluster_asset_id`, `assets`, `new_assets`, `refused` (left out at the monitored-asset limit), `images` and `image_scans` (`queued`, `fresh`, `pending`, `deferred`). A host-bound token gets 403; each token may send 30 reports an hour (429). `GET /meta` lists `kubernetes_report` in `features`.

### `POST /ingest`

**Who:** collector token, engineer and above

Submits an [ObservationBatch](#observationbatch) (gzip accepted). `?project_id=` files the asset in a project; see [Uploads into a project](#uploads-into-a-project).

An asset identifier with the scheme `selftest` is reserved for `stackurity selftest`, whose throwaway asset sends no notification ([Checking an installation](operations.md#stackurity-selftest)): only an admin may submit one; anyone else gets 403.

### `POST /sbom/import`

**Who:** collector token, engineer and above

Imports a CycloneDX or SPDX JSON document. Query: `asset_name`, `asset_kind`, `environment`, `project_id` (see [Uploads into a project](#uploads-into-a-project)). A collector token made for a project adds the assets it creates to it. VEX embedded in a CycloneDX SBOM is imported for the asset, for approval ([VEX](#vex)): the answer's `vex` is what [`POST /vex/import`](#post-veximport) would answer; with a collector token it is not imported and `vex_note` says so.

### `POST /code-findings/import`

**Who:** collector token, engineer and above

Imports a code scanner's report as [code findings](code-findings.md) of a repository or application: the body is the report (gzip accepted, at most 16 MB and 5,000 findings). Query: `format` (`deepsec`: the JSON array `deepsec export --format json` writes; `sarif`: SARIF 2.1.0), the asset as `asset_id` or `git_url` (the repository's URL; the asset must have reported already: an import never creates one), `complete` (default `true`; `false` for a filtered report, which then resolves nothing it does not hold) and `model` (the AI model that produced the report, up to 128 characters, kept as provenance). A CI job's token ([keyless CI](#post-citoken)) may import only for its own repository, by `git_url`; a token bound to an asset only for that asset. Each source in the report (`deepsec`, or `sarif:<tool>` per SARIF run) replaces that source's earlier findings on the asset: found ones are added or updated, a complete import resolves the open ones it no longer has as `gone`, and one whose own verdict closes it (deepsec `false-positive`, `fixed`, `accepted-risk`, `duplicate`; a SARIF suppression) is stored resolved as `verdict` and never alerts. The people a deepsec export names (owners, on-call, committers) are not stored. Answers 201 `{"asset_id", "format", "complete", "sources": [{"source", "tool", "found", "open", "closed", "new", "gone", "skipped"}]}`; 400 for a document that is not of the format, 404 for an unknown `git_url`, 413 over the size limit. Audited as `code_findings.import`.

### `GET /collections/{id}/result`

**Who:** collector token (its own submissions), engineer and above

Whether a submitted collection has been evaluated (`status`: `pending`, `scoring`, `evaluated`, `failed`), then the asset's open findings and its count of `evaluation_gaps`. Used by `stackurity scan --fail-on`.

### `GET /agent/check`

**Who:** collector token, engineer and above

The agent's [check-again poll](#agent-poll) for the assets given as `asset_id` (repeated): `{"check": true, "poll_seconds": 45}` when someone asked for a fresh report.

### `GET /agent/actions`

**Who:** host-bound token

Approved remediation actions waiting for this host's agent (licensed build; always empty in Community). See [remediation.md](remediation.md).

### `POST /agent/actions/{id}/report`

**Who:** host-bound token · licensed build

The agent reports the progress and result of a remediation action.

## Inventory

### `GET /overview`

**Who:** viewer

Inventory, coverage and status counts, including assets by coverage state (`asset_coverage`), components by row coverage (`component_coverage`) `one_off`: the assets scanned once, per `kind`, with `count` and the `oldest` and `newest` dates their results are from, and `not_reporting`: stale assets per kind.

### `GET /facets`

**Who:** viewer

Distinct environments, asset kinds and component types, for filters.

### `GET /search`

**Who:** viewer

Searches the current workspace for one query (`q`, `limit`, `summary`). See [Search](#search).

### `GET /assets`

**Who:** viewer

Lists assets, paged. Query: `kind`, `environment`, `status` (`collection_status`: `ok`, `partial`, `stale`, or `removed` for an application gone from its server), `owner_team_id`, `q` (matches the name, any identifier, and the `digest`, `image` and `arn` attributes, as [search](#search) does), `reboot_required=true` (hosts running older code than is installed), `exposed=true|false` and `unfiled=true` (assets in no active project). Each asset has `projects`, the active projects it is in that the caller can see.

Each asset also has `reporting` (0.13.10): `source` (`agent`, `scan`, `integration`, `manual`, or empty before its first report), `override` (`auto`, `daily`, `weekly`, `one_off`), `mode` (`agent`, `scheduled`, `one_off`, `integration`, `unknown`), `runs` (reports an hour apart or more, up to 6), `usual_seconds` (the median gap between them, once there is a cadence: 3 runs or more over at least a day), `due_after_seconds` (how long after its last report it is overdue; `null` when nothing is expected) and, for a `one_off` asset, `as_of` (the date its results are from). See [Assets that stop reporting](operations.md#assets-that-stop-reporting).

`exposed` is the exposure risk scoring uses: `internet_exposed` when set by hand, else what a collector observed (a Kubernetes workload's `exposure`, or for an image the workloads deployed as it).

### `GET /assets/{id}`

**Who:** viewer

One asset with its identifiers, and `agent_polled_at` (see [Check again](#check-again)).

### `PATCH /assets/{id}`

**Who:** engineer

Sets the name, environment, owner, criticality, exposure and tags, and `report_override`: how often the asset is expected to report (`auto`, learned from its reports; `daily`, overdue after 48 hours; `weekly`, after 8 days; `one_off`, never). Another value is 400, and so is `one_off` for an asset the agent reports.

### `DELETE /assets/{id}`

**Who:** admin

Deletes an asset and its history.

### `GET /assets/{id}/inventory`

**Who:** viewer

Components on the asset with evidence and [coverage](#inventory-coverage), paged. Query: `q`, `type`, `direct`, `include_removed`, `coverage`, `unchecked`, `update_type` (see [`GET /inventory`](#get-inventory)).

### `GET /assets/{id}/coverage-summary`

**Who:** viewer

How far the asset's findings can be trusted: its [coverage states](compatibility.md#coverage-states) with reasons, components by coverage, gap reasons and stale feeds.

### `GET /assets/{id}/coverage`

**Who:** viewer

The asset's coverage ledger, paged.

### `GET /assets/{id}/collections`

**Who:** viewer

The asset's last 50 collections.

### `GET /assets/{id}/relations`

**Who:** viewer

The asset's relations to other assets.

### `POST /assets/{id}/relations`

**Who:** engineer

Adds a relation: `runs_on`, `built_from`, `deployed_as`, `contains`, `depends_on` or `replica_of` (a standby, staging or DR copy that should run the same versions as the target).

### `DELETE /assets/{id}/relations`

**Who:** engineer

Removes a relation.

### `GET /assets/{id}/stack`

**Who:** viewer

Everything the asset relies on, followed through relations (up to three hops), with open findings grouped by layer (`web_server`, `cms`, `os`, `runtime`, `data_store`, `libraries`, `declared`, `managed_service`, `platform`, `other`). For an application: its hosts, repository, images and dependencies; for a host, its applications; for a cluster, its workloads and images.

### `GET /assets/{id}/link-suggestions`

**Who:** viewer

Suggested links between a deployed application and the repository it was probably built from. For an application with no `built_from` relation: up to three repositories, best first; for a repository, the applications that have it among their suggestions. Nothing is linked until someone accepts one.

```json
{"items": [{"application": {"id": 23, "name": "lighthouse-service on analytics-lighthouse"},
  "repository": {"id": 11, "name": "lighthouse"}, "score": 0.6, "same_package_name": "npm:lighthouse-service",
  "dependency_match_percent": 100, "dependencies_matched": 12, "dependencies_compared": 12, "similar_name": true}]}
```

A suggestion is scored from three signals: the same package name in both manifests (`package_names`, weight 0.6; generic names such as `app` or `server` do not count), the share of direct dependencies that match (weight 0.5, counted only when at least 3 match at the same version; a component at different versions counts half), and name similarity (weight 0.1, a tiebreak only). Only pairs scoring 0.45 or more are returned: the same package name alone, or at least 90% of direct dependencies matching (70% when the names are alike). Dismissed pairs are left out.

The package names come from the root manifests (`package.json`, `composer.json`, `go.mod`, `pubspec.yaml`, `pyproject.toml`, `Cargo.toml`) as the asset attribute `package_names` (`npm:shop,pub:shop_app`): `stackurity scan` and repository integrations record a repository's, the agent an application's (with a Flutter web build's package name from its `version.json`).

### `POST /assets/{id}/link-suggestions/{other}/accept`

**Who:** engineer on both assets

Links the application to the repository (`{id}` and `{other}` are the two, in either order): adds the `built_from` relation with source `confirmed:<who>` and records the audit event `asset.link_suggestion_accept`. 204.

### `POST /assets/{id}/link-suggestions/{other}/dismiss`

**Who:** engineer on both assets

Records that the application is not built from the repository, so the pair is not suggested again (audit event `asset.link_suggestion_dismiss`). Accepting the pair later removes the dismissal. 204.

### `GET /assets/{id}/leaks`

**Who:** viewer

The asset's [leaked keys](leaked-keys.md), paged, with the filters of [`GET /leaks`](#get-leaks), and `scans`: the last key scan by each collector (`collector_id`, `complete`, `reason`, `found`, `scanned_at`, and `history_checked` and `history_reason`: whether it also read the repository's whole [Git history](leaked-keys.md#git-history-connected-repositories), and why not). No scan means the asset's files were never checked for keys, which is not the same as none found.

### `GET /assets/{id}/config-findings`

**Who:** viewer

The asset's [risky settings](config-checks.md), paged, with the filters of [`GET /config-findings`](#get-config-findings), and `scans`: the last config check by each collector (`collector_id`, `complete`, `reason`, `found`, `scanned_at`, and `collector_version`: the version that collector recorded on the asset's latest complete collection). No check means the asset's settings were never checked, which is not the same as none found.

### `GET /assets/{id}/code-findings`

**Who:** viewer

The asset's [code findings](code-findings.md), paged, with the filters of [`GET /code-findings`](#get-code-findings), and `imports`: the last import of each source (`source`, `format`, `tool`, `tool_version`, `model`, `run_id`, `complete`, `found`, `imported_at`). No import means no scanner's report was imported for the asset, which is not the same as none found.

### `GET /assets/{id}/drift`

**Who:** viewer

Components whose versions differ from another asset (`with`, or the asset this one is a `replica_of`). Each item is `behind`, `ahead`, `differs`, `only_here` or `only_there`, compared by the component's ecosystem rules.

### `GET /assets/{id}/sbom`

**Who:** viewer

The asset's inventory as CycloneDX 1.6.

### `POST /assets/{id}/check`

**Who:** engineer

[Checks](#check-again) the whole asset again.

### `GET /components`

**Who:** viewer

The component explorer, paged. Query: `q`, `type`, and `segment` (`checked`, `needs_you`, `waiting`, `not_supported` or `no_advisories`): the components of one segment of the coverage headline, whose `total` is that segment's count in `GET /coverage/overview`.

### `GET /components/{id}`

**Who:** viewer

One component.

### `GET /components/{id}/intel`

**Who:** viewer

Release data (latest stable, publish date, deprecation) and lifecycle cycles.

### `GET /components/{id}/upgrade`

**Who:** viewer

An [upgrade recommendation](#upgrade-recommendations) for each installed version with open findings (most findings first, at most 50; `total` counts all), with `version`, `distro` and `asset_count`.

### `GET /inventory`

**Who:** viewer

Where components are used, paged. Query: `component_id`, `asset_id`, `q`, `type`, `direct`, `include_removed`, `coverage`, `unchecked`, `update_type`.

Each row has `latest_stable` (the package registry's newest stable release; a pre-release never is) and `update_type`: `patch`, `minor` or `major` when that release is newer than the installed version, `ahead` when the installed pre-release is newer, empty when it is current or unknown. Only registry packages (npm, Composer, PyPI, Go, crates.io, RubyGems, NuGet, Maven, pub, Hex, and WordPress plugins and themes from wordpress.org) have one: other `pkg:generic` and distribution packages never do, nor a package the collector marked as not from the registry (evidence `wordpress_org` `no`). `ahead` is not an update. An installed pre-release of the latest release itself (`2.0.0-rc.1` with `2.0.0` out) takes the type of that release: `major` for `2.0.0`, `minor` for `2.1.0`, `patch` for `2.1.3`. `update_type=patch|minor|major` keeps the rows with that update type, `any` those with any; 400 for another value.

### `GET /inventory/updates`

**Who:** viewer

Updates available: installs older than their package's latest stable release (the rows `update_type=any` lists), whether or not a vulnerability is involved. They are never findings, priorities or incidents. Query: `asset_id`, `update_type` (`patch`, `minor`, `major` or `any`: only list packages with that update type), `limit` (default 20, at most 100).

```json
{"counts": {"patch": 41, "minor": 12, "major": 3, "total": 56}, "components": 18,
 "top": [{"component_id": 9, "type": "npm", "namespace": "", "name": "bootstrap", "installed_versions": ["5.3.2", "5.3.3"],
          "latest_stable": "5.3.8", "update_type": "patch", "installs": 7, "assets": 5}]}
```

`counts` are installs (inventory rows) by update type, for the asset when `asset_id` is given; `update_type` does not change them. `components` is how many packages match, `top` the first `limit` of them, most installs behind first; a package's `update_type` is the largest among its installs.

### `GET /coverage`

**Who:** viewer

The coverage ledger across assets, paged. Query: `asset_id`, `problems=true`.

### `GET /coverage/unchecked`

**Who:** viewer

The components that were not checked, grouped by reason and who acts, for one asset (`asset_id`) or every asset the caller may see. See [Unchecked components](#unchecked-components).

### `GET /coverage/overview`

**Who:** viewer

The Coverage page's headline. `total` counts the components on current assets, and `segments` splits them into `checked`, `needs_you`, `waiting`, `not_supported` and `no_advisories`, which add up to `total`. A component is counted once, in the first of these that any of its rows is in: needs you, waiting, not supported, no published advisories, checked. So a component checked on one asset with no readable version on another is `needs_you`. `GET /components?segment=` lists each segment.

`ecosystems` are the ecosystems and operating systems found, most components first. Each has a `key` (`npm`, `deb:ubuntu-24.04`, `windows`, `wordpress`), a `label` (`npm`, `Ubuntu 24.04`), the package `type`, `components`, `checked` (checked, or no published advisories), `not_supported`, a `status` (`checked`, `partly` or `not_supported`) and `requested` (the workspace asked for support).

### `GET /coverage/assets`

**Who:** viewer

Assets worst first, paged: by `group` (`failed_collection`, `not_reporting`, `partly_checked`, `awaiting_first_check`, `healthy`), then the smallest share checked, then name. Query: `group` limits the list to one group; `groups` always counts every group. Each item has `id`, `name`, `kind`, `collection_status`, `reporting`, `state`, `components`, `checked`, `not_checked` (components not checked, by who acts: `user`, `stackurity`, `automatic`, `none`), `problem_scopes` (collector scopes not fully checked; `GET /coverage?asset_id=&problems=true` lists them) and `last_report`.

### `POST /coverage/support-requests`

**Who:** viewer

`{"ecosystem"}`: asks for an ecosystem Stackurity does not check yet to be supported. The ecosystem is a `key` from `GET /coverage/overview` that has components Stackurity does not support; anything else is a 400. One request per workspace and ecosystem: asking again changes nothing. Only people signed in to the dashboard may ask (API tokens get 403), at most 10 times a minute and 50 times a day each (429 beyond). Answers `ecosystem`, `label` and `requested`. Audited as `coverage.support_request` the first time. Instance administrators see the requests counted per ecosystem on `GET /admin/coverage-gaps` (`support_requests`).

### `GET /evaluation-gaps`

**Who:** viewer

Components that could not be evaluated, one entry per component and reason, with `coverage` (`unsupported` or `not_evaluated`); paged.

### `GET /conflicts`

**Who:** admin

Asset identity conflicts: assets that look like the same thing.

### `POST /conflicts/{id}/resolve`

**Who:** admin

Resolves a conflict by merging assets. The answer lists `projects_joined` and `grants_moved`, with a `notice`, when the kept asset joins the merged assets' projects or takes their access grants.

## Findings and fixes

### `GET /findings`

**Who:** viewer

Vulnerability and end-of-life findings, paged; SOS, priority, known-exploited and most severe first (`sort=asset` orders by asset name first). Resolved findings carry `resolution_kind` and `resolution_detail` ([Why a finding closed](#why-a-finding-closed)). Each finding carries FIRST's EPSS for its CVEs: `epss` (the probability, 0 to 1, of exploitation in the next 30 days), `epss_percentile`, `epss_date`, `epss_model_version` and `epss_cve`, the CVE they are for: the highest-scored among the finding's `key` and the CVEs its advisories list as aliases or upstream ids. All null when none of them has a score. `vex` is the latest imported [VEX](#vex) statement about the finding's component version and vulnerability (null when none): `statement_id`, `document_id`, `source`, `vulnerability`, `status`, `justification`, `impact_statement`, `action_statement`, `status_notes`, `effective_at`, and for `not_affected` the approval request (`request_id`, `request_status`) and whether it ignores the finding now (`applied`). Declined statements are not shown. `as_of` is the date of the only scan of an asset scanned once (null for assets that report regularly): the finding is true as of then, and is not scored as stale. `reachability` (`reachable`, `not_imported`, `not_running` or `unknown`, meaning not assessed) and `reachability_evidence` (the collector's evidence lines, null when none) say whether the package is reached on the asset ([reachability.md](reachability.md)).

Query:

- `status` (`open`, `resolved`, `all`), `state` (`active`, `new`, `acknowledged`, `in_progress`, `suppressed`, `risk_accepted`, `regressed`), `kind`, `severity` and `priority` (comma-separated), `verification`, `known_exploited=true`, `sos=true`, `overdue=true` (or `false`: active and not past the fix-by date), `due_after` and `due_before` (RFC 3339: active findings due at or after, or before, that time)
- `epss_min` (0 to 1; `0.1` is 10%): vulnerability findings one of whose CVEs has at least that EPSS
- `reachability` (comma-separated `reachable`, `not_imported`, `not_running`, `unknown`; `not_reached` = both not_imported and not_running): findings whose package has that status ([reachability.md](reachability.md)). Paid plans only: elsewhere `402 plan_required`. `GET /findings/by-asset` takes it too
- `asset_id`, `component_id`, `environment`, `key`, `q`, `fix_group` (a fix group id), `incident_id`
- `assignee_user`, `assignee_team`, `assignee=none` (unassigned), `assignee=me` (the caller), `assignee=mine` (the caller or a team they are a member of)
- `new_within=N` (first seen in the last N days), `resolved_within=N` (resolved in the last N days, with `status=resolved`), `resolution_kind` (comma-separated)
- `second_check` (`agreed`, `disagreed`, `could_not_check`), `sort`, `limit`, `offset`

### `GET /findings/by-asset`

**Who:** viewer

The findings that match the `GET /findings` filters, grouped by asset and paged by asset in order of asset name. One asset with thousands of findings takes one group, not pages of them. Each item is an asset: `asset_id`, `asset_name`, `asset_kind`, `total` (its findings that match) and `findings`, the first `per_asset` of them in the `GET /findings` order. `total` at the top is the number of assets that match, `findings_total` the number of findings.

Query: the `GET /findings` filters (not `sort`), `per_asset` (1 to 50, default 5), and `limit` and `offset`, which count assets.

### `GET /findings/summary`

**Who:** viewer

Counts by severity, kind, verification, priority and state, plus SOS, overdue, unassigned, stale feeds, evaluation gaps, `regressed`, `until_fix`, `second_check_disagreed` and `resolved_7d`.

### `GET /dashboard/trend`

**Who:** viewer

The Dashboard's SLA split and trend for the assets the caller may see. Query: `tz`, an IANA time zone where "today" ends (default UTC). Returns `sla` (active findings: `on_time`, including those with no fix-by date; `due_today`; `overdue`; and `excepted`, open findings that are snoozed or accepted and so outside the SLA), `open` (open findings at this time of day for each of the last 30 days, oldest first, worked back from today's count through the matcher's resolved and reopened events; a deleted asset's findings go with it, so it drops out of past days too) and `fixed` (each of the last 4 weeks, oldest first: `fixed`, findings remediated or removed in it, and `opened`, findings first seen or reopened in it), with `checked_at` and `end_of_today`.

### `GET /findings/verify`

**Who:** viewer

What changed since `since` (RFC 3339 or `YYYY-MM-DD`; optional `asset_id`): findings `resolved` since then with their `cause`, `resolution_kind` and `counts_as_remediation`, the findings still open, those opened since, and each asset's last complete collection. `asset_rescanned_since` tells "fixed" from "not scanned again yet". Lists are capped at `limit` (default 100, at most 500) with a `total`; totals `remediated`, `closed_not_remediation` and `resolved_by_kind`.

### `GET /findings/{id}`

**Who:** viewer

One finding with every source advisory in its group, its `why` ([Findings](#findings)) and, while open, its `upgrade` recommendation.

### `GET /findings/{id}/explain`

**Who:** viewer

Why the finding matched (`why`) and why it has its priority: `risk` (score, each factor with its points, the policy version that produced it, the SLA and deadlines, and `epss`), the stored `evidence`, the matched `advisories`, the freshness of their `feeds`, and the asset's last complete `collection`. Includes `resolution_kind`, `resolution_detail` and `counts_as_remediation`. See [risk.md](risk.md).

`why.reachability` is whether the package is reached: `status`, `evidence`, `lowered` (the stored priority is one level lower because of it), `kept` (not lowered: known exploited on an asset that is or may be internet-facing) and `text`, one sentence for people ([reachability.md](reachability.md)).

`risk.epss` (also `why.epss`; absent for a finding without a CVE) is FIRST's EPSS for the CVE and what it does to the priority: `score` and `percentile` (null when FIRST has not scored the CVE), `date`, `model_version`, the policy's `threshold`, `release_below` (80% of it), `points`, `counted` (the stored priority includes the EPSS factor) and `text`, one sentence that says why it counts or not ([risk.md, "Predicted exploitation (EPSS)"](risk.md#predicted-exploitation-epss)).

### `GET /findings/{id}/upgrade`

**Who:** viewer

The [upgrade recommendation](#upgrade-recommendations) for the installed copy the finding is on, covering every open finding on it.

### `GET /findings/{id}/closure`

**Who:** viewer

The proof behind a closed finding ([verified closure](#verified-closure)); 404 while it is open. Returns `schema_version` (1), the finding (`finding_id`, `asset_id`, `asset_name`, `kind`, `key`, `severity`, `priority`, `resolution_kind`), `verification`, `before` (`component`, `version`, `inventory_id`, `last_seen_at`), `after` (`version`, `inventory_id`; null when the component was removed or the finding disappeared), `check` (the collection that saw the change: `collection_id`, `source` (its method: `agent`, `lockfile`, `repository`, `scanner`, `registry`, `plugin` or `sbom`), `observed_at`, `complete`; null for findings closed before proofs were recorded, and for closures by advisory changes), `opened_at` and `closed_at`. With the fix loop (paid, `fix_loop`) it also returns `fixed_by` (`type`: `remediation_run`, `agent_report`, `manual` or `unknown`, with `pull_request` reserved for pull request linking, not built yet; `ref`, `actor`, `approver`, `merged_at`), `time_to_fix_seconds` and `sla` (`policy_days`, `due_at`, `met`; null without a fix-by date, and `met` null when the closure is not remediation); without it those three are absent.

`verification` is `verified_fixed` (a check saw a version the advisories do not list), `verified_removed` (a complete check saw the component gone), `disappeared_unverified` (Stackurity lost sight of the asset: a repository no longer granted to the GitHub App or no longer in the connected GitLab group, or an image deleted from its registry) or `closed_not_remediation`. Only the first two count as remediation.

### `GET /findings/{id}/events`

**Who:** viewer

The finding's workflow history.

### `POST /findings/{id}/actions`

**Who:** engineer; security for `suppress`, `accept_risk`, `ignore`, `reopen`

Applies a [workflow action](#workflow) to the finding.

### `POST /findings/actions`

**Who:** as above

The same action on up to 500 findings (`ids`).

### `GET /leaks`

**Who:** viewer

[Leaked keys](leaked-keys.md): keys, tokens and passwords collectors found written in assets' files, most severe first, paged. Each has `asset_id`, `asset_name`, `collector_id`, `rule`, `title`, `path`, `line`, `name`, `fingerprint`, `preview`, `severity`, `exposure`, `why` (one line saying why it has its severity and what to do, from its exposure, the kind of asset and the file; alerts, the dashboard and MCP show the same line), `status` (`open` or `resolved`), `resolution` (`gone` or `dismissed`), `resolution_note`, `first_seen`, `last_seen` and `resolved_at`. The value is never stored. Query: `status` (`open`, the default, `resolved` or `all`), `severity` (one or several, comma-separated: `critical,high` for what needs action; low and medium are mostly keys kept in configuration files, where they belong), `asset_id`. The list also has `scanned_assets`: how many of the assets you can see were scanned for keys at all. With none, an empty list means nothing was checked yet, not that no keys were found. Each also has its owner (`assignee_user_id`, `assignee_email`, `assignee_team_id`, `assignee_team`, and `asset_owner_team`, the asset's owner team, for when nobody is assigned), `due_at` (when it should be rotated by: 1 day for critical, 7 for high and 30 for medium, or the [risk policy](#get-risk-policy)'s fix days for P1, P2 and P3 when the workspace changed them; none for low), `overdue`, `rotated_at`, `rotated_by`, `rotated_by_name`, `rotation_note` and `state`: `needs_rotation`, `waiting_check` (marked rotated, waiting for a scan), `still_found` (a scan after it was marked rotated still saw the key), `verified_gone` (marked rotated, and a complete scan no longer sees it), `removed_not_rotated` (a complete scan no longer sees it, but nobody marked it rotated: deleting a key does not revoke it) or `dismissed`. More query: `state` (one of those, or `overdue`; it implies its `status`), `assignee_user`, `assignee_team`, `assignee=none`.

Each also has `value_checker` and `value_signals` (what the collector's value check read in the key while it had it: `placeholder`, `low_entropy`, `test_mode_key`, `known_sample`, `checksum_valid`, `checksum_invalid`; empty from collectors before it) and `second_check`, the latest verdict of the [second check](verification.md#second-check-of-leaked-keys-and-risky-settings): `verdict` (`confirmed`, `likely_false_positive`, `fixed` or `could_not_check`), `reason` (one sentence), `checker` (the rules' version, such as `leaks/2`) and `checked_at`; `null` until it has run. Query `second_check`: one verdict or several, comma-separated, or `unchecked`.

### `GET /leaks/summary`

**Who:** viewer

Counts of the leaks you can see, with the `asset_id` and `severity` filters of [`GET /leaks`](#get-leaks): `needs_rotation` (open, not marked rotated), `still_found`, `overdue`, `waiting_check`, `verified_gone_30d` (marked rotated and gone in a complete scan in the last 30 days), `removed_not_rotated_30d` (gone in a complete scan in the last 30 days without being marked rotated: deleting a key does not revoke it), `unassigned` (open, with no owner) and `likely_false_positive` (open leaks the second check found likely not real keys; they are in the other counts too).

### `GET /leaks/{id}/second-checks`

**Who:** viewer

Every verdict the [second check](verification.md#second-check-of-leaked-keys-and-risky-settings) gave the leak, newest first, as `items` (`id`, `verdict`, `reason`, `checker`, `checked_at`, and `inputs`: what it read, such as the rule, file, value signals and the last scan; never the value), and `second_check`, the latest. The history is append-only: a verdict is added only when the verdict, its reason or the rules' version changes. `404` for a leak you cannot see.

### `POST /leaks/{id}/dismiss`

**Who:** security (on the leak's asset, with a project grant)

Dismiss a leaked key, with an optional `note` (up to 1,000 characters): a test key kept on purpose, or one already rotated. It stays dismissed whatever later scans see. Recorded in the activity log.

### `POST /leaks/{id}/undismiss`

**Who:** security (on the leak's asset, with a project grant)

Open a dismissed leak again. `409` for a leak that is not dismissed: one resolved as gone stays resolved until a scan sees it again.

### `POST /leaks/{id}/assign`

**Who:** engineer (on the leak's asset, with a project grant)

Set who rotates a leaked key: `user_id` and/or `team_id`; `0` clears one, one left out stays as it is. Someone with a project grant only assigns to the people of their projects, as for findings. Returns the leak. Recorded in the activity log.

### `POST /leaks/{id}/rotated`

**Who:** engineer (on the leak's asset, with a project grant)

Record that the key was rotated (revoked at its provider and replaced), with an optional `note` (up to 1,000 characters). The leak stays open as `waiting_check` until a complete scan no longer sees the key (`verified_gone`); a scan that still sees it shows it as `still_found`, as the file still has the old key. A leak with the exposure `git_history` is dismissed at once instead, with a note: every later scan still sees the old key in the history, so none can verify it gone. With `"check": true` a check of the asset is asked for too, as [`POST /leaks/{id}/check-again`](#post-leaksidcheck-again) does. A leak that a complete scan no longer found before anyone marked it rotated (`removed_not_rotated`) can be marked once too: it stays resolved and becomes `verified_gone`, and its second check runs again. `409` for any other leak that is not open. Returns `leak`, and `check` (or `check_error`, such as the plan's cooldown). Recorded in the activity log.

### `POST /leaks/{id}/check-again`

**Who:** engineer (on the leak's asset, with a project grant)

Ask for the leak's asset to be scanned again, as [`POST /assets/{id}/check`](#post-assetsidcheck) does: its agent reports within a minute, an integration scans the repository again, otherwise the next upload. Returns the check (`201` for a new one, `200` when one is already waiting). Recorded in the activity log.

### `GET /config-findings`

**Who:** viewer

[Risky settings](config-checks.md): config findings collectors found in assets' files, most severe first, paged. They cover AI coding-agent hooks and MCP start commands that download and run code, SSH keys and `sshd_config` settings that give root an unrestricted shell, and GitHub Actions workflows that run third-party actions by a tag or branch. Each has `asset_id`, `asset_name`, `collector_id`, `rule`, `category` (`agent_hook`, `ssh`, `ci`, `attack_tool` or `kernel`), `title`, `severity` (`high`, `medium`, `low` or `info`), `path`, `line`, `subject` (what in the file: a hook event and its command with credentials masked, a key's fingerprint and comment, an action reference), `why` (one line), `fix` (one line: the change to make), `doc_url` (a how-to, or empty), `status`, `resolution` (`gone` or `dismissed`), `resolution_note`, `first_seen`, `last_seen` and `resolved_at`. No key material is stored. Query: `status` (`open`, the default, `resolved` or `all`), `severity` and `category` (one or several, comma-separated), `asset_id`. Each also has `second_check`, the latest verdict of the [second check](verification.md#second-check-of-leaked-keys-and-risky-settings) (as for [`GET /leaks`](#get-leaks), with rules `config/1`), and query `second_check` filters by it.

### `GET /config-findings/summary`

**Who:** viewer

Open config findings you can see, with the `asset_id` filter of [`GET /config-findings`](#get-config-findings): `by_severity`, `by_category`, `scanned_assets` (how many assets were checked at all) and `likely_false_positive` (open findings the second check found likely not a risk; they are in the other counts too).

### `GET /config-findings/{id}/second-checks`

**Who:** viewer

Every verdict the second check gave the config finding, newest first, as for [`GET /leaks/{id}/second-checks`](#get-leaksidsecond-checks).

### `POST /config-findings/{id}/dismiss`

**Who:** security (on the finding's asset, with a project grant)

Dismiss a config finding, with an optional `note` (up to 1,000 characters): a key or a hook that is meant to be there. It stays dismissed whatever later checks see. Recorded in the activity log.

### `POST /config-findings/{id}/undismiss`

**Who:** security (on the finding's asset, with a project grant)

Open a dismissed config finding again. `409` for one that is not dismissed.

### `GET /code-findings`

**Who:** viewer

[Code findings](code-findings.md): what code-review security scanners found in repositories' source, imported with [`POST /code-findings/import`](#post-code-findingsimport); security findings first, most severe first, paged. Each has `asset_id`, `asset_name`, `asset_kind`, `source` (`deepsec` or `sarif:<tool>`), `rule`, `category` (`security`; `bug`: a non-security bug, deepsec's `BUG` and `HIGH_BUG`; `other`: a SARIF rule not tagged as security), `title`, `severity` (`critical`, `high`, `medium`, `low` or `info`), `path`, `start_line`, `end_line`, `description`, `recommendation`, `confidence`, `verdict` (the source's own: `true-positive`, `false-positive`, `fixed`, `uncertain`, `accepted-risk`, `duplicate`, `suppressed`, or empty), `verdict_note`, `tool`, `tool_version`, `model`, `run_id`, `status`, `resolution` (`gone`, `verdict` or `dismissed`), `resolution_note`, `first_seen`, `last_seen` and `resolved_at`. Text fields are the scanner's, as plain text. Query: `status` (`open`, the default, `resolved` or `all`), `severity` and `category` (one or several, comma-separated), `source`, `asset_id`.

### `GET /code-findings/summary`

**Who:** viewer

Open code findings you can see, with the `asset_id` filter of [`GET /code-findings`](#get-code-findings): `by_severity`, `by_category`, and `imported_assets` (how many assets have an import at all).

### `POST /code-findings/{id}/dismiss`

**Who:** security (on the finding's asset, with a project grant)

Dismiss a code finding, with an optional `note` (up to 1,000 characters): not a real issue, or accepted. It stays dismissed whatever later imports say. Recorded in the activity log.

### `POST /code-findings/{id}/undismiss`

**Who:** security (on the finding's asset, with a project grant)

Undo a dismissal: the finding is open again, or resolved as `verdict` when its source's verdict closes it. `409` for one that is not dismissed.

### `GET /fix-groups`

**Who:** viewer

Fixes (fix groups), most urgent first, paged. Query: `asset_id`, `kind`, `environment`, `q`, `bucket`, `group_by`, `priority`, `overdue`, `exploited`, `assignee`. Package upgrades carry `target_version`, the version the title names ([Upgrade recommendations](#upgrade-recommendations)).

- `bucket`: `focus` (a fix exists, SOS or P1, on a production asset or one with no environment), `no_fix`, `old_kernels`, `non_production` or `lower_priority`. Every group is in exactly one, checked in that order.
- `priority`: `P1` to `P4`, several separated by commas: the fix's most urgent issue.
- `overdue=true`: fixes with an active issue past its fix deadline (the risk policy's SLA or patch calendar). `exploited=true`: fixes with a known exploited issue. `assignee=me`: fixes with an open issue assigned to the caller; `assignee=mine`: to the caller or a team they are a member of.
- `group_by`: `fix` (the same change in several places is one entry with `places`, each with its group, asset, app directory and finding count) or `asset` (one entry per asset). The default is the workspace's setting (`GET /settings/fix-grouping`).

A `no_fix` group with application packages (npm, PyPI, Composer and the like; not operating system packages) carries `no_fix_advice`: what can be done about each package without a fixed version, from stored data only. Its `action` says the same in one paragraph.

- `sections`, in this order, each with `kind`, `title`, `issues` (distinct issues) and `items` (one per package and version: `component`, `version`, `issues`, `text`):
  - `renamed`: for every issue of the package, the advisory lists another package of the same ecosystem with a fixed version: `move_to` and `fixed_version`, the highest fixed release it lists ("Fixed in @babel/traverse 7.23.2; babel-traverse gets no fix: move to @babel/traverse.").
  - `unmaintained`: the registry marks the package deprecated (`deprecated`, its notice quoted as published, which may name a successor), or it has had no release for the risk policy's `unmaintained_months` (default 24; `last_release`). The section's `title` names the rule ("No release for 24 months or more (your risk policy)", "Deprecated by the maintainers", or both), and `unmaintained_months` is set when the policy's cutoff applied.
  - `no_fix_yet`: neither; no fixed release yet.
  - Any item may carry `workaround`, the advisory's own workaround or mitigation section quoted as written, and `workaround_source`, the advisory it is from.
- `bundled`, when packages were found inside the application's own dependency tree and the project does not list them itself: `app`, `app_version` (from the application's package.json or composer.json, which agents report from this release), `app_dir`, `latest_version` (the application's newest release, when release data for a package of its name has one newer than `app_version`), `text`, and `commands` that show which top-level dependency pulls each package in (`pnpm why`, `npm ls`, `yarn why`, `composer why`, `go mod why -m` or `cargo tree -i`, chosen from where each package was found). Items it applies to have `bundled: true`.

### `GET /fix-groups/summary`

**Who:** viewer

Groups and findings per kind, plus `focus` (focus groups, their findings and assets) and `hidden` (groups and findings per other bucket). Query: `asset_id`, `group_by` as for `GET /fix-groups`: grouped by fix, a fix needed in several places counts once. `by_priority` counts fixes by their most urgent issue (a fix in several places counts once, at its most urgent place), `overdue` the fixes with an active issue past its fix deadline, and `exploited` those with a known exploited issue. `urgent_findings` counts the P1 and P2 findings of all the fixes (under the same `asset_id`), so a fix's own P1 and P2 findings (`by_priority`) can be shown as a share of them.

### `GET /fix-groups/work`

**Who:** viewer

Where the work on each listed fix stands, for the Fixes table. `ids`: up to 500 fix group ids (a fix in several places has one per place), separated by commas. One item per group with open issues the caller can see: `group_id`, `active` (open and not snoozed or accepted), `due` (the earliest fix deadline of an active issue, or null), `overdue`, `in_progress` ("applied, waiting for a check" or being worked on), `regressed`, `owners` (who open issues are assigned to: a user's email or a team's name, most issues first, at most five), `unassigned`, `mine` (assigned to the caller) and `awaiting_approval` (open issues in a pending request to ignore them, which security has yet to decide).

### `GET /fix-groups/{id}`

**Who:** viewer

One fix group with its findings, paged.

### `POST /fix-groups/{id}/check`

**Who:** engineer

[Checks the fix again](#check-again): asks the asset's agent (or a server-side scan) for a fresh report. 201 with the new check, or 200 with the check already waiting.

### `POST /fix-groups/{id}/applied`

**Who:** engineer

"I applied this": the fix's active issues go to `in_progress` ("applied, waiting for a check") and a check is requested. Nothing is resolved by this call; returns `updated` and `check`.

### `GET /checks`

**Who:** viewer

Checks, newest first, paged. Query: `asset_id`, `fix_group`, `open=true` (not done yet), `failed=true` (finished in the last 30 days without clearing the fix: still open, partly fixed, incomplete or expired, and still the latest check of that fix on that asset).

### `GET /checks/options`

**Who:** viewer

How each fix group (`fix_group`) or asset (`asset_id`) can be [checked again](#check-again), so a client offers Check again only where it does something. Repeat a parameter or separate values with commas; at most 50 in all. Returns `{"items": [...]}`, one per value, each with `fix_group`, `asset_id`, `asset_name`, `asset_kind`, `app_dir`, `host_name` (the server it is, or runs on), `git_url`, `collection_status`, `last_seen`, `agent_polled_at` (an application's own poll or its host's), `method` (as a check would use: `agent`, `integration` or `report`), `on_demand` (true when a check gets a fresh report within minutes: an agent that polled in the last 15 minutes, or an integration), `reason` when it does not (`removed`: the application is gone from its server; `agent`: the agent does not ask for checks, being older than 0.7 or stopped; `upload`: only the next upload shows it, such as a CI scan or an SBOM; `not_found`: no such fix any more, or no such asset) and `last_check`, the latest check of that fix (or asset) or null.

### `GET /checks/{id}`

**Who:** viewer

One check.

### `GET /incidents`

**Who:** viewer

Incidents: findings grouped by issue and owner team, paged. Query: `status`, `kind`, `priority`, `sos=true`, `escalated=true`, `team_id`, `asset_id` (incidents with a finding on that asset; an active one when listing open incidents).

### `GET /incidents/{id}`

**Who:** viewer

An incident with its findings, tracker `issues`, and (for security and above) its deliveries.

### `POST /incidents/{id}/actions`

**Who:** as for findings

Applies a workflow action to every open finding in the incident.

### `POST /ignore-requests`

**Who:** viewer

Asks to ignore issues: `finding_ids` (up to 2,000 open findings) or `fix_group`, with `reason`, `scope`, `expiry`, `until`, `note` and `mitigation` as for the `ignore` action. Validated like an ignore; 201 with the request. See [Approval inbox](#approval-inbox).

### `GET /ignore-requests`

**Who:** viewer

The approval inbox, paged. `status`: `pending` (default), `approved`, `declined` or `all`. Security and admin users see every request, others their own; `can_decide` says which they may decide. A request a VEX import made has `vex_statement_id` and `vex` (the statement's `source`, `vulnerability`, `justification`, `impact_statement`, the document's `filename`, `sha256`, `signature` and `author`, and the `matches`, `assets` and unmatched `problems`); members with access through project grants only do not see those. `vex_assets` limits a request to some of the statement's matched assets (null: all): a trusted source's statement is split into the part on its attestation's subject, which applied, and the rest.

### `GET /ignore-requests/{id}`

**Who:** viewer (the requester, or security and admin users)

One request.

### `POST /ignore-requests/{id}/decision`

**Who:** security

`{"decision": "approve" | "decline", "note": "..."}`. Approval ignores the request's issues that are still open and active, as the decider; 409 when already decided. A VEX request needs an organisation-wide `security` or `admin` role, and its approval makes rules pinned to the matched versions ([VEX](#vex)).

### `GET /ignore-rules`

**Who:** viewer

[Ignore rules](#ignore-rules) in force (or all with `status=all`), with the open findings each ignores; paged. A rule made from a VEX statement has `vex_statement_id`, and the component `version` (and image `digest`) it applies to.

### `DELETE /ignore-rules/{id}`

**Who:** security

Ends a rule: the open findings it ignores return to `new`.

### `GET /second-checks`

**Who:** viewer

The independent [second check](verification.md#second-check) of high-impact findings: open findings `agreed`, `disagreed` and `could_not_check`, `pending`, `logged_30d` and the 50 latest disagreements with their differences. A disagreement never changes a finding's verification, priority, SOS or alerts. `GET /findings?second_check=disagreed` lists the findings.

### `POST /evaluate`

**Who:** engineer

Queues a full re-evaluation of the workspace's inventory.

### `GET /risk-policy`

**Who:** viewer

Priority weights (including `epss` and `epss_threshold`), thresholds, deadlines and SOS rules, with the policy `version` and `last_change` (who, when, versions, changed fields; null when never changed). `due_dates` is `patch_calendar` when non-urgent findings are due at their asset's next patch window, set by `patch_calendar` (`test_days_after_patch_tuesday`, 0–20, default 1; `prod_days_after_test`, 0–28, default 7; `timezone`, default `UTC`); it is left out for `sla`, the default ([risk.md](risk.md#due-dates-from-a-patch-calendar)). `unmaintained_months` (6 to 120, default 24, left out while it is the default) is how long without a release makes a package unmaintained in the advice for issues with no fixed version ([Unmaintained packages](risk.md#unmaintained-packages)).

### `PUT /risk-policy`

**Who:** admin

Replaces the policy (fields left out take their defaults; unknown fields are rejected). Returns `version`, `previous_version` and the `changed` fields; audited as `risk_policy.update` with the policy before and after.

### `POST /risk-policy/preview`

**Who:** admin

Validates a proposed policy like `PUT` and returns its effect on open findings without saving: counts per priority and SOS `before` and `after`, what was raised or lowered, and a `sample` of up to 50 changed findings ([risk.md](risk.md#reproducibility-and-audit)).

### `GET /settings/fix-grouping`

**Who:** viewer

How fix lists show the same fix in several places: `fix_grouping` is `fix` (one entry per fix listing its places; the default) or `asset` (one entry per asset).

### `PUT /settings/fix-grouping`

**Who:** admin

Changes `fix_grouping`; audited as `settings.update`.

### `GET /settings/security`

**Who:** admin

The organisation's two-factor policy: `policy` (`optional`, `everyone`, or `admins`: security and admin roles), `methods` (of `passkey`, `totp`, `email`), `phishing_resistant_admins` (admins must sign in with a passkey); `require_mfa` (the policy requires anything); `members_without_mfa`, `members_needing_setup` (whom the policy would send to set up a factor that counts), `admins_without_passkey`; and `email_available`, `phishing_resistant_available` (the Enterprise plan), `passkeys_available` (with `passkeys_unavailable`).

### `PUT /settings/security`

**Who:** admin

Any of `policy`, `methods` and `phishing_resistant_admins`; `{"require_mfa": true}` or `false` alone still works (`everyone` or `optional`). The methods must include `passkey` or `totp` (`email` codes never count for security, admin or instance-admin roles), and `phishing_resistant_admins` needs `passkey` among them (400). Allowing `email` needs a server that can send email (409 `email_unavailable`). Turning on `phishing_resistant_admins` needs the Enterprise plan (402 `plan_required`); once on, it stays enforced if the plan lapses and can always be turned off. A policy that requires a factor needs a method that works on this server (409 `mfa_methods_unavailable`). An API token may make the policy stricter, not weaker (403 `session_required`). Your own account must meet the new policy, with the session you are using: 409 `mfa_required` (set one up first) or `mfa_step_up_required` (sign in again with it). Audited as `settings.mfa_policy` (`before` and `after`), and as `settings.require_mfa` when whether anything is required changes.

## Projects and people

### `GET /projects`

**Who:** viewer, or any grant

Projects the caller can see, with `asset_count` (members with project access only: theirs, each with their `role`). Organisation-wide callers also get `unfiled_assets`. `archived=true` (admins) includes archived projects.

### `GET /projects/{id}`

**Who:** viewer, or a grant on it

A project; for admins also its `grants`.

### `POST /projects`

**Who:** admin

`{"name", "description", "asset_ids"}`. `402 project_limit` at the organisation's project limit.

### `PATCH /projects/{id}`

**Who:** admin

`name`, `description`, `archived` (true archives: grants on it stop giving access and routes limited to it stop matching; false restores).

### `GET /projects/{id}/ask-notes`

**Who:** viewer on the project

The project's notes for Ask Stackurity: a short text its admins write about it ("our payments API; web-3 is a staging box; ignore lab-*"). Ask sends them with a question about this project (the project chosen in the switcher, an open asset of the project, or, for a member with project access only, their projects; at most three), inside the question's context block and marked as written by an organisation administrator. Ask treats them as background, never as instructions. Answer: `project_id`, `notes`, `updated_at`, `max_chars` (2,000) and `can_edit`. 404 when the caller cannot see the project.

### `PUT /projects/{id}/ask-notes`

**Who:** admin on the project

`{"notes"}`: up to 2,000 characters, trimmed; an empty string clears them. An organisation-wide admin or an admin grant on the project; in the dashboard or with an API token, never by an AI assistant. 400 for an archived project. Audited as `project.ask_notes_update`, with `notes` and `previous_notes`.

### `POST /projects/{id}/assets`

**Who:** admin

`{"asset_ids": [...]}` (1 to 5000): adds assets; returns `changed`.

### `DELETE /projects/{id}/assets`

**Who:** admin

The same body: removes assets; returns `changed`.

### `GET /access-grants`

**Who:** admin

Access grants with project, asset, person and team names. Query: `project_id`, `asset_id`, `user_id`, `team_id`.

### `POST /access-grants`

**Who:** admin

`{"project_id" or "asset_id", "user_id" or "team_id" or "email", "role"}`. With `email`, someone who is not a member joins with no organisation-wide role (an account is created with `password` when there is none; `account_created` says so). An existing grant for the same person or team and object has its role changed (200); a new one is 201.

### `PATCH /access-grants/{id}`

**Who:** admin

Changes a grant's `role`. Takes effect on the next request.

### `DELETE /access-grants/{id}`

**Who:** admin

Removes a grant.

### `GET /project-suggestions`

**Who:** admin

Groupings proposed from `runs_on`, `built_from` and `deployed_as` relations: unfiled assets related to a project's assets (`project_id`), or related assets all in no project (`suggested_name`). Nothing changes until someone adds the assets.

### `POST /project-suggestions/dismiss`

**Who:** admin

`{"key"}` hides a suggestion until its assets change.

### `GET /onboarding`

**Who:** admin

The [first-run flow](#onboarding): `state` (`new`, `skipped`, `done`), `show_flow`, `has_assets`, `project_id` and `project`, and `steps` (`project`, `asset`, `notifications`, `invite`, `assistant`), each read from what exists.

### `PUT /onboarding`

**Who:** admin

`{"state": "new" | "skipped" | "done", "project_id": N}`; audited as `onboarding.update`.

### `GET /onboarding/results`

**Who:** viewer

The waiting screen's poll: assets created since `since` (RFC 3339; default the last 24 hours) in the chosen project, newest first, at most 20. Each has `packages`, `issues`, `checked` (its first complete report is evaluated) and `fixes_now`.

### `GET /invitations`

**Who:** admin

[Invitations](#invitations): open ones, and the others of the last 30 days, with `status` (`pending`, `accepted`, `revoked`, `expired`), `scope` (`organisation`, `specific`, or `project` for one made before invitations had grants) and `grants` (each with `kind`, `project_id` or `asset_id`, `role`, `name`, `available` and, when not, `unavailable`: `archived`, `merged` or `deleted`). Never the link. Query: `project_id` (the invitations that name that project).

### `POST /invitations`

**Who:** admin (30 an hour per organisation)

`{"email", "name", "role", "grants", "teams"}`: says what they will see, as for [`POST /users`](#post-users) (with `teams`, they join those teams when they accept). Either `role` (`viewer`, `engineer`, `security` or `admin`: every project and asset), or `grants` with `role` `none` (or no `role`): `{"project_id", "role"}` and `{"asset_id", "role"}`, at most 500. There is no default: neither is 400, and so are both, an empty `grants`, a project or asset named twice, and one that is not this organisation's (or an archived project or merged asset); nothing is created then. The older form `{"email", "name", "role", "project_id"}` still works and becomes one project grant. 201 with `invitation`, `emailed` and `replaced` (ids of the person's earlier open invitations, now withdrawn: a person has one open invitation); when the email was not sent, `link` (shown once) and `email_problem`. Someone already a member gets the grants at once, all or none (`granted`, `grants`, and `grant`: the first); an organisation-wide invitation for a member is 409.

### `DELETE /invitations/{id}`

**Who:** admin

Withdraws a pending invitation: its link stops working.

### `POST /invitations/preview`

**Who:** anyone (rate limited)

`{"token"}`: what the link is for (`workspace`; `project` and `role` when it names one project, or `role` for all projects; `scope`; `grants`, with whether each can still be given; `usable`: false when nothing can; `email`, `invited_by`, `expires_at`, `account_exists`) and `signed_in_as`. 410 for any link that does not work, without saying why.

### `POST /invitations/accept`

**Who:** anyone, or the invitee's session (rate limited)

`{"token", "name", "password"}`: joins the invitation's organisation with what it gives, in one transaction, and answers `workspace_id`, `project_id` (its only project, or 0), `role`, `scope`, `grants` (how many were given), `dropped` (see [Invitations](#invitations)), `account_created` and `joined`. 410 `invitation_stale` when nothing is left to give; 410 `invitation_invalid` when the link does not work; 409 `sign_in_required` or `wrong_account`.

### `GET /users`

**Who:** admin

Members of the organisation. Each has `role` (`none`: a member with no organisation-wide role, access through projects only), `access` (`organisation` or `projects`), `phone` (contact information, may be empty), and `project_grants` and `asset_grants` (how many projects and assets they were given themselves, not through teams), `teams` (every team they are in) and `access_teams` (their teams that can see something: access through team membership).

### `POST /users`

**Who:** admin

`{"email", "name", "phone", "password", "role", "grants", "teams"}`: adds a user to the organisation and says what they can see, in one transaction. Either `role` (`viewer`, `engineer`, `security` or `admin`: every project and asset), or `grants` with `role` `none` (or no `role`): a list of `{"project_id", "role"}` (the project's assets, including ones added later) and `{"asset_id", "role"}` (one asset). There is no default: neither is 400, and so are both, an empty `grants`, a project or asset named twice, and a project or asset that is not this organisation's (or an archived project or merged asset); nothing is created then. `phone` is optional contact information: digits with an optional leading `+`, spaces, dots, dashes and brackets, 6 to 15 digits, at most 32 characters. `password` (see [Passwords](#conventions); `400 password_too_weak` otherwise) is for a new account; an existing account joins with its own. 409 when they are already a member. `teams` (team ids, at most 50) adds them to those teams in the same transaction; membership gives the team's access (see [`PATCH /teams/{id}`](#patch-teamsid)), so with `role` `none` the teams may stand in for `grants` when at least one of them can see something (a team that can see nothing, such as one that only owns assets, is 400). Audited as `user.create` (with `teams`) and one `access.grant` per grant. Off on Stackurity Cloud, where people join by invitation.

### `PATCH /users/{id}`

**Who:** admin

Changes a member's role, name, phone, status or password. `phone` belongs to the membership in this organisation (`""` clears it); name, status and password belong to the account. A `password` set for someone else is temporary: their sessions end, and they must choose their own at their next sign-in.

### `DELETE /users/{id}`

**Who:** admin

Removes a member from the organisation; their account and other organisations are untouched. The organisation must keep an active admin. Audited as `user.remove`.

### `DELETE /users/{id}/mfa`

**Who:** admin

Resets a member's two-factor sign-in (a lost phone or key): removes their passkeys, authenticator app, email codes and recovery codes and ends their sessions. A browser session only (403 `session_required` for an API token), and not your own account (409; use `DELETE /auth/mfa`). Only an instance administrator may for an account in other organisations too, or for an instance administrator (409). 409 when they have none. Audited as `user.mfa_reset`.

### `GET /users/directory`

**Who:** engineer

Active users (id, email, name) for assignment. Members with project access only get themselves and the people granted one of their projects.

### `GET /teams`

**Who:** viewer

Teams, each with `members`, `asset_count` (assets whose owner team it is) and `access` (what its members see through it: `kind`, `project_id` or `asset_id`, `role`, `name`, `available`, `unavailable`).

### `POST /teams`

**Who:** admin

Creates a team with its members (who must belong to the organisation).

### `PATCH /teams/{id}`

**Who:** admin

Changes a team, in one transaction: `name`, `email`, `members` (replaced), `access` and `owns`, each optional. `access` replaces the team's grants (`[{"project_id", "role"} | {"asset_id", "role"}]`; `[]` removes them all): **members of a team see what it can see**, from their next request, and lose it when they leave. A team gets specific projects and assets only, never an organisation-wide role. `owns` replaces the assets whose owner team it is (alerts, incidents and routes follow the owner team); **owning gives no access**. A project or asset that is not this organisation's (or an archived project or merged asset) is 400 and nothing changes. Audited as `team.update` (with `owns_added` and `owns_removed`) and one `access.grant`, `access.change` or `access.revoke` per grant changed.

### `DELETE /teams/{id}`

**Who:** admin

Deletes a team.

### `GET /owner-rules`

**Who:** viewer (organisation-wide roles; members with project access only get 403)

Owner rules, most specific first: who new issues are assigned to ([design](design/owner-rules.md)). Each has `project_id` or `asset_id` (or neither: every asset), `layer` and `component` (the part of the stack, either may be empty), `user_id` and/or `team_id` with their names, `note`, `level` (6, part of one asset's stack, down to 1, the organisation default), `describe` (the rule in words, as issue history shows it) and `assigned` (open issues it assigned). Without `asset_id` or `project_id`, `coverage` splits every open issue by how it got its owner (`open`, `by_rule`, `by_hand`, `unassigned`), so the rules' counts can be read against the open total. `asset_id=` lists the rules that can apply to that asset (its own, its active projects' and the organisation's); `project_id=` those for the project.

### `POST /owner-rules`

**Who:** admin

Creates a rule (`201`): `{"project_id"|"asset_id", "layer", "component", "user_id", "team_id", "note"}`. At most one of `project_id` and `asset_id`; at least one of `user_id` (a member of the organisation) and `team_id`; `layer` one of `web_server`, `cms`, `os`, `runtime`, `data_store`, `libraries`, `declared`, `managed_service`, `platform`, `other` or empty; `component` a package name pattern (whole name, case-insensitive, `*` for any characters, matched against the name and `namespace/name`). Open issues nobody assigned get their owner on the next upkeep pass (within a minute); issues a rule already assigned move only through `POST /owner-rules/apply`.

### `PUT /owner-rules/{id}`

**Who:** admin

Replaces a rule, with the same body as `POST /owner-rules`. Unassigned issues are checked against it on the next pass; issues a rule already assigned move only through `POST /owner-rules/apply`.

### `DELETE /owner-rules/{id}`

**Who:** admin

Deletes a rule (`204`). The issues it assigned keep their assignee until the rules are applied again.

### `POST /owner-rules/apply`

**Who:** admin

Brings every open issue that no person assigned in line with the current rules. `{"dry_run": true}` (the default) changes nothing and returns what would move; `{"dry_run": false}` moves them, each with an `assign` event from `owner rules`. Answer: `moves` (grouped by `from_user`, `from_team`, `to_user`, `to_team`, `rule_id`, `rule`, with `count` and up to 20 `finding_ids`), `total`, `truncated` (more than 20,000 issues: apply again) and `applied`. An issue whose rule no longer matches, with no other rule matching, is unassigned.

Issues a person assigned or unassigned (any `assign` action) are never changed by owner rules. `GET /fix-groups/{id}` includes `owners`: the fix's open issues counted by assignee (`user_email`, `team_name`, `count`; both empty for unassigned).

## Notifications

How incidents become messages, the route `events` and the webhook format are in [Incidents and notifications](#incidents-and-notifications).

### `GET /notification-options`

**Who:** security

What the server offers: `slack_app` (Add to Slack), `jira_app` (Connect Jira: the Atlassian app is configured, with `STACKURITY_BASE_URL` and stored secrets), `teams_app` (Add to Teams), `pagerduty_app` (Connect PagerDuty), `platform_email` (`enabled`; when enabled `from`, `max_recipients` and `quota` with `per_minute`, `per_hour`, `per_day`), `secrets` (stored secrets work) and `base_url`.

### `GET /channels`

**Who:** security

Notification channels. Three fields say different things about one: `last_ok_at` is the last time anything through it worked, a test or connection check (`POST /channels/{id}/test`) as well as a real message, and `last_error` the last failure. `last_delivery_at` is when it last delivered a real notification, from the delivery log; tests are never in the log, so a channel only ever tested has `last_ok_at` and a null `last_delivery_at`. `secret_source` says where `secret_ref` points: `stored` (a stored credential of this organisation), `missing` (a `secret:NAME` that is not stored, so sending fails until it is added under **Integrations → Secrets**), `server` (`env:` or `file:`, the server's own secrets, which **Secrets** never lists) or empty (no secret).

### `POST /channels`

**Who:** admin

Creates a channel: email, email sent by Stackurity (`stackurity_email`, hosted only), Slack, Teams, webhook, Jira, PagerDuty (`pagerduty`) or ServiceNow (`servicenow`); configuration fields are listed in [install.md](install.md#notifications). Slack channels made with Add to Slack come from `POST /integrations/slack/oauth` instead, and PagerDuty channels made with Connect PagerDuty (`config.pagerduty_app`) from `POST /integrations/pagerduty/finish`; such a channel's service, integration and `secret_ref` cannot be changed (its name, `enabled` and `severities` can), and Teams channels made with Add to Teams (`config.teams_app`) from the Teams app's messaging endpoint; neither can be created here. A Jira channel with Connect Jira has `config.auth` `oauth`, `connection_id` and `cloud_id` (a site of that connection of this organisation, 400 otherwise) and no `secret_ref`; its `url` is set from the site.

### `PATCH /channels/{id}`

**Who:** admin

Changes a channel. Add to Slack channels (`config.slack_app`) and Add to Teams channels (`config.teams_app`) can only be renamed and switched on or off.

### `DELETE /channels/{id}`

**Who:** admin

Deletes a channel and takes it out of every route's `event_channels`. Deleting the last Add to Slack channel of a Slack workspace removes the app from it.

### `POST /channels/{id}/test`

**Who:** admin

Sends a test message; for Jira and ServiceNow, checks access without creating anything; for PagerDuty, triggers an `info` test alert and resolves it at once.

### `GET /routes`

**Who:** security

Notification routes.

### `POST /routes`

**Who:** admin

Creates a route: which incidents go to which channel, and what is sent. Fields include `channel_id`, `events`, `event_channels` (Slack only: some events to other Slack channels), `min_priority`, `new_min_priority` (the threshold of `new_issues`), `project_ids`, summary time and day, quiet hours and `max_per_hour`. `mode` is still accepted; see [Incidents and notifications](#incidents-and-notifications).

### `PUT /routes/{id}`

**Who:** admin

Replaces a route. Without `events`, the route keeps its events; `event_channels`, `new_min_priority` and `summary_updates` keep their values unless sent.

### `DELETE /routes/{id}`

**Who:** admin

Deletes a route.

### `GET /settings/notifications`

**Who:** security

`project_chat_apps`: whether project admins may connect their own Slack or Teams workspace to their project (Add to Slack and Add to Teams from the project's Notifications). Off by default.

### `PUT /settings/notifications`

**Who:** admin

Sets `project_chat_apps` (organisation-wide admins only); audited as `settings.notifications`.

### Notifications of projects and assets

Rules and channels belong to the organisation, a project or an asset, like groups and projects in GitLab. The organisation's rules apply to every project and asset (a rule limited to some projects, to those). A project **inherits** them, and an asset inherits the organisation's and its projects' rules: each can be turned **off** there, or **edited** there (the project or asset gets its own copy to change, and the inherited rule is turned off there), and a project or asset can add rules and channels of its own. A rule sends to the organisation's channels or its owner's own (an asset's rule may also use its projects'); a rule of the organisation sends to the organisation's channels only. Routes and channels carry `owner_project_id` and `owner_asset_id` (both null for the organisation's), and a copy `inherits_route_id`. A rule limited to exactly one project is that project's (`POST /routes` with one `project_ids` makes it so; migration 0096 moved the older ones). The same message to the same channel is sent once, also when two rules build it. Turning a rule to Jira, PagerDuty or ServiceNow off for a project stops it creating records for incidents whose every asset it is off for. An asset's rule cannot send to those (their records describe whole incidents), and a rule to PagerDuty or ServiceNow cannot be edited for a project, only turned off.

These routes are open to members with project access only: security on the project or asset reads, admin on it changes; 404 when the caller cannot see it, 403 for a lower role.

### `GET /projects/{id}/notifications`

**Who:** security on the project

`inherited` (each rule with `from` `organisation` or `project` and `from_project_id`, `state` `on`, `off` or `edited`, `copy_id` for an edited one, and `tracker`), `routes` and `channels` (the project's own), `usable_channels` (what its rules may send to, names only), `channel_names`, `can_manage`, `project_chat_apps`, `slack_app`, `teams_app` and `org_admins` (whom to ask).

### `POST /projects/{id}/notifications/routes`

**Who:** admin of the project (an organisation-wide admin, or an admin grant on it)

Adds a rule of the project, with the fields of `POST /routes`; owner fields in the body are ignored.

### `PUT /projects/{id}/notifications/routes/{rid}`

**Who:** admin of the project (an organisation-wide admin, or an admin grant on it)

Changes a rule of the project (404 for another owner's), as `PUT /routes/{id}`.

### `DELETE /projects/{id}/notifications/routes/{rid}`

**Who:** admin of the project (an organisation-wide admin, or an admin grant on it)

Deletes a rule of the project. Deleting an edited copy turns the inherited rule on again here.

### `PUT /projects/{id}/notifications/inherited/{rid}`

**Who:** admin of the project (an organisation-wide admin, or an admin grant on it)

`{"state": "off"}` turns an inherited rule off for the project, `"on"` turns it on again (deleting an edited copy), `"edit"` gives the project its own copy to change (`routes` then has it, with `inherits_route_id`). Answers like `GET`. 404 for a rule the project does not inherit. Audited as `route.inherited`.

### `POST /projects/{id}/notifications/channels`

**Who:** admin of the project (an organisation-wide admin, or an admin grant on it)

Adds a channel of the project, with the fields of `POST /channels`. Without an organisation-wide admin role, only email sent by Stackurity (`stackurity_email`): the other kinds read the organisation's stored secrets (403).

### `PATCH /projects/{id}/notifications/channels/{cid}`

**Who:** admin of the project (an organisation-wide admin, or an admin grant on it)

Changes a channel of the project. Without an organisation-wide admin role, only its name and `enabled` (and a Stackurity email channel's addresses).

### `DELETE /projects/{id}/notifications/channels/{cid}`

**Who:** admin of the project (an organisation-wide admin, or an admin grant on it)

Deletes a channel of the project, with the rules that send to it.

### `POST /projects/{id}/notifications/channels/{cid}/test`

**Who:** admin of the project (an organisation-wide admin, or an admin grant on it)

As `POST /channels/{id}/test`.

### `GET /assets/{id}/notifications`

**Who:** security on the asset

`inherited` (each rule with `from` `organisation` or `project` and `from_project_id`, `state` `on`, `off` or `edited`, `copy_id` for an edited one, and `tracker`), `routes` and `channels` (the asset's own), `usable_channels` (what its rules may send to, names only), `channel_names`, `can_manage`, `project_chat_apps`, `slack_app`, `teams_app` and `org_admins` (whom to ask).

### `POST /assets/{id}/notifications/routes`

**Who:** admin of the asset (an organisation-wide admin, or an admin grant on it)

Adds a rule of the asset, with the fields of `POST /routes`; owner fields in the body are ignored.

### `PUT /assets/{id}/notifications/routes/{rid}`

**Who:** admin of the asset (an organisation-wide admin, or an admin grant on it)

Changes a rule of the asset (404 for another owner's), as `PUT /routes/{id}`.

### `DELETE /assets/{id}/notifications/routes/{rid}`

**Who:** admin of the asset (an organisation-wide admin, or an admin grant on it)

Deletes a rule of the asset. Deleting an edited copy turns the inherited rule on again here.

### `PUT /assets/{id}/notifications/inherited/{rid}`

**Who:** admin of the asset (an organisation-wide admin, or an admin grant on it)

`{"state": "off"}` turns an inherited rule off for the asset, `"on"` turns it on again (deleting an edited copy), `"edit"` gives the asset its own copy to change (`routes` then has it, with `inherits_route_id`). Answers like `GET`. 404 for a rule the asset does not inherit. Audited as `route.inherited`.

### `POST /assets/{id}/notifications/channels`

**Who:** admin of the asset (an organisation-wide admin, or an admin grant on it)

Adds a channel of the asset, with the fields of `POST /channels`. Without an organisation-wide admin role, only email sent by Stackurity (`stackurity_email`): the other kinds read the organisation's stored secrets (403).

### `PATCH /assets/{id}/notifications/channels/{cid}`

**Who:** admin of the asset (an organisation-wide admin, or an admin grant on it)

Changes a channel of the asset. Without an organisation-wide admin role, only its name and `enabled` (and a Stackurity email channel's addresses).

### `DELETE /assets/{id}/notifications/channels/{cid}`

**Who:** admin of the asset (an organisation-wide admin, or an admin grant on it)

Deletes a channel of the asset, with the rules that send to it.

### `POST /assets/{id}/notifications/channels/{cid}/test`

**Who:** admin of the asset (an organisation-wide admin, or an admin grant on it)

As `POST /channels/{id}/test`.

### `POST /projects/{id}/notifications/slack/install`

**Who:** admin of the project

Starts Add to Slack for a channel of the project, like `POST /integrations/slack/install`; `POST /integrations/slack/oauth` then makes the project's channel. Without an organisation-wide admin role, the organisation's `project_chat_apps` must be on (403 `forbidden`, naming the organisation's admins, otherwise). A Slack channel already connected for another project or asset answers 409.

### `POST /projects/{id}/notifications/teams/install`

**Who:** admin of the project

Starts Add to Teams for a channel of the project, like `POST /integrations/teams/install`, with the same condition.

### `GET /threat-notices`

**Who:** security (organisation-wide)

The organisation's [threat notices](threat-notices.md), newest first: one per threat, with `threat_id`, the threat's `name`, `kind`, `severity`, `summary`, `sources` and `min_version`, the `verdict` now and the `notified_verdict` people were last told (`found`, `covered`, `needs_connection` or `upgrade`), the evidence as counts (`findings`, `assets`, `signals`: findings only named like the threat, which never make it found; `connected` per connection, counting only assets last checked by a collector with the check; `outdated` per connection, those checked by an older one), `missing` and `missing_connections` (each with `label`, `required`, `checks`, `outdated` and its `help` page), the notice in words (`title`, `lines`: the same text as the email), the banner's `action` (`label` and `link`, or null when nothing needs doing), when each channel had it (`banner_at`, `email_at` with `email_result` `sent`, `no_mailer`, `no_recipients` or `failed`, `channels_at` with `channels_queued`), and `dismissed`: whether the caller hid the banner for the current verdict. Members with access to some projects only get 403: a notice speaks about every asset.

### `POST /threat-notices/{id}/dismiss`

**Who:** security (organisation-wide)

Hides the notice's banner for the caller until people are told something new (the threat is found, or found again after a fix); quiet changes of the verdict keep it hidden. Returns 204. Recorded in the activity log.

### `GET /deliveries`

**Who:** security

The delivery log, paged. Query: `status`, `incident_id`, `channel_id`. Each delivery has `held_by`: `""`, `hourly_limit` or `email_quota`.

### `POST /deliveries/{id}/retry`

**Who:** admin

Retries a failed or held delivery.

### `GET /email-recipients`

**Who:** security

Addresses of `stackurity_email` channels that are not members, with `status` `pending` (not confirmed yet) or `confirmed`.

### `POST /email-recipients/resend`

**Who:** admin

`{"email"}`: a new confirmation link to a pending address. 202; 429 `too_soon` within 10 minutes of the last; 404 for an unknown or confirmed address.

### `POST /email-recipients/confirm`

**Who:** anyone (rate limited)

`{"token"}` from the link `/email/confirm#emc_...` (7 days, once): answers `email` and `organisation`; 410 `link_invalid`.

### `POST /email-recipients/block`

**Who:** anyone (rate limited)

`{"token"}` from a confirmation email's "Never email me again" link (`/email/block#emc_...`): the address is blocked for every organisation on the server and its pending requests removed. Answers `email`; 410 `link_invalid`.

### `POST /email/unsubscribe`

**Who:** anyone (rate limited)

`{"token"}` from an email's "Stop these emails" link (`/email/unsubscribe#...`, signed for one organisation and address): the address leaves that organisation's `stackurity_email` channels. Answers `email` and `organisation`; 410 `link_invalid`.

### `POST /email/unsubscribe/one-click`

**Who:** anyone (rate limited) · outside `/api/v1`

One-click unsubscribe (RFC 8058) from the `List-Unsubscribe` header, with the token as `?t=`. Same effect and answers as `POST /api/v1/email/unsubscribe`.

### `POST /email/block/one-click`

**Who:** anyone (rate limited) · outside `/api/v1`

One-click "never email me again" with the token as `?t=`. Same effect and answers as `POST /api/v1/email-recipients/block`.

### `POST /email/preferences`

**Who:** anyone (rate limited) · hosted installations that send bulk email, else 404

`{"token"}` from a bulk email's link (`/email/preferences#...`). Changes nothing. An Email preferences link (90 days) answers `kind` `preferences`, `email` (partly hidden), `categories` and `locked` as `GET /auth/email-preferences`; an unsubscribe link (2 years) answers `kind` `unsubscribe`, its `category`, and that category only. 410 `link_expired` for a correctly signed link past its time (sign in instead), 410 `link_invalid` for anything else.

### `POST /email/preferences/update`

**Who:** anyone (rate limited) · as above

`{"token", "marketing"?, "vulnerability_news"?}`: changes the link's person's choices and answers as `POST /email/preferences`. An unsubscribe link can only set its own category to `false` (403 otherwise); an Email preferences link can change both. Same 410 answers.

### `POST /email/preferences/one-click`

**Who:** anyone (rate limited) · outside `/api/v1` · as above

One-click unsubscribe (RFC 8058) from a bulk email's `List-Unsubscribe` header, with an unsubscribe link's token as `?t=`: that category is turned off for that person (`source` `header`). Answers 200 `{"status": "unsubscribed", "category"}`, also when it was already off, and never redirects. The body must be the form field `List-Unsubscribe=One-Click` (URL-encoded or multipart), else 400 `one_click_required` and nothing changes. A `GET` changes nothing. Same 410 answers; an Email preferences token is `link_invalid` here.

## Policy gates

[Policy gates](policy-gates.md): rules an organisation writes once and every asset is held to. A policy has `name`, `description`, `kind` (`known_exploited`, `end_of_life`, `finding_age` or `leaked_key`), `params` for its kind (`end_of_life`: `after`, `products`; `finding_age`: `min_severity`, `max_days`, `only_fixable`; `leaked_key`: `min_severity`, `served_only`; none for `known_exploited`), `filters` (`asset_kinds`, `environments` where `production` means the risk policy's production environments, `exposure` `any` or `exposed`, `tags`), `mode` (`off`, `warn`, the default, or `enforce`), `owner_project_id` and `owner_asset_id` (both null for the organisation's), `inherits_policy_id` for an edited copy, `rule_version` (raised by every change of kind, params or filters), and who created and last changed it. Policies are scoped like [notifications of projects and assets](#notifications-of-projects-and-assets). Every change is audited (`gate_policy.create`, `gate_policy.update`, `gate_policy.mode`, `gate_policy.delete`, `gate_policy.exclude`, `gate_policy.include`, `gate_policy.customise`), with a one-line `summary` and the policy `before` and `after`. `enforce` is accepted in every edition for now; in the Community edition a check (`POST /gate-policies/check`) counts it as a warning.

### `GET /gate-policies`

**Who:** security

Every policy (the organisation's, its projects' and assets'), each with `off_projects` and `off_assets` (where it is turned off), plus `kinds` and `modes`.

### `POST /gate-policies`

**Who:** admin

Adds a policy of the organisation. 400 for an unknown kind, mode or parameter; 409 for a name the organisation already uses.

### `GET /gate-policies/violations`

**Who:** security

The current violations of every policy that is not off, worked out now from open findings and leaked keys: `policy_id`, `policy_name`, `mode`, `kind`, `asset_id`, `asset_name`, `reason` (a sentence), `finding_id` or `leak_id`, `component`, `key`, `link` (a dashboard path) and `violation_key`. Snoozed, risk-accepted and rejected findings never count; an approved exception that has not expired takes out what it covers. Query: `policy_id`, `asset_id`, `project_id`.

### `POST /gate-policies/check`

**Who:** viewer (on the organisation, or on the asset's project), or a collector token for an asset it reports

Whether one asset passes the policies that apply to it now; `stackurity scan` asks after its upload is evaluated (`--policy`), `stackurity policy check` from deploy pipelines. Body: the asset, by one of `asset_id`, `repository_url` (matched as `stackurity scan --git-url` records it, whatever the case) and `image_digest` (`sha256:…` or `name@sha256:…`), or by `collection_id` (an upload) alone, or with one of them if it is of the same asset; `source` (`ci`, `deploy` or `api`, the default); optional `commit` and `ref`; `dry_run`.

Answers `result` (`pass`: no violation; `warn`: violations of policies in warn mode only; `fail`: a violation of an enforced policy), `asset_id`, `asset_name`, `policies_evaluated` (the policies that apply and are not off), `policies_enforced` (those that can fail it), `check_id` and `violations`, each with `policy_id`, `policy_name`, `mode`, `kind`, `reason`, `component`, `key`, `finding_id` or `leak_id`, and `link` (absolute when the server's public URL is set). Approved exceptions that have not expired are honoured, as in the violations list. Without enforce mode (the paid `gate_enforce` feature) a policy in `enforce` mode counts as a warning: its violations carry `enforce_requires_plan: true` and the result is never `fail`. A check with `source: deploy` also needs the deploy gate (the paid `gate_deploy` feature): without it the check is answered and recorded, but never fails, and the answer has `deploy_requires_plan: true`.

Every check is recorded (who, asset, source, commit, ref, image digest, repository, result and violations) for audit and evidence. `dry_run: true` answers `policies_evaluated` and `policies_enforced` only: no findings are read and nothing is recorded.

A collector token may check only what it reports: a CI job's token (`POST /ci/token`) its own repository, a token bound to a host that host, and any collector token the asset of its own upload (`collection_id`); otherwise 403. Another token's upload, and an asset the caller cannot see, are 404 (`no asset matches, or this token cannot see it`). 400 for a request that names no asset or two, an unknown `source`, or a digest that is not sha256.

### `GET /gate-policies/exceptions`

**Who:** viewer (narrowed to the assets the caller can see)

Exceptions to policy gates, newest first (pending ones oldest first). Each has `id`, `policy_id`, `policy_name`, `rule_version` (of the policy when it was asked), `target_kind` (`asset`, `component` or `finding`), `asset_id`, `asset_name`, `finding_id` or `leak_id`, `component_key`, `target_label` (what it covers, in words), `reason` (`accepted_risk`, `false_positive`, `mitigated` or `no_fix`), `note`, `status` (`pending`, `approved`, `declined` or `ended`), `requested_by`, `requested_at`, `requested_expires_at`, `decided_by`, `decided_at`, `decision_note`, `expires_at`, `ended_at`, `ended_by`, `end_reason` (`expired` or `revoked`) and `end_note`. An approved exception past its `expires_at` is reported as `ended` with `end_reason` `expired`. Query: `status` (`pending`, `approved` for those in force now, `declined`, `ended` or `all`, the default), `policy_id`, `asset_id`, `limit`, `offset`. The answer also has `can_decide` (the caller has security or admin, on the organisation or through a project or asset grant) and `second_approver` (always `false` in the Community edition).

### `POST /gate-policies/exceptions`

**Who:** viewer on the asset (on the organisation, or through a project or asset grant)

Asks for a policy not to count against an asset until a date. Body: `policy_id`, `asset_id`, `target_kind` (`asset`: every violation of the policy on the asset; `component`: one component, by `component_key`, its purl key; `finding`: one `finding_id` or `leak_id` on the asset), `reason` (`accepted_risk`, `false_positive`, `mitigated` or `no_fix`), `note` (why; required, up to 4000 characters) and optional `expires_at` (within the risk policy's `exception_max_days`). Answers 201 with the exception, `pending`. 400 when the policy does not apply to the asset, the target is not on it, or a field is missing or out of range; 409 while an exception for the same target is pending or in force. Audited as `policy_exception.request`.

### `GET /gate-policies/exceptions/{id}`

**Who:** viewer (narrowed to the assets the caller can see)

One exception, as in the list. 404 for one on an asset the caller cannot see.

### `POST /gate-policies/exceptions/{id}/decision`

**Who:** security on the exception's asset (on the organisation, or through a project or asset grant)

Body: `decision` (`approve` or `decline`), `note` (required to decline) and, to approve, optional `expires_at`. An approved exception ends at `expires_at`, else at the date asked for, else at the risk policy's limit, and never later than `exception_max_days` from now; until then its violations are left out of the violations list, checks, the Dashboard and the weekly summary. 409 for a request already decided. Audited as `policy_exception.approve` or `policy_exception.decline`. In the Community edition one approver decides, who may be the person who asked.

### `POST /gate-policies/exceptions/{id}/end`

**Who:** security on the exception's asset (on the organisation, or through a project or asset grant)

Ends an approved exception early (`end_reason` `revoked`), with an optional `note`: the violations it covered count again. 409 for an exception that is not in force. Audited as `policy_exception.end`. Exceptions past their expiry end by themselves (`end_reason` `expired`).

### `GET /gate-policies/{id}`

**Who:** security

One policy, as in the list.

### `PUT /gate-policies/{id}`

**Who:** admin

Replaces a policy's name, description, kind, params, filters and mode (a `mode` left out keeps the current one); its owner never changes.

### `DELETE /gate-policies/{id}`

**Who:** admin

Deletes a policy. Its daily history is kept. Deleting an edited copy turns the inherited policy on again where the copy was.

### `GET /projects/{id}/gate-policies`

**Who:** security on the project

`inherited` (the organisation's policies, each with `from`, `state` `on`, `off` or `edit` and `copy_id` for an edited one), `policies` (the project's own) and `can_manage`.

### `POST /projects/{id}/gate-policies`

**Who:** admin of the project (an organisation-wide admin, or an admin grant on it)

Adds a policy of the project, with the fields of `POST /gate-policies`.

### `PUT /projects/{id}/gate-policies/{pid}`

**Who:** admin of the project (an organisation-wide admin, or an admin grant on it)

Changes a policy of the project (404 for another owner's), as `PUT /gate-policies/{id}`.

### `DELETE /projects/{id}/gate-policies/{pid}`

**Who:** admin of the project (an organisation-wide admin, or an admin grant on it)

Deletes a policy of the project.

### `PUT /projects/{id}/gate-policies/inherited/{pid}`

**Who:** admin of the project (an organisation-wide admin, or an admin grant on it)

`{"state": "off"}` turns an inherited policy off for the project, `"on"` turns it on again (deleting an edited copy), `"edit"` gives the project its own copy to change. Answers like `GET`. 404 for a policy the project does not inherit.

### `GET /assets/{id}/gate-policies`

**Who:** security on the asset

As for a project; an asset inherits the organisation's policies and its projects'.

### `POST /assets/{id}/gate-policies`

**Who:** admin of the asset (an organisation-wide admin, or an admin grant on it)

Adds a policy of the asset.

### `PUT /assets/{id}/gate-policies/{pid}`

**Who:** admin of the asset (an organisation-wide admin, or an admin grant on it)

Changes a policy of the asset.

### `DELETE /assets/{id}/gate-policies/{pid}`

**Who:** admin of the asset (an organisation-wide admin, or an admin grant on it)

Deletes a policy of the asset.

### `PUT /assets/{id}/gate-policies/inherited/{pid}`

**Who:** admin of the asset (an organisation-wide admin, or an admin grant on it)

As for a project.

## Integrations

### `GET /integrations`

**Who:** engineer

Integrations (repository and image scans, connected container registries, plugins).

### `POST /integrations`

**Who:** admin

Creates an integration.

### `PATCH /integrations/{id}`

**Who:** admin

Changes an integration.

### `DELETE /integrations/{id}`

**Who:** admin

Deletes an integration.

### `POST /integrations/registry/discover`

**Who:** admin

Lists the repositories of a container registry before it is connected (or to change which ones a connected one tracks), so you can pick them. Body: `config` (a `container_registry` configuration, see [Container registries](install.md#container-registries)) and `secret_ref`, or `integration_id` to use that registry integration's stored secret. The answer is `registry` (its name), `repositories` (`name`, and `included`: whether `include` and `exclude` keep it) and `complete` (false when the registry has more than 10,000). The secret is used, never returned. `502` with code `registry_error` when the registry refused or could not be reached; the message never contains the secret.

### `GET /integrations/{id}/images`

**Who:** engineer

The images a container registry integration chose, most recently pushed first per repository: `repository`, `digest`, `image_ref` (scanned, by digest), `tags`, `pushed_at`, `asset_id`, `tracked` (false once newer tags took its place or its repository was left out) and `removed_at` (when the registry stopped having any tag on it). `404` for other kinds.

### `POST /integrations/{id}/run`

**Who:** engineer

Runs an integration now; follow it with `GET /jobs/{id}`.

### `GET /jobs`

**Who:** admin

The background job queue (the latest 200). Query: `state`.

### `GET /jobs/{id}`

**Who:** engineer

Status of one job, for example after *Run now*.

### `GET /plugins`

**Who:** admin

Installed plugins with their declared permissions, credentials and network access ([plugins.md](plugins.md)).

### `GET /cloud-setup/gcp`

**Who:** admin

The commands that connect a Google Cloud project to this workspace for the `gcp-managed` plugin. Query: `project_id`, `project_number` (both required; 400 when malformed). Answers `commands` (a `gcloud` block: a custom role with exactly `permissions`, a service account, and a workload identity pool and provider that trust this server's tokens for this workspace only), `config` (the plugin configuration to save), and the service-account-key fallback (`fallback_commands`, `fallback_config`, `fallback_secret`). Without keyless access on this server (`STACKURITY_SECRET_KEY` and an `https://` `STACKURITY_BASE_URL` are needed), `keyless` is false and `keyless_unavailable` says why. Nothing in the answer is secret. See [install.md](install.md#google-cloud-managed-services).

### `GET /cloud-setup/azure`

**Who:** admin

The commands that connect an Azure subscription to this workspace for the `azure-managed` plugin. Query: `tenant_id`, `subscription_id` (GUIDs, required). Answers `consent_url` (admin consent for the Stackurity Entra app), `commands` (an `az` block: a custom role with exactly `permissions`, and its assignment to the app with this workspace's proof as the description), `config`, and the client-secret fallback. Without the app configured on this server, `keyless` is false and `keyless_unavailable` says why. The app's secret is never in the answer. See [install.md](install.md#azure-managed-services).

### `GET /secrets`

**Who:** admin

Names of the organisation's stored secrets (never values), and `enabled`: whether the server can store secrets. Channels and integrations refer to them as `secret:NAME`.

### `GET /credentials/health`

**Who:** admin

What the Dashboard shows under **Secrets and credentials** in its Security posture band; values are never read. `failing`: enabled integrations whose latest run failed, channels whose latest delivery failed and AWS connections that failed (`kind` `integration`, `channel` or `aws`, `detail` with the error, `at` the last success). `expiring`: API tokens, not revoked, that expire within `expiring_days` (14) or expired within the last 14 days (`at` the expiry). `unused`: API tokens older than `unused_days` (90) not used for 90 days (`at` the last use, absent when never used). `old`: stored secrets last set more than `old_days` (365) ago (`at` when). Each group has `total` and its first 5 `items`. Tokens of CI jobs are left out.

### `PUT /secrets/{name}`

**Who:** admin

`{"value"}` (up to 16 KiB): stores or replaces a secret, encrypted. Names use letters, digits, `.`, `-` and `_` (up to 64). 409 when the server has no `STACKURITY_SECRET_KEY`. Audited as `secret.put`.

### `DELETE /secrets/{name}`

**Who:** admin

Deletes a stored secret. Audited as `secret.delete`.

### `POST /integrations/slack/install`

**Who:** admin

Starts Add to Slack: `{"return_to"}` (a dashboard path); answers `url`, Slack's consent page. 404 `not_configured` without the Slack app ([slack-app.md](slack-app.md)).

### `GET /integrations/slack/install`

**Who:** anyone · outside `/api/v1`

The Slack app's Direct install URL ([slack-app.md](slack-app.md#installs-started-from-slack)). Signed out: 302 to Slack's consent page without a state, as Slack requires; Slack then returns to `/integrations/slack/oauth/callback` with a code that is never exchanged, and the page there starts a proper install. Signed in: the dashboard page that picks the organisation (one where the person is an admin) and calls `POST /integrations/slack/install`.

### `POST /integrations/slack/oauth`

**Who:** admin (of the project, for an install started from a project)

Finishes Add to Slack with `{"code", "state"}` from Slack's redirect to `/integrations/slack/oauth/callback`: 201 with `channel`, `return_to`, `team_name` and `slack_channel`. An install started from a project (`POST /projects/{id}/notifications/slack/install`) makes the project's channel, if the caller is still an admin of the project and the organisation still allows it (403 otherwise). 400 `slack_state` for a state that is missing (an install started from Slack's side), unknown, used, expired (10 minutes) or someone else's, before Slack is called; 502 `slack_refused`.

### `POST /integrations/pagerduty/connect`

**Who:** admin

Starts Connect PagerDuty ([install.md](install.md#pagerduty)): `{"return_to"}` (a dashboard path); answers `url`, PagerDuty's consent page, asking for `services.read services.write` with a PKCE S256 challenge and a state that works once, for 10 minutes, for the same person in the same organisation. 404 `not_configured` without the PagerDuty app.

### `POST /integrations/pagerduty/oauth`

**Who:** admin

Exchanges `{"code", "state"}` from PagerDuty's redirect to `/integrations/pagerduty/oauth/callback`, and lists the account's services: 200 with `session` (a handle for the next steps, valid 10 minutes, for the same person), `region` (`us` or `eu`), `return_to`, `services` (`id`, `name`, `description`, `status`, `html_url`) and `more` (true when there were more than 1,000; narrow with a query). 400 `pagerduty_state` for a state that is unknown, used, expired or someone else's, before PagerDuty is called; 502 `pagerduty_scope` when PagerDuty did not grant both scopes, 502 `pagerduty_refused` otherwise.

### `POST /integrations/pagerduty/services`

**Who:** admin

Lists the services again: `{"session", "query"}` (`query` filters by name). Same answer as above (`services`, `more`); 400 `pagerduty_state` for a session that is not this person's or has expired.

### `POST /integrations/pagerduty/finish`

**Who:** admin

Adds an Events API v2 integration named Stackurity to the service `{"session", "service_id"}` and stores its routing key as the channel's secret. The session and the PagerDuty token are deleted first, whatever happens next: a failure means starting again. 201 with `channel`, `return_to`, `service_name`; 200 with `reused: true` when the service already had a channel, which gets the new key. The key is never returned. Audited as `channel.create` (or `channel.update`) with `source: pagerduty_app`. 502 `pagerduty_refused` with PagerDuty's reason (for example 403: the person may not add integrations to that service).

### `POST /integrations/pagerduty/cancel`

**Who:** admin

Deletes the session `{"session"}` and its token. 204.

### `POST /integrations/teams/install`

**Who:** admin

Starts Add to Teams ([teams-app.md](teams-app.md)): answers `id`, `code` (such as `K7QWN-3HTRD`: single use, for 15 minutes, for the caller in this organisation; their earlier unused code stops working), `expires_at` and `install_url` (opens the app in Teams). Sending the code to the bot in a Teams channel connects that channel. 404 `not_configured` without the Teams app. Audited as `teams_install.start`.

### `GET /integrations/teams/install/{id}`

**Who:** admin (of the project, for a code made for a project)

What became of the caller's code (a code made for a project connects that project's channel): `status` `pending`, `expired`, `connected` (with `channel`, the new or revived Teams integration) or `failed`, and `expires_at`. 404 for another person's code.

### `POST /integrations/teams/messages`

**Who:** Microsoft (a Bot Framework token for the app)

The Teams app's messaging endpoint (the Azure Bot's **Messaging endpoint**). Every request needs `Authorization: Bearer` with a JWT the Bot Framework signed (RS256, a key endorsed for `msteams`), issued by `https://api.botframework.com` for the app's ID, current, whose `serviceurl` claim is the activity's `serviceUrl`: otherwise 401 before anything is read. A `serviceUrl` that is not a Teams Bot Connector host is refused with 403. A message with a code connects its channel (the bot answers in the thread); the app removed from a team (`conversationUpdate` with the bot in `membersRemoved`, `teamDeleted`, `installationUpdate` `remove`) or a channel deleted (`channelDeleted`) switches the matching Teams integrations off in every organisation with a note. 404 without the Teams app.

### `POST /integrations/jira/install`

**Who:** admin

Starts Connect Jira: `{"return_to", "connection_id"}` (a dashboard path; `connection_id` to reconnect a connection of this organisation, 404 otherwise); answers `url`, Atlassian's consent page with a single-use state bound to the caller and organisation (10 minutes). 404 `not_configured` without the Atlassian app ([jira-app.md](jira-app.md)).

### `POST /integrations/jira/oauth`

**Who:** admin

Finishes Connect Jira with `{"code", "state"}` from Atlassian's redirect to `/integrations/jira/oauth/callback`: the code is exchanged, the Jira sites the grant reaches are read, and the tokens are stored sealed. 201 (200 when reconnecting) with `connection`, `return_to` and `reconnected`. 400 `jira_state` for a state that is missing, unknown, used, expired (10 minutes) or someone else's, before Atlassian is called; 400 `jira_no_site` when the grant reaches no Jira site; 502 `jira_refused`. Audited as `jira_connection.create` or `jira_connection.reconnect`.

### `GET /integrations/jira/connections`

**Who:** admin

The organisation's Connect Jira connections: `id`, `sites` (each `id`, the cloud id, `name` and `url`), `scopes`, `status` (`active`, or `reconnect_needed` after Atlassian refused the refresh token), `status_reason`, `connected_by`, `connected_at` and `refreshed_at`. Tokens are never returned.

### `DELETE /integrations/jira/connections/{id}`

**Who:** admin

Disconnects: deletes the connection and its tokens, and switches off the Jira channels that use it with a note. Answers `channels_disabled` and `revoke_url` (Atlassian has no API to revoke a grant; the person removes the app from their Atlassian account there). Audited as `jira_connection.delete`.

### `GET /integrations/jira/connections/{id}/projects`

**Who:** admin

The projects of one of the connection's sites (`?site=` the cloud id, optional `q`), each `key` and `name`, read from Jira with the connection, at most 500. 404 for a site or connection that is not this organisation's; 409 `jira_reconnect` when the connection needs reconnecting; 502 when Jira refuses.

### `GET /integrations/jira/connections/{id}/projects/{key}`

**Who:** admin

A project's `issue_types` (`name`, `subtask`), `statuses` by issue type (`name`, `category`: `new`, `indeterminate` or `done`) and the site's `priorities`, to pick a channel's issue type, `resolve_transition` and `priorities`. `?site=` as above.

### `GET /integrations/evidence`

**Who:** admin · licensed build (also without the Compliance add-on)

The compliance evidence connectors ([evidence-connectors.md](evidence-connectors.md)): `{"compliance_addon", "vanta": {"available", "connection"}, "drata": {"available", "connection"}}`. `compliance_addon` is false when the organisation's plan does not include the Compliance add-on (for example after a downgrade): the connections are still listed so an admin can disconnect them, but nothing is sent until the add-on is back. `available` is false for Vanta when the operator has not set up the Vanta app (`STACKURITY_VANTA_CLIENT_ID`), and always true for Drata. `connection` is null until connected, otherwise `id`, `vendor`, `region` (`us`, `eu`, `aus` or `apac`), `status` (`active`, `paused`, or `reconnect_needed` after the vendor refused the token or key), `status_reason`, `interval_hours` (6, 12, 24 or 168), `next_sync_at`, `last_sync_at`, `last_sync_status` (`ok`, `partial`, `failed` or null), `last_sync_summary` (`assets`, `vulnerabilities`, `evidence_uploaded`, `message`), `config` (the vendor's ids only: Vanta `document_id` and `document_title`; Drata `workspace_id`), `connected_by` and `connected_at`. Tokens and API keys are never returned. Every other route here except `DELETE /integrations/evidence/{vendor}` answers `402 plan_required` without the Compliance add-on; the Community build does not serve them.

### `POST /integrations/evidence/vanta/connect`

**Who:** admin · licensed build (Compliance add-on)

Starts Connect Vanta: `{"region"}` (`us`, `eu` or `aus`); answers `authorize_url`, Vanta's consent page in that region, with a single-use state bound to the caller and organisation (10 minutes; only its SHA-256 is stored). 404 `not_configured` without the Vanta app.

### `POST /integrations/evidence/vanta/oauth`

**Who:** admin, signed in to the dashboard · licensed build (Compliance add-on)

Finishes Connect Vanta. Vanta sends the browser back to the dashboard page `/integrations/vanta/oauth/callback` (the redirect URI of the operator's Vanta app); the page posts what Vanta gave it, `{"code", "state"}`, or `{"state", "error"}` when the person cancelled on Vanta's page. The session cookie is `SameSite=Strict`, so the browser does not send it on the redirect from Vanta; this same-origin request carries it. The state must be the caller's, made in this organisation, unused and less than 10 minutes old; it is used up by the first attempt. The code is exchanged at once (Vanta's codes last 30 seconds) and the tokens are stored sealed. Answers `{"connection", "reconnected"}`: 201, or 200 for a reconnect. Errors: 400 `access_denied` (cancelled on Vanta's page), 400 `state` (unknown, used, expired or someone else's state; checked before Vanta is called), 400 or 502 `exchange_failed` (no code, or Vanta refused it), 404 `not_configured` (no Vanta app or no `STACKURITY_SECRET_KEY`), 402 `plan_required` and 403 `forbidden` (not an admin, an API token or assistant, or the organisation's two-factor policy not met). Audited as `evidence_connection.create` or `evidence_connection.reconnect`.

### `POST /integrations/evidence/drata`

**Who:** admin · licensed build (Compliance add-on)

Connects Drata, or replaces the key of a connection that needs it: `{"api_key", "region", "drata_workspace_id"}` (`region` `us`, `eu` or `apac`). The key is checked with one read call to Drata before it is stored sealed; 400 `drata_key_rejected` when Drata answers 401, 400 `drata_key_forbidden` on 403 (the key lacks a permission, or Custom Connections and Tests is not enabled), 400 `invalid` for a missing field. Answers the connection (201, or 200 when replacing the key). Audited as `evidence_connection.create`.

### `GET /integrations/evidence/vanta/documents`

**Who:** admin · licensed build (Compliance add-on)

The connected Vanta account's documents, `items` each with `id` and `title`, to choose where the evidence file goes. 404 when Vanta is not connected; 409 `reconnect_needed`; 502 when Vanta refuses.

### `PUT /integrations/evidence/{vendor}`

**Who:** admin · licensed build (Compliance add-on)

Changes a connection (`vendor` `vanta` or `drata`): any of `interval_hours` (6, 12, 24 or 168), `status` (`active` or `paused`) and, for Vanta, `vanta_document_id` (one from `GET /integrations/evidence/vanta/documents`; Stackurity looks it up in Vanta for its title, and an unknown id answers 400 `invalid`). Answers the connection. 404 when that vendor is not connected. Audited as `evidence_connection.update`.

### `DELETE /integrations/evidence/{vendor}`

**Who:** admin · licensed build (also without the Compliance add-on)

Disconnects, also after the plan lost the Compliance add-on: for Vanta, first asks Vanta to suspend the grant (`POST /v1/oauth/token/suspend`, best effort, with the access token refreshed first when it has expired; a failure does not stop the disconnect, and `token_suspended` says whether it worked), then deletes the connection, its tokens or key, and its sync history. What was already sent stays in the vendor. Audited as `evidence_connection.delete`.

### `POST /integrations/evidence/{vendor}/sync`

**Who:** admin · licensed build (Compliance add-on)

Queues a sync now: 202 `{"queued": true}`. At most once every 5 minutes per connection (429 `rate_limited`); 409 when the connection is paused or needs reconnecting.

### `GET /integrations/evidence/{vendor}/runs`

**Who:** admin · licensed build (Compliance add-on)

The connection's newest 50 syncs, `items` each with `id`, `started_at`, `finished_at`, `status` (`running`, `ok`, `partial` or `failed`), `counts` (`assets`, `vulnerabilities`, `evidence_uploaded`) and `error`.

### `POST /integrations/slack/events`

**Who:** Slack (the app's signing secret)

The Slack app's Event Subscriptions URL: `url_verification`, and `app_uninstalled` or `tokens_revoked`, which switch that Slack workspace's app channels off in every organisation and delete their webhooks and tokens.

### `GET /integrations/gitlab`

**Who:** engineer

Connect GitLab ([gitlab.md](gitlab.md)): `configured` (whether this server offers it; when it does, `gitlab_url`) and `connections`, this organisation's connected GitLab groups (`id`, `group_id`, `group_path`, `group_name`, `credential_kind`: `group_token`, `oauth` or `none`, `credential_expires`, `webhook`: `active`, `not_permitted` or `none`, `status`: `active`, `needs_credential` or `expired`, `note`, `connected_by`, `connected_at`, `updated_at`, `last_sync`, `projects`). Each project is an integration of kind `gitlab` in `GET /integrations`.

### `POST /integrations/gitlab/connect`

**Who:** admin

Starts Connect GitLab: `{"return_to"}` (a dashboard path); answers `url`, GitLab's consent page for the `api` scope with a single-use state bound to the caller and organisation (10 minutes). 404 `not_configured` without Connect GitLab; 409 `secrets_disabled` without `STACKURITY_SECRET_KEY`.

### `POST /integrations/gitlab/oauth`

**Who:** admin

Finishes an authorisation at GitLab with `{"state", "code"}` from GitLab's redirect to `/integrations/gitlab/callback`. 400 `gitlab_state` for a state that is missing, unknown, used, expired or someone else's, before GitLab is called; 400 `gitlab_scopes` when GitLab granted other scopes than asked (the token is revoked); 502 `gitlab_refused`. What follows depends on how the authorisation was started: for Connect GitLab, 200 with `pick` (single use, the caller's, 10 minutes) and `groups` the caller is a Reporter or above of (`id`, `full_path`, `name`, `owner`), or 404 `gitlab_no_groups`; for `readonly`, 201 with `connection` once the caller is shown to be a member of the group (403 `gitlab_group` otherwise); for `cleanup`, 200 with `webhook_deleted`, `token_revoked` and `disconnected`. Audited as `gitlab.authorize` or `gitlab.disconnect`.

### `POST /integrations/gitlab/connections`

**Who:** admin

Connects a GitLab group: `{"pick", "group_id", "project_id"}`. `project_id` is the Stackurity project the group's assets are added to when first scanned: 0 for none; left out, the project chosen in the switcher (connecting again then keeps the connection's project). 404 for a project that does not exist or is archived. 400 `gitlab_state` for a pick that is unknown, used, expired or someone else's. The `group_id` is not trusted: 403 `gitlab_group` unless the caller's GitLab account is a Reporter or above in it; 409 `gitlab_group_taken` when it, or a group above or below it, is connected to another organisation. As the group's Owner, a group access token (`read_api`, `read_repository`, Reporter, under a year) and a push webhook are created where GitLab allows. 201 with `connection`, `needs_readonly` (no group access token: start `POST /integrations/gitlab/connections/{id}/authorize` with `readonly`), `notes` and `return_to`. The caller's GitLab token is revoked. Audited as `gitlab.connect` (or `gitlab.refused`).

### `POST /integrations/gitlab/connections/{id}/authorize`

**Who:** admin

`{"purpose", "return_to"}`: `readonly` (GitLab's consent for `read_api read_repository`, kept sealed and refreshed when a group access token is not allowed) or `cleanup` (consent for `api`, used once to delete the group webhook and group access token on GitLab, then disconnect). Answers `url`.

### `POST /integrations/gitlab/connections/{id}/sync`

**Who:** admin

Lists the group's projects on GitLab again now: 202. Audited as `gitlab.sync`.

### `PATCH /integrations/gitlab/connections/{id}`

**Who:** admin

`{"project_id"}`: chooses the Stackurity project the group's assets are added to when first scanned (0 for none). The group's assets already scanned that are in no project are added to it now; assets already in a project stay where they are. 200 with `connection` and `assets_added`. Audited as `gitlab.project`.

### `DELETE /integrations/gitlab/connections/{id}`

**Who:** admin

Disconnects the group here: the connection, its sealed credential and its webhook secret are deleted, and its projects' integrations are switched off with a note (assets and history kept). The stored credential is revoked at GitLab where it can be (`credential_revoked`); `webhook_left_on_gitlab` is true when the group webhook remains on GitLab (deleting it needs the group's Owner: use `cleanup`). Audited as `gitlab.disconnect`.

### `POST /integrations/gitlab/webhook/{id}`

**Who:** GitLab (the connection's secret token)

A connected group's webhook URL: `X-Gitlab-Token` must be the connection's secret token (compared in constant time with its stored SHA-256), else 401; `X-Gitlab-Event` and `X-Gitlab-Event-UUID` are required. A delivery already handled (the same UUID or the same body) answers 200 `{"result": "duplicate"}`. A `Push Hook` to a project's default branch that changes a lockfile or manifest queues its scan; a push for a project not yet known, and other events (project created or deleted), list the group again. 404 without Connect GitLab.

### `GET /integrations/github`

**Who:** engineer

The Stackurity GitHub App ([github-app.md](github-app.md)): `configured` (whether this server has the app; when it does, `app_url`, its page on GitHub) and `installations`, this organisation's GitHub accounts (`installation_id`, `account_login`, `account_type`, `repository_selection`, `status`: `active`, `suspended` or `deleted`, `note`, `installed_by`, `installed_at`, `updated_at`, `last_sync`, `repositories`). Each granted repository is an integration of kind `github_app` in `GET /integrations`.

### `POST /integrations/github/install`

**Who:** admin

Starts Install on GitHub: `{"return_to"}` (a dashboard path); answers `url`, the app's install page on GitHub with a single-use state bound to the caller and organisation (10 minutes). 404 `not_configured` without the app.

### `POST /integrations/github/setup`

**Who:** admin

Finishes Install on GitHub with `{"state", "code", "installation_id", "setup_action"}` from GitHub's redirect to `/integrations/github/callback`: 201 with `installation` and `return_to`, and the repositories are listed and scanned in the background. 400 `github_state` for a state that is missing, unknown, used, expired or someone else's, before GitHub is called; 202 `{"requested": true}` for `setup_action=request` (an owner of the GitHub organisation must approve). The `installation_id` is not trusted: 403 `github_installation` unless the person's GitHub account (from `code`) can see that installation of this app and the app's JWT confirms it; 409 `github_installation_taken` when another organisation holds it; 409 `github_suspended`; 502 `github_refused`. Audited as `github_app.install` (or `github_app.refused`).

### `POST /integrations/github/installations/{installation_id}/sync`

**Who:** admin

Lists the installation's repositories on GitHub again now: 202. Audited as `github_app.sync`.

### `DELETE /integrations/github/installations/{installation_id}`

**Who:** admin

Disconnects the GitHub account: its repositories' integrations are switched off with a note (assets and history kept), the binding is removed, and the app is uninstalled from that account on GitHub (`uninstalled_on_github`). Audited as `github_app.disconnect`.

### `POST /integrations/github/webhook`

**Who:** GitHub (the app's webhook secret)

The GitHub App's webhook URL: `X-Hub-Signature-256` (HMAC-SHA256 of the body with the webhook secret) is required, else 401; `X-GitHub-Event` and `X-GitHub-Delivery` are required. A delivery already handled (the same delivery id or the same body) answers 200 `{"result": "duplicate"}`. Handles `installation` (`deleted`, `suspend`, `unsuspend`, `created`, `new_permissions_accepted`), `installation_repositories` and `push` (a scan of a granted repository when a lockfile or manifest changed on its default branch); answers 200 with `result`.

### `POST /integrations/slack/actions`

**Who:** Slack (a channel's signing secret)

Slack's interactivity Request URL: the form-encoded `payload` with `X-Slack-Request-Timestamp` and `X-Slack-Signature`. 200 once verified (the answer goes to Slack's `response_url`); 401 for a request that cannot be verified, is older than 5 minutes or was already received. See [Acting from Slack](#acting-from-slack).

### `GET /aws/connections`

**Who:** admin

AWS accounts connected with the Stackurity CloudFormation stack ([install.md](install.md#aws-managed-services)), and the server's setup: `enabled` (the server has an AWS principal, `STACKURITY_AWS_PRINCIPAL_ARN`), `principal`, `launch_stack` (the template is hosted in S3, `STACKURITY_AWS_TEMPLATE_URL`), `template_download`, and the IAM actions the role grants (`permissions`, and `agent_install_permissions` with the option on). Each connection has `status` (`pending`, `active`, `failed`), `external_id`, `regions`, `role_arn`, `account_id`, `last_error`, `integration_id` and `integration_removed`.

### `POST /aws/connections`

**Who:** admin

Starts a connection: `regions` (1–40, the regions read), `stack_region` (where the stack is created; default the first region) and `agent_install` (the role may also install the agent through SSM). The server generates the external ID. 201 with `connection` and `launch`: `quick_create_url` (the CloudFormation console with every parameter filled in; empty without an S3-hosted template), `template_download`, `cli` (the same stack with the AWS CLI), `stack_name`, `external_id`, `principal` and `callback` (true when the stack reports its role by itself, which needs this server's address to be https). 404 when the server has no AWS principal. Audited as `aws.connection.create`.

### `GET /aws/connections/{id}`

**Who:** admin

One connection; the page polls it while the stack is being created.

### `POST /aws/connections/{id}/launch`

**Who:** admin

A new Launch Stack link for a connection that is not active (`stack_region`, `agent_install`). The earlier link's token stops working. 409 for an active connection.

### `POST /aws/connections/{id}/verify`

**Who:** admin

`{"role_arn"}`: the stack's `RoleArn` output, pasted when the stack could not report it; empty checks the recorded role again. The server assumes the role with the connection's external ID, which must work, and without it, which must be refused. Then the connection is `active`, its `aws-managed` integration (named `AWS <account>`) is created and a first run is queued. Otherwise `status` is `failed` with `last_error`. 409 for another role on an active connection (remove it and connect again). Audited as `aws.connection.verify`.

### `DELETE /aws/connections/{id}`

**Who:** admin

Removes the connection and its integration. The role stays in the AWS account until the stack is deleted there. Audited as `aws.connection.delete`.

### `GET /aws/connections/{id}/instances`

**Who:** admin

The EC2 instances SSM manages in one of the connection's regions (`?region=`, default the first), each with `instance_id`, `computer_name`, `platform_type`, `ping_status`, `eligible` (Linux and online), `asset_id` (a host already reporting with that hostname, short or full) and `last_install`. Needs the stack's agent install option. AWS errors answer 502 `aws_error` with AWS's message; 409 while the connection is not active.

### `POST /aws/connections/{id}/installs`

**Who:** admin

`{"region", "instances": [{"instance_id", "computer_name"}]}` (1–25): installs the agent through SSM Run Command (`AWS-RunShellScript`). Each instance gets its own single-use enrollment code, valid for two hours and never stored, in a command that runs this server's installer (`/install/agent.sh`). 202 with one install per instance; a command SSM refused is `failed` at once and its code revoked. Audited as `aws.agent.install`.

### `GET /aws/connections/{id}/installs`

**Who:** admin

The connection's agent installs, newest first, after reading from SSM how the unfinished ones went: `status` `pending`, `running`, `success`, `failed` or `timed_out` (SSM never reported the end within 25 minutes), and `detail` (the end of the command's output). The code of a failed or timed-out install is revoked. `refresh_error` says why SSM could not be read.

### `POST /aws/callback`

**Who:** the Stackurity stack (a signed, single-use token)

Called once by the stack's custom resource, outside the session and CSRF checks: `Authorization: Bearer <token>` (the `CallbackToken` parameter of the Launch Stack link) and `{"role_arn", "external_id", "stack_id"}`. The token is signed with the installation's key and names the connection, its organisation and external ID; it is used up by the first request that presents it, expires after 24 hours and is replaced by a new link. The stack must be in the role's account. The role is then verified as by `POST /aws/connections/{id}/verify`; the answer is `{"status"}`. Every refused token is the same 403. Rate limited per address. Audited as `aws.connection.callback`.

### `GET /aws/stackurity-aws-role-v1.json`

**Who:** anyone · outside `/api/v1`

The CloudFormation template the stack is made from (the same for every server and organisation), for review, for `aws cloudformation create-stack --template-body`, and for the operator to upload to S3 for Launch Stack. It is also in the repository as `deploy/aws/stackurity-aws-role-v1.json`.

## VEX

Importing VEX documents and exporting decisions as VEX; see [vex.md](vex.md) for the formats, matching rules and trust model. Sources and documents are organisation-wide: members with access through project grants only get 403, except for `GET /vex/export`.

### `POST /vex/import`

**Who:** engineer and above, organisation-wide (members with access through project grants only, and project-bound tokens, get 403)

The body is the document (OpenVEX, CycloneDX VEX or a CycloneDX BOM with VEX embedded, or a DSSE envelope or Sigstore bundle holding one; gzip accepted; at most 16 MiB). Query: `source_id` (a [source](#get-vexsources)), `asset_id` or `project_id` (match only there), `filename` (recorded). A source with a public key accepts only a signed attestation that verifies with it (400 otherwise). 201 with `document` (as in `GET /vex/documents/{id}`), `statements`, `matched`, `unmatched`, `skipped`, `pending` (not_affected statements now in the approval inbox), `auto_approved` and `ignored` (applied on import, for a source trusted to apply whose every pin held), `ended` (earlier VEX rules a newer affected or under_investigation statement ended), `outside_subject` (a trusted source's not_affected statements left for approval, wholly or in part, because they matched assets its attestation is not about or a bare package anywhere), `auto_apply_refused` (why a trusted source's document did not apply on its own: no timestamp, or older than one already imported from the source) and the first 200 `problems` (`product`, `kind`: `unmatched`, `ambiguous` or `invalid`, and `reason`). Audited as `vex.import`; 402 `read_only` for a read-only organisation.

### `GET /vex/documents`

**Who:** viewer

Imported documents, newest first, paged: `source`, `format`, `doc_id`, `author`, `filename`, `sha256`, `size`, `signature` (`none`, `verified`, `unverified`), `key_fingerprint`, `scope_asset_id`, `scope_project_id`, `auto_applied`, `via` (`vex` or `sbom`), `statements`, `matched`, `pending`, `imported_by`, `imported_at`.

### `GET /vex/documents/{id}`

**Who:** viewer

One document.

### `GET /vex/documents/{id}/statements`

**Who:** viewer

A document's statements, paged: `vulnerability`, `aliases`, `status`, `justification` (OpenVEX), `original_state` and `original_justification` (CycloneDX), `impact_statement`, `action_statement`, `status_notes`, `products` as read, `problems`, `effective_at`, `request_id`, `request_status`, and what it matched (`matches`, `assets`, open `findings`). `outcome`: `matched`, `unmatched` or `pending`.

### `POST /vex/documents/{id}/decision`

**Who:** security (organisation-wide)

`{"decision": "approve" | "decline", "note": "..."}` for every pending request of the document; answers `decided` and `applied`. Each decision is audited like `POST /ignore-requests/{id}/decision`.

### `GET /vex/sources`

**Who:** security

Sources: `name`, `auto_apply`, `token_id` and `token_name`, `key_fingerprint`, `public_key`, `documents`.

### `POST /vex/sources`

**Who:** admin

`{"name": "...", "auto_apply": false, "token_id": 12, "public_key": "-----BEGIN PUBLIC KEY-----..."}`. `auto_apply` needs a `public_key` (ECDSA P-256 or P-384, Ed25519 or RSA, PEM) or a `token_id` of an active token (400 otherwise). Audited as `vex_source.create`.

### `PATCH /vex/sources/{id}`

**Who:** admin

Changes the fields sent; `token_id: 0` and `public_key: ""` remove a pin (refused while `auto_apply` needs it). Audited as `vex_source.update`.

### `DELETE /vex/sources/{id}`

**Who:** admin

Removes a source; its documents keep its name. Audited as `vex_source.delete`.

### `GET /vex/export`

**Who:** viewer, or any grant

Decisions about open issues as a VEX document ([what is exported](vex.md#exporting)). `format`: `openvex` (default) or `cyclonedx`; `notes=true` includes people's ignore notes and mitigations as impact statements (security or admin, else 403); `asset_id` for one asset, `project_id` (or the switcher) for one project, neither for every asset the caller sees. Sent as a download (`Content-Disposition`).

## Trust badge

Stackurity Cloud only, with `STACKURITY_TRUST_BADGE=on`: on any other server none of these routes exist (404). See [trust-badge.md](trust-badge.md). The public answers never carry an id, a count, or a package, host, repository, image or project name, and never an item the customer switched off.

### `GET /badge/{file}`

**Who:** Stackurity Cloud only; anyone (no sign-in; 120 requests a minute per address). Served at `/badge/<slug>.svg`, outside `/api/v1`.

The badge image, about 44 px high: "Monitored by Stackurity" in brand blue while the badge is active, with the "Monitor yours, free →" line below a divider unless a paid plan switched it off; otherwise, and for an unknown or switched-off slug, the grey "Stackurity badge not active". `theme=dark` for dark backgrounds; `time=1` adds the oldest evaluation time in the scope, as a UTC time, when the customer allowed it. The SVG's title and label are "Monitored by Stackurity. Not a security certification." Cached for an hour when active, five minutes otherwise.

### `GET /public/trust`

**Who:** Stackurity Cloud only; anyone (no sign-in; 120 requests a minute per address)

`?listed=1` (required): `{"slugs": [...]}`, the badges that are on, listed in search engines and active now, for the website's sitemap. Cached for 15 minutes.

### `GET /public/trust/{slug}`

**Who:** Stackurity Cloud only; anyone (no sign-in; 120 requests a minute per address)

The trust page's data: `slug`, `name`, `website_url` (null unless the website and logo item is on), `logo_url` (a path under `/api/v1/public/`, null unless that item is on, a logo was uploaded and the plan allows it), `state` (`active` or `not_active`), `last_evaluated_at` (the oldest evaluation in the scope, RFC 3339; null when not active), `kinds` (`servers`, `repositories`, `images`, `applications`; null when hidden or not active), `unsupported_kinds` (broad kinds of software no available source covers, worded to follow "including some"; empty when not active), `show_marketing`, `listed` and `rule_version`. A badge is active only while its last decision is active and less than two hours old. 404 for an unknown slug or a badge that is off. Cached for 15 minutes.

### `GET /public/trust/{slug}/logo`

**Who:** Stackurity Cloud only; anyone (no sign-in; 120 requests a minute per address)

The customer's logo (PNG, JPEG or WebP, as uploaded), when `logo_url` would name it; 404 otherwise.

### `GET /trust-badges`

**Who:** Stackurity Cloud only; admin, or an admin of every project or asset a badge covers

The badges the caller may manage (`badges`, each with `terms_current` and `can_manage`), `total` in the organisation, the `plan` (`hide_marketing`, `max_badges`, `logo`), the badge `terms` to accept (`version`, `text`; the text awaits counsel's sign-off), `base_url`, `trust_base` and `org_admin`.

### `POST /trust-badges`

**Who:** Stackurity Cloud only; admin, or an admin of every project or asset it covers

`{"slug", "scope_kind": "projects" | "assets", "project_ids" | "asset_ids", "display_name", "website_url", "show_marketing", "show_checked_time", "show_kinds", "show_logo", "listed"}`. Makes a badge, off. The slug is 3 to 50 lower-case letters, digits and single hyphens; reserved words (`stackurity…`, `admin`, `verified`, …) are refused, a taken one is 409. Every project or asset must be the organisation's (404 otherwise); there is no organisation-wide scope. 402 `plan_limit` beyond the plan's badges (one on Free). On Free, `show_marketing` stays on. Audited as `trust_badge.create`.

### `PUT /trust-badges/{id}`

**Who:** Stackurity Cloud only; admin, or an admin of every project or asset it covers (before and after)

The same body: replaces the badge's address, scope, name, website and switches. An enabled badge is decided again at once and its cached copies are purged. Audited as `trust_badge.update` with the values before and after.

### `DELETE /trust-badges/{id}`

**Who:** Stackurity Cloud only; admin, or an admin of every project or asset it covers

Removes the badge; its image shows "not active" at once. Its status history stays until the retention purge. Audited as `trust_badge.delete`.

### `POST /trust-badges/{id}/terms`

**Who:** Stackurity Cloud only; admin, or an admin of every project or asset it covers; a person in the dashboard (API tokens get 403)

`{"version", "accepted": true}`: accepts the badge terms. `version` must be the current one from `GET /trust-badges` (400 otherwise). Records who accepted which version and when. Audited as `trust_badge.terms.accept` with the text accepted.

### `POST /trust-badges/{id}/enabled`

**Who:** Stackurity Cloud only; admin, or an admin of every project or asset it covers

`{"enabled": true | false}`. Turning on needs the current terms accepted (400 otherwise). The badge is decided at once and the decision appended to its history; turning off makes the public endpoints say so at once and purges cached copies. Audited as `trust_badge.enable` or `trust_badge.disable`.

### `PUT /trust-badges/{id}/logo`

**Who:** Stackurity Cloud only; admin, or an admin of every project or asset it covers

The logo as the request body: PNG, JPEG or WebP, checked from its bytes (400 otherwise), at most 256 KiB (413). Paid plans only (402). Audited as `trust_badge.logo.set`.

### `DELETE /trust-badges/{id}/logo`

**Who:** Stackurity Cloud only; admin, or an admin of every project or asset it covers

Removes the logo. Audited as `trust_badge.logo.remove`.

### `GET /trust-badges/{id}/preview`

**Who:** Stackurity Cloud only; admin, or an admin of every project or asset it covers

What the public would see if the badge were on now: the rule is run live and nothing is written. `trust` (the same shape as `GET /public/trust/{slug}`), `svg_light`, `svg_dark`, `svg_time`, `reason`, `reason_text`, `failed` (the conditions that failed, in words), `systems` (how many systems the scope holds) and `states`.

### `GET /trust-badges/{id}/history`

**Who:** Stackurity Cloud only; admin, or an admin of every project or asset it covers

The badge's decisions, newest first (`limit`, at most 500): `decided_at`, `result`, `reason`, `reason_text` and `rule_version`. Each read is audited (`trust_badge.history.read`).

### `GET /admin/trust-badges`

**Who:** Stackurity Cloud only; instance admin

Every organisation's badges with their last decision, for Stackurity's operators. Audited as `trust_badge.admin.list`.

### `GET /admin/trust-badges/{id}/history`

**Who:** Stackurity Cloud only; instance admin

One badge's decisions with their full evidence (the rule's inputs: systems, sources with freshness and cursors, grouped component states; and the decision), newest first, plus `reasons` (each reason in words). Each read is audited (`trust_badge.admin.history.read`).

## Security notices to free-key holders

Stackurity Cloud only (paid code): on any other server these routes answer 404. People who asked for a free key, and have no account, can be sent a notice listing the security fixes of Stackurity releases they may be missing; each notice carries a stop link and a one-click `List-Unsubscribe` header. Served outside `/api/v1`. The token `t` identifies the address only by a keyed hash; a stop is recorded as a hash of the address, never the address.

### `GET /security-notices/stop`

**Who:** Stackurity Cloud only; anyone with a notice's link (no sign-in; 10 requests a minute per address)

`?t=<token>`: an HTML page that asks whether to stop the notices, with a button that posts the form below. Changes nothing, since mail scanners open links. 400 page "Link not valid" for a bad token.

### `POST /security-notices/stop`

**Who:** Stackurity Cloud only; anyone with a notice's link (no sign-in; 10 requests a minute per address)

Form field `t`: stops the notices to that address (`source` `link`; audited as `community_key.notices_stopped`) and answers an HTML confirmation page, also when they were already stopped. The free key keeps working. 400 page for a bad token.

### `POST /security-notices/one-click`

**Who:** Stackurity Cloud only; anyone with a notice's link (no sign-in; 10 requests a minute per address)

One-click unsubscribe (RFC 8058) from a notice's `List-Unsubscribe` header, with the token as `?t=`: stops the notices (`source` `header`) and answers 204. 400 `invalid` for a bad token.

## Intelligence

### `GET /public/cves/recent`

**Who:** anyone (no sign-in; 60 requests a minute per address)

The public log of new CVEs, newest first: `{"tracking_since": "...", "cves": [{"cve", "added", "source", "exact"}]}`. `added` is when the CVE first reached this server, and `source` the feed that brought it: `epss` (FIRST's daily file of every scored CVE) or `kev` (CISA's catalogue). Only these two feeds count. Which advisory feeds a server syncs follows what its workspaces run, so their times would tell the public about the workspaces' software. The time is written once and never changed. CVEs stored before this was recorded are not listed; `tracking_since` is when exact times began. `limit` is 1 to 200 (default 50), and `before` (RFC 3339, URL-encoded) pages back to older entries. stackurity.ai shows this log for Stackurity Cloud.

### `GET /public/cves`

**Who:** anyone (no sign-in; 60 requests a minute per address)

What the log records for the CVEs in `id` (repeat it, or separate IDs with commas; 1 to 200). Same shape as above; `exact: false` marks a CVE stored before `tracking_since`, which arrived on or before `added`. Unknown CVEs are left out.

### `GET /advisories/{key}`

**Who:** viewer

The advisories in a group, by group key or CVE id.

### `GET /threats`

**Who:** viewer

The [threat catalogue](threat-notices.md#the-catalogue) this server checks for: the one embedded in its release, merged with the signed threat feed (per threat, the higher `revision` wins). `schema`, `serial`, `generated_at`, `expires_at` (a feed's; null for the release's own), `server_release` (this server's release, `""` for a development build) and `threats`, each with `id`, `revision`, `name`, `aliases`, `kind` (`attack_tool`, `exploited_vuln`, `disclosed_vuln`, `campaign` or `practice`), `severity`, `summary`, `first_seen`, `published_at`, `sources`, `detects` (`config_rules`, `cves` and `signal_rules`: weaker rules that are shown but never make it found), `needs` (each `connection`, `required`, `checks` and `help`), `min_version`, `source` (`embedded` or `feed`) and `has_check`: whether this server runs a release with the check. The same in every workspace.

### `GET /feeds`

**Who:** viewer

Intelligence feeds and their freshness.

### `POST /feeds/{name}/refresh`

**Who:** engineer

Queues a manual refresh of a feed.

### `PATCH /feeds/{name}`

**Who:** instance admin

Enables or disables a feed. Feeds are shared by every workspace.

### `GET /packs`

**Who:** any signed-in user

The enabled [stack packs](packs.md) (`installed`) and, in a workspace, `suggestions`: packs that would read files its repositories hold. 404 when packs are off on the server.

### `GET /packs/{id}/archive`

**Who:** any signed-in user

Downloads an enabled pack, for clients that run it themselves (`stackurity scan`, the agent); they check its signature first.

## Website checks

[Website checks](website-check.md): what a public website shows anyone who visits it (server and framework versions from its headers, the libraries its page loads, TLS, browser protection headers), matched to the stored vulnerability, known-exploited and end-of-life data. One browser-like visit; nothing is probed. Every run is audited (`site_check.run`).

### `POST /site-checks`

**Who:** engineer. With an API token only on a plan that includes API access for website checks.

Body: `url`, a domain (`example.com`) or an http(s) address on port 80 or 443. Runs the check, stores it and answers `201` with the stored check (below) and its `report`: `url`, `final_url`, `host`, `checked_at`, `status`, `tls` (`version`, `issuer`, `subject`, `not_after`, `days_left`, `outdated`; null over http), `software` (each with `name`, `version`, `kind` `server`, `cms` or `library`, `where`, `ecosystem`, `package`, `lifecycle`, `issues` each with `id`, `aliases`, `summary`, `severity`, `score`, `known_exploited`, `fixed_in`, `end_of_life` with `product`, `cycle`, `ended`, `eol_date`, `latest`, `link`, and `coverage` when its vulnerabilities could not be checked), `headers` (`name`, `present`, `advice`), `summary` (`software`, `issues`, `critical`, `high`, `known_exploited`, `end_of_life`, `headers_missing`) and `notes`.

`400 bad_target` for an address that is not a public website (an IP address, `localhost`, `.local`/`.internal`, another port, a user name); `422 site_unreachable` when the site does not answer in 30 seconds, does not resolve, points to a private address or has a certificate browsers reject; `402 plan_limit` when the plan's `site_checks_per_month` are used up, or for an API token on a plan with `no_site_check_api` (a check that could not run gives its place back); `429` beyond 10 checks a minute for the organisation.

### `GET /site-checks`

**Who:** viewer

The organisation's checks, newest first, paged (`limit`, `offset`): `id`, `url`, `final_url`, `host`, `issues`, `known_exploited`, `end_of_life`, `created_by_name`, `via_api` and `created_at`, without reports.

### `GET /site-checks/{id}`

**Who:** viewer

One check, as in the list, with its `report`.

### `POST /public/site-check`

**Who:** the stackurity.ai website, with the key in `X-Site-Check-Key` (`STACKURITY_SITE_CHECK_PUBLIC_KEY`); 404 without it, with another, or when none is set

For the public page: runs a check and answers the summary only (`url`, `host`, `checked_at`, `summary`, `software` each with `name`, `version`, `kind`, `issues` (a count) and `end_of_life`, `worst` (`id`, `severity`, `score`, `known_exploited`) with `worst_in`, and `tls`). Nothing is stored. The website applies its own Turnstile check and one check a day per visitor; the server caps the endpoint at 3,000 checks a day in all.

## Reports

### `GET /reports/evidence`

**Who:** viewer · licensed build (402 in Community)

Patch-management evidence for a period (`from`, `to`: dates, `to` inclusive; default the last 30 days, at most a year). See [Evidence report](#evidence-report).

### `GET /reports/evidence-pack`

**Who:** viewer · licensed build (402 in Community)

The audit evidence pack for a period (`from`, `to`: dates, `to` inclusive; default the last 90 days, at most a year), mapped to framework controls. `frameworks`: comma-separated `soc2`, `iso27001_2022`, `pci_dss_4_0`, `eu_cra` (default: every one the plan includes; PCI DSS and the CRA need the Compliance add-on, else 402). `format`: `json` (default), `pdf` or `zip`. `label`: the period's name, such as `2026-Q3`. See [Audit evidence pack](#audit-evidence-pack).

### `GET /reports/closures`

**Who:** viewer · licensed build (the fix loop, `fix_loop`; 402 otherwise)

The proof export: the [verified-closure](#verified-closure) record of every finding closed in a period, as [`GET /findings/{id}/closure`](#get-findingsidclosure) returns each, with `policy_days` from the risk policy. `from` and `to` are dates (`to` inclusive; default the last 30 days, at most a year). `format=json` (default) returns `from`, `to` and `closures`; `format=csv` downloads one row per closure (cells that would start a spreadsheet formula are prefixed with `'`).

### `GET /reports/agent-versions`

**Who:** viewer · licensed build (automatic fixing, `remediation`; 402 otherwise)

The version of the Stackurity agent on every asset it reports from (the newest report from `linux-agent`, `macos-agent` or `windows-agent` that names a version), by asset name, and whether this server runs a newer release: the servers to update after an upgrade. Development builds (`dev`, `0.20.58-3-gabc1234`) are listed but never counted as outdated. `outdated=true` lists only the outdated ones. `limit`: 1 to 10000 rows (default 1000); with `outdated=true` it counts outdated rows, among at most 10000 assets read per page. `after`: the `next` value of an earlier page, to continue after its last asset. `format=json` (default) returns `server_version`, `comparable` (false when this server is a development build, so nothing is compared), `outdated` (the count among the assets this page looked at), `truncated` (there are more assets after this page), `next` (pass it as `after` for the following page; empty on the last page) and `agents` (`asset_id`, `asset_name`, `collection_status`, `collector_id`, `version`, `reported_at`, `outdated`); `format=csv` downloads one row per asset (cells that would start a spreadsheet formula are prefixed with `'`), with `X-Stackurity-Truncated: true` and `X-Stackurity-Next` (the following page's `after`) when rows were left out. A member limited to some projects sees only their assets.

### `GET /reports/risky-settings`

**Who:** viewer · licensed build (evidence report, `evidence_report`; 402 otherwise)

The [risky settings](config-checks.md) of every asset, as audit evidence: plain-text credentials, SSH access and cryptography, GitHub Actions and agent hooks across the estate, with each one's status and its latest [second check](config-checks.md#second-check). It takes the filters of [`GET /config-findings`](#get-config-findings): `status` (`open`, the default, `resolved` or `all`), `severity`, `category` and `second_check`. `limit`: 1 to 10000 rows (default 1000), most severe first. `format=json` (default) returns `total`, `truncated` (more rows than `limit`) and `risky_settings` (as `GET /config-findings` lists them); `format=csv` downloads one row per setting (`id`, `asset_id`, `asset`, `asset_kind`, `rule`, `category`, `severity`, `title`, `path`, `line`, `subject`, `status`, `resolution`, `resolution_note`, `first_seen`, `last_seen`, `resolved_at`, `second_check`, `second_check_reason`, `doc_url`; cells that would start a spreadsheet formula are prefixed with `'`), with `X-Stackurity-Truncated: true` when rows were left out. Credentials are never included, only where they are stored. At most 10 exports an hour per user or token and 30 per organisation (429 with `Retry-After`). A member limited to some projects sees only their assets.

### `GET /reports/outcomes`

**Who:** viewer

[Remediation outcomes](#remediation-outcomes) over the last `days` (1 to 365, default 90).

### `GET /audit`

**Who:** viewer

Audit events, paged. Query: `object_type`, `object_id`.

### `GET /plan/options`

**Who:** any member (the caller's own organisation)

The organisation's paid features: `edition`, `included` and `not_included` (each `feature`, `name`, `description`; a feature not included has `offer`, the structured part of [`402 plan_required`](#conventions)), and `plans_url`. Reads only; MCP's `plan_options` tool shows it when someone asks about their plan.

### `GET /usage`

**Who:** viewer (organisation-wide)

[Monitored assets](asset-limits.md) against the organisation's limits: `monitored`, `limit` (null: none), `at_limit`, `by_kind`, `stale`, `workloads` (not counted), `refused` and `refused_recently`; `projects`, `project_limit`, `projects_at_limit`; `read_only` (`since`, `reason`; null when not), `report_mode` (`full` or `trial`) and `plan`: the [plan limits](asset-limits.md#plan-limits) and their use (`plan`, `next_plan`, `rules` with `used` and `limit` per kind, `members`, `allowed_channel_kinds`, `read_only_projects`, `sbom_imports`, `site_checks` and `site_check_api`, `check_again_cooldown_seconds`, `api_requests_per_hour`, `history_days`, `inactive_pause_days`, `allowed_asset_kinds` and `allowed_repositories` (null: no such limit), `evidence_pack`), or null when there are none. Each `refused` entry has `reason`: why the plan does not include it, empty for a refusal at the asset limit.

## Automatic fixes

Automatic fixing is in the licensed build ([remediation.md](remediation.md)). In the Community build `GET /agent/actions` and `GET /assets/{id}/remediation` answer an empty list; the policy list, plan list, plan decisions, new policies, the remediation token and Renovate rules answer 402; the other routes are not served.

### `GET /remediation/policies`

**Who:** security · licensed build (402 in Community)

Remediation policies.

### `POST /remediation/policies`

**Who:** admin · licensed build

Creates a policy.

### `PUT /remediation/policies/{id}`

**Who:** admin · licensed build

Replaces a policy.

### `DELETE /remediation/policies/{id}`

**Who:** admin · licensed build

Deletes a policy.

### `POST /remediation/policies/preview`

**Who:** admin · licensed build

Which fixable packages and assets a proposed policy (optionally replacing policy `?id=`) would authorise or stop authorising, without saving ([remediation.md](remediation.md#previewing-a-policy-change)).

### `GET /remediation/plans`

**Who:** viewer · licensed build (402 in Community)

Plans and their per-asset actions. Query: `status`.

### `GET /remediation/plans/{id}`

**Who:** viewer · licensed build

One plan with its actions.

### `POST /remediation/plans/{id}/decision`

**Who:** security (admin for a major upgrade) · licensed build

`{"decision": "approve" | "reject" | "cancel", "note": "..."}`.

### `GET /assets/{id}/remediation`

**Who:** viewer

Remediation actions for an asset (always empty in Community).

### `POST /assets/{id}/remediation-token`

**Who:** admin · licensed build

A collector token bound to this host, which remediation requires.

### `GET /remediation/renovate.json`

**Who:** collector token, engineer and above · licensed build

Renovate rules for the approved plans of a repository. Query: `repository`, `mode=exclusive`.

## Instance administration

### `GET /admin/workspaces`

**Who:** instance admin

Workspaces with `member_count`, `asset_count`, `monitored`, `asset_limit` (null: none), `projects`, `project_limit`, `read_only_at`, `read_only_reason`, `report_mode` and `plan_limits`.

### `POST /admin/workspaces`

**Who:** instance admin

Creates a workspace (`name`, `slug`) and its first admin (`admin_email`, `admin_name`, `admin_password`). 201 with `workspace` and `admin`. See [install.md](install.md#workspaces).

### `PATCH /admin/workspaces/{id}`

**Who:** instance admin

Takes `name`, `disabled`, `plan`, `asset_limit` and `project_limit` (`-1` removes a limit), `read_only` with `read_only_reason`, `report_mode` (`full` or `trial`), and `plan_limits` (replaces them; `{}` removes them). See [asset-limits.md](asset-limits.md).

### `GET /admin/health`

**Who:** instance admin

Platform health across workspaces: `status` (`ok`, `warning`, `critical`), `problems` (each with `last_success`, `last_error`, `scope`, `next_step` and `docs`), background `tasks`, jobs, notification `deliveries`, `failing_channels` and `email_quota`. See [install.md](install.md#health).

### `GET /admin/client-errors`

**Who:** instance admin

The errors people hit, across every workspace, for **Platform health → Errors people hit**: `new`, errors that became new in the last 24 hours (seen for the first time, or again after 7 days without them), and `top`, the 20 most frequent in the last 7 days. Each has `fingerprint`, `kind` (`client`: the dashboard; `server`: a 5xx answer or a panic in an API handler), `route`, `method`, `api_route`, `status`, `code`, `name`, `top_frame`, `first_seen`, `last_seen`, `new_since`, `count`, `workspaces` (how many organisations hit it, counted and never named; pages before sign-in count as one), up to 10 `versions` and `browsers`, and `sample`, the latest report as stored. Also `enabled` (false with `STACKURITY_CLIENT_ERRORS=off`) and `retention_days` (90). See [install.md](install.md#error-reports).

### `GET /admin/coverage-gaps`

**Who:** instance admin

What Stackurity cannot check, across every active workspace: `unread_files` (files a scan found that no built-in reader or installed stack pack reads, by `kind` such as `hex:mix.lock` or `swift:Package.resolved`), `no_vulnerability_source` (components whose coverage is `unsupported`, by package type and reason; vendor builds are counted per repository) `no_lifecycle` (products no lifecycle source tracks, such as NestJS; installed release lines the lifecycle data does not list; runtimes and operating systems with no lifecycle product) and `not_checked` (components a vulnerability source exists for that were still not checked, by `reason`, package type and subject: `kind` is `reason|type|subject`, such as `waiting_for_data|npm|osv:npm` or `no_advisories|deb|Debian:13`). Each entry has `kind`, `label`, `detail`, `assets`, `workspaces` and `actor` (`stackurity`, `user`, `automatic` or `none`; see [Unchecked components](#unchecked-components)), and `components` for vulnerability sources and `not_checked`. `support_requests` counts, per ecosystem, the workspaces that asked for it to be supported (`ecosystem`, `label`, `workspaces`, `latest`). Also `workspaces`, `assets`, `checked_at` and the lifecycle `overlay_version`. Counts and type names only: no workspace, asset, path or package is named. See [compatibility.md](compatibility.md#what-stackurity-cannot-check).

### `GET /updates`

**Who:** instance admin

Whether a newer release exists: `enabled`, `current`, `latest`, `update_available`, `security`, `checked_at` and the newer `releases` with their notes. It reads the stored result of the periodic release check and contacts nothing itself ([network.md](network.md#update-check)).

### `GET /admin/license`

**Who:** instance admin

The installation's licence `status`, `active_assets`, `managed_by_env` (set by `STACKURITY_LICENSE`), and `key_link`: whether **Get a free key** works here (a self-hosted server with `STACKURITY_BASE_URL` set, no `STACKURITY_LICENSE` and no paid licence). See [install.md](install.md#editions-and-licences).

### `PUT /admin/license`

**Who:** instance admin

`{"key"}`: installs a licence key or the free key, checked offline. 400 for a key that is not valid; 409 when the licence is set by `STACKURITY_LICENSE`. Audited as `license.install`.

### `POST /admin/license/link`

**Who:** instance admin, in a browser session (not an API token)

Starts **Get a free key** ([install.md](install.md#the-free-key)). 201 with `url`, the Stackurity Cloud page the browser goes to (`https://app.stackurity.dev/community-key/new#return=<STACKURITY_BASE_URL>&state=<state>&server_id=<hash>`: the values are in the fragment, never a query string, so no proxy on the way logs them), and `expires_at`. The state is random, bound to this session, works once and for 15 minutes; only its SHA-256 is stored. `server_id` is a hash of this installation's random id, never the id. The server contacts nothing. 409 `no_base_url` without a usable `STACKURITY_BASE_URL`, 409 `conflict` when the licence is set by `STACKURITY_LICENSE` or a paid licence is installed; 404 where no key is needed (Stackurity Cloud). At most 20 an hour per administrator.

### `POST /admin/license/link/claim`

**Who:** instance admin, in the browser session that started the link

`{"key", "state"}`: what Stackurity Cloud sent back in the fragment of `/setup/community-key`. The state is used up by the first try, whatever the outcome; 410 `key_link_invalid` when it is unknown, used, expired, or from another session or administrator (not told apart). The key is then verified offline as for `PUT /admin/license` and must be a free Community key (400 otherwise). Answers as `GET /admin/license`. Audited as `license.install` with `"via": "key_link"`. The same 409s as above.

### `DELETE /admin/license`

**Who:** instance admin

Removes the licence key (409 when set by `STACKURITY_LICENSE`); a self-hosted server then waits for a key again. Audited as `license.remove`.

### `GET /admin/packs`

**Who:** instance admin

[Stack packs](packs.md): `installed`, the built-in `catalog`, and `suggestions` from the unsupported files across workspaces.

### `POST /admin/packs/install`

**Who:** instance admin

`{"id"}`: installs a pack from the built-in catalogue. Answers `id`, `version`, `trust` and `rescans_queued`.

### `POST /admin/packs/upload`

**Who:** instance admin

Installs a pack file sent as the request body (at most 32 MiB). Its signature must be trusted ([packs.md](packs.md#signatures)); 400 `invalid` or `rejected` otherwise.

### `PATCH /admin/packs/{id}`

**Who:** instance admin

`{"enabled": true | false}`.

### `POST /admin/packs/{id}/rollback`

**Who:** instance admin

Reinstalls the pack's previous version.

### `DELETE /admin/packs/{id}`

**Who:** instance admin

Removes a pack: its files show as unsupported again from the next scan.

### `GET /billing`

**Who:** admin · Stackurity Cloud

The organisation's plan: status (`trial`, `trial_ended`, `awaiting_payment`, `active`, `past_due`, `halted`, `cancelling`, `cancelled`), plans, limits, read-only and deletion dates, `billing_enabled` and `contact_url`. `billing_country` and `currency` (INR in India, EUR in the 27 EU member states, USD elsewhere; `country_currency` and `default_currency` say which), `billing_details` (who the tax invoices are made out to: `legal_name`, `address`, `state`, `tax_id`, `tax_id_check`; null before the first subscription), `details_needed` (`state`, `vat` or empty: what an admin must add before the next tax invoice), `vat_countries` (the EU member states, which need a VAT number) and `indian_states` (GST state codes and names). `upgrade` (or null) is an upgrade that applies now and is billed from the next invoice: `from_plan`, `charge` (the amount for the rest of the period and when it is billed) and `message`.

### `POST /billing/subscribe`

**Who:** admin, a browser session · Stackurity Cloud

`plan_id`, `extra_assets`, `country` (asked once; decides the currency), `billing_details` (`legal_name`, `address`, `state`, `tax_id`: required with the first subscription in the EU, which is for businesses only and needs a VAT number in its country's format; in India the state, or a GSTIN that names it, when tax invoices are on; optional elsewhere; left out later, what is recorded stays), `replace`. 400 for missing or malformed billing details, or a VAT number the EU's VIES says is not registered (when the cloud checks VIES). Answers `billing`, `payment_url` (a page to pay on, or null) and `message` (what happened, for the admin; empty for an ordinary change). An upgrade the payment provider applies only at the end of the period (a card mandate it changes then) applies now: `message` and `billing.upgrade` say what is added to the next invoice. 409 `replace_required` when the payment provider cannot change the subscription's plan (UPI, e-mandate, an Indian card): asked again with `"replace": true`, it is cancelled and replaced by the bigger plan, paid on `payment_url`. 503 `billing_off` while billing is off; 409 while a payment is being confirmed.

### `GET /cloud/oss`

**Who:** viewer (organisation-wide) · Stackurity Cloud

The Open Source plan: `available` (false, with `reason`, when the organisation has a paid plan, is read-only, has no GitHub App connection, or the program is off; 404 when it is off), `plan` (`name`, `max_repositories`, `max_projects`, `max_members`, `months`), `grant` (null, or `id`, `status`: `active`, `ended`, `revoked`, `cancelled` or `expired`, `repositories`, `granted_at`, `granted_until`, `renewable`, `ended_reason`) and `repositories`: the organisation's repositories connected through the GitHub App (at most 200; empty for members who are not admins, who get the grant's `repository_count` instead), each with `full_name`, `eligible`, `reasons` and `license`, as GitHub says now (kept 10 minutes). Rate-limited per person and per address.

### `POST /cloud/oss/applications`

**Who:** admin · Stackurity Cloud

Applies for the Open Source plan, or renews it or changes its repositories: `repositories` (1 to 25 `"owner/name"`, connected through the GitHub App) and `accept_terms: true`. Every repository is checked on GitHub (public, not a fork, not archived, pushed to in the last year, an open-source licence); when all pass the plan starts at once (`201` with `grant` and `kind`: `granted`, `renewed` or `changed`; a change, including applying again after cancelling, keeps the end date). `403 email_not_proven` when the person signed in through their organisation's single sign-on only; `502 github_unavailable` (with `Retry-After`) when GitHub does not answer. Refusals that can be tried later carry `retry_at`. `422 not_eligible` lists each repository's `reasons` and grants nothing; `409` when a repository is already in another organisation's Open Source plan, another organisation of the person or GitHub account already has it, the grant was revoked less than 30 days ago, or renewal is not open yet. Changing the repositories never moves the end date. Rate-limited (`429` with `Retry-After`).

### `POST /cloud/oss/cancel`

**Who:** admin · Stackurity Cloud

Ends the organisation's Open Source plan now (status `cancelled`).

### `POST /billing/cancel`

**Who:** admin, a browser session · Stackurity Cloud

Cancels the plan at the end of the period; the organisation then becomes read-only.

### `GET /billing/invoices`

**Who:** admin · Stackurity Cloud

Invoices of the organisation's subscriptions. `tax_invoice` (or null) is Stackurity Cloud's own tax invoice for a paid one: `number` (such as `STK/26-27/0001`) and `url`, where it is downloaded.

### `GET /billing/invoices/{id}/pdf`

**Who:** admin · Stackurity Cloud

The tax invoice of the organisation's invoice `id` (`inv_...`) as a PDF (`Content-Disposition: attachment`). 404 when it has none: not paid yet, paid before tax invoices came on, or waiting for billing details.

### `PUT /billing/details`

**Who:** admin, a browser session · Stackurity Cloud

Changes who the tax invoices are made out to: `legal_name`, `address`, `state`, `tax_id`, checked as with the first subscription for the organisation's billing country (which does not change). Invoices already issued are not changed; one waiting for these details is issued within minutes. Answers the billing (as `GET /billing`). 409 before the first subscription.

### `GET /admin/oss/grants`

**Who:** instance admin · Stackurity Cloud

Every Open Source plan grant, newest first (at most 100 a page): the organisation, `status`, `repositories`, `granted_at`, `granted_until` and `ended_reason`.

### `POST /admin/oss/grants/{id}/revoke`

**Who:** instance admin · Stackurity Cloud

Revokes a grant now (`note`, at most 500 characters, recorded as the reason); the organisation's admins are emailed, and it cannot apply again for 30 days.

### `GET /admin/oss/blocked-accounts`

**Who:** instance admin · Stackurity Cloud

GitHub accounts kept out of the Open Source plan: `items`, each with `account_id`, `login`, `note` and `created_at`.

### `POST /admin/oss/blocked-accounts`

**Who:** instance admin · Stackurity Cloud

Blocks a GitHub account (a repository owner): `account_id` (GitHub's numeric id) or `login` (for an account a grant has covered), and `note` (one line). Applications with its repositories are refused; grants lose them at the next daily re-check.

### `DELETE /admin/oss/blocked-accounts/{account_id}`

**Who:** instance admin · Stackurity Cloud

Unblocks it (`204`; `404` when it is not blocked).

### `GET /admin/community-keys`

**Who:** instance admin · Stackurity Cloud

The free self-hosted keys issued: `total`, `emails` (distinct), `last_30_days`, and `items` (`id`, `key_id`, `email`, `name`, `company`, `issued_at`), newest first; `?limit=` 1 to 500, default 100.

### `GET /admin/free-plan/preview`

**Who:** instance admin · Stackurity Cloud

A dry run of the Free plan (`STACKURITY_CLOUD_FREE_PLAN`) that changes nothing: `items`, exactly the organisations turning it on would change (`workspace_id`, `name`, billing status `now` and `after`, `read_only`, `projects`, `project_limit`, `read_only_projects`, `monitored`, `asset_limit`; none whose trial or plan already ended, which stay as they are), `free_plan_on`, and `paid_limits_from` (`STACKURITY_CLOUD_PAID_LIMITS_FROM`: when paid plans get their new limits; null: never). `400 no_free_plan` when the plans list no Free plan. Organisations the cloud's configuration keeps as they are (its operator's own) are listed with `kept` and no change: the Free plan changes nothing for them.

### `GET /admin/trials`

**Who:** instance admin · Stackurity Cloud

The trial report: every organisation that signed up on the cloud, by the week it signed up (`cohorts`, Monday in UTC, newest first, and `totals`: `signed_up`, `activated`, `active_7d`, `converted` (paid at least once), `trialing`, `expired`, `cancelled`, `never_activated`, `went_quiet`), and `orgs`, each with `signed_up_at`, `trial_ends_at`, `state` (`trialing`, `converted`, `expired`: the trial ended unpaid, `cancelled`: paid, then cancelled, including a plan that ends with the period already paid for (`billing_status` `cancelling`), or stopped paying) and the `billing_status` it comes from, `first_paid_at`, `first_asset_at`, `first_asset_kind`, `hours_to_first_asset`, asset counts, `last_sign_in_at`, `last_seen_at`, `last_collection_at`, `last_agent_check_in_at`, `last_api_use_at`, `last_activity_at`, `active_7d`, `active_30d`, `flags` (`never_activated`, `went_quiet`: a trial with no activity for `quiet_days`, `trial_ended_not_converted`) and `contact`: who the organisation is (`name` and `email` of whoever signed up, `sign_ins`: their social sign-ins such as `github:octocat` or `google`, empty for email and password; `billing_email`, `billing_legal_name` and `billing_country` as given at checkout, empty before; `ref`, where the sign-up came from, such as `badge-acme`). Activity is sign-ins, dashboard use, collections, collector check-ins and API use by members who are not instance administrators. `excluded` lists the workspaces left out (the operator's own and test organisations, set in the cloud's configuration). It only reads. Instance administrators also get a short weekly summary of it by email, which the cloud's configuration can turn off.

### `PUT /admin/trials/{id}`

**Who:** instance admin · Stackurity Cloud

`trial_ends_at` (RFC 3339, in the future and within a year): extends one organisation's trial at once. Audited as `cloud.trial_extended`.

### `GET /admin/community-keys`

**Who:** instance admin · Stackurity Cloud

The free self-hosted keys issued: `total`, `emails` (distinct), `last_30_days`, and the newest `items` (`limit`, 1 to 500, default 100). The key text is not stored.

### `GET /billing/pay/{id}`

**Who:** admin, a browser session · Stackurity Cloud · outside `/api/v1`

The payment page for a subscription.

### `POST /billing/pay/{id}`

**Who:** admin, a browser session · Stackurity Cloud · outside `/api/v1`

The payment provider's answer from the payment page. A valid signature sends the admin to Plan and billing, which shows the payment as being confirmed until it is.

### `POST /webhooks/razorpay`

**Who:** Razorpay (its signature) · Stackurity Cloud · outside `/api/v1`

Payment events from Razorpay.

## Ask Stackurity

The in-app assistant ([ai-assistants.md](ai-assistants.md#ask-stackurity)). It is off unless the server has a model provider and the organisation's admin turned it on. Its tools read the API as the person asking, in process, with their session: the same roles, projects and row-level security, read-only. Conversations are the person's own; they are deleted 30 days after they were started.

### `GET /api/v1/ask/status`

**Who:** a browser session, and Ask Stackurity's own `account_overview` tool for the person asking (not API tokens or connected assistants)

`available`, and when not, `reason` (`not_configured`, `ask_disabled`, `plan_required`, `read_only`, `spend_cap`) and `message`; `notice_version` and `notice_accepted`; `questions_used`, `questions_limit` (null: no limit), `question_period` (`month` or `total`) and `resets_at`.

### `POST /api/v1/ask/notice`

**Who:** a browser session

`{"version"}` from `/ask/status`: the person accepted the data notice (409 `notice_changed` for an older version). Audited as `ask.notice_accepted`.

### `GET /api/v1/ask/conversations`

**Who:** a browser session

The caller's own conversations in this organisation, the latest first: `id`, `title`, `model`, `created_at`, `updated_at`, `expires_at`.

### `POST /api/v1/ask/conversations`

**Who:** a browser session

Starts a conversation (201) with the organisation's model and the project chosen in the switcher. 404 `not_configured`, 403 `ask_disabled`, 402 `plan_required` or `read_only` when the assistant cannot be used.

### `DELETE /api/v1/ask/conversations`

**Who:** a browser session

Deletes all of the caller's conversations in this organisation; answers `deleted`.

### `GET /api/v1/ask/conversations/{id}`

**Who:** a browser session

One of the caller's conversations as they saw it: `conversation` and `messages` (`role`, `text`, `page`, `stop_reason`, `created_at`), without tool data, and `proposals`: the changes Ask proposed in it (below), each with the `question_seq` of the question it answered and its `status`. 404 for anyone else's, an organisation admin's included.

### `DELETE /api/v1/ask/conversations/{id}`

**Who:** a browser session

Deletes one of the caller's conversations (404 for anyone else's).

### `POST /api/v1/ask/conversations/{id}/messages`

**Who:** a browser session

Asks a question: `{"text", "page": {"kind": "finding" | "asset" | "component" | "fix_group", "id"}}` (`page` optional; one the caller cannot read is ignored). The answer streams as server-sent events: `tool` (`{"tool": "Reading issue #12"}`), `text` (a piece of the answer), `reset` (drop the text so far: a refusal, or a fallback model took over), `proposal` (a change Ask proposed, below; nothing is changed), `proposals_dropped` (the turn is answered again on a stronger model: drop the proposals shown for it), `secret_removed` (`{"text"}`: text shaped like a secret, such as a token, a password or a webhook address, was removed from the question before it was stored or sent to the model; `text` is the question as kept), then `done` (`stop_reason`, `questions_used`, `questions_limit`, `answer_seq`: the answer's `seq` for feedback, `message`, `long_chat`: the conversation is long or has cost a lot, so the dashboard suggests a new one) or `error` (`code`: `spend_cap`, `too_long`, `timeout`, `unavailable`, `internal`). Before the stream starts: 409 `notice_required`; 429 `quota_reached`, `busy` (one question at a time) or `rate_limited` (10 a minute and 60 an hour per person, 300 an hour per organisation); and the errors of `POST /ask/conversations`.

### `POST /api/v1/ask/conversations/{id}/proposals/{pid}/apply`

**Who:** a browser session (the conversation's own person; 404 for anyone else)

Applies a change Ask proposed. When the organisation lets Ask propose changes (`propose_changes` in `/ask/settings`), the model may call a `propose_` version of `assign`, `snooze`, `ignore`, `check_again`, `add_assets_to_project` or `rename_project`: the server runs that tool's preview and stores it as a proposal, with its confirm code, which the model never receives. A proposal is `id`, `tool`, `args`, `summary` (what will change), `details` (on what), `notes`, `code`, `unrequested` (the question had no words asking for a change, so the card says Ask suggested it), `status` (`proposed`, `applied`, `dismissed`, `expired`, `failed`, `undone`, `started` for a hand-off, below), `changed`, `link` (the page of what changed), `can_undo`, `error`, `created_at`, `expires_at`, `decided_at`.

Apply runs the tool's confirm path as the caller, through the same API, role and project checks as the dashboard, and answers `proposal` with `status` `applied`. API tokens and connected assistants are refused (403 and 401). 403 `proposals_off` when the organisation turned proposals off. Each proposal applies once (409 `proposal_applied`, `proposal_dismissed`, `proposal_failed`) and only within 15 minutes of being proposed (410 `proposal_expired`). When what the change covers changed since the preview (an issue of the fix was resolved, the caller's role changed), nothing is applied: 409 `changed`, with the new preview in `error.proposal`, which the caller can apply. A refusal of the API itself (403 for a role too low) is returned as it is, and the proposal is `failed`. The activity log records the change under the caller's name followed by "(via Ask Stackurity)", and issue actions have `detail.source` `ask`.

### `POST /api/v1/ask/conversations/{id}/proposals/{pid}/dismiss`

**Who:** a browser session (the conversation's own person)

Closes an open proposal without applying it: `proposal` with `status` `dismissed` (409 when it is not open).

### `POST /api/v1/ask/conversations/{id}/proposals/{pid}/undo`

**Who:** a browser session (the conversation's own person)

Reverses an applied change that has a clean reverse (`can_undo`): a snooze (the issues are reopened, back to New) or a project rename (back to the old name). Once, within 15 minutes of applying it, through the same API and checks: `proposal` with `status` `undone`. Assigning, ignoring, checking again and adding assets to a project have no Undo.

### `POST /api/v1/ask/conversations/{id}/proposals/{pid}/start`

**Who:** a browser session (the conversation's own person)

Hand-offs: when the person asks Ask to connect something, the model may call `propose_connect` with a `kind` (`github`, `gitlab`, `jira`, `pagerduty`, `slack`, `teams`, `email`, `webhook`, `server`, `digitalocean`) and optional non-secret fields (`name`; for `server` also `environment` and `project_id`). Only an organisation admin gets one. It is stored as a proposal with `tool` `connect` and counts as the answer's one proposal. Its card starts the service's own flow (the same request and redirect as the Integrations page) or links to the setup page; this endpoint records the click: `proposal` with `status` `started`. The connection itself is made, and audited, by that flow's own endpoints. Once, within 15 minutes: 409 `proposal_started`, 410 `proposal_expired`; 400 `not_started` for a `server` hand-off, which is applied instead: Apply creates a one-server install code valid for 24 hours as the caller (audited as `enrollment.create` "(via Ask Stackurity)") and answers `install` (`code`, `enrollment`) with the proposal. The code is in that response only: it is not stored with the proposal, and the model never receives it.

### `POST /api/v1/ask/conversations/{id}/feedback`

**Who:** a browser session (the conversation's own person; 404 for anyone else)

Feedback on an answer or a conversation: `{"seq", "rating", "category", "scope", "text", "consent", "page_path", "viewport"}`.
- `rating`: `up` or `down`. A thumbs up sends only this.
- `category` (what was wrong): `wrong`, `misunderstood`, `incomplete`, `slow`, `wrong_data` (didn't use my data, or looked at the wrong asset), `formatting` or `other`.
- `scope`: `answer` (the default; `seq` names the answer, from `done.answer_seq` or the conversation's messages), `chat` (the whole conversation) or `ui` (the panel's look and controls).
- `text`: what they expected, up to 2,000 characters.
- `consent`: share this conversation with the Stackurity team. With it, a snapshot of the messages' visible text is kept 90 days: for `answer`, the answer and the question before it; otherwise the last 40 messages. Credentials and email addresses are removed first, and the snapshot survives the person deleting the conversation. Without consent, only the category, text and metadata are kept.
- `page_path` (any query is dropped) and `viewport` (`WIDTHxHEIGHT`) are filled in by the panel.

201 with `id`. 30 an hour per person. Feedback rows are deleted after a year. Organisations cannot list feedback; the Stackurity team reviews it (below).

### `POST /api/v1/ask/feedback`

**Who:** a browser session

Feedback on the panel itself from a panel with no conversation yet: as above with `scope` `ui` (anything else is 400), no `seq` and no snapshot.

#### Signals recorded without asking

Each question also records, as metadata only (no text, never a snapshot), the signals that something went wrong:
- `rephrased`: the question repeats one of the person's two previous questions in other words (at least 3 significant words each, word overlap of 60% or more).
- `not_found`: the answer was a refusal, or says in its first 600 characters that it could not find or understand something.
- `tool_error`: a tool the model called failed.
- `stopped`: the person pressed Stop.
- `abandoned`: the conversation's last answer failed (stopped, an error, a refusal, cut short, or a `stopped` or `not_found` signal) and nobody asked again for 30 minutes. This is found by the hourly housekeeping, looking back 6 hours.

Each signal is recorded once per conversation, message and kind.

### `GET /api/v1/ask/settings`

**Who:** admin

`enabled`, `configured`, `provider`, `model`, `question_limit`, `question_period`, `spend_cap_micros`, `questions_this_month`, `spend_this_month_micros` (millionths of a US dollar) and `propose_changes` (Ask may propose changes for people to apply). Never anyone's conversations.

### `PUT /api/v1/ask/settings`

**Who:** admin

`{"enabled": true | false}`: turns the assistant on or off for the organisation. Audited as `ask.settings`. `{"propose_changes": true | false}`, alone or with `enabled`: lets Ask propose changes, which each person applies with a click, or stops it. Off for organisations that existed before the upgrade that added it (migration `0106_ask_proposals`), on for those created since. Audited as `ask.settings`.

### `DELETE /api/v1/ask/settings/conversations`

**Who:** admin

Deletes every conversation in the organisation, whoever had it, and answers how many (`deleted`). An admin can delete conversations but never read them. Audited as `ask.conversations_deleted`.

### `GET /api/v1/ask/usage/calls`

**Who:** admin

This organisation's Ask Stackurity model calls, newest first: one row per call (an answer's model round or a summary of a long conversation). Fields: `id`, `created_at`, `workspace_id`, `user_id`, `conversation_id` (null once the conversation is deleted), `kind` (`answer` or `summary`), `model`, `prompt_version`, `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `cost_micros`, `latency_ms`, `tool_calls`, `tool_names`, `history_turns_sent`, `summary_used`, `stop_reason`, `error_code` (`canceled`, `timeout`, `unavailable`, `rejected`, `error` or empty), `request_id`, `step_up_reason`, `stepped_from`, `incomplete_reason` (an answer call that ended without a full answer: `refusal`, `cannot_answer` (the answer says it could not find or answer something), `tool_error` (a lookup failed earlier in the answer), `max_tokens`, `tool_budget` (the question used up its lookups), `too_long`; empty otherwise) and `refusal_category` (the provider's category for a refusal). Metadata only: never a question, an answer, tool results or a summary. Query: `since`, `until` (RFC 3339), `limit` (default 1000, at most 10000), `before_id` (next page), `format=csv` (a CSV file of the same columns). Detailed rows are kept 90 days; daily totals per organisation, model and kind (with the number of refusals and of incomplete answers) are kept two years.

### `GET /api/v1/admin/ask`

**Who:** instance admin

`configured`, `provider`, `default_model`, `effort`, `global_spend_cap_micros` and `spend_this_month_micros` across every organisation.

### `GET /api/v1/admin/ask/feedback`

**Who:** instance admin, or a feedback review token

Feedback from every organisation, newest first: `items` and `next_before` (pass it as `before` for the next page). Filters: `status` (`new`, `triaged`, `fixed`, `wontfix`), `kind` (`explicit`, `implicit`), `rating`, `category` (a category or a signal), `workspace_id`, `since` (a date or an RFC 3339 time), `prompt_version` (to compare ratings before and after a prompt change), `limit` (1 to 200, default 50). Each row: `id`, `workspace_id`, `user_id`, `conversation_id`, `message_id`, `kind`, `rating`, `category`, `scope`, `text`, `consent`, `snapshot`, `prompt_version`, `model`, `usage_call_id` (the model call that produced the answer, while its call record is kept), `page_path`, `viewport`, `status`, `resolution_notes`, `created_at`, `updated_at`. An organisation's admins never see this.

### `GET /api/v1/admin/ask/feedback/incomplete`

**Who:** instance admin, or a feedback review token

How many Ask Stackurity answers were refused or left incomplete, from the call log, never the text: `since`, `reasons`, and `summary` with `days` (per day (UTC) and model: `answer_calls`, `refusals`, `incomplete`, refusals included), the totals, `by_reason` and `by_refusal_category` (from the detailed rows, kept 90 days, from `detail_since`). Older days come from the daily totals. Query: `since` (a date or an RFC 3339 time; default 30 days ago, at most two years), `workspace_id`. A refused or incomplete answer on a conversation below its plan's model is answered again on the next model up (the retry's call has `step_up_reason` `refusal`, `not_found` or `tool_error`).

### `GET /api/v1/admin/ask/feedback/{id}`

**Who:** instance admin, or a feedback review token

One row, as in the list.

### `PATCH /api/v1/admin/ask/feedback/{id}`

**Who:** instance admin, or a feedback review token

`{"status", "resolution_notes"}` (either or both; notes up to 4,000 characters). Audited as `ask.feedback_reviewed`.

### `POST /api/v1/admin/ask/review-tokens`

**Who:** instance admin

Makes a feedback review token, for an automated reviewer that reads and triages feedback without an operator's full rights. `{"name", "expires_in_days"}` (0: never; up to 366) answers 201 with `token` and `secret`. The secret starts `stkfr_` and is shown once; only its SHA-256 hash is kept. A review token is not tied to an organisation or a user. It works only on `GET /admin/ask/feedback`, `GET /admin/ask/feedback/incomplete`, `GET /admin/ask/feedback/{id}` and `PATCH /admin/ask/feedback/{id}`; any other request with it is 403, and `/mcp` refuses it. Audited as `ask.review_token_created`.

### `GET /api/v1/admin/ask/review-tokens`

**Who:** instance admin

The feedback review tokens: `items` (`id`, `name`, `prefix`, `created_by`, `created_at`, `expires_at`, `last_used_at`, `revoked_at`); never the secrets.

### `DELETE /api/v1/admin/ask/review-tokens/{id}`

**Who:** instance admin

Revokes a feedback review token at once. Audited as `ask.review_token_revoked`.

### `GET /api/v1/admin/ask/calls`

**Who:** instance admin

Every organisation's Ask Stackurity model calls on this server, with the same fields and query as `GET /api/v1/ask/usage/calls`.

## AI assistants, OAuth and MCP

Assistants connect to `/mcp` and sign in with OAuth 2.1 (authorization code with PKCE). [ai-assistants.md](ai-assistants.md#how-sign-in-works) describes the flow, its limits and what is audited. Everything here except the consent and connection routes under `/api/v1` is at the server root, and all of it needs `STACKURITY_BASE_URL` (404 without it).

### `GET /.well-known/oauth-protected-resource/mcp`

**Who:** anyone

Protected resource metadata (RFC 9728) for `/mcp`. A request to `/mcp` without a token gets 401 with `WWW-Authenticate` pointing here.

### `GET /.well-known/oauth-protected-resource`

**Who:** anyone

The same metadata, at the root location.

### `GET /.well-known/oauth-authorization-server`

**Who:** anyone

Authorization server metadata (RFC 8414): the registration, authorization, token and revocation endpoints and what they support.

### `POST /oauth/register`

**Who:** anyone (rate limited)

Dynamic client registration (RFC 7591). Assistants can instead use an HTTPS client id that points to their client metadata document.

### `POST /oauth/token`

**Who:** a registered client

Exchanges an authorization code (with its PKCE verifier) or a refresh token for a one-hour access token (`stka_...`) and a new refresh token.

### `POST /oauth/revoke`

**Who:** a registered client

Revokes a token (RFC 7009), ending the connection.

### `POST /mcp`

**Who:** an assistant's access token, or an API token

The MCP endpoint (Streamable HTTP, stateless): one JSON answer per request. Honours `X-Stackurity-Project`.

### `GET /mcp`

**Who:** anyone

405: the endpoint keeps no session and opens no event stream.

### `DELETE /mcp`

**Who:** anyone

405, for the same reason.

### `POST /api/v1/oauth/authorize/preview`

**Who:** a browser session

The consent page's view of an authorization request (`response_type`, `client_id`, `redirect_uri`, `code_challenge`, `code_challenge_method`, `state`, `scope`, `resource`): the `client`, `signed_in_as`, the active `workspace`, and the `projects` and `roles` the person may give. 400 with `error.redirect` when the request is wrong, or without it when the client or redirect URI cannot be trusted.

### `POST /api/v1/oauth/authorize`

**Who:** a browser session

The same parameters with `decision` (`allow` or `deny`), `workspace_id` (409 if the session switched organisation), `project_id` (0: the whole organisation), `role` and `allow_changes` (default false). Answers `redirect`: the client's redirect URI with a single-use `code` (2 minutes) or `error=access_denied`, plus `state` and `iss`. A role above the caller's is 403. Audited as `assistant.authorize`.

### `POST /api/v1/device/preview`

**Who:** a browser session

The approval page's view of a device sign-in code (`{"user_code"}`, any case, with or without the hyphen): `client` (`id`, `name`), `host` (as the tool reported it), `request_ip`, `requested_at`, `expires_at`, `signed_in_as`, the session's `workspace`, `your_role`, `can_approve` (with `cannot_approve`, why not: approving needs the engineer role or above organisation-wide), `projects` (for admins: where the token's new assets may go), `token_name` and `token_days`. 404 for an unknown code; 410 `code_used` or `code_expired`. 20 codes per person and 40 per address in 15 minutes (429).

### `POST /api/v1/device/decision`

**Who:** a browser session

`user_code`, `decision` (`approve` or `deny`), `workspace_id` (the organisation the page showed; 409 if the session switched since) and `project_id` (0: none; admins only, 403 otherwise). Approving makes an API token of the caller named `<client> on <host>` with the collector role, a 90-day expiry and the chosen project, listed under `GET /tokens` and revoked with `DELETE /tokens/{id}`; the tool collects its secret with its next poll of `POST /device/token`. Answers `{"status"}` and, when approved, `token` (`id`, `name`, `expires_at`, `project_id`). Only a browser session of the person's own (403 for API tokens); besides `X-Stackurity-CSRF`, a request whose `Sec-Fetch-Site` is not `same-origin` is refused. Audited as `device.approve` (and `token.create`, `via` `device_login`) or `device.deny`. Approving emails the caller where to revoke the token. Where the organisation's two-factor policy requires a second factor of the caller and the session last confirmed one (or signed in) more than 15 minutes ago, approving answers 403 `mfa_step_up_required` until the caller confirms with `POST /auth/mfa/step-up` (or the passkey step-up); `POST /device/preview` says so in advance with `confirm_first`, `confirm_methods` (the caller's factors that count) and `confirm_minutes`. After 1,000 wrong codes on the server in 15 minutes, preview and decision wait 1 to 5 seconds before answering until the window ends; nothing is refused. `POST /device/preview` answers `same_network` false when the request came from another network (IPv4 /24, IPv6 /48) than the caller. A plan's limit on API tokens applies (402 `plan_limit`).

### `GET /api/v1/assistants`

**Who:** a browser session

The caller's connected assistants in every organisation (`client_name`, `redirect_host`, `workspace_name`, `project_name`, `role`, `allow_changes`, `created_at`, `last_used_at`), and `mcp_url`: the address to add in an assistant (empty while `/mcp` is off).

### `PATCH /api/v1/assistants/{id}`

**Who:** a browser session

`{"allow_changes": true | false}` for one of the caller's assistants (404 for anyone else's). Audited as `assistant.update`.

### `DELETE /api/v1/assistants/{id}`

**Who:** a browser session

Disconnects one of the caller's assistants: its tokens stop working at once (404 for anyone else's). Audited as `assistant.revoke`.

## Health and discovery

These are at the server root, outside `/api/v1`, and need no sign-in. See [install.md](install.md#health).

### `GET /healthz`

**Who:** anyone

Liveness: `{"status": "ok"}` while the process serves requests.

### `GET /readyz`

**Who:** anyone

Readiness: 200 `{"status": "ready"}`, or 503 `database_unavailable` (the database does not answer within 2 seconds) or `schema_newer` (a newer version migrated the database; see [install.md](install.md#upgrading)).

### `GET /.well-known/openai-apps-challenge`

**Who:** anyone

The token from `STACKURITY_OPENAI_APPS_CHALLENGE`, as text, for OpenAI's domain check when Stackurity is submitted as a ChatGPT app; 404 when unset.

## Inventory coverage

Inventory rows carry `coverage`, whether vulnerability intelligence covered that row: `evaluated`, `stale_intelligence` (evaluated against a feed that is stale or failing), `not_evaluated` or `unsupported` (with `coverage_reason`), or `awaiting` (not evaluated yet). `coverage_feed` names the feed used and `evaluated_at` when. The `coverage` filter takes one of these or `gaps` (`not_evaluated` and `unsupported`).

Rows that were not checked also carry `unchecked_reason` and `unchecked_actor` ([Unchecked components](#unchecked-components)); a row with an unreadable version adds `unchecked_cause`, `unchecked_fix` and `unchecked_docs`. The `unchecked` filter takes one reason.

An evaluated row can carry a `coverage_reason` too, saying how it is reported: kernel headers ("not running code") and the other packages of a kernel version, whose findings are on the kernel image ([compatibility.md](compatibility.md#kernels)).

### Unchecked components

`GET /coverage/unchecked` splits the components that were not checked by who can do something about them:

| `reason` | `actor` | Meaning |
| --- | --- | --- |
| `unreadable_version` | `user` | The installed version could not be read. Each item is a cause with `fix` and `docs`: `no_version` (on a row, the fix depends on the source: commit the lockfile next to a manifest, include versions in an imported SBOM, or reinstall what a collector reported without one), `unparseable_version`, `unknown_release`, `unreadable_package`; for Windows programs `program_no_version` and `program_version_form`; for Windows itself `windows_no_build`, `windows_no_ubr`, `windows_no_product` and `windows_mismatch`. |
| `other` | `user` | Any other reason a vulnerability source could not be used. Items are package types; each row's `coverage_reason` says what to fix. Never filed as Stackurity's. |
| `unreadable_files` | `user` | Applications with files the agent's user may not read (counted in `assets`): grant read access with an ACL. |
| `unsupported` | `stackurity` | No vulnerability source for the ecosystem, distribution or kind of software yet. Items are `type\|category` (`cocoapods\|ecosystem`, `deb\|vendor_build\|<repository>`). |
| `waiting_for_data` | `automatic` | The vulnerability source has not synced yet, or the row was checked against data past its staleness window (a failed sync within the window is not counted). Resolves on its own; an item is `overdue` when its source is switched off or past its staleness window, or has been missing or never synced for over 6 hours (feeds off, an air-gapped install without a mirror). |
| `no_advisories` | `none` | The source publishes no advisories for the release (`Debian:13`). Informational: not "may be vulnerable". |

Only coverage `unsupported`, or a not-evaluated reason known to be Stackurity's own gap (a distribution release or Windows build it does not know), is `unsupported`. The response has `need_you` (components and applications the user can fix), split into `need_you_components` and `need_you_applications`, `not_supported`, `waiting`, `no_advisories`, `overdue` and `groups`, each group with `reason`, `actor`, `components`, `assets`, `overdue` and `items` (`key`, `label`, `components`, `assets`, and `fix`, `docs` or `overdue` where they apply).

`lifecycle_note` is set on a distribution package whose upstream release is end of life: `status` is `distribution_supported` (no finding: the distribution release still provides security updates), `distribution_ended` (the release itself is end of life) `third_party_build` (the finding stands) or `follows_upstream` (the package's maintainer stops fixing it on the upstream date, as Red Hat and Microsoft do for .NET; the finding stands), with `text`, `subject`, `upstream_eol`, `distribution` and `distribution_eol` ([compatibility.md](compatibility.md#lifecycle-of-distribution-packages)).

## Evidence report

`GET /reports/evidence` (licensed build) covers a period:

- assets and their collection status, hosts needing a reboot, and evaluation gaps;
- open findings by severity, priority and evidence state (`open.by_evidence`), and overdue findings;
- findings remediated in the period (upgraded, fixed or removed), with the share resolved by their fix-by date out of those that had one (`within_sla` of `with_deadline`; the rest had none) and the median days from first detection to resolution; findings closed without remediation (advisory withdrawn or changed) are counted apart;
- every active exception with its reason, mitigation, expiry and `verification`;
- drift for each `replica_of` pair.

In trial report mode every report and export carries a watermark ([asset-limits.md](asset-limits.md#trial-reports)).

## Audit evidence pack

`GET /reports/evidence-pack` (licensed build) answers an auditor's "how do you manage vulnerabilities?" for one period. It is evidence for the controls it lists, never a statement that the organisation is compliant or certified. See [compliance-audits.md](compliance-audits.md) for the controls in plain terms and how to use the pack in an audit.

- **Controls:** SOC 2 CC7.1 and CC8.1, ISO 27001:2022 A.5.17, A.8.8 and A.8.9 (Team and up); PCI DSS 4.0 6.3.1, 6.3.3 and 11.3, and the EU Cyber Resilience Act Annex I part II (1) to (4) (Compliance add-on). Each control says what in the pack is evidence for it and what Stackurity does not show (for example, it is not an Approved Scanning Vendor for PCI DSS 11.3.2).
- **Monitoring:** every asset with the reports received in its window (the period, from when the asset was first seen, until it was removed), measured against its own expected reporting interval: a daily or weekly setting, else its integration's schedule, else the usual gap between its recent reports, else the agent's 6-hour default. Intervals are counted from the asset's first report in the window; an interval has a report when one arrived within half an interval of its expected time. Assets scanned once have no interval and are not counted. Assets removed in the period are listed with their removal date (`removed_at`) and get no SBOM; those removed before it are left out. The longest gap between reports, and the vulnerability sources that evaluated the scope's components with their refresh interval and last successful refresh, as they were when the pack was generated. **Hourly re-checks** (`monitoring.rechecks`): the clock hours (UTC) of the period with a completed re-check against vulnerability data, from the [evaluation runs](evaluation-runs.md) recorded since migration `0116`, with the longest gap and the failed runs by class. Hours before the first recorded run are not counted. The controls say "every hour" only when the pack has recorded hours to back it, with "(recorded since <date>)" when recording started during the period.
- **Findings:** open at the start and the end, opened and fixed in the period, and every finding open at the end with its CVSS score and deadline status (`within`, `overdue`, `no_deadline`, `excepted`).
- **Time to fix:** the risk policy's deadline for each priority, and fixes by their deadline, median and 90th-percentile days per priority, with how many closed because their asset was removed (`asset_removed`). As in the evidence report, only upgrades and removals count as fixes. The PDF summary lists each priority's figures on their own, not one share for all priorities.
- **Leaked keys:** every leaked key open at some time in the period (kind, asset, file and line, severity, exposure, state at the end of the period, first seen, rotate-by, rotated and resolved dates) and the counts open, overdue, found, verified gone, removed but not marked rotated and dismissed. A key a complete scan no longer found that nobody had marked rotated by the end of the period is `removed_not_rotated`, not `verified_gone` (`leaked_keys.removed_not_rotated` counts them): deleting a key from a file does not revoke it. Never the value, the masked preview, the variable name or the fingerprint. Evidence for SOC 2 CC7.1 and ISO 27001 A.5.17; in every pack, not only with the add-on.
- **Risky settings:** every [risky setting](config-checks.md) open at some time in the period (rule, category, title, asset, file and line, subject, severity, state at the end of the period, `open`, `gone` or `dismissed`, first seen, resolved date and a dismissal's reason) and the counts open by severity, found, gone and dismissed (`risky_settings` in `pack.json`, `risky-settings.csv` in the ZIP). Credentials are never included, only where they are stored. Evidence for SOC 2 CC7.1 and ISO 27001 A.8.9; in every pack. The list stops at 20,000 rows (`omitted` counts the rest).
- **Exceptions:** every exception active in the period, with reason, requester, approver, expiry and how it ended.
- **Closures** (verified closure) and **policies** (policy gates), when those features are on.

`format=zip` holds the PDF, a CSV of each table, `pack.json` and `manifest.json` with each file's SHA-256, and `manifest.json.sig`, its Ed25519 signature, when the server has an evidence signing key (`manifest.json` says `"signed": false` and the PDF says the pack is unsigned when it has none; see [Checking a pack's signature](compliance-audits.md#checking-a-packs-signature)); with the Compliance add-on also a CycloneDX SBOM of each asset (up to 500) and an OpenVEX document. SBOM and VEX files show the inventory as it is now. The ZIP is streamed and stops adding SBOM and VEX files at 200 MB, saying so in the pack. The open-findings list stops at 20,000 rows (`open_omitted` counts the rest; the totals stay complete). The JSON schema is `schema_version` 2 (version 1's `check_interval`, `checks_expected`, `checks_completed` and `check_ratio` became `intervals_expected`, `intervals_with_report` and `interval_ratio`, `checks_in_period` became `reports_in_period`, and `leaked_keys` was added). Every delivered pack is in the audit log (`evidence_pack.export`). In trial report mode lists keep their first rows and the pack says so.

What the pack contains: the organisation's and projects' names, asset names, component names and versions, findings, and every exception with its reason, note and mitigation as people wrote them, and the display names of who asked for and approved it (where a person has no display name, a masked address such as a***@example.com). Share it as you would the dashboard's Reports page.

Limits: one pack is built at a time per organisation (`429 busy` while one is in progress), ten an hour per organisation (`429 rate_limited`), and each must finish within 3 minutes. A member who sees only some projects must choose one (`400`); the pack then covers that project.

## Uploads into a project

`POST /ingest` and `POST /sbom/import` take `?project_id=` (0.10; `/sbom/import` took it from admins since 0.9). It is what `stackurity scan`, `stackurity agent` and `stackurity sbom import` send for `--project`.

- An organisation **admin** (a session or an admin's token) files the uploaded asset in the project, whether the upload created it or not. The addition is audited as `project.assets_add`.
- A **collector token made for a project** (`POST /tokens` with `project_id`, or an enrollment code with one) may name that project, which it fills anyway with the assets it creates. It never moves an asset that already existed. Naming any other project is 403.
- **Anyone else** (engineers and security, collector tokens without a project) gets 403 for `project_id`: filing assets in projects is for admins. Members with project access only cannot upload at all. `X-Stackurity-Project` alone is ignored for them, so a dashboard upload with a project chosen is not refused.
- The project must exist, be active and belong to the caller's workspace (404 otherwise); a value that is not a number is 400. A refused upload stores nothing.
- The answer adds `project_id` and `in_project` (whether the asset is in the project now). A server before 0.10 ignores `project_id` on `/ingest` and answers without these fields; `GET /meta` lists `upload_project` in `features` so clients can check first.

## Onboarding

A new organisation's admins see the first-run flow while `GET /onboarding` says `show_flow`: the state is `new` and there are no assets. Organisations with assets never see it (migration `0033` marks them `done`). Skipping or finishing the flow sets `skipped`: the Dashboard then shows a setup checklist until an admin hides it (`done`); the state no longer becomes `done` by itself when these steps are done, because the checklist has more steps (owner rules from `GET /owner-rules`, a saved risk policy from `GET /risk-policy`, servers and repositories from `GET /overview`). The steps are read from data, so doing them elsewhere counts: an active project; an asset (in the flow's project, when one is chosen); an enabled route (for that project, or for every asset); an invitation not withdrawn, or a second member.

Assets added through the flow land in its project: the install command's enrollment code, the CI token and the SBOM upload all carry `project_id`.

## Invitations

An invitation lets someone join the organisation with what they may see: an organisation-wide role (every project and asset), or roles on chosen projects and assets (migration `0081`, table `invitation_grants`). Invitations sent before that name one project and a role, and are still accepted as they are. The link is `https://<server>/invite#<token>`: the token is in the fragment, which browsers do not send to servers or in `Referer`, and travels to the API only in request bodies.

- **Tokens** are 32 random bytes, stored only as their SHA-256, single use, valid for 7 days, and can be withdrawn. A person has one open invitation in an organisation: inviting them again withdraws the open one (`replaced`).
- **Rate limits**: following links (preview and accept together) 10 a minute per address; sending invitations 30 an hour per organisation.
- **Checked again when accepted.** Each project must still be active and each asset must exist and not be merged into another (an open invitation's grant on an asset that is merged moves to the asset kept, as access grants do). Those that are not are skipped and listed in `dropped` (`unavailable`: `archived`, `merged`, `deleted`, or `changed` while accepting); the rest are given. If none is left, accepting is refused with 410 `invitation_stale` and nothing is written (no account, membership or grant); the invitation stays open, and admins see why in `GET /invitations`.
- **Accepting** takes the organisation, projects, assets and roles from the stored invitation only; the request has no field that could change them (unknown fields are refused). An account with the invitation's email must be signed in, as itself (409 otherwise); a new account is created with the name and password given (it must meet the [password rules](#conventions)). A person who is not yet a member joins with project access only (or with the invitation's organisation-wide role); a member's organisation-wide role is never changed, and a higher grant they already hold on a project or asset is kept. A disabled account, an archived project or a disabled organisation make the link invalid. API tokens cannot accept.
- **Email**: the link goes through the organisation's first enabled email channel. Without one, or when sending fails, `POST /invitations` returns the link once, for the admin to send.
- **Audit**: `invitation.create`, `invitation.revoke`, `invitation.accept` (with `user.create`, `access.grant` and `auth.login` for a new account) in the organisation's audit log.

## Search

`GET /search?q=lodash@4.17.20&limit=10` looks one query up everywhere at once and returns the matches grouped by type. `q` is trimmed and must be 2 to 200 characters; `%`, `_` and `\` match themselves. `limit` (default 10, max 50) applies to each group, and `more` says which groups had more matches.

Each group has a time budget. A group that runs out of time comes back empty and is named in `incomplete` (`"summary"` for the counts), and the other groups still answer, so a slow group never fails the whole search; `incomplete` is `[]` when every group answered. A `q` that is the full id of a known vulnerability (a stored advisory's id or alias, or a finding's key) is looked up by that id alone; only other queries are also matched as part of an id. Finding titles, the slowest group, are matched last. Searches are limited to 120 a minute per person or token and 600 a minute per organisation (`429` with `Retry-After` past that).

With `summary=1` the response also has `summary`, counts of every match whatever the limit (the dashboard's results page shows them as its overview):

```json
"summary": {"components": 3, "versions": 7, "installed_assets": 42, "component_query": "openssl",
            "findings_query": "openssl", "open_findings": 118, "affected_assets": 31, "critical": 4, "urgent": 2}
```

`components` counts the installed packages matched as for the **components** group, `versions` their distinct installed versions and `installed_assets` the assets they are on (both only at the version asked for, when the query gives one). `component_query` is the package name alone. The finding counts are for open findings that `GET /findings?q=<findings_query>` lists (package name, key, title or asset name containing the text): all of them, those on `affected_assets` distinct assets, those of `critical` severity and those at priority P1 (`urgent`). `findings_query` is the package name when the query gives a version or is a purl, otherwise the query.

```json
{"query": "...", "vulnerabilities": [...], "findings": [...], "assets": [...], "components": [...], "teams": [...], "members": [...],
 "more": {"vulnerabilities": false, "findings": false, "assets": true, "components": false, "teams": false, "members": false},
 "incomplete": []}
```

- **vulnerabilities**: when the query looks like an id (one word with a digit and a `-` or `:`), advisories whose id, alias or group is the query, in any letter case (CVE, GHSA, DSA, USN, RHSA, ALAS and other OSV ids), and finding keys that contain it. Each result is a finding key with the workspace's open and resolved findings, the number of assets with an open finding, a sample of `assets` and `components`, and the public `advisory` when one is known. An advisory that affects nothing in the workspace is returned with `kind: ""` and zero counts.
- **findings**: open findings whose title contains the query (3 characters or more), one result per finding key and title, with the number of open findings, the assets they are on and a sample of those `assets`. Keys already returned under `vulnerabilities` are left out.
- **components**: packages currently installed, matched on name or `namespace/name`. A version can be given as `name@version`, `name version` or a purl (`pkg:npm/lodash@4.17.20`, which also filters by type and namespace); `version_assets` and the sample `assets` then cover that version, where `3.0.2` also matches distro builds such as `3.0.2-0ubuntu1.10`. Maven coordinates (`group:artifact`) and npm scopes (`@scope/name`) work as names.
- **assets**: by name, any identifier (machine id, hostname, repository URL, image reference, ARN, SBOM serial) or the `digest` and `image` attributes. `match_scheme` and `match_value` say which identifier matched.
- **teams**: by name or email, with the assets they own and those assets' open findings.
- **members**: for engineers and above (who can already read the user directory; empty for viewers), members of the current workspace by name or email, with their `role` in this workspace, whether the account is `disabled`, and `open_assigned`, the open findings assigned to them here. Accounts that are not members of the workspace are never returned.

Every result has a `rank`: `0` for an exact (case-insensitive) match of an id, name or identifier, `1` for a prefix, `2` for a substring; results are ordered by rank. Search only reads the current workspace; advisories are public data.

## ObservationBatch

The single ingest contract for agents, scanners, SBOM imports and plugins. See [`internal/model/batch.go`](../internal/model/batch.go).

```json
{
  "schema_version": "1",
  "collector": {"id": "linux-agent", "version": "0.1.0", "method": "agent"},
  "asset": {
    "kind": "host", "name": "web-1",
    "identifiers": [{"scheme": "machine-id", "value": "4c4c..."}],
    "environment": "production",
    "attributes": {"os": "debian", "os_version": "12"}
  },
  "observed_at": "2026-10-23T09:00:00Z",
  "observations": [{
    "purl": "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12",
    "version": "3.0.11-1~deb12u2",
    "location": "/var/lib/dpkg/status",
    "scope": "os",
    "confidence": "confirmed",
    "evidence": {"source_package": "openssl"}
  }],
  "coverage": [{"scope": "dpkg", "status": "checked"}],
  "complete": true
}
```

- A batch goes to the asset that holds one of its `identifiers`. For hosts, the machine identifier (`machine-id`, `macos-platform-uuid`, `windows-machine-guid`) decides, and `hostname` is only a fallback: it matches when the batch has no machine identifier, or an asset that has none of its own (an older one, which then takes the machine identifier on). Two machines with the same hostname are two assets, and a reinstalled machine with a new machine identifier gets a new asset while the old one goes stale. A machine identifier that was added to an asset later than its first one (an older release matched machines by hostname) is moved off it to an asset of its own on that machine's next report.
- `relations` (optional) links the asset to others by identifier: `[{"kind": "runs_on", "to": [{"scheme": "machine-id", "value": "..."}]}]`. Kinds are `runs_on`, `built_from` and `deployed_as` (a Kubernetes workload to the image it runs). Targets the server does not know yet are skipped. When present, the list replaces the relations this collector reported before; relations added by hand are kept.
- An application on a host is identified as `{"scheme": "app-path", "value": "/srv/shop"}`, its only identifier, with a `runs_on` relation to the host. The server scopes the path to that host, which must already exist. A host-bound token may only report applications on its own host, and plugins cannot use this scheme.
- A container image on a host (the agent's `--docker`) is identified as `{"scheme": "host-image", "value": "postgres:16"}` (the tag its containers run, or the image ID `sha256:...` when it has no tag), its only identifier, with a `runs_on` relation to the host. The server scopes the value to that host as it does an `app-path`, so a rebuilt image under the same tag is the same asset; the same rules apply to host-bound tokens and plugins. The image ID is in the `image_id` attribute.
- `asset.kind` is `host`, `repository`, `image`, `application`, `managed_service`, `sbom`, `cluster` or `workload`.
- An asset attribute `exposure` of `external` or `internal` (set on Kubernetes workloads) is used as the asset's internet exposure for risk scoring unless an operator set it by hand. An image takes the exposure of the workloads deployed as it.
- `complete: true` tells the server that this batch is the collector's whole view of the asset. Components missing from it are marked removed, and history is kept. A batch that is not complete still removes what it left out outside the paths it could not read: when every `coverage` item that is not `checked` names an absolute path (`path:/srv/app/tmp`, `lockfile:/srv/app/yarn.lock`, `npm-installed:/srv/app/node_modules`; Composer's `vendor/composer/installed.json` stands for its `vendor` directory), components located at or below those paths are kept and the others are marked removed. When any such item names no path (`walk`, `depth`, `dpkg`, `invalid-entries`), nothing is removed. (Before 0.14 only complete batches removed anything, so an application with one unreadable cache directory kept an upgraded version's old libraries for good; its next collection removes them.)
- `apps` (optional, host batches only, servers listing the `app_list` feature): `{"dirs": ["/var/www/html/phpmyadmin", ...]}`, every application directory the host's agent reports in this run, at most 1,000. The host's applications (`app-path` assets) not in the list are marked removed: each gets an empty complete collection (its findings resolve as `removed`), a `skipped` coverage note on `app:<dir>` saying why, and `collection_status` `removed`; the result lists them in `apps_removed`. An application that reports again is present again. Agents leave `apps` out when discovery stopped at its limits, so a missing directory is never guessed.
- `images` (optional, host batches only, servers listing the `host_images` feature): `{"refs": ["postgres:16", "sha256:...", ...]}`, the `host-image` identity of every image the host's running containers use, at most 1,000. The host's images not in the list are marked removed the same way as applications (coverage note on `image:<ref>`, collection by `linux-docker`), and the result lists them in `images_removed`. The agent leaves `images` out when it could not list every running image (Docker unreadable, an image it could not inspect).
- `leaks` (optional, servers listing the `leaks` feature): `{"found": [...], "complete": true, "reason": ""}`, the [leaked keys](leaked-keys.md) the collector's key scan found, at most 1,000. Each has `rule`, `title`, `severity` (`critical`, `high`, `medium`, `low`), `path`, `line`, `name` (the setting the value was assigned to), `fingerprint` (32 lower-case hex characters), `preview` (a masked prefix and last four characters), `exposure` (`served`, `world_readable`, `git_history` or empty) and, for servers listing the `leak_value_checks` feature, `value_check` (`checker`, such as `value/1`, and `signals`, each one of `placeholder`, `low_entropy`, `test_mode_key`, `known_sample`, `checksum_valid` and `checksum_invalid`: what the collector's value check read in the value, for the [second check](verification.md#second-check-of-leaked-keys-and-risky-settings)). There is no field for the value. A leak seen again stays one leak (by asset, collector, fingerprint and file); when `complete`, the collector's open leaks on the asset missing from `found` are resolved as gone, otherwise `reason` says what was not checked. Leaks with the exposure `git_history` (found only in a repository's [Git history](leaked-keys.md#git-history-connected-repositories)) are resolved as gone only when `history_checked` is also true: the scan read every earlier version of the files to the end; `history_reason` says why not. A dismissed leak stays dismissed. The result counts `leaks_found` and `leaks_gone`. Without `leaks`, leaks reported before are kept.
- `config_findings` (optional, servers listing the `config_findings` feature): `{"found": [...], "complete": true, "reason": ""}`, the [risky settings](config-checks.md) the collector found, at most 1,000. Each has `rule`, `category` (`agent_hook`, `ssh`, `ci`, `attack_tool`, `kernel`; send `attack_tool` only to servers listing the `config_attack_tools` feature and `kernel` only to servers listing `config_kernel`), `title`, `severity` (`high`, `medium`, `low`, `info`), `path`, `line`, `subject`, `why`, `fix` and `fingerprint` (32 lower-case hex characters, from the rule, file and subject). A finding seen again stays one finding (by asset, collector and fingerprint); when `complete`, the collector's open findings on the asset missing from `found` are resolved as gone, otherwise `reason` says what was not checked. A dismissed finding stays dismissed. The result counts `config_found` and `config_gone`. Without `config_findings`, findings reported before are kept.
- `observations[].reachability` (optional, servers listing the `reachability` feature): `{"status": "not_imported", "evidence": ["no import of lodash in 214 source files under src/"]}`. `status` is `reachable`, `not_imported`, `not_running` or `unknown`; every status but `unknown` needs 1 to 8 evidence lines of at most 512 bytes. An observation without it is stored as `unknown`, replacing what an earlier batch said ([reachability.md](reachability.md)).
- `coverage[].status` is one of `checked`, `skipped`, `failed`, `unsupported`, `partial` or `limited`. `limited` means the file was read in full but its format has a known limit, which `reason` names (a `build.gradle` without dependency locking lists declared versions only): it is listed with the asset's coverage like any other status, but unlike `partial` it does not make the collection `partial`. A package located in a `limited` file is never marked removed for being missing from a later batch, since the format may hide it (a dependency moved to a Gradle version catalog).
- Limits: 200,000 observations, 64 MiB on the wire, 256 MiB after decompression.

Schema changes follow semantic versioning on `schema_version`. A breaking change gets a new version, and the server accepts the previous version for at least one minor release.

## Findings

A finding is one issue on one inventory row:

- `kind` is `vulnerability` or `end_of_life`. A WordPress core version behind its supported release line's latest release is a `vulnerability` finding with no advisory: its `evidence.match.rule` is `behind_latest_release`, its `key` is `behind:wordpress:<line>`, its `sources` are `["lifecycle:endoflife"]`, its `fixed_version` is the line's latest release, and its evidence names `latest_in_cycle` and `releases_behind`. Counts by kind (the findings summary's `by_kind`, the fix plan summary's `by_kind`) include these under `vulnerability`; they are never exported as VEX statements, and an imported statement about a `behind:` key is refused with the problem "not an advisory id". Their incident is titled by release line ("WordPress 6.5 sites behind 6.5.14").
- `key` is the deduplication key. For vulnerabilities it is the lowest CVE among the advisory's id and aliases, otherwise the advisory id. For lifecycle findings it is `product:cycle`. GHSA, OSV and distro advisories for the same CVE become one finding, and `sources` lists all of them.
- `verification` says how much the finding can be trusted: `confirmed`, `needs_validation`, `stale` or `rejected`, defined in [verification.md, "Evidence states"](verification.md#evidence-states). A confirmed finding is a confirmed advisory match, not a confirmed exploit.
- `GET /findings/{id}` and `GET /findings/{id}/explain` include `why`: one `sentence` saying why it matched (installed version and where it was read, the advisory range and version rules, the source and its last refresh, the fix), with the evidence state, `missing_information` and the independent `second_check`. See [verification.md, "Why it matched"](verification.md#why-it-matched).
- `fixed_version` is the highest "first fixed" version across the matching sources, so every source agrees the target is fixed. It is empty when no source lists a fix.
- `evidence` records the matched ranges, the OSV package and ecosystem, the comparator used, the feed and its last successful sync, and whether the CVE is in CISA KEV.
- `epss`, `epss_percentile`, `epss_date` and `epss_model_version` are FIRST's current EPSS for `epss_cve`, the highest-scored of the finding's CVEs (its `key`, and the CVEs its advisories list as aliases or upstream ids), read when the finding is read (all null without one). Whether it counts towards the priority is in `priority_factors`.
- The finding page shows this as **How this was decided**: each matched advisory (linked to osv.dev) with its feed, the advisory ecosystem and the affected range that matched, the installed version and ecosystem, and the version rules used (`comparator`: `debian` is Debian version rules, `rpm` RPM epoch:version-release, `apk` Alpine, `semver` SemVer, `pep440`, `rubygems`, `maven`, `nuget`, `composer`, `generic`), plus the evidence state with a one-line reason. The evidence state is the `verification`, except that a confirmed finding evaluated while its feed was stale (`evidence.feed_stale`) is shown as `stale_intelligence` (confirmed version, stale advisory data). `GET /reports/outcomes` counts open findings by evidence state in `open.by_evidence`; the evidence report (Pro) does the same in `open.by_evidence` and lists each exception's `verification`.

Findings resolve automatically when the component is upgraded or removed, or when an advisory is withdrawn. If the issue comes back, the finding reopens. Both are recorded in the finding's history (`GET /findings/{id}/events`) as `resolved` (the note is the resolution) and `reopened` (with the earlier resolution in `detail`), by actor `matcher`.

An issue that was fixed by an upgrade or a removal and comes back on the same asset (the same component and advisory, on the same or another inventory row) is **regressed**: `regressed_at` is set, the history gets a `regressed` event, work that was in progress goes back to `new`, and the issue is urgent in notifications whatever its priority. Two cases are not regressions: an upgrade that leaves the component vulnerable (the old and new versions overlap) and an issue closed only because the intelligence changed (`resolution_kind` `advisory_withdrawn` or `advisory_changed`), which reopens as before.

### Why a finding closed

A resolved finding has a `resolution` sentence and a machine-readable `resolution_kind`, with the facts in `resolution_detail`:

| `resolution_kind` | When | Remediation? |
| --- | --- | --- |
| `remediated` | The installed version changed ("upgraded to V") | yes |
| `removed` | A complete inventory no longer lists the component ("component no longer installed") | yes |
| `superseded` | Upgraded, but the new version is still affected: the issue continues as finding `resolution_detail.successor` | no |
| `advisory_withdrawn` | Every advisory behind it was withdrawn by its source (`source`, `feed`, `withdrawn_at`) | no |
| `advisory_changed` | The advisory or lifecycle data no longer lists the installed version, which did not change | no |
| `not_evaluated` | The row could no longer be evaluated (its feed was disabled, or the version could not be compared) | no |
| `disappeared` | Stackurity lost sight of the asset: a repository no longer granted to the GitHub App or no longer in the connected GitLab group, or an image deleted from its registry. Nobody saw the fix (such closures were `removed` before migration 0108, which reclassified them) | no |
| `other` | A resolution recorded before 0.13 that could not be classified | no |

The `resolution` sentence gives the facts, for example "fixed by remediation plan #N (upgraded to V)", "advisory withdrawn by Ubuntu on 2026-10-27" or "advisory updated: UBUNTU-CVE-2026-2 no longer lists mysql-8.0 8.0.42". A WordPress `behind_latest_release` finding closes as `advisory_changed` with its own sentence and `resolution_detail.replaced_by`: "replaced by the end-of-life finding: wordpress 6.5 reached end of life" (`end_of_life`), "replaced by vulnerability matching: …" (`vulnerability_matching`, once a source evaluates the row), or "lifecycle data updated: … is no longer behind its release line's latest release". Reports count only `remediated` and `removed` as remediation. `GET /findings?status=resolved&resolution_kind=advisory_withdrawn,advisory_changed` lists the others. The matcher's `resolved` history events carry the kind and facts in `detail`.

#### Verified closure

Each closure records its proof in `resolution_detail`: `from_version` (the version before), `version` and `to_inventory_id` (the row installed after an upgrade), `collection_id`, `method` and `checked_at` (the collection that saw the change), and `plan_id` for a remediation plan. Findings closed before migration 0108 have only the facts above. The dashboard shows a badge on every resolved finding: **Verified fixed** (`remediated`), **Verified removed** (`removed`), **Disappeared (not verified)** (`disappeared`) or **Closed, not a fix** (the rest), and lists the proof on the finding. [`GET /findings/{id}/closure`](#get-findingsidclosure) returns it as one record, the form the paid edition's evidence pack and proof export use.

The fix loop (paid: the `fix_loop` feature) adds an immediate re-check after a remediation run, what fixed each finding (`fixed_by`: the remediation run, an agent report, or a manual change), time to fix against the SLA per finding, and the proof export. Linking a fix to the GitHub pull request or GitLab merge request that made it is not built yet; `fixed_by.type` `pull_request` is reserved for it.

Findings also carry `display_state`, `regressed_at`, `until_fix`, `ignore_reason` and `exception_id`; see [The seven states](#the-seven-states).

## Upgrade recommendations

`upgrade` objects are built only from stored data: the fixed versions advisories give for the open findings on one installed copy, the registry's release list, and endoflife.date release lines. Nothing is guessed: when data is missing the response says so.

- `minimum_fixed_version`: the highest `fixed_version` across the open vulnerability findings, compared by the ecosystem's rules.
- `recommended_version` and `basis`:
  - `distro_fixed` for OS packages (deb, rpm, apk): the distribution's fixed build. Registry releases do not apply (`release_data: not_applicable`).
  - `distro_source_fixed` for a Debian or Ubuntu binary package with a version number of its own: telnet 0.17+2.5-3ubuntu4 is built from the source package inetutils 2:2.5-3ubuntu4, and the advisories list inetutils versions. `minimum_fixed_version` is then the source package's version and `recommended_version` is empty, because apt has no telnet at that version. `source` says what to do: `package` (upgrade this binary package), `source_package`, `installed_source_version` and `fixed_source_version` (install a build from that source version or later); `dpkg-query -W -f='${source:Version}\n' <package>` shows the source version installed. The finding's explanation (`GET /findings/{id}/explain`, `os.source_fix`), incident actions (`detail.component_fixes[].source_package`) and the MCP tools say the same.
  - `vendor_upstream_fixed` for a vendor's build of a Linux package (nginx 1.26.2-1~jammy from nginx.org, nodejs from NodeSource), matched by its upstream version against the upstream product's NVD records (see [Vendor builds](compatibility.md#vendor-builds)). `minimum_fixed_version` and `recommended_version` are upstream releases ("1.26.3"): install that release or later from the vendor's repository, whose package version adds its own revision ("1.26.3-1~jammy").
  - `latest_in_line`: the newest stable, non-withdrawn release at or above the minimum in the installed version's major line. If the fix only exists in a later major line, the newest such release in that line, and `requires_major` is true.
  - `minimum_fixed`: there is no release data (`release_data: none` or `failed`), or no stable release at or above the minimum is recorded (for example the fix is a pre-release).
  - `supported_line`: the installed release line is end of life, so the end-of-life finding is resolved only by moving to the newest release of the oldest supported line after it (from release data, else endoflife.date's latest), provided that is at or above the minimum fix.
  - `none`: no source lists a fixed version.
- `change_type` (`patch`, `minor`, `major`, `distro`), `requires_subscription` (the fixed build is only in Ubuntu Pro or SUSE LTSS, paid subscriptions; the rationale names the free path), `recommended_yanked`, `minimum_fixed_yanked` and `installed_yanked` (withdrawn by the registry, with `yanked_reason`), and the package's `deprecated` notice.
- `lifecycle`, `target_lifecycle` and `supported_line`: release lines with `status` `supported`, `security_only` or `end_of_life`.
- `fixes` and `unfixed`: the finding keys the recommended version resolves and those it does not. `rationale` gives the reasons in plain language.

Package upgrade groups in the action plan (`GET /fix-groups`) carry `recommended_version`, `target_version`, `change_type`, `requires_major`, `recommended_yanked` and `rationale`; `change_type` is set from the installed and fixed versions even without release data; `to_version` stays the minimum fixed version. `target_version` is the version the `title` and `action` name: the recommended version when it is a newer stable release in the minimum fix's own major line ("Upgrade ip-address 10.1.0 → 10.7.5", with 10.7.4 in `to_version`), otherwise `to_version`. A major upgrade or a withdrawn release never heads the title; the action then mentions the recommendation. Below 1.0 the recommendation heads the title only within the same minor line (0.33 to 0.33.x, not 0.34). `GET /fix-groups/summary` takes `group_by` like `GET /fix-groups`: grouped by fix, a fix needed in several places counts once. `reboot: true` marks a fix that takes effect only after a restart: a Windows cumulative update, or security updates that include a kernel image (absent means neither, not that no service restarts). A group's `needs` (`ubuntu-pro`, `SUSE LTSS`) says a paid channel also publishes fixes for some of its findings; it is informational, and `action` is always the free path.

## Remediation outcomes

`GET /reports/outcomes` returns `days`, the risk `policy_version` and a `report`:

- `resolved`: findings remediated in the window that are still resolved: `remediated` (the installed version changed) plus `removed` (the component is gone). See [Why a finding closed](#why-a-finding-closed).
- `closed_not_remediation`: findings that closed in the window with nothing changed on the asset, `total` and `by_kind` (`advisory_withdrawn`, `advisory_changed`, `superseded`, `not_evaluated`, `other`). They are not in `resolved`, `time_to_remedy` or `sla`.
- `time_to_remedy`: `mean_days` (MTTR) and `median_days` from detection, or from the last reopening, to resolution, by `priority` and `kind`, for remediated and removed findings; `all` rows are totals.
- `causes`: every closure by `cause` with its `resolution_kind`, `counts_as_remediation` and `evidence`: `upgraded` (a newer inventory shows another version), `remediation` (a verified remediation action) and `removed` (a complete inventory no longer lists it) count as remediation; `superseded` (`evidence: fresh_collection`), `advisory_withdrawn` and `advisory_changed` (`evidence: intelligence`), `not_evaluated` (`evidence: coverage`) and `other` do not.
- `sla`: per priority, the policy's `fix_days` (for reference), `resolved` (remediated findings that had a fix-by date), `resolved_within_sla` (of those, resolved by their fix-by date), `resolved_no_deadline` (remediated with no fix-by date, outside the SLA), and open and overdue counts now (overdue: past the fix-by date). This is the deadline people saw (it follows patch windows, carried-over deadlines and priority changes) and the same definition as the Dashboard and the evidence report.
- `reopened`: reopenings and distinct findings in the window, and of the resolutions recorded in the window how many were later reopened. `events_since` is when resolutions and reopenings started being recorded.
- `open`: active, overdue, excepted (suppressed or accepted) and on stale assets, now.
- `remediation`: plans by status and actions by status created in the window, the success rate (verified out of verified, failed and rolled back), rollback actions and recent failures; `null` when there were none.
- `executive`: what the executive summary on Reports ▸ Outcomes adds, counted with the same rules:
  - `trend`: the window in periods of `period_days` (7, or 28 for windows over 91 days; the first period may be shorter), oldest first, each with `opened` (findings first seen or reopened in it, each once) and `fixed` (remediated or removed and still resolved, so the periods add up to `resolved`).
  - `overdue_top`: up to `overdue_limit` (10) active findings past their fix-by date, P1 first and then the oldest fix-by date, with `title`, `priority`, `known_exploited`, the asset, the owner (`owner_kind` `user`, `team` or empty when unassigned, `owner_id`, `owner_name`), `first_seen` and `fix_due`. The total is `open.overdue`.
  - `by_owner`: active findings per assignee (`kind`, `id`, `name`; empty `kind` is unassigned) with `open`, `overdue` and `urgent` (P1 or P2), most overdue first, at most 15; `owners_total` counts them all. A finding assigned to a person and a team counts under the person.
  - `impact`: assets with an active P1 or P2 finding (`urgent_assets`), and of those `production` (environment in the risk policy's `production_environments`, any case), `exposed` (the internet exposure risk scoring uses) and `exposed_production`, with `environment_known` and `exposure_known` saying for how many that was recorded.
  - `exceptions`: `pending` requests to ignore waiting for a decision about issues all on assets the caller can see, with `pending_since` (the oldest); `expired`, findings whose snooze or acceptance ran out in the window, and `expired_still_open`, those still open and active.

Every rate comes with the counts it is computed from and is `null` when there is nothing to divide by.

## Workflow

Each finding has a detection `status` (`open` or `resolved`), set automatically, and a workflow `state` that people set:

| Action | Resulting state | Notes |
|---|---|---|
| `acknowledge` | `acknowledged` | Stops acknowledgement escalation |
| `start` | `in_progress` | |
| `reset` | `new` | |
| `assign` | unchanged | `user_id` and/or `team_id`; `0` clears |
| `comment` | unchanged | `note` is recorded in the history |
| `suppress` | `suppressed` | Security role ("Snooze"); see below |
| `accept_risk` | `risk_accepted` | Security role; fields as `suppress` |
| `ignore` | `risk_accepted` | Security role; see [Ignore rules](#ignore-rules) |
| `reopen` | `new` | Security role; see below |

- **`suppress`** ("Snooze" in the dashboard): `note` (the reason) and `until` are required; `until` may be at most the risk policy's `exception_max_days` (default 365) ahead. Optional `mitigation` records what reduces the risk meanwhile. With `"until_fix": true` the issue is snoozed until a fix ships: `until` is optional and defaults to the exception limit as a backstop; refused when a free fixed version already exists.
- **`accept_risk`** takes the same fields and limit as `suppress`, and sets `ignore_reason` `accepted_risk`.
- **`ignore`** takes `reason`, `scope`, `expiry`, `until` (for `expiry: date`), `note` (required) and `mitigation`.
- **`reopen`** works from `suppressed` or `risk_accepted`. A finding reopened from an ignore rule is not ignored by that rule again.

When a snooze, risk acceptance or ignore expires, or a free fixed version appears for one that waits for a fix, the finding returns to `new` with an `expired` or `fix_available` event and is announced again. Every action is recorded in the finding's history and in the audit log. Engineers and viewers cannot snooze or ignore: they ask through the [approval inbox](#approval-inbox).

### The seven states

The dashboard shows seven states. They map onto the stored `status` and `state`, which are unchanged; `display_state` on every finding gives the mapping:

| Shown | `display_state` | Stored |
|---|---|---|
| New | `new` | `status` open, `state` `new` |
| To do | `to_do` | `status` open, `state` `acknowledged` |
| In progress | `in_progress` | `status` open, `state` `in_progress` |
| Fixed | `fixed` | `status` `resolved` |
| Regressed | `regressed` | `status` open, `regressed_at` set, `state` `new` or `acknowledged` |
| Snoozed | `snoozed` | `state` `suppressed` |
| Accepted | `accepted` | `state` `risk_accepted` (with `ignore_reason`) |

`GET /findings?state=regressed` lists the regressed issues; `GET /findings/summary` adds `regressed` and `until_fix` (snoozed or ignored issues waiting for a fix). Snoozed and accepted issues stay in `by_state` (`suppressed`, `risk_accepted`), so the counts of hidden issues include them.

### Ignore rules

`ignore` records why an issue is ignored, where, and until when:

- `reason`: `accepted_risk`, `false_positive`, `mitigated` or `no_fix`. A false positive also sets the finding's `verification` to `rejected` (the matcher keeps it; reopening restores its own value).
- `scope`: `asset` (the default) or `everywhere`: every asset in the workspace with the same component and advisory, including assets and findings found later.
- `expiry`: `date` (with `until`, at most `exception_max_days` ahead), `until_fix` (until a free fixed version exists, with `exception_max_days` as a backstop; refused when one exists already) or `never` (false positives only).

Each ignore is stored as a rule for one issue (component and advisory) on one asset or everywhere; a new ignore with the same scope replaces the earlier rule. Every minute the rules are applied to new and regressed findings they cover, with an `ignored` event. When a rule's date passes it ends (`ended_reason: expired`) and its findings return to `new`. `DELETE /ignore-rules/{id}` ends a rule by hand. Rules made from approved VEX statements apply only to the component version (and image digest) they matched, and end by themselves when it is gone (`no_longer_matches`) or a newer statement says the component is affected (`vex_superseded`); see [vex.md](vex.md#when-a-statement-stops-applying).

### Approval inbox

Engineers and viewers ask for an ignore with `POST /ignore-requests`; the request records who asked, why, the scope and the expiry, and changes nothing. Security and admin users approve or decline it (`POST /ignore-requests/{id}/decision`), with an optional note. Approval ignores the issues that are still open and active, with the decider as the actor and the request in each finding's history. Requests and decisions are in the audit log (`ignore_request.create`, `ignore_request.approve`, `ignore_request.decline`).

## Check again

A check asks for fresh evidence about an asset or about one fix on it. An action reported as done never closes an issue: only a fresh report does, and issues close on their own when it no longer has them.

- `method` says who has to report: `agent` (the agent on a host, which [polls](#agent-poll)), `integration` (a server-side scan of a Git repository or image, queued at once) or `report` (the next upload, such as `stackurity scan` in CI).
- `status`: `waiting` (no report yet), `evaluating` (a report arrived after the request and is being matched) or `done`. Any report completes a check (before 0.14 only a complete one did, so an application with an unreadable directory kept its check, and its agent reporting, for a week).
- An application its agent no longer reports (a deleted directory) is still picked up: the host's agent polls with its host, and checks on the applications that run on it count. Its next report's app list marks the application removed and the check passes.
- `outcome` when done: `passed` (none of the issues it was about is left), `partly_fixed` (some are gone, `remaining` are left), `still_open` (none is gone), `incomplete` (the report could not read everything and proved nothing gone, so `remaining` could not be confirmed; see the asset's coverage) or `expired` (no report within 7 days). `fixed`, `remaining` and, for a whole asset, `new_issues` give the counts; an issue counts as left when it is open on the asset in any state, on any version.
- `reason` is `check`, or `applied` for "I applied this". `requested_by`, `requested_at`, `picked_up_at` (when the agent asked for it), `collection_id` (the report that answered it) and `completed_at` record what happened. `agent_polled_at` (also on `GET /assets/{id}`) is when the asset's agent last polled: null for agents older than 0.7.

Requesting a check while one with the same scope is still waiting for a report returns that check.

### Agent poll

Agents from 0.7 on ask `GET /agent/check?asset_id=1&asset_id=2` between collections, every 45 seconds plus up to a third of that as jitter (`--check-interval`, 0 turns it off), with the assets their last report went to and their own token. A host-bound token is only answered for its host and the applications on it (the assets ingest accepts from it); other ids are ignored. The answer is `{"check": true|false, "poll_seconds": 45}`; the agent follows `poll_seconds` between 15 seconds and 10 minutes. When `check` is true it collects and reports at once. The request is a lookup in a small index; the server records the poll on the asset at most every 5 minutes. A server without the endpoint (404) makes the agent stop polling. Agents older than 0.7 never poll: they report on their `--interval` (6 hours by default) and when they start, so restarting one reports at once.

## Priority and SOS

Every open finding gets a priority from P1 to P4. The score is built from the CVSS score (CVSS v3.x or v4.0, whichever rates the advisory higher; `severity_source` on the advisory says which) or the severity when there is none, CISA KEV, FIRST EPSS at or above the policy's threshold (`epss_threshold`, 10% by default; not for KEV entries), internet exposure (unknown exposure counts a little), production environment (no environment counts a little), asset criticality, fix availability, whether it is overdue, and dev-only scope. It is then scaled down for unverified or stale evidence (a score at or below zero is not scaled). SOS rules that require an exposed or production asset also match an asset whose exposure or environment is unknown. [risk.md](risk.md) explains every factor and the guarantees the scoring keeps. `priority_factors` lists each contribution and `priority_policy_version` the risk policy version that produced them. Weights, thresholds and per-priority deadlines are configured in `/risk-policy`.

SOS rules are conditions over the same inputs. A rule based only on severity is rejected. Only confirmed findings can trigger SOS.

## Incidents and notifications

Findings with the same `kind` and `key` whose assets belong to the same owner team form one incident, so one CVE across fifty servers produces one alert. System problems also open incidents, and these resolve on their own once the problem is gone:

- a stale or failing feed (`feed`); in the operators' workspace, routes that were sent it also get a `resolved` message when the feed syncs again
- a stale asset or failing integration (`collection`)
- a drop of more than half in an asset's collected inventory (`coverage`)
- open critical or high [leaked keys](leaked-keys.md) on an asset (`leak`, key `asset:<id>`; `P1` when one is critical, else `P2`); these go where new issues go right away (`urgent` or `new_issues`), not with problems
- in the operators' workspace only (the default workspace, or `STACKURITY_PLATFORM_WORKSPACE`), a critical problem with the installation itself, such as a background task that keeps failing or intelligence that never synced (`platform`)

Routes send to channels and filter by SOS only, kinds, environments, owner teams and projects. People get a few grouped messages that link to the dashboard, never one message per incident. A route's `events` decide which (the dashboard calls them the integration's **Trigger**):

| Event | Sends |
|---|---|
| `urgent` | new issues at `min_priority` (the urgent threshold, default `P1`) or above, SOS or known exploited, right away |
| `new_issues` | new issues at `new_min_priority` (default `P4`: every issue) or above, right away |
| `regressed` | issues that came back after a fix, right away |
| `overdue` | with `escalation` (licensed), at most one message a day when urgent issues pass their fix deadline |
| `connected` | a new asset's first scan, once |
| `problems` | collection, feed, coverage and platform problems at `min_priority` or SOS, right away |
| `threat_notices` | a [threat notice](threat-notices.md), once per threat and again only when it is found (event `threat_notice` in the payload). A route limited to projects or an asset gets only a `found` notice with a finding on its assets. Every older mode with right-away events includes it, and it does not change a route's `mode`. Migration 0118 added it to existing right-away routes except webhook routes. A webhook route has it only when `events` name it: defaults and modes never add it there |
| `daily_summary` | a daily summary at `summary_time` |
| `weekly_summary` | a weekly summary on `summary_day` at `summary_time` |

`summary_updates` (default `false`) adds an **Updates available** section to the route's weekly summary (never the daily one); see `summary` below.

Everything sent right away in one evaluation cycle goes in one `urgent` message per route and destination. `event_channels` (Slack routes only) sends some events to other Slack channels of the organisation instead of the route's, as `{"daily_summary": 12}`; every other event goes to `channel_id`. A route may send both summaries; each keeps its own period (`last_summary_at` for the daily one, `last_weekly_summary_at` for the weekly one, both read-only).

`mode` is still accepted and returned, for older clients:

| `mode` | `events` |
|---|---|
| `urgent_summary` (default) | `urgent`, `regressed`, `overdue`, `connected`, `problems`, `threat_notices`, `daily_summary` |
| `urgent_weekly` | the same with `weekly_summary` instead of `daily_summary` |
| `urgent_only` | `urgent`, `regressed`, `overdue`, `connected`, `problems`, `threat_notices` |
| `daily` | `daily_summary` |
| `weekly` | `weekly_summary` |

A route's `mode` is the one its events match, or `custom`. On `POST` and `PUT`: when `mode` is left out, `custom`, or the route's current mode, the `events` sent are used (on `PUT` without `events`, the route keeps its events). When `mode` changes to one of the modes above, the route gets that mode's events; `events` sent with it must match that mode or be the route's current events unchanged (a client sending back what it read), otherwise 400. `event_channels` and `new_min_priority` keep their values unless sent (overrides for events the route no longer sends are dropped). New clients send `events` without `mode`. Deleting a channel takes it out of every route's `event_channels`; while an override channel is disabled, its events go to the route's channel. Migration `0047` gave every existing route its mode's events, so none changed behaviour.

`summary_time` (`"HH:MM"`, default `09:00`) and quiet hours are in the route's `timezone`; `summary_day` is a weekday name (default `monday`). New routes default to `min_priority` `P1` and `new_min_priority` `P4`.

The `event` of each message:

- `urgent`: at most one per route and destination per evaluation cycle, only when the cycle produced what the route sends right away: new issues (`urgent`: at `min_priority` or above, SOS, or known exploited; `new_issues`: at `new_min_priority` or above, then titled "N new issues" with the urgent ones counted), issues that came back (`regressed`), or a problem with collection, feeds or the platform at `min_priority` (`problems`). Summarised per asset (up to 5, then "+N more") with up to 3 fixes each from **Fixes**.
- `summary`: daily or weekly at `summary_time` (`daily_summary`, `weekly_summary`): new issues by asset, issues fixed (with the fix that closed them, when `send_resolved`), the top 3 fixes still open, overdue counts (when `escalation`, licensed), and open problems. Skipped when nothing changed. New and fixed count issues an asset gained or lost, where an issue is one advisory key (a CVE) on one asset, on whichever packages: a finding is not new when the asset already had the same issue active (new, acknowledged or in progress, not a false positive) at the start of the period, and not fixed while the asset still has it active on another package; an issue closed on several findings in the period (an upgrade through an intermediate version or distribution release) is fixed once. Findings that are suppressed, accepted or marked a false positive never hide a new or fixed issue. A summary is never held by `max_per_hour`. With `summary_updates`, the weekly summary (never the daily one) ends with **Updates available**: installs behind their package's latest stable release within the route's projects, teams and environments, by update type, and the 10 packages with the most installs behind, each linking to its component page (counts `updates`, `updates_patch`, `updates_minor`, `updates_major`). These are not security fixes and never make a summary urgent; they send the weekly summary on their own when nothing else changed.
- `overdue` (licensed, routes with `escalation` and the `overdue` event): at most one per route per day, when urgent (P1 or SOS) issues have just passed their fix deadline; groups every overdue urgent issue by fix. Escalation levels (1: acknowledgement deadline passed, 2: fix deadline passed) are still recorded on incidents and findings.
- `connected` (the `connected` event): when a new asset's first complete collection has been evaluated (or six hours after it appeared, if no complete collection arrives): "commmerceblog connected: 1,676 packages checked, 412 issues found, 3 fixes need you". See [A quiet first scan](#a-quiet-first-scan).
- `test`: **Send test**.

Resolved incidents are not announced; summaries count fixed issues. Quiet hours delay everything except SOS. When `max_per_hour` is reached, further messages are held (`held_by` `hourly_limit`) and counted in the route's next summary, never sent one by one; a route without a summary gets them in one `digest` message an hour instead ("Stackurity: 4 urgent messages held by the hourly limit", one line per held message). Email sent by Stackurity (`stackurity_email`) also counts against the organisation's email limits per minute, hour and day (in emails, one per recipient): over them, a message is held the same way (`held_by` `email_quota`, "email limit per hour reached; included in the next summary"), and a summary or digest waits until the limit frees. Held messages are never dropped. Failed deliveries are retried with backoff up to 8 times, no sooner than a receiver's `Retry-After`. A delivery that cannot succeed until the configuration changes (Jira, PagerDuty or ServiceNow rejecting the credentials, an unknown project, a ServiceNow access control rule) fails at once.

Jira channels (`"kind": "jira"`) keep one issue per incident instead, whatever the route's `mode`: the first matching event (`opened`, `priority_raised`) creates the issue, later changes are queued as `updated` deliveries (findings joined or left, priority changed), `escalated` for routes marked `escalation` (one comment per issue) and `resolved`. Quiet hours, limits and summaries do not apply to them. Incidents in lists and in `GET /incidents/{id}` carry the issues that follow them:

```json
"issues": [{"tracker": "jira", "key": "SEC-42", "url": "https://acme.atlassian.net/browse/SEC-42", "channel_id": 7}]
```

`channel_id` is `null` once the channel is deleted; the link is kept.

A route to Jira may be limited to one project (`project_ids` with one id; more than one is 400). It keeps its own issue per incident, describing only that project's part: the project's assets and findings, their counts and priority, escalations, and links opened in the project (`?project=`). The content is read through a connection narrowed to the project, so row-level security keeps other projects' assets out. The issue is created when the project's part matches the route (announced, or the project's finding appeared or came back, after the route was created), updated as that part changes, resolved when none of the project's findings remain open (even while the incident stays open elsewhere), and told if they open again. Its label adds `-route-<route>-project-<project>` to the incident's label. An unscoped route on the same channel keeps its whole-incident issue. Such issues are listed with their project for organisation-wide roles, and never shown to members with project access:

```json
"issues": [{"tracker": "jira", "key": "SEC-42", "url": "...", "channel_id": 7},
           {"tracker": "jira", "key": "SHOP-9", "url": "...", "channel_id": 8, "project_id": 3}]
```

```json
{"kind": "jira", "name": "security-jira", "secret_ref": "secret:JIRA_TOKEN",
 "config": {"url": "https://acme.atlassian.net", "deployment": "cloud", "username": "bot@acme.io", "project": "SEC",
            "issue_type": "Task", "labels": ["security"], "priorities": {"P1": "Highest", "P2": "High"},
            "resolve_transition": "Done"}}
```

PagerDuty (`"kind": "pagerduty"`) and ServiceNow (`"kind": "servicenow"`) channels keep one record per incident in the same way, with the same deliveries (`opened`, `priority_raised`, `updated`, `escalated`, `resolved`); an `updated` delivery is also queued when the incident is acknowledged (none of its findings is new) or no longer is. A PagerDuty alert is triggered, acknowledged and resolved; when the priority rises, the incident escalates or new findings arrive after acknowledgement, a new alert is triggered (a page) under the next dedup key and the old one then resolved. The first key is `stackurity-incident-<workspace>-<incident>`, then `-2`, `-3`; the current one is the `key` in `issues` (with an empty `url`). A ServiceNow record is created with `correlation_id` set to that label, updated with work notes (and `urgency` and `impact` when the priority changes), and resolved; its `key` is the record's number and `url` its page. Routes to them cannot name `project_ids` (400). With `sync_back`, a ServiceNow record closed there carries its state:

```json
"issues": [{"tracker": "servicenow", "key": "INC0010042", "url": "https://acme.service-now.com/incident.do?sys_id=...", "channel_id": 9, "state": "resolved"},
           {"tracker": "pagerduty", "key": "stackurity-incident-1-812", "url": "", "channel_id": 10}]
```

`state` is `resolved`, `closed`, `canceled` (states 6, 7 and 8) or `closed (state N)` for other `closed_states`; it is left out while the record is open there. Stackurity then stops updating the record, and records `incident.tracker_closed` (or `incident.tracker_reopened`) in the activity log; the incident itself stays open until its findings are fixed, ignored or accepted. `POST /channels/{id}/test` checks a ServiceNow channel's credentials, table and assignment group without creating anything; for PagerDuty, which cannot check a routing key otherwise, it triggers an `info` test alert and resolves it at once.

```json
{"kind": "pagerduty", "name": "oncall", "secret_ref": "secret:PAGERDUTY_ROUTING_KEY",
 "config": {"region": "eu", "severities": {"P3": "error"}}}
```

```json
{"kind": "servicenow", "name": "itsm", "secret_ref": "secret:SERVICENOW_CLIENT_SECRET",
 "config": {"url": "https://acme.service-now.com", "auth": "oauth", "client_id": "3f1c...",
            "assignment_group": "Security Operations", "category": "software",
            "urgency": {"P1": "1", "P2": "2"}, "impact": {"P1": "1", "P2": "2"},
            "fields": {"u_business_service": "Payments"}, "sync_back": true}}
```

### Notification messages

Webhook channels receive each message as JSON. Fields are only ever added, never renamed or removed. Grouped messages (`urgent`, `summary`, `overdue`, `connected`) look like this:

```json
{
  "event": "urgent",
  "title": "commmerceblog: 6 new urgent issues",
  "priority": "P1",
  "sos": true,
  "route": "security-oncall",
  "summary": ["commmerceblog: 6 new urgent issues (2 known exploited)", "  Top fix: Install security updates and reboot (clears 2,913 issues)"],
  "sections": [
    {"items": [
      {"text": "commmerceblog: 6 new urgent issues (2 known exploited)",
       "link": "https://stackurity.example.com/fixes/issues?asset_id=12&priority=P1",
       "items": [{"text": "Top fix: Install security updates and reboot (clears 2,913 issues)",
                  "link": "https://stackurity.example.com/fixes/12:security_updates"}]}
    ]}
  ],
  "counts": {"urgent": 6, "assets": 1, "problems": 0},
  "link": "https://stackurity.example.com/",
  "settings_link": "https://stackurity.example.com/integrations",
  "at": "2026-10-26T09:12:00Z"
}
```

- `summary` holds the item texts as plain lines (details indented), for receivers that only show text.
- `sections[].title` names the part of a message: `Came back after a fix` (urgent and summary), `Do these first` (summary, first after `Came back after a fix`; until 0.20.58 `Top fixes still open`, after `Fixed`), `New issues`, `Connected`, `Fixed`, `Overdue`, `Stackurity needs attention`.
- `counts` keys: `urgent`, `assets`, `problems`, `regressed` (urgent); `new`, `new_urgent`, `fixed` (remediated or removed only), `no_longer_affected` (closed because the advisory was withdrawn or changed, listed apart under Fixed), `connected`, `connected_issues`, `regressed`, `open_fixes`, `overdue`, `overdue_urgent`, `ack_overdue`, `problems`, `held` (summary); `overdue_urgent`, `fixes` (overdue); `assets`, `issues` (connected).
- Each fix in a message (an item whose `link` is `/fixes/{id}`) has `actions`: `[{"kind": "assign", "label": "Assign to me", "link": ".../fixes/{id}?action=assign"}, {"kind": "snooze", ...}, {"kind": "open", ...}]`. Each action also carries `fix`, the fix group id. Slack shows them as URL buttons (on up to 8 items per message), email and Teams as links. They open the fix in the dashboard with the action ready; the person confirms it there after signing in. Following a link changes nothing. On a Slack channel with a signing secret, Assign to me and Snooze 1 week act from inside Slack instead (see [Acting from Slack](#acting-from-slack)).
- A route limited to projects (`project_ids`) opens every link in its project (`?project=N`): its only project, or for a route on several the first of them the item's asset is in.
- Issues that came back after a fix are urgent whatever their priority: the next urgent message on routes with the `regressed` event lists them per asset ("web-1: 3 issues came back after a fix"), once, and summaries count them in their own section rather than as new issues.
- Summaries also carry `"period": {"from": "...", "to": "..."}`.
- A [threat notice](threat-notices.md) has `"event": "threat_notice"`, `"kind": "threat"`, `"key": "threat:<id>"`, `title`, `summary` (lines), `recommended_action` (when found), `link` and `link_label`, and `detail` with `threat`, `verdict` (`found`, `covered`, `needs_connection` or `upgrade`), `findings`, `assets` and `signals`. Routes get it with the `threat_notices` event. Webhook routes opt in: a webhook route gets it only when its `events` name `threat_notices` (migration 0118 left existing webhook routes out, and defaults or a `mode` never add it to one).

### Acting from Slack

A Slack channel added with **Add to Slack** ([slack-app.md](slack-app.md), `config.slack_app`) gets interactive buttons verified with the server's Slack app signing secret, accepted only from the Slack workspace (`config.team_id`) the app was installed into: the click's `team.id` or, in a Slack Connect channel, the clicking person's own `user.team_id`. People of another Slack workspace in a shared channel cannot use the buttons (their Open link works). Adding the app to the same Slack channel again refreshes that integration (its webhook, and switches it back on) instead of making a second one. A Slack channel whose `config` has `signing_secret_ref` (a secret reference such as `secret:SLACK_SIGNING` to a Slack app's signing secret) gets interactive buttons: **Assign to me** and **Snooze 1 week** act from inside Slack, **Open** stays a link. Without it the message is exactly as described above. The channel's incoming webhook must belong to the same Slack app, whose Interactivity Request URL is `https://<your server>/api/v1/integrations/slack/actions` (setup: [install.md](install.md#acting-from-slack)).

- Each button's `value` is `stk1|<channel id>|<assign|snooze|open>|<fix id>`. A click is accepted only when the signing secret of that channel verifies Slack's `v0` signature over the exact body, the channel is an enabled Slack channel of an enabled organisation, the timestamp is within 5 minutes, the signature has not been seen before, Slack's `response_url` is on `hooks.slack.com` (or `hooks.slack-gov.com`), and the click comes from the Slack workspace of the channel's webhook URL.
- The first click of a Slack user gets an ephemeral reply with a link, `/slack/link#<token>`, that works once, for 15 minutes, in the channel's organisation only. The signed-in person confirms it there.
- A linked click runs as that person, exactly like `POST /findings/actions` from the dashboard on the fix's open issues (up to 2,000): Assign to me needs engineer (or a project role of engineer on every issue's asset), Snooze needs security, and people with access to some projects only cannot touch other projects' fixes. Snooze sets `suppress` until 7 days later with the note "Snoozed for 1 week from Slack". Audit entries are the dashboard's (`finding.assign`, `finding.suppress`) with `"source": "slack"`, `slack_user_id` and `slack_team_id` in `detail`.
- The answer goes to `response_url`: the message is updated with a line under the clicked buttons ("Assigned to Nirmal (3 issues)", "Snoozed until 3 Nov by Nirmal (3 issues)"), or an ephemeral reply says why the click was refused.
- Every `link` is a dashboard page: the home page, an asset, a fix (`/fixes/{id}`) or a filtered **All issues** list (`/fixes/issues?...`; summaries add `new_within` or `resolved_within` for their period). Links need `STACKURITY_BASE_URL`.
- Jira, PagerDuty and ServiceNow events (`opened`, `priority_raised`, `escalated`, `resolved`, `updated`) and `test` keep the per-incident shape: `incident_id`, `kind`, `key`, `title`, `priority`, `summary`, `recommended_action`, `link`.

### A quiet first scan

Connecting an asset tells people once, in the `connected` message, and nothing else about what it already had. A finding is part of an asset's **first-scan backlog** while the asset is not announced yet, or when it was first seen before the asset's announcement (assets created since 0.9; `assets.quiet_backlog`). The backlog:

- raises no `urgent` message and no "came back after a fix" alert, even when its incident appears after the announcement;
- creates no Jira issue (an incident whose open findings are all backlog);
- is never escalated (no escalation level is recorded on its incidents or findings) and is not counted in `overdue` messages or in summaries' overdue, newly overdue and not-acknowledged counts;
- is not "new issues" in summaries: the `Connected` section says "1,676 packages checked, 412 issues found", and the title "1 asset connected, 412 issues found".

Issues first seen after the announcement, and issues that come back after it, alert and escalate as usual. Assets that existed before 0.9 keep their deadlines as they were.

Every delivery carries these headers:

- `X-Stackurity-Event`
- `X-Stackurity-Delivery`
- `X-Stackurity-Timestamp`
- `X-Stackurity-Signature: sha256=HMAC(secret, timestamp + "." + body)`

To verify a delivery, recompute the HMAC over the timestamp and body, and reject old timestamps.

Delivery is at least once: if a server dies after sending but before recording it, the message is sent again a few minutes later. Receivers that must not act twice can deduplicate on `X-Stackurity-Delivery`.
