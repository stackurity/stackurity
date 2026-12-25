# Leaked keys

Stackurity looks for keys, tokens and passwords written into files: an API key committed to a repository, a private key kept with an application, a database password in a `.env` file the web server may send to anyone. It runs wherever inventory is collected (the agent's application scans, `stackurity scan`, repositories the server clones) and is on by default.

The value never leaves the machine that found it. A leak is reported by its rule, file and line, the name of the setting it was assigned to, a fingerprint and a masked preview (`sk_live_…4f2a`; nothing for a password). The fingerprint is a slow salted hash (PBKDF2-SHA256, 20,000 rounds), so the same key in two places is recognised as one, and a short password cannot be guessed back from it cheaply.

The fix for a leaked key is always the same: **rotate it** (revoke it and issue a new one), then remove it from the file. Removing it from the file alone does not help: it stays in the repository's history and in every copy already made.

## What is found

| Rule | Finds | Severity on its own |
|---|---|---|
| `private-key` | RSA, EC, DSA, OpenSSH and PGP private keys, in a file or a string | critical |
| `aws-secret-key` | AWS secret access keys assigned to `aws_secret_access_key` | critical |
| `aws-access-key-id` | AWS access key IDs (`AKIA…`, `ASIA…`) | high |
| `github-token` | GitHub personal, OAuth, app and fine-grained tokens | critical |
| `gitlab-token` | GitLab personal access tokens | critical |
| `slack-token` | Slack bot, user and app tokens | critical |
| `slack-webhook` | Slack incoming webhook addresses | medium |
| `stripe-live-key` | Stripe live secret and restricted keys | critical |
| `razorpay-secret` | Razorpay key secrets | critical |
| `openai-key` | OpenAI API keys, including project (`sk-proj-`), service account (`sk-svcacct-`) and admin (`sk-admin-`) keys | critical |
| `anthropic-key` | Anthropic API and Admin API keys (`sk-ant-api03-`, `sk-ant-admin01-`) | critical |
| `anthropic-oauth-token` | Anthropic OAuth tokens, as Claude Code uses (`sk-ant-oat01-`, `sk-ant-ort01-`) | critical |
| `openrouter-key` | OpenRouter API keys (`sk-or-v1-`) | critical |
| `groq-key` | Groq API keys (`gsk_`) | critical |
| `xai-key` | xAI (Grok) API keys (`xai-`) | critical |
| `huggingface-token` | Hugging Face access tokens (`hf_`) | critical |
| `sendgrid-key` | SendGrid API keys | critical |
| `npm-token` | npm access tokens | critical |
| `aspnet-machine-key` | ASP.NET machine keys: a hexadecimal `validationKey` or `decryptionKey` in `<machineKey>`, usually in `web.config`. With the key anyone can forge a ViewState or forms-authentication ticket the site accepts, and run code on it. `AutoGenerate` keys are the server's own and not reported. In a site's own `web.config` on a server it is low, like a configuration file; committed to a repository it is critical | critical |
| `google-api-key` | Google API keys, Gemini's included (often meant to be public, restricted by referrer) | medium |
| `database-url` | `postgres://`, `mysql://`, `mongodb://`, `redis://` and `amqp://` addresses with a password | high |
| `git-remote-credential` | A password or token in a Git remote's address (`url = https://deploy:TOKEN@git.example.com/…`) in a checkout's `.git/config` on a server, where a clone made with a token in its address keeps it; a GitHub or GitLab token there is reported by its own rule. Read by the agent only, [below](#the-agent) | high |
| `password-assignment` | A password, secret, token, API key or master key assigned in a configuration file (keys with no format of their own, such as Mistral's, DeepSeek's and a LiteLLM proxy's `LITELLM_MASTER_KEY` and `LITELLM_SALT_KEY`, are found this way): `.env`, YAML, TOML, INI, `.properties`, `wp-config.php`, `config/*.php` and copies such as `wp-config.php.bak` | high |

Not reported, because their keys are made up far more often than real: example values and placeholders (`your_password_here`, `changeme`, `${DB_PASSWORD}`, `AKIAIOSFODNN7EXAMPLE`), values read from the environment (`getenv(...)`, `required('DB_PASSWORD')`), templates (`.env.example`, `wp-config-sample.php`; a key with its own format is still reported in one), tests (`*_test.go`, `*.spec.ts`, `test_*.py`), and other people's code (`node_modules`, `vendor`, `third_party`, `testdata`, `fixtures`). WordPress's authentication keys and salts are not reported: every site has them, and `DB_PASSWORD` already reports the file. Assignments in ordinary source code are not reported either: `password = '…'` in a `.js` file is far more often a form field than a credential.

At most 20 leaks are reported from one file and 1,000 from one scan; files over 2 MiB are not read. A scan that stopped at a limit, or could not read some files, says so ("partial") rather than looking clean.

## Severity and exposure

Keeping keys in a `.env` or other configuration file on the server, out of the code and the repository, is the right practice, so on a server what matters is who else can read the file. The agent marks each leak with its exposure, and the severity follows from it:

| Where the key is | Exposure | Severity |
|---|---|---|
| A file under a directory the web server serves (a document root or alias in the Apache or nginx configuration) that it sends as it is, not as PHP: `.env`, `config.php.bak`, `.sql`, `.js` | `served` | critical |
| A key with its own format (Stripe, AWS, GitHub, …) written into the application's code | none or `world_readable` | its own (above) |
| Any key or password in a configuration file (`.env`, `wp-config.php`, `config/*.yml`) every account on the host can read | `world_readable` | medium |
| An AI provider's key (OpenAI, Anthropic, Gemini, OpenRouter, Groq, xAI, Hugging Face, or a setting named for Mistral, DeepSeek, Cohere, LiteLLM and others) in a configuration file, whoever can read it | none or `world_readable` | medium |
| Any other key or password in a configuration file only its owner can read | none | low |
| Anything committed to a repository, `.env` included | none | its own (above) |
| A key deleted from a repository's files but still in its Git history ([below](#git-history-connected-repositories)) | `git_history` | one step below its own |

AI providers' keys are medium rather than low because a stolen one is resold and runs up the provider's bill within hours (LLMjacking), and few of them can be limited to one address. A configuration file is still the right place for one, so it raises no alert either; being medium, it gets a rotate-by date (30 days by default, see [Due](#rotating-a-leak)) and counts with the medium leaks.

Only critical and high leaks raise an alert; medium and low ones are listed on the asset. The agent does not read the web server's deny rules: a `.env` under a document root is reported as served even if a rule blocks it, since one configuration change would expose it. Apache's default denial of `.ht*` files (`.htpasswd`) is assumed.

## The agent

The agent scans every application directory it reports (`--app-dir`, `--discover-apps`). An application inside another (phpMyAdmin under a site's document root) is scanned only as itself. Of a Git checkout's `.git` directory it reads only `.git/config`, for a password or token in a remote's address: a server deployed with `git clone https://user:TOKEN@…` keeps that token for as long as the checkout exists, in a file usually every account can read. Under a directory the web server serves, `.git/config` can be downloaded by anyone, so the leak is critical. Rotate the token, then point the remote at an address without it (`git remote set-url origin https://github.com/acme/shop.git`) and use a deploy key or a credential helper. `stackurity scan` and the repositories the server clones do not read `.git/config`: there the token is the scanner's own. Turn the scan off with `stackurity agent --no-leaks` or `STACKURITY_NO_LEAKS=true`. An agent sends leaks only to a server that takes them (Stackurity 0.15 or later).

A complete scan proves what it no longer sees: a key removed from the file is marked gone at the next collection. A partial scan (a limit, unreadable files) adds what it found and keeps the rest open.

## Repositories and CI (stackurity scan)

`stackurity scan DIR` scans the project's files along with its lockfiles. In a Git checkout it reads only the files Git tracks, so a developer's own `.env`, ignored by Git, is not reported. Git runs with `core.fsmonitor` turned off, so a checkout's own configuration (a pull request's) cannot make it run a program. Leaks are printed with their values masked:

```text
leak: critical GitHub token ghp_…2Qex at src/deploy.js:12
```

`stackurity scan --fail-on-leak high` exits with status 3 when a leak of that severity or higher is found, to stop a pipeline. It needs no server, so it also works with `--output`. `stackurity scan --no-leaks` turns the scan off. Repositories the server clones (Settings → Repositories, the GitHub App) are scanned the same way, on the cloned branch.

`stackurity scan` reads only the files as they are now. Repositories the server clones are also checked through their Git history, below.

## Git history (connected repositories)

A key deleted from a repository's files is still in the earlier version of the file, in the repository's history, and everyone with access to the repository, and every clone, can still read it. So for every repository the server clones (Settings → Repositories, the GitHub App, a connected GitLab group), each scan also reads every earlier version of every file on every branch:

- Only the commits and the list of files are cloned; each old file version is then fetched by its id, and only once: the server keeps which versions it has read (their ids, and the fingerprints and masked previews of what was found in them, never a value) in its work directory, so a later scan reads only what was pushed since. New detection rules read them all again.
- The same files are left out as from the current files (dependencies, tests, lockfiles, binaries), and so are versions over 1 MiB.
- A key still in the files is reported there, once. One found only in the history has the exposure `git_history` ("Only in Git history"), the path it had, and a severity one step below its own: critical becomes high (so it still raises an alert), high medium, medium and low low.
- Each scan reports the whole history's leaks, so one removed by rewriting the history (git filter-repo) is resolved as gone at the next scan. A scan that did not read the history to the end (more than 50,000 old file versions, the 6-minute limit, a server that will not send versions by id) adds what it found, says why on the asset (`history_reason`), and resolves none of the history's leaks.
- Rewriting the history does not reach clones already made: rotating the key is the fix. Marking a history leak rotated dismisses it with a note, since every later scan still sees the old key there and none can verify it gone.

## Keeping a line out

A line that contains `stackurity:allow` is not reported, for a test key a project means to keep:

```python
TEST_KEY = "sk_test_…"  # stackurity:allow
```

## Alerts

Open critical and high leaks raise one incident per asset (kind `leak`): `P1` when one is critical, otherwise `P2`. A leak the [second check](#second-check) found likely not a real key because of its value (a published sample, a placeholder, a too-regular value, a test-mode key, a GitHub token whose checksum does not match) is left out, unless the web server may send its file. One flagged only because it is in a test or docs file still alerts. The incident is sent where new issues go right away (a route's **Urgent** and **New issues** triggers, at their priority thresholds), not with problems about Stackurity itself, and it follows the route's projects, owner teams and environments like any issue. It resolves when no critical or high leak is open on the asset, after a complete scan no longer sees them or they are dismissed. The incident's page lists those keys under **Leaked keys in this incident**, each with the same actions as the asset's Leaked keys tab (Assign, Mark as rotated, Check again, Dismiss).

Low and medium leaks never alert. On a server they are mostly keys kept in the application's configuration file, where they belong: the dashboard lists them under **Where keys are kept**, apart from the leaks that need action. The medium ones there (AI providers' keys, and files every account can read) have a rotate-by date.

The message names the kind of key, the file and line, and one line saying why it matters and what to do (the same line the dashboard, the API's `why` and MCP's `list_leaks` show):

| Where the key is | What the line says |
|---|---|
| A file the web server may send (`served`) | Rotate the key and move the file out of the document root |
| A repository | Everyone with access to it, and every clone, has the key; rotate it, as deleting the file does not remove it from history |
| A container image | Anyone who can pull the image has it; rotate it and pass it to the container when it starts |
| A file every account on the server can read (`world_readable`) | Restrict it to the application's user (`chmod 640`) |
| The application's code | It is in its repository too; move it to configuration and rotate it |
| The application's configuration file | Listed so you know where the key lives when you rotate it |

The fix for a leaked key is always to rotate it: revoke it and issue a new one. Removing it from the file does not undo the leak. The value is never sent to the server, stored or shown: a leak holds the file, the line, the setting's name, a fingerprint (a slow salted hash, so the same key in two places is recognised) and a masked preview such as `sk_live_…4f2a`.

## Second check

Every leak gets a second, independent check, which says whether it looks like a real key (see [Verification](verification.md#second-check-of-leaked-keys-and-risky-settings)). Each leak shows its verdict and a one-sentence reason:

- **Confirmed**: it looks real (not a placeholder, sample or test key; for a GitHub token, its built-in checksum matches) and the last scan still found it.
- **Likely false positive**: a placeholder (`xxxx`, `<your-key>`, `changeme`), a key published in a provider's documentation, a test-mode key (Stripe `sk_test_`), a GitHub token whose checksum does not match (so GitHub never issued it), a value far too regular to be generated, or a file that is documentation, a template or a test. These stay listed, collapsed under **Likely false positives**. Those flagged for their value raise no alert, except in a file the web server may send. Those flagged only for their file still alert, with the reason "in a test or docs file — check whether the key is real": real keys do end up in tests, so look, then dismiss it or rotate it.
- **Fixed**: a complete scan no longer finds it. Rotate it anyway if it was real.
- **Could not check**: the last scan did not read everything, or the collector is older than the value check (update the agent or `stackurity scan`).

The collector reads the value for this while it has it and sends only signals from a fixed list (`placeholder`, `checksum_invalid`…), never the value or any part of it. Every verdict is kept, so you can see when and why it changed ([`GET /leaks/{id}/second-checks`](api.md#get-leaksidsecond-checks)).

## Rotating a leak

Each leak that needs action is tracked like an issue, on **Fixes → Leaked keys** and the asset's **Leaked keys** tab:

- **Owner.** Assign it to a person and/or a team (engineer role, on the asset with a project grant). Unassigned leaks show the asset's owner team.
- **Due.** A leak has to be rotated within 1 day when critical, 7 days when high and 30 days when medium, counted from when it was first seen at that severity. When the organisation has changed its [risk policy](risk.md)'s fix deadlines, critical, high and medium follow P1, P2 and P3 instead. Low leaks (keys kept in a configuration file) have no deadline. A leak past its date and not rotated is overdue.
- **Mark as rotated.** Once the old key is revoked where it was issued, a new one is in use, and the old one is out of the file (and the repository's history, if it was committed), say so, with a note. The leak then waits for a check: it is not resolved by saying so.
- **Check again.** Asks the asset's collector to scan again, like an asset's Check again: an agent reports within a minute or two, a repository connected through an integration is scanned again, and anything else at its next upload.

What each state means:

| State | Meaning |
|---|---|
| Needs rotation | Open and not marked rotated. |
| Rotated, waiting for check | Marked rotated; no scan has seen the key since. |
| Still found after rotation | A scan after it was marked rotated still found the key in the file. Remove it from the file and check again. |
| Verified gone | Marked rotated, and a complete scan no longer finds the key. |
| Removed, not marked rotated | A complete scan no longer finds the key, but nobody marked it rotated. Deleting a key from a file does not stop it working, and copies of the file, backups and clones still have it: revoke it where it was issued, then mark it rotated. It can be marked rotated after it has gone, once; it is then verified gone. |
| Dismissed | Kept on purpose (see below). |

Open critical and high leaks are also listed at the top of **Fixes**, and the dashboard counts those that need rotation and those overdue. Assigning, marking rotated and checking again are recorded in the activity log.

## Dismissing a leak

People with the security role (on the asset, with a project grant) can dismiss a leak: a test key kept on purpose. For a real key, mark it rotated instead, so a scan confirms it. Add a note saying which. A dismissed leak stays dismissed whatever later scans see, and can be opened again. Dismissing and opening again are recorded in the activity log.

A leak a complete scan no longer sees is resolved as gone, and opens again if a later scan sees it. A scan that could not read everything (the scan's limits, unreadable files) resolves nothing; the asset's **Leaked keys** tab says the scan was incomplete and why. An asset never scanned for keys says so, rather than showing no leaks. So does the **Leaked keys** page when no asset you can see has been scanned yet.

## API and MCP

- [`GET /leaks`](api.md#get-leaks): leaked keys across the organisation, filterable by `status`, `state`, `severity` (comma-separated, e.g. `critical,high`), owner and `asset_id`.
- [`GET /assets/{id}/leaks`](api.md#get-assetsidleaks): one asset's, with its last key scans.
- [`GET /leaks/summary`](api.md#get-leakssummary): how many need rotation, are overdue, wait for a check, were verified gone in the last 30 days and left their file in the last 30 days without being marked rotated, and how many are likely false positives.
- [`GET /leaks/{id}/second-checks`](api.md#get-leaksidsecond-checks): every verdict of the second check. `GET /leaks` takes `second_check` to filter by verdict.
- [`POST /leaks/{id}/assign`](api.md#post-leaksidassign), [`POST /leaks/{id}/rotated`](api.md#post-leaksidrotated) and [`POST /leaks/{id}/check-again`](api.md#post-leaksidcheck-again).
- [`POST /leaks/{id}/dismiss`](api.md#post-leaksiddismiss) and [`POST /leaks/{id}/undismiss`](api.md#post-leaksidundismiss).
- `list_leaks` for AI assistants ([AI assistants](ai-assistants.md)), read-only, with each leak's second check verdict, a `second_check` filter and the summary counts, including keys removed from their file but never marked rotated.

Collectors send leaks in the batch's `leaks` field ([ObservationBatch](api.md#observationbatch)), only to servers whose `GET /meta` lists the `leaks` feature.
