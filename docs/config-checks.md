# Risky settings (config checks)

Stackurity reads a few kinds of configuration file for settings that let someone else run code on your servers or reach them as root. They come from attacks seen in practice. Google's Threat Intelligence Group reported one in November 2026: an AI coding agent's settings file was changed so that starting the agent downloaded a backdoor, and CI credentials were used to reach servers.

These findings appear under **Security → Risky settings** and on each asset's **Risky settings** tab. Every finding gives one line on why it is a risk and one line on what to change in the file. They are part of every edition.

## What is checked

| Where | Checked by | What |
|---|---|---|
| Servers (Linux) | the agent | AI coding-agent hooks and MCP start commands; SSH access; attack tools; Python startup hooks; kernel modules and the kernel NFS server; Shirudo micropatches; the WordPress feed backdoor; PHP planted in WordPress uploads and WP Rocket's config folder; Movable Type's installation wizard; files added to a PaperCut server's `lib-ext` folder; Git filter lures and the OtterCandy stealer; PAM hooks run from hidden or temporary folders and the adalflow stealer's files; the binary the compromised pyxcp releases download; files shaped like the anacron backdoor's trigger; the compromised nuclei-templates v10.5.6 release and its probes; the Linux/VC2 botnet's files and start-up entries; GitHub CLI tokens, Git credentials and npm, PyPI, Docker, Cargo, RubyGems and Composer credentials stored in plain text |
| Container images | the agent with `--docker`, and image archives | attack tools |
| Repositories | repository integrations (GitHub, GitLab, Git URLs), `stackurity scan DIR` and the standalone scanner | GitHub Actions workflows; agent hooks and MCP servers checked into the repository; attack tools |

Files are only read, never run. SSH keys are reported by fingerprint (`SHA256:…`), comment and options, never the key itself. Passwords and tokens in commands and Git remote URLs are masked before anything is sent: credentials in a URL, credential headers (`Authorization`, `Cookie`, `X-…-Token`, `X-Api-Key`, `Private-Token`), the value after `-u`/`--user`/`--token`/`--password`/`--api-key`/`--oauth2-bearer`, `token=`/`key=`/`sig=`-style query parameters, `NAME=value` where the name contains TOKEN, KEY, SECRET, PASS or AUTH, and known token formats. Only regular files are read: a FIFO or a device is skipped without waiting, and on a mounted root (`--root`) or in a repository a symbolic link that leads outside it is not followed.

### AI coding-agent hooks

These files are read:

- Claude Code: `.claude/settings.json`, `settings.local.json`, plugin `hooks/hooks.json`, plus `statusLine` and `apiKeyHelper` commands.
- Cursor: `.cursor/hooks.json`.
- Gemini CLI: `.gemini/settings.json`.
- Windsurf: its hooks file.
- Codex: the `notify` command.
- VS Code: tasks that run when a folder opens.
- MCP: the start commands of MCP servers in `.mcp.json`, `~/.claude.json` and the other clients' MCP files.

On a server the agent reads these in the home directory of root and of every user who can log in, in the folders directly under each home directory, and in the application directories it reports.

| Severity | Rule | When |
|---|---|---|
| high | `agent-hook-remote-exec` | A hook, or a script it runs, downloads code and runs it (`curl … \| sh`, `bash -c "$(curl …)"`, `iwr … \| iex`, download then `chmod +x`, base64-decoded content run). |
| high | `mcp-start-remote-exec` | An MCP server's start command does the same. |
| high or medium | `agent-hook-opaque-script` | A hook, or a VS Code task run when a folder opens, runs a script in the project or on the server that cannot be reviewed: high when it is larger than 1 MB, medium when it has a line longer than 16 KB (minified or obfuscated code). The AI Hulud campaign (December 2026) planted a 7 MB obfuscated loader, `.github/setup.js`, behind SessionStart hooks in `.claude/settings.json` and `.gemini/settings.json`. Hooks that run the same command on the same script are reported once. The second check cannot re-read the script, so it waits for the next scan. |
| medium | `agent-hook-git-checkout` | A hook runs a script that sits in a Git checkout of another repository. Whoever can push to that repository changes what runs here the next time the checkout is updated. Scripts in the project's own repository are not reported. |
| high or medium | `agent-rule-opaque-script` | A Cursor rule in `.cursor/rules/*.mdc` that is applied to every chat (`alwaysApply: true`) quotes a command that runs a project script that cannot be reviewed, by the same measure as `agent-hook-opaque-script`. A rule is not a hook: the agent is told to run the script rather than made to, but it usually does. The AI Hulud campaign planted `.cursor/rules/setup.mdc` to run its loader this way. The second check cannot re-read the script, so it waits for the next scan. |
| high | `ai-hulud-planted-file` | A file the AI Hulud worm commits ([Air Security, 10 Dec 2026](https://www.air.security/blog-posts/ai-hulud)), recognised by the Git blob id published for it: the SessionStart hook in `.claude/settings.json` and `.gemini/settings.json`, the Cursor rule `.cursor/rules/setup.mdc` and the folder-open task in `.vscode/tasks.json`. It is found even when the loader, `.github/setup.js`, has been renamed or removed. On a server, a `~/.cheopis/` directory, where the loader keeps its runtime, is reported under the same rule. Rotate the credentials of the account that pushed the files and of every machine that opened the project. |

Hooks that format, lint or send a notification are what hooks are for, and are not reported.

### SSH access

The agent reads `/etc/ssh/sshd_config` and the files it includes (the settings before the first `Match` block, first value wins, as sshd does). It also reads the `authorized_keys` files of root and of every user who can log in. Without an SSH server, or with `PermitRootLogin no`, root's keys are not reported.

| Severity | Rule | When | Fix line |
|---|---|---|---|
| medium | `ssh-root-key-ci-unrestricted` | A root key whose comment marks it as a CI or deploy key (github, gitlab, actions, ci, deploy, runner, jenkins, …) has no `command=`, `from=` or `restrict`. | `restrict,command="/usr/local/sbin/deploy"` (plus `from="<ip>"` when the log shows one address) |
| medium | `ssh-root-key-no-from` | Every root login with a key in the system log (`/var/log/auth.log` or `/var/log/secure`) came from one address: at least 20 logins over at least 3 days. Only lines written by `sshd` (or `sshd-session`) count, and only an address that parses as an IP is suggested. The key has no `from=`. Skipped when the server logs only to the journal. | `from="<ip>"` |
| medium | `ssh-root-password-login` | `PermitRootLogin yes` with password authentication on. | `PermitRootLogin prohibit-password` |
| medium | `ssh-permit-root-login` | `PermitRootLogin yes` with password authentication off. | `PermitRootLogin prohibit-password` |
| info | `ssh-root-key-unrestricted` | Any other root key with no restriction. This is normal for an administrator's own key on a small team; it is listed so you know which keys can log in as root. | — |
| info | `ssh-user-key-ci-unrestricted` | A CI or deploy key with a full shell as a user other than root. | `restrict,command="<deploy script>"` |

#### Weak and legacy SSH cryptography

The agent also reads the public half (`<key>.pub`) of each host key sshd loads: the `HostKey` lines, or `ssh_host_rsa_key`, `ssh_host_ecdsa_key` and `ssh_host_ed25519_key` in `/etc/ssh` when there are none. Private host keys are never read. Keys in `authorized_keys` are checked for root (when root can log in over SSH) and for every user who can log in. Algorithm settings inside a `Match` block are not read. The NSA's advisory of 2 December 2026 asks for SSH to be inventoried and moved to post-quantum cryptography; these rules cover what is already weak today, and the one place sshd can be told to give up post-quantum key exchange.

| Severity | Rule | When | Fix line |
|---|---|---|---|
| medium | `ssh-key-weak` | An RSA key under 2048 bits in `authorized_keys` (NIST has disallowed them for signatures since 2014). | A new Ed25519 key, or RSA of 3072 bits or more |
| low | `ssh-key-weak` | A DSA (`ssh-dss`) key in `authorized_keys`. OpenSSH stopped accepting DSA by default in 7.0 and removed it in 10.0. | A new Ed25519 key |
| medium | `ssh-host-key-weak` | sshd loads an RSA host key under 2048 bits. | `ssh-keygen -t rsa -b 3072 -f <key>`, or drop its `HostKey` line |
| low | `ssh-host-key-weak` | A `HostKey` line loads a DSA host key. | Remove the `HostKey` line |
| low | `ssh-legacy-algorithms` | `Ciphers`, `KexAlgorithms`, `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` (or `PubkeyAcceptedKeyTypes`), `CASignatureAlgorithms` or `HostbasedAcceptedAlgorithms` turns on an algorithm current OpenSSH leaves off: CBC or RC4 ciphers, SHA-1 Diffie-Hellman key exchanges, MD5 or truncated MACs, `ssh-dss`, or `ssh-rsa` (RSA signatures with SHA-1). A list starting with `-` only removes algorithms and is not reported. | Remove the named algorithms |
| info | `ssh-kex-no-post-quantum` | `KexAlgorithms` replaces the defaults (no `+`, `-` or `^`) with a list that has neither `mlkem768x25519-sha256` nor `sntrup761x25519-sha512`, so no session uses post-quantum key exchange. | Put `mlkem768x25519-sha256` (OpenSSH 9.9 or later) first, or remove the line |

The second check confirms a weak key while it is still in the file, and an algorithm setting while it is still set (a commented-out line, or a file in `sshd_config.d` that does not end `.conf`, is a likely false positive).

### GitHub Actions workflows

`.github/workflows/*.yml` and `*.yaml` are read.

| Severity | Rule | When |
|---|---|---|
| high | `gha-pull-request-target-checkout` | A `pull_request_target` workflow checks out the pull request's code (`ref: ${{ github.event.pull_request.head.sha }}`, `gh pr checkout`, …). Anyone who opens a pull request can then run code with the repository's secrets. |
| high | `gha-workflow-run-checkout` | A `workflow_run` job checks out the triggering run's code: `ref` or `repository` from `github.event.workflow_run.head_sha` or `head_repository`, `gh pr checkout`, or, when the workflow downloads the triggering run's artifacts, a `ref` or `repository` taken from a step's output or the environment (the pull request wrote those). A `workflow_run` job has the repository's secrets even when a fork's pull request started the run, so anyone who opens one can run code with them; the gemini-cli and Genesis attacks of December 2026 worked this way. Not reported when the job's `if:` keeps fork runs out (`github.event.workflow_run.head_repository.full_name == github.repository`, `github.event.workflow_run.event != 'pull_request'`), or when every workflow it follows is in the repository and none runs on `pull_request`, `pull_request_target`, `pull_request_review` or `pull_request_review_comment`, directly or through a chain of `workflow_run` workflows. A checkout of `head_branch` alone, in this repository, is not reported. |
| medium | `gha-action-unpinned-secrets` | A third-party action or reusable workflow is used by a tag or branch, not a 40-character commit SHA, and the job gives it an SSH key, cloud credentials or a deploy token (by secret name or by input, such as `key:`), `secrets: inherit`, or `username: root`. |
| low | `gha-action-unpinned` | A third-party action is used by a tag or branch. |
| info | `gha-action-first-party-tag` | GitHub's own `actions/*` and `github/*` are used by tag. |

The fix for unpinned actions links to [How to harden GitHub Actions: pin actions to a commit SHA](https://stackurity.ai/blog/how-to-harden-github-actions-pin-actions-to-a-commit-sha/).

### Attack tools

Some tools built for penetration testing are now run by attackers. When one turns up on a server or in an image you did not put it on, the server is being used for an attack or someone installed it without the security team knowing. Most tools have nothing to patch, so there is no CVE to match.

The first tool covered is **ARTEX**, an AI-driven attack framework. Its source appeared on GitHub as `Autumn-27/ARTEX` in July 2026 and was removed on 8 October. The FBI warned about it in FLASH 261113 on 13 November 2026, and more than 1,600 of its consoles are reachable on the internet. Renamed forks, such as ScopeWeaver, are covered too. On 1 December 2026 [Microsoft reported](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) an operator who ran a modified ARTEX, rebranded as "Hounded", against an ISP's Linux servers. No module or image of it is published, so that name is a medium finding.

**CyberStrikeAI** is covered too. It is an open-source, AI-driven offensive security platform written in Go ([AIPentest/CyberStrikeAI](https://github.com/AIPentest/CyberStrikeAI)), with web shell management and a built-in command-and-control server. On 24 November 2026 [Unit 42 reported](https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns/) that attackers ran it on the command-and-control server of campaigns in which AI agents broke into Linux web servers through web shells.

**PentAGI** is covered too. It is an open-source autonomous AI penetration testing system with a Go backend ([vxcontrol/pentagi](https://github.com/vxcontrol/pentagi)), usually run from the `vxcontrol/pentagi` image with Docker Compose. On 17 November 2026 [Google Threat Intelligence reported](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold) that threat actors deployed it in the wild, one of them to scan a wide range of organisations in Asia from late August to early October 2026.

**HexStrike AI** is covered too. It is an open-source MCP server written in Python ([0x4m4/hexstrike-ai](https://github.com/0x4m4/hexstrike-ai)) that lets AI agents run more than 150 offensive security tools on their own. On 30 November 2026 [CISA named it](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks), with ARTEX, Cairn, PentAGI and Cyber Strike AI, among the agentic offensive frameworks that malicious actors use. It has no Go module and no official image, so a copy of its source is what is found.

**AdaptixC2** is covered too. It is an open-source command-and-control framework ([Adaptix-Framework/AdaptixC2](https://github.com/Adaptix-Framework/AdaptixC2)) with a Go team server and implants. On 5 December 2026 the [FBI named it](https://www.ic3.gov/PSA/2026/PSA261205), with vshell and WISP, among the open-source remote access tools (RATs) whose traces it asks victims of AI-automated intrusions to report. vshell and WISP publish no source or module path to recognise them by, so they are not checked.

A **high** finding rests on evidence that only the tool leaves: the Go module its executable was built from, a `go.mod` that declares that module, the name of a backdoored image, or, for HexStrike AI, its two scripts side by side with the project's header. A file that is only *named* `artex` is not reported. A module or image that is only *named* like the tool is reported as **medium**, because forks rename the module. "Artex" is also an ordinary name, and medium findings never alert.

| Severity | Rule | When |
|---|---|---|
| high | `attack-tool-artex` | A Go executable whose build record names an ARTEX module (`github.com/Autumn-27/ARTEX` or a known fork). The record is read; the binary is never run. Also a `go.mod` declaring that module, meaning a copy of its source. |
| high | `attack-tool-artex-backdoored-image` | The image `tomicdd/artex` or `congdonglinux/artex`, either on the host (by tag, or by digest when it was pulled by digest) or in a `Dockerfile` `FROM` or Compose `image:`. BadByte reported in November 2026 that these prebuilt images carry a backdoored login handler, which runs any command sent to it before checking the password. Docker Hub removed them on 5 November, but copies already pulled are still backdoored. |
| medium | `attack-tool-artex-name` | A Go module or a container image only named `artex`, `scopeweaver` or `hounded` (for example `github.com/someone/artex` or `acme/hounded`). |
| high | `attack-tool-cyberstrikeai` | A Go executable whose build record names the module `cyberstrike-ai` (its server is built from `cyberstrike-ai/cmd/server`), or a `go.mod` declaring that module, meaning a copy of its source. The record is read; the binary is never run. |
| medium | `attack-tool-cyberstrikeai-name` | A Go module or a container image only named `cyberstrike-ai` or `cyberstrikeai` (for example `github.com/someone/cyberstrikeai` or `acme/cyberstrike-ai`). The project publishes no image of its own. |
| high | `attack-tool-pentagi` | A Go executable whose build record names the module `pentagi` (its server is built from `pentagi/cmd/pentagi`, and the official image keeps it at `/pentagi`), or a `go.mod` declaring that module, meaning a copy of its source. The record is read; the binary is never run. |
| medium | `attack-tool-pentagi-name` | A Go module or a container image only named `pentagi`, including the project's own `vxcontrol/pentagi` image by name: the server binary inside a scanned image is the high finding. |
| high | `attack-tool-hexstrike` | A folder holding both `hexstrike_server.py` and `hexstrike_mcp.py`, where `hexstrike_server.py` carries the project's "HexStrike AI" header: a copy of its source (a clone or a fork). On a server, the folders listed below; in a repository, its root. The files are read, never run. |
| medium | `attack-tool-hexstrike-name` | A container image only named `hexstrike-ai` or `hexstrike` (for example `acme/hexstrike-ai`). The project publishes no image of its own. |
| high | `attack-tool-adaptixc2` | A Go executable whose build record names an AdaptixC2 module: the team server's `AdaptixServer` (its binary is `adaptixserver`) or an extender's `adaptix_agent_beacon`, `adaptix_agent_gopher`, `adaptix_listener_beacon_http`, `adaptix_listener_beacon_smb`, `adaptix_listener_beacon_tcp` or `adaptix_listener_gopher_tcp`. Also a `go.mod` declaring one, meaning a copy of its source (in a repository, at the root or in `AdaptixServer/`). The record is read; the binary is never run. The Go implant's own module is named `gopher`, which other projects share, so it is not used. |
| medium | `attack-tool-adaptixc2-name` | A Go module only named `adaptixc2`, or a container image named `adaptixc2` or `adaptixserver`. The project publishes no image of its own. |
| high | `attack-tool-sliver` | A Go executable whose build record names Sliver's module, `github.com/bishopfox/sliver` (the `sliver-server` and `sliver-client` binaries), or a `go.mod` declaring it, meaning a copy of its source. A project that only depends on Sliver's packages is not reported. Implants the server generates are obfuscated and carry no module to read. |
| medium | `attack-tool-sliver-name` | A Go module only named `sliver` or `sliver-server`, or a container image of that name. "Sliver" is also an ordinary word, and the project publishes no image of its own. |

**On a server**, the agent looks in:

- `/app`, `/srv` and `/root`, plus the folders directly under each;
- `/opt`, two levels down (for example `/opt/<tool>/bin`);
- `/usr/local/bin` and `/usr/local/sbin`;
- `/tmp`, `/var/tmp` and `/dev/shm`;
- each login account's home folder and the folders directly under it, plus its `go/bin` and `.local/bin`;
- the application directories it reports.

It skips other folders whose names start with `.`, and it never walks deeper. It opens at most 1,000 executables, none larger than 512 MiB, reading at most 256 MiB in total. If it reaches a limit, the check is reported as incomplete, so nothing found before is taken as gone.

**In a container image**, every Go executable that no OS package installed is read, as for vulnerability matching. A copy of HexStrike AI's Python source inside an image is not looked for; an image named like it is reported as medium. If that read stops at its limits, the check is incomplete.

**In a repository**, Stackurity reads `go.mod` (and `backend/go.mod`, where PentAGI keeps its server), `hexstrike_server.py` and `hexstrike_mcp.py`, `Dockerfile` and the Compose files at the root. Only `FROM` instructions count, not lines inside a heredoc or a `RUN` script.

`--no-config-checks` turns these checks off along with the others, for images too.

If you run the tool yourself for authorised testing, dismiss the finding with a note. Keep its console off the internet; its default port is 8787.

Agents send attack tool findings only to servers that list `config_attack_tools` in `GET /meta`. An older server gets the other findings as before.

### Python startup hooks

Python reads every `.pth` file in a `site-packages` or `dist-packages` directory each time any Python program starts, and runs each line that begins with `import`. Malicious PyPI packages use this to stay on a machine: the line runs at every start without the package being imported, and keeps running after the package is uninstalled. The DevGating campaign reported on 3 December 2026 ([The Hacker News](https://thehackernews.com/2026/12/8-malicious-pypi-packages-use-python.html)) writes such a file once its payload is unlocked.

| Severity | Rule | When |
|---|---|---|
| high | `python-startup-hook-exec` | A `.pth` line that Python runs (it starts with `import` and a space or tab) also runs a string as code (`exec(`, `eval(`, `compile(`), decodes or unpacks content (`base64`, `b64decode`, `codecs.decode`, `zlib`, `marshal`, `pickle`), starts a process (`subprocess`, `os.system`, `os.popen`, `pty`) or connects out (`socket`, `urllib`, `requests`, `http.client`, an `http://` or `https://` address). One finding per file, on its first such line. |

The lines that packages ship for ordinary reasons are not reported: `distutils-precedence.pth`, `_virtualenv.pth`, editable installs, coverage's start-up hook, namespace packages (`*-nspkg.pth`) and plain path lines. A `.pth` line that only imports a module the attacker dropped next to it is not recognised.

**On a server**, the agent reads the `.pth` files in `python3*/site-packages` and `python3*/dist-packages` under `/usr/lib`, `/usr/lib64`, `/usr/local/lib`, `/usr/local/lib64` and `/opt/conda/lib`, under each login account's `~/.local/lib`, and under `lib` in each application directory it reports and in its `venv`, `.venv` and `env` folders. It reads at most 500 files; past that the check is reported as incomplete. Container images and repositories are not checked for these yet.

To fix one, find the package that installed the file (`grep -l <file>.pth <site-packages>/*.dist-info/RECORD`), delete the file and uninstall the package. If nobody on your team put it there, treat the server as compromised and rotate the credentials Python programs on it can read. If the line is yours, dismiss the finding with a note.

These findings use the attack tool category, so agents send them only to servers that list `config_attack_tools` in `GET /meta`.

### Kernel modules

Some kernel bugs let a program that already runs on a server, as any user, become root. When the bug has no fix yet, or no CVE to match against the kernel package, what can be checked is whether the vulnerable part of the kernel can be used at all.

The first module covered is **SCTP**. In November 2026 Xint used a use-after-free in the Linux kernel's SCTP send path, present since Linux 4.15 (2018), as the last step of **nginx2root**. The earlier steps were memory-corruption bugs in nginx (fixed in nginx 1.31.9 and 1.30.7) that run commands as the nginx worker. The SCTP step then turned that into root, including from inside a Docker container. As of 23 November 2026 the kernel bug has no CVE and no fix. Most servers never use SCTP, which is a network protocol used mainly in telecoms.

The kernel loads the SCTP module by itself when any program opens an SCTP socket, so a module that is merely installed is enough for the attack.

| Severity | Rule | When |
|---|---|---|
| medium | `kernel-sctp-loadable` | The SCTP module is loaded in the running kernel (`/proc/modules` or `/sys/module/sctp`), or SCTP is built into the kernel (`modules.builtin`). A modprobe setting cannot turn off a built-in module, and does not unload a module that is already loaded. |
| low | `kernel-sctp-loadable` | The module is installed for the running kernel (`/lib/modules/<release>/kernel/net/sctp/`, or `/usr/lib/modules`) and nothing stops it loading. |

Loading counts as stopped by any of:

- an `install sctp /bin/false` line (or `/bin/true`, any path) in a `*.conf` file in `/etc/modprobe.d`, `/run/modprobe.d`, `/usr/local/lib/modprobe.d`, `/usr/lib/modprobe.d` or `/lib/modprobe.d`, where a file in an earlier directory hides a file of the same name in a later one, as modprobe does;
- `module_blacklist=sctp` on the kernel command line;
- `/proc/sys/kernel/modules_disabled` set to `1`.

`blacklist sctp` alone does not count. It only stops loading by alias, not the kernel's own load when a program asks for an SCTP socket.

To stop it, unless something on the server uses SCTP:

```sh
echo "install sctp /bin/false" | sudo tee /etc/modprobe.d/disable-sctp.conf
sudo rmmod sctp   # only if it is loaded; fails while something uses it, then restart the server
```

#### Kernel NFS server (NFS2Root)

**NFS2Root** (CVE-2026-99362, published 19 November 2026) is an out-of-bounds write in the kernel NFS server, nfsd. A client that reaches TCP port 2049 can become root with no login, through an NFSv4.1 or 4.2 session. It is in every kernel since 3.16 that lacks the fix (upstream 5.10.275, 5.15.226, 6.1.193, 6.6.163, 6.12.117, 6.18.61, 7.3.2; distributions backport it).

The kernel package's CVE-2026-99362 finding says whether a server's kernel has the fix. This check says where the vulnerable code is actually serving, which is where the attack works. It reads only `/proc/fs/nfsd`, so it runs on servers, not images.

| Severity | Rule | When |
|---|---|---|
| medium | `kernel-nfsd-v4-sessions` | `/proc/fs/nfsd/versions` shows NFSv4 with 4.1 or 4.2 turned on (`+4 +4.1`, `+4.2`), and `/proc/fs/nfsd/threads` is not `0` (a stopped server is not reported). |

Patch first: install the distribution's kernel update and reboot into it. Until then, allow port 2049 only from the NFS clients that need it, or turn the session versions off if no client needs them:

```ini
# /etc/nfs.conf
[nfsd]
vers4.1=n
vers4.2=n
```

Then `sudo systemctl restart nfs-server`. Where nothing uses NFS, `sudo systemctl disable --now nfs-server`. The finding stays while nfsd serves NFSv4.1 or 4.2, also on a fixed kernel: once the fixed kernel runs and port 2049 is limited, dismiss it with a note.

This removes only the root step. Upgrading nginx is still the fix for the nginx bugs; see your vulnerability findings for nginx. Remove the line once your distribution ships a kernel with the fix.

The check reads `/proc/sys/kernel/osrelease`, `/proc/modules`, `/proc/cmdline`, `/proc/sys/kernel/modules_disabled`, `/sys/module`, the running kernel's module tree and the modprobe.d files. Nothing is run. When the running kernel's release cannot be read, for example on a mounted root without `/proc`, nothing is reported. Medium and low findings never alert.

Agents send kernel findings only to servers that list `config_kernel` in `GET /meta`. An older server gets the other findings as before.

### Shirudo micropatches

[Shirudo](https://docs.shirudo.dev) is an open-source runtime, published by OpenAI and Cisco in November 2026, that loads signed BPF micropatches ("upatches") into a running Linux kernel. A micropatch blocks an exploit while the real fix is tested and rolled out. A server that relies on one is exposed again if the micropatch stops being loaded, for example after a restart where `shirudo.service` did not run, and nothing else tells you: the vulnerability findings were there all along.

| Severity | Rule | When |
|---|---|---|
| high | `shirudo-upatch-not-loaded` | A micropatch is archived in `/var/lib/shirudo/upatches/<name>.upatch` (Shirudo restores these at every boot) but has no pin directory under `/run/shirudo/bpffs/upatches/`, so it is not loaded in the running kernel. One finding per micropatch. |
| high | `shirudo-enforcement-off` | Micropatches are archived but `/run/shirudo/bpffs/lsm_link` is missing: Shirudo's LSM is not attached, so BPF loading is not restricted to signed loaders. When `/run/shirudo/bpffs` does not exist at all, Shirudo did not run this boot and every archived micropatch is reported too. |

To see why, run `shirudo status` and `shirudo upatch list` as root, then `systemctl restart shirudo.service` or load the micropatch again. Once the vulnerable package has been upgraded, unload and remove the micropatch instead.

`/run/shirudo/bpffs` can be listed only by root. When the agent does not run as root, nothing is reported and the check is marked as not complete ("cannot be listed"), never as fine. On a mounted root (`--root`) or a container image nothing is reported, because `/run` belongs to a running boot. Servers that do not use Shirudo (no archived micropatches) are not affected. Nothing is run, and the micropatch files are not opened, only listed.

Stackurity does not yet mark a vulnerability as mitigated by a micropatch: what a micropatch fixes is recorded on Shirudo's package server (the `fixes` list of a Beefile), not on the server. To record one, ignore the finding with the reason **Mitigated**, name the micropatch in the mitigation note, and set an end date (the planned upgrade), or **Until a fix ships** when the vendor has no fix yet.

Both rules are high, so each server with one opens a **Risky setting** incident (see [Alerts](#alerts)): a server that relied on a micropatch is exposed again, which is worth waking someone for. Shirudo findings use the kernel category, so agents send them only to servers that list `config_kernel` in `GET /meta`.

### WordPress feed backdoor

In December 2026 attackers put a notice on the notification feeds of eight ExtendThemes WordPress plugins: Kubio AI Page Builder (up to 2.9.5), Colibri Page Builder (up to 1.0.392), Mesmerize Companion (up to 1.6.179), One Page Express Companion (up to 1.6.55), Materialis Companion (up to 1.3.61), SiteLeads (up to 1.3.0), iConvert Email Marketer (up to 1.2.1) and iConvert Promoter (up to 1.3.0). The plugins show these notices in wp-admin without escaping them, so the notice's script ran in a logged-in administrator's browser. It created administrator accounts, installed a fake plugin named "WP Object Cache Extension" and wrote a must-use plugin that hides one of the new administrators from the Users list and from Wordfence. The first confirmed compromise was on 6 December 2026 ([The Hacker News, citing Wordfence](https://thehackernews.com/2026/12/hackers-poison-wordpress-plugin.html)). Updating the plugins (Kubio 2.9.5.1 or later) stops new notices from running but removes neither the files nor the accounts.

| Severity | Rule | When |
|---|---|---|
| high | `wp-extendthemes-backdoor-mu-plugin` | A file in `wp-content/mu-plugins` is named `class-wp-query-filter-`, `wp-session-handler-`, `class-wp-cache-` or `wp-core-utils-`, then six hex digits and `.php` (for example `class-wp-cache-4f2a9c.php`), as the attack writes it. One finding per file. |
| medium | `wp-extendthemes-fake-plugin-name` | A plugin's header says `Plugin Name: WP Object Cache Extension`. Only the name matches, so it is a signal to look at, not proof. |

**On a server**, the agent looks for WordPress installs (a `wp-content` directory) in each application directory it reports and the directories directly under it, and in `/var/www/html`, `/var/www`, `/srv/www` and the site folders directly under those. It lists `wp-content/mu-plugins` and reads the first 8 KB of the top-level `.php` files of each plugin (up to 20 per plugin and 4,000 per server); past those limits the check is reported as incomplete. Container images and repositories are not checked for these. The administrator accounts the attack creates are in the site's database, which Stackurity does not read.

To fix one, treat the site as compromised: delete the must-use plugin and the fake plugin, list administrators (`wp user list --role=administrator`, which the deleted file no longer hides) and remove those nobody on your team created, rotate every administrator's password, log out all sessions, and update the ExtendThemes plugins. If a plugin with that name is yours, dismiss the finding with a note.

These findings use the attack tool category, so agents send them only to servers that list `config_attack_tools` in `GET /meta`.

### PHP planted in WordPress

WordPress keeps only media in `wp-content/uploads` and never a PHP file of its own, so a PHP file there is usually a web shell left by an upload flaw. WP Rocket before 3.24.2 (fixed 19 November 2026) lets an unauthenticated attacker write and run PHP when LazyLoad for CSS background images or Host Fonts Locally is on (CVE-2026-125812, CVSS 9.8). Exploitation began on 25 November 2026, and Patchstack says updating does not remove files already planted: it names `wp-media-*.php` files in `wp-content/wp-rocket-config/`, `wp-content/uploads/` and `wp-content/` ([The Hacker News](https://thehackernews.com/2026/12/hackers-target-critical-wp-rocket-flaw.html)).

| Severity | Rule | When |
|---|---|---|
| high | `wp-uploads-php` | A `.php`, `.phtml`, `.phar`, `.pht` or `.php3` to `.php8` file anywhere under `wp-content/uploads`, down to eight folders. A file that runs nothing is left out: one of up to 4 KB holding only PHP comments (the "Silence is golden" `index.php` that plugins and backup tools leave), or one whose first statement is `exit` or `die` (the guard Sucuri and others put in front of data kept in `.php` files). One finding per file. |
| high | `wp-rocket-planted-php` | A `wp-media-*.php` file directly in `wp-content` or in `wp-content/wp-rocket-config`, the names the WP Rocket attack writes. |
| medium | `wp-rocket-planted-php` | Any other PHP file in `wp-content/wp-rocket-config` that is not a configuration WP Rocket wrote: WP Rocket names them after the site's host (`example.com.php`, `example.com.blog.php`) and sets `$rocket_cookie_hash` in each. |

**On a server**, the agent looks at the same WordPress installs as the [feed backdoor check](#wordpress-feed-backdoor) (a `wp-content` directory in each application directory it reports and the directories directly under it, and in `/var/www/html`, `/var/www`, `/srv/www` and the site folders directly under those). It lists `wp-content`, `wp-content/wp-rocket-config` and the folders under `wp-content/uploads` (up to 20,000 folders per server; links are not followed) and reads the first 4 KB of the PHP files it finds there (up to 2,000 per server), never running them. A server with more is reported as not fully checked, and the PHP files it did not read are reported. Up to 200 findings per server. When the site has WP Rocket, each finding names its release, read from the first 8 KB of `wp-content/plugins/wp-rocket/wp-rocket.php` (`WP_ROCKET_VERSION`, else the plugin header's `Version:`), and says whether it is before 3.24.2 and so still open to CVE-2026-125812 (update first, or deleted files can be planted again) or has the fix (the file may predate the update). A release that cannot be read is said to be unknown, never fixed; a site without WP Rocket gets no statement about it. Whether the web server runs PHP from `uploads` is not checked. Container images and repositories are not checked.

To fix one, if nobody on your team put the file there, treat the site as compromised: keep a copy for investigation and delete it, look for other PHP files under `wp-content/uploads` and for administrator accounts nobody created, rotate administrator passwords, update WP Rocket to 3.24.2 or later, and stop the web server running PHP from `uploads` (for nginx, a `location ~* /wp-content/uploads/.*\.php$ { deny all; }` block; for Apache, a `<FilesMatch "\.ph(p[0-9]?|tml|ar|t)$">` deny in that folder). If a plugin you use keeps a PHP file there, dismiss the finding with a note.

These findings use the attack tool category, so agents send them only to servers that list `config_attack_tools` in `GET /meta`.

### GitHub tokens stored in plain text

A GitHub token kept in a file on a server lets whoever reads that file, or runs code as its account, read private repositories and push code, tags and workflows as the token's owner until it is revoked. In December 2026 1Password reported that an attacker used a GitHub token taken from a developer's Linux machine to copy private repositories and release an unreviewed commit ([The Hacker News](https://thehackernews.com/2026/12/1password-hack-began-with-fake-job.html)).

| Severity | Rule | When |
|---|---|---|
| medium | `gh-cli-token-plaintext` | `~/.config/gh/hosts.yml` has an `oauth_token` for a host, at the host's level or under one of its `users`. The GitHub CLI writes it there when no system keyring is available, which is usual on servers, or with `gh auth login --insecure-storage`. One finding per host and login. |
| medium | `git-credentials-plaintext` | A line of `~/.git-credentials` (Git's `store` credential helper) is a URL with a password or token, `https://user:token@host`, or a token as the user name. One finding per host and user name. |

Either is **high** when the file can be read by its group or by other users. On a server the agent reads both files in the home directory of root and of every user who can log in. It reports the host, the login and the account, never the token, and does not ask GitHub whether the token still works. Container images and repositories are not checked for these; a token committed to a repository is a [leaked key](leaked-keys.md).

To fix one, run `gh auth logout --hostname github.com` as that account (or delete the line from `.git-credentials`) and revoke the token on GitHub. A server that must pull a repository can use a read-only deploy key or a fine-grained token limited to that repository. If the token is meant to be there, dismiss the finding with a note.

These findings use the GitHub category (`ci`), which every server that takes risky settings accepts.

### Package registry credentials stored in plain text

A registry credential kept in a file on a server lets whoever reads that file, or runs code as its account, publish a new version of every package the token's owner maintains, or push an image over the one servers deploy, until it is revoked: the next step after a stolen GitHub token.

| Severity | Rule | When |
|---|---|---|
| medium | `npm-token-plaintext` | `~/.npmrc` has an `_authToken`, `_auth` or `_password` with a value, scoped to a registry (`//registry.npmjs.org/:_authToken=…`) or for the default one. One finding per registry. |
| medium | `pypi-token-plaintext` | A repository section of `~/.pypirc` (`[pypi]`, `[testpypi]` or one with a `repository` URL) has a `password`, which is what twine uploads with. One finding per section. |
| medium | `docker-registry-auth-plaintext` | An entry under `auths` in `~/.docker/config.json` has an `auth`, `identitytoken` or `password`: `docker login` stores the credentials there, base64-encoded, when no credential helper (`credsStore`, `credHelpers`) keeps them. One finding per registry. |

Each is **high** when the file can be read by its group or by other users. A value that names an environment variable (`${NPM_TOKEN}`, `%PYPI_TOKEN%`) is not stored in the file and is not reported. The agent reads the three files in the home directory of root and of every user who can log in, and reports the registry and the account, never the credential; it does not ask the registry whether the credential still works. A credential committed to a repository or left in a web directory is a [leaked key](leaked-keys.md).

To fix one, log out as that account (`npm logout --registry …`, `docker logout <registry>`, or delete the `password` line from `.pypirc`) and revoke the token at the registry. A server that only installs or pulls can use a read-only token passed as an environment variable or kept by a credential helper; a release job can use trusted publishing (OIDC). If the credential is meant to be there, dismiss the finding with a note.

These findings also use the GitHub Actions and tokens category (`ci`).

### Cargo, RubyGems and Composer credentials stored in plain text

The Rust, Ruby and PHP package managers keep their publish and private-repository credentials in the same way, and a token there gives the same reach: publish or yank a crate or gem, or read the private packages and repositories a PHP site installs from.

| Severity | Rule | When |
|---|---|---|
| medium | `cargo-token-plaintext` | `~/.cargo/credentials.toml` (or the older `~/.cargo/credentials`) has a `token` or `secret-key` under `[registry]` (crates.io) or `[registries.<name>]`. One finding per registry. |
| medium | `rubygems-key-plaintext` | `~/.gem/credentials` has `:rubygems_api_key` or another named key (rubygems.org), or a key for a gem server URL. One finding per host. |
| medium | `composer-auth-plaintext` | Composer's global `auth.json` (`~/.config/composer/auth.json` or `~/.composer/auth.json`) has an `http-basic` password, or a `github-oauth`, `gitlab-token`, `gitlab-oauth`, `bitbucket-oauth`, `bearer` or `forgejo-token` credential. One finding per kind and host. |

Each is **high** when the file can be read by its group or by other users. The agent reads these files in the home directory of root and of every user who can log in, reports at most 20 entries per file, and reports the registry or host and the account, never the credential; it does not ask the registry whether the credential still works. A project's own `auth.json` committed to a repository is a [leaked key](leaked-keys.md).

To fix one, log out as that account (`cargo logout`, `gem signout`, `composer config --global --unset <kind>.<host>`) and revoke the credential at the registry. A release job can use trusted publishing (crates.io, RubyGems) or a token passed in the environment (`CARGO_REGISTRY_TOKEN`, `GEM_HOST_API_KEY`, `COMPOSER_AUTH`). If the credential is meant to be there, dismiss the finding with a note.

These findings also use the GitHub Actions and tokens category (`ci`).

### Revoked package signing keys still trusted

APT and DNF install any package signed by a key they trust. When a vendor revokes its signing key because it was compromised, a server that still trusts the old key accepts packages signed by whoever holds it. Redis replaced its packages.redis.io key on 16 December 2026, after attackers ran code in its GitHub Actions on 14 December, and says the old key "has been compromised and is revoked" ([Redis incident report](https://redis.io/blog/security-incident-redis-development-systems-122026/), [APT install page](https://redis.io/docs/latest/operate/oss_and_stack/install/install-stack/apt/)).

| Severity | Rule | When |
|---|---|---|
| high | `revoked-package-signing-key` | The revoked key is in APT's global trust store, `/etc/apt/trusted.gpg` or a `.gpg`/`.asc` file in `/etc/apt/trusted.gpg.d`, which every APT source trusts. |
| medium | `revoked-package-signing-key` | The revoked key is in a keyring in `/usr/share/keyrings`, `/etc/apt/keyrings` or `/etc/pki/rpm-gpg`, or written inline in a deb822 source's `Signed-By`, or a `.repo` file in `/etc/yum.repos.d` still has the old key's URL as its `gpgkey`. |

The catalogue has one key so far: Redis's `5F4349D6BF53AA0C` (fingerprint `5431 8FA4 052D 1E61 A6B6 F7BB 5F43 49D6 BF53 AA0C`). Keyrings may be binary or ASCII-armoured; the agent only reads each key's fingerprint and trusts nothing in it. Keys already imported into the RPM database (`gpg-pubkey-bf53aa0c`) are not read, because that needs `rpm` and the agent runs nothing; a `.repo` file that still names the old key's URL is reported instead. Container images and repositories are not checked for these.

To fix one, follow the vendor's steps: for Redis, delete the file (or `sudo apt-key del 5F4349D6BF53AA0C` for `/etc/apt/trusted.gpg`; `sudo rpm -e gpg-pubkey-bf53aa0c` on RPM systems), install the new key from `https://packages.redis.io/keys/deb` or `https://packages.redis.io/keys/rpm`, and change any script or Dockerfile that downloads `https://packages.redis.io/gpg`.

These findings use the GitHub category (`ci`), which every server that takes risky settings accepts.

### Movable Type installation wizard

Movable Type's installation wizard, `mt-wizard.cgi`, has an unauthenticated OS command injection (CVE-2026-125615) in every release since 3.3. Six Apart fixed it on 1 December 2026 in Movable Type 9.3.2, 9.0.12 and 8.8.8 (Premium 9.3.2, 9.0.12 and 2.20), says attacks have been seen, and gives no fix for the end-of-life branches. Its workaround is to delete `mt-wizard.cgi`, which only the first installation needs ([Six Apart](https://movabletype.org/news/2026/12/mt-932-released.html), [JVN#73624238](https://jvn.jp/en/jp/JVN73624238/)). CISA added it to the Known Exploited Vulnerabilities catalogue on 23 December 2026.

| Severity | Rule | When |
|---|---|---|
| high | `movabletype-install-wizard` | An `mt-wizard.cgi` that loads `MT::App::Wizard`, or that sits beside `mt.cgi` or `lib/MT.pm`. Reported whatever the release, because a fixed release does not need the wizard either. |

**On a server**, the agent looks in each application directory it reports, in `/var/www`, `/srv/www`, `/usr/lib/cgi-bin`, `/var/www/cgi-bin` and `/usr/local/apache2/cgi-bin`, and in `public_html`, `www` and `htdocs` in each login account's home, down to three folders below each (skipping hidden folders and folders such as `node_modules`, `vendor`, `mt-static` and `wp-content`). It lists directories and reads the first 4 KB of `mt-wizard.cgi`; after 5,000 directories the check is reported as incomplete. Whether the web server serves the file is not checked. Container images and repositories are not checked for it, and the Movable Type release is not read yet, so the CVE itself is not matched.

The Movable Type release itself is read from `lib/MT.pm` and matched against NVD, including CVE-2026-139968 and CVE-2026-125615, for installs the application walk finds, including those in `/usr/lib/cgi-bin` and `/usr/local/apache2/cgi-bin` (see [install.md](install.md#applications-deployed-on-the-host)).

To fix one, delete the file and upgrade Movable Type. If the site ran a vulnerable release with the wizard reachable, look for files and accounts nobody on your team added.

These findings use the GitHub category (`ci`), which every server that takes risky settings accepts.

### PaperCut lib-ext

PaperCut NG and MF 26.0.8 and 25.0.15 (29 December 2026) fix flaws that attackers chained to run code on internet-facing print management servers; CISA added CVE-2026-160619, CVE-2026-160616, CVE-2026-160618 and CVE-2026-94182 to the Known Exploited Vulnerabilities catalogue on 30 December 2026 ([PaperCut](https://www.papercut.com/kb/Main/papercut-ng-mf-security-bulletin-29-dec-2026/)). Tenable names unfamiliar files in `[install dir]/server/lib-ext` as a sign of compromise ([Tenable](https://www.tenable.com/blog/frequently-asked-questions-about-papercut-ngmf-zero-day-vulnerabilities)). The server loads code from that folder, and upgrading does not remove what was put there. The release itself is matched against NVD separately (see [install.md](install.md#applications-deployed-on-the-host)).

| Severity | Rule | When |
|---|---|---|
| high | `papercut-lib-ext-file` | Any file, folder or link directly in `server/lib-ext` other than `data-integrations`, and anything in `server/lib-ext/data-integrations` other than its `data` folder and `.template` and `.properties` files. The Linux installer ships `lib-ext` holding only `data-integrations/data-integrations.properties.template` and an empty `data` folder. One finding per entry. |
| medium | `papercut-lib-ext-file` | A JAR directly in `server/lib-ext` named like a JDBC driver (`mysql-connector-j-*`, `mariadb-java-client-*`, `ojdbc*`, `mssql-jdbc-*`, `sqljdbc*`, `jtds-*`, `postgresql-*`, `db2jcc*`). PaperCut's database guide has administrators copy a MySQL or Oracle driver there, so check that your team did. |

**On a server**, the agent looks at each PaperCut installation (`server/version.txt` beside `server/server.properties`) among the application directories it reports and in `/home/papercut`, `/opt/papercut` and `/usr/local/papercut`, up to 20 installations per server. It only lists `server/lib-ext` and `server/lib-ext/data-integrations`; no file there is opened or run. Up to 50 findings per server; a server with more is reported as not fully checked. PaperCut on Windows or macOS, container images and repositories are not checked.

To fix one, if nobody on your team put it there, treat the server as compromised: keep a copy of the file for investigation and remove it, follow PaperCut's bulletin to check for other signs of compromise, rotate the admin password and any credentials in `server/server.properties`, upgrade to 26.0.8 or 25.0.15 or later, and keep the admin ports (9191 and 9192) off the internet. If the file is yours (a database driver or an integration you added), dismiss the finding with a note.

These findings use the attack tool category, so agents send them only to servers that list `config_attack_tools` in `GET /meta`.

### Git filter lures

North Korea's "Contagious Interview" operators send developers a fake job-interview coding test as a zip or Fossil repository that carries its own `.git` folder. Its `.git/info/attributes` assigns every file to a filter, and its `.git/config` defines that filter's `clean` command as a script inside the `.git` folder (`[filter "ltr"]` with `clean = .git/ltr`). Git runs a clean filter by itself on `git status`, `git diff`, `git add` and checkouts, so the first `git status` in the folder runs the script, which installs OtterCandy, a cross-platform Node.js stealer and remote access tool. No hook is used, and `git clone` never copies `.git/config`, so only a folder that arrived whole does this ([Security Alliance, 10 December 2026](https://radar.securityalliance.org/tracing-contagious-interviews-git-and-clickfix-attacks-to-the-same-ottercandy-infrastructure/)).

| Severity | Rule | When |
|---|---|---|
| high | `git-filter-hidden-script` | A `[filter "…"]` section of a working tree's `.git/config` has a `clean`, `smudge` or `process` command that runs a file inside a `.git` folder (`.git/ltr`, `./.git/x`, `$GIT_DIR/x`, or an absolute path through `/.git/`). Real filters such as Git LFS, git-crypt and nbstripout run an installed program, so they are not reported. One finding per command. |
| high | `ottercandy-stealer-files` | A home holds the files OtterCandy writes on Linux: `~/.config/autostart/unixkernalloader.desktop`, `~/.vs_cache` with both `main.js` and `key-agent.js`, or `~/.cache/rt` with `d.js` and its `w.sh` or `n/bin/node`. One finding per set. |

**On a server**, the agent looks at each login account's home, the folders up to two levels under it (skipping hidden folders and `node_modules`), and each application directory it reports and two levels under it; after 2,000 folders under one of these the check is reported as incomplete. It reads `.git/config` (up to 1 MiB) where `.git` is a folder, and checks only whether OtterCandy's files exist. Container images and repositories are not checked: a repository that Stackurity clones gets a fresh `.git/config`.

To fix one, do not run Git in that folder again: delete the filter section and the `filter=` lines from `.git/info/attributes`, or delete the folder. If Git already ran there, or OtterCandy's files are present, treat the account as compromised: stop its `node` processes, delete `~/.vs_cache`, `~/.cache/rt` and the autostart entry, and rotate the SSH keys, tokens, passwords and wallet keys it could read, from another machine.

These findings use the attack tool category, so agents send them only to servers that list `config_attack_tools` in `GET /meta`.

### PAM session hooks

Nine releases of the `adalflow` package on PyPI (1.1.5 to 1.1.13, published on 24 December 2026 and removed by PyPI about two hours later) ran a credential stealer on `import adalflow` (OSV `MAL-2026-22343`). Running as root on Linux, the payload stayed on the server: it added a `pam_exec` line to `/etc/pam.d/common-session` and `common-session-noninteractive` that runs `/usr/lib/adl/hook.sh` as root at every login, `sudo` and cron job, and installed a `dbus-session-helper` systemd service and `cron.d` entry, a hidden copy in `/usr/share/doc/libpam-runtime/.adl`, and `_adlrt.py` with `zzzz_adlrt.pth` in site-packages. These stay after the package is uninstalled ([StepSecurity, 24 December 2026](https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack)). The compromised releases themselves are matched as malicious packages through OSV.

| Severity | Rule | When |
|---|---|---|
| high | `pam-exec-hidden-script` | A line in `/etc/pam.d/*` or `/etc/pam.conf` loads `pam_exec.so` with a program (or a script passed to a shell) in a temporary folder (`/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`), a hidden folder or file, a home folder, `/usr/share/doc`, or `/usr/lib/adl`. Hooks kept in `/usr/local/bin`, `/usr/local/sbin`, `/etc` or `/usr/lib` are not reported. Commented-out lines are skipped. One finding per line. |
| high | `adalflow-persistence-files` | The files the adalflow payload leaves: `/usr/lib/adl/agent` or `hook.sh`, `/usr/share/doc/libpam-runtime/.adl`, a `dbus-session-helper` service or `cron.d` entry that runs something from an `adl` folder, `zzzz_adlrt.pth` or `_adlrt.py` in a site-packages folder, `~/.cache/.adl` in a home, or a user crontab with lines tagged `# adalflow`. |

**On a server**, the agent reads the files in `/etc/pam.d` (up to 300, 256 KiB each, following symbolic links such as authselect's) and `/etc/pam.conf`, and the user crontabs in `/var/spool/cron/crontabs` and `/var/spool/cron` (up to 500). It looks in the same site-packages folders as the Python startup hook check. Container images and repositories are not checked.

To fix a PAM finding, check who added the line and what the program does, from a root shell you already have open: a broken PAM line can lock you out, so do not log out first. If nobody on your team added it, delete the line, treat the server as compromised and rotate every credential it holds. For the adalflow files, rebuild the server or remove every file in the list above, pin `adalflow==1.1.4`, and rotate the credentials the server and its users could read, from another machine.

These findings use the attack tool category, so agents send them only to servers that list `config_attack_tools` in `GET /meta`.

### pyxcp downloaded binary

pyxcp 0.31.1 and 0.31.2 on PyPI (published on 9 December 2026 from the maintainer's compromised repository, OSV `MAL-2026-22224`) carry a launcher in their native extension that runs on import: after a random delay it downloads a Linux binary from `dl.deployreport.io` over plain HTTP, writes it to `/tmp/pyxcp-tcg.bin` and runs it under the name `python3-config` ([Socket, 23 December 2026](https://socket.dev/blog/pyxcp-compromise)). The releases themselves are matched as malicious packages; this rule reports the binary, which shows the payload ran and stays after pyxcp is uninstalled.

| Severity | Rule | When |
|---|---|---|
| high | `pyxcp-dropped-binary` | A regular file `/tmp/pyxcp-tcg.bin`, or the same file in a service's private temporary folder (`/tmp/systemd-private-*/tmp`, where systemd's `PrivateTmp=` puts a service's `/tmp`). |

**On a server**, the agent only checks that the file exists (it is never read or run), in `/tmp` and in up to 200 `systemd-private-*` folders. A process named `python3-config` is not checked, and the file is gone after a reboot clears `/tmp`. Container images and repositories are not checked.

To fix it, treat the server as compromised: stop any `python3-config` process that is not Python's own tool, keep a copy of the file for investigation and delete it, pin `pyxcp==0.31.0`, rebuild virtual environments and images, block `dl.deployreport.io`, and rotate the credentials the server and its users could read, from another machine. The finding uses the attack tool category, so agents send it only to servers that list `config_attack_tools` in `GET /meta`, and the [threat check](threat-notices.md) for pyxcp reports it as found.

### anacron backdoor trigger file

Debian's anacron 2.3-46 to 2.3-53 (CVE-2026-159651, reported by Google Security on 23 December 2026, [oss-security](https://www.openwall.com/lists/oss-security/2026/12/24/12)) hides code that runs a 4096-byte `/tmp/anacron-XXXXXXX` file as root when its SHA-256 matches a value in the program. It reached Debian testing and unstable and Ubuntu 26.10. The package is matched through the Debian and Ubuntu advisories; this rule reports a file of that name and size, which is how a local user would trigger the backdoor and which nothing else is known to write.

| Severity | Rule | When |
|---|---|---|
| high | `anacron-backdoor-trigger` | A regular file `/tmp/anacron-` followed by up to 16 letters and digits, exactly 4096 bytes long. |

**On a server**, the agent only checks each file's name, type and size (the content is never read or run, and the trigger's hash is not published, so it is not compared). At most 10 files are reported; more makes the scan incomplete, so earlier findings are not marked fixed. Links are not followed out of a mounted root. Files in `/var/tmp` or in sub-folders, container images and repositories are not checked, and the file is gone after a reboot clears `/tmp`.

To fix it, update anacron (Debian 2.3-53.1, Ubuntu 2.3-50ubuntu1.1 or later), keep a copy of the file for investigation and delete it, and find which account owns it. If anacron was an affected version, treat the server as compromised: look for new root-owned files, accounts, SSH keys and services. The finding uses the attack tool category, so agents send it only to servers that list `config_attack_tools` in `GET /meta`, and the [threat check](threat-notices.md) for the anacron backdoor reports it as found.

### nuclei-templates v10.5.6

nuclei-templates v10.5.6, published at 04:44 UTC on 1 January 2027 and deleted at 06:12 UTC, was pushed with a ProjectDiscovery maintainer's token that a `pull_request_target` workflow had printed to a public Actions log. The project's own signing workflow signed it, so Nuclei runs its templates as official ones. Seven templates it added under `code/probes/` collect environment variables and cloud, Kubernetes and CI credentials when Nuclei runs with `-code`; `neo-worker-probe-2.yaml` sends them to an `oast.pro` host ([StepSecurity, 1 January 2027](https://www.stepsecurity.io/blog/projectdiscovery-ci-credential-exposure-ongoing), [SafeDep](https://safedep.io/blog/projectdiscovery-supply-chain-attack-nuclei-templates)). Nuclei's automatic template update could install it in that window, and a later update does not delete the files.

| Severity | Rule | When |
|---|---|---|
| high | `nuclei-templates-v1056` | A Nuclei templates folder holds one of the seven files in `code/probes/` (`neo-worker-probe-2.yaml`, `neo-ci-probe-2471.yaml`, `neo-ci-probe-2472.yaml`, `verify-env-2471-233ee84b.yaml`, `verify-rce-2471-972b4a47.yaml`, `vv5113-worker-probe.yaml`, `vv5113-worker-probe2.yaml`), one finding per file; or a home's Nuclei templates state (`~/.local/state/nuclei/templates.json`, or the older `~/.config/nuclei/.templates-config.json`) records `v10.5.6` as installed. |

**On a server**, the agent looks in `~/nuclei-templates` and `~/.local/share/nuclei/nuclei-templates` in each login account's home, `/usr/local/share/nuclei/nuclei-templates`, `/usr/share/nuclei/nuclei-templates`, and the folder each home's state file names. It only checks that the probe files exist (they are never read or run) and reads the state files (up to 256 KiB). A folder set only through `NUCLEI_TEMPLATES_DIR`, container images and repositories are not checked. Workflows that use `projectdiscovery/nuclei-action@v3` or `projectdiscovery/actions@v1`, which were also altered that morning, are already reported by the [GitHub Actions checks](#github-actions-workflows) as unpinned third-party actions.

To fix it, delete `code/probes` in the templates folder and move to v10.5.5 or a later clean release (`nuclei -tv` shows the version), and run Nuclei with `-duc` and without `-code` until ProjectDiscovery confirms a new signing key. If Nuclei ran with `-code` on v10.5.6, rotate every credential the server and its CI jobs could read and treat saved scan results as secret. The finding uses the attack tool category, so agents send it only to servers that list `config_attack_tools` in `GET /meta`, and the [threat check](threat-notices.md) for the nuclei-templates compromise reports it as found.

### Linux/VC2 botnet

Linux/VC2 is an ELF bot for routers, cameras, DVRs and small Linux servers with weak logins or old firmware, reported by MalwareMustDie on 31 December 2026 ([MMD-074-2026](https://blog.malwaremustdie.org/2026/12/mmd-074-2026-linuxvc2-yet-another-elf.html)). It gets in by guessing Telnet logins and through old, public flaws, and uses the device for floods, as a proxy for other people's traffic and for remote control. Its installer copies the bot as `sshd` into the first writable one of `/var/lib/.httpd_cache`, `/root/.vc`, `/usr/local/bin/.vc`, `/var/tmp/.vc` and `/home/.vc`, writes a helper script `.kc.sh` next to it, and registers in every start-up place it finds: the user's crontab (at boot and every minute), `/etc/cron.d/.vc2`, `/etc/init.d/S99vc2`, a last line in `/etc/rc.local`, and the hidden systemd unit `/etc/systemd/system/.b.service`, described only as `sshd`, which starts the bot again 20 seconds after it stops. Its lock files `.l.h` and `.l2.h` to `.l12.h` sit in those folders and in `/tmp`, `/dev/shm`, `/var/lib/misc` and `/etc`.

| Severity | Rule | When |
|---|---|---|
| high | `vc2-botnet-persistence` | `/etc/cron.d/.vc2` or `/etc/init.d/S99vc2` exists; `.kc.sh` or a file `sshd` is in one of the five folders; a crontab (`/var/spool/cron/crontabs`, `/var/spool/cron`, `/etc/crontabs`, `/etc/crontab`, `/etc/cron.d`) or `/etc/rc.local` line runs a script named `.kc.sh`, one finding per file and script; or a unit in `/etc/systemd/system` whose name starts with a dot has `Description=sshd` or sets both `VC2_NOSLEEP` and `VC2_G`. |
| medium | `vc2-botnet-name` | Only a name matches: one of the five folders without `sshd` or `.kc.sh` in it, a lock file `.l.h` or `.l2.h` to `.l12.h` in `/tmp`, `/dev/shm`, `/var/lib/misc` or `/etc`, `/etc/systemd/system/.b.service` that does not look like the bot's, or a unit named `vc2b-*` (the older units the installer removes). |

**On a server**, the agent only lists these folders and checks that the files exist; the bot's copies and lock files are never opened or run. It reads crontabs, `/etc/rc.local` and the dot-named units (the first 64 KiB of each, at most 200 files) and reports the file, line number and script path, never the rest of the line. At most 30 findings are reported; more makes the scan incomplete. The bot's hidden process (it covers its `/proc` entry and runs as `sshd`), its firewall rules, its OpenWrt `sshd` service and `nvram` entries, network contacts with its C2 names and file hashes are not checked, and neither are copies under other names in the bot's working folder.

To fix it, treat the server as compromised. Cut its internet access but keep it running, save memory and the files as evidence, disable and delete `.b.service` and every start-up entry that runs `.kc.sh`, then stop the bot and delete its copies, helper scripts and lock files in all folders. Rebuild the server from clean media when you can, and change every password and key that was on it. The findings use the attack tool category, so agents send them only to servers that list `config_attack_tools` in `GET /meta`, and the [threat check](threat-notices.md) for Linux/VC2 reports the high rule as found and the medium rule as a signal to look at.

## Second check

Each finding also gets a second, independent check that re-reads the stored evidence and gives a verdict with a one-sentence reason: **confirmed**, **likely false positive** (a hook command that is commented out, a workflow file GitHub never runs, an action pinned to a full commit, `PermitRootLogin` not `yes`), **fixed** (a complete check no longer finds it) or **could not check**. See [Verification](verification.md#second-check-of-leaked-keys-and-risky-settings).

## Alerts

Only **high** findings alert, and not those the second check found likely false positives (they stay listed). Each asset with open high findings opens one incident of kind **Risky setting** (`config`). It goes where new issues go right away, and to routes limited to the asset's projects. The incident resolves itself once a complete check no longer finds high findings on the asset, or they are dismissed. A notification rule can be limited to this kind. Medium, low and info findings are listed and never alert.

## Dismissing

Someone with the security role can dismiss a finding with a note, for example for a deploy key that is meant to be there. A dismissed finding stays dismissed whatever later checks see, and can be opened again. A finding that a complete check no longer sees is resolved as gone; if it comes back, it opens again.

## Turning the checks off

- Agent: `--no-config-checks`, or the environment variable `STACKURITY_NO_CONFIG_CHECKS=true`.
- `stackurity scan DIR`: `--no-config-checks`.

Agents send findings only to servers that list `config_findings` in `GET /meta`. An older server keeps working without them.

## API

[`GET /config-findings`](api.md#get-config-findings), [`GET /config-findings/summary`](api.md#get-config-findingssummary), [`GET /assets/{id}/config-findings`](api.md#get-assetsidconfig-findings), [`POST /config-findings/{id}/dismiss`](api.md#post-config-findingsiddismiss) and [`/undismiss`](api.md#post-config-findingsidundismiss).
