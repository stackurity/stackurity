import type { Article } from "./types";
import { PERMISSION_NOTES, permissionTable } from "../roles";

/*
 * Help centre content. Facts here mirror the code (cmd/stackurity, internal/*)
 * and docs/*.md; update both together.
 */
export const ARTICLES: Article[] = [
  // ---------------------------------------------------------------- Getting started
  {
    id: "getting-started",
    title: "Your first ten minutes",
    section: "Getting started",
    summary: "Create a project, add a server, repository or SBOM, see what it found, turn on alerts and invite people; then the Dashboard's setup checklist.",
    where: ["Dashboard"],
    keywords: "setup set up onboarding first run welcome checklist invite invitation getting started quiet first scan",
    body: [
      {
        p: "A new organisation's administrators start in **Set up Stackurity**. Each step can be skipped. Afterwards the Dashboard shows a setup checklist, with a few more steps, until an administrator hides it. Installations that already have assets never see it.",
      },
      {
        steps: [
          "**Create a project.** A name, and a description if you like. Use a project for a product, a client, an environment or a team.",
          "**Add a server or repo.** **A Linux server**: one install command, first results in about 2 minutes. **A code repository**: a token for your CI and a GitHub Actions step (or the `stackurity scan` command), first results on the next CI run. **Upload an SBOM**: a CycloneDX or SPDX file, first results in under a minute. Whatever you add here lands in the project.",
          "**First check.** The page counts what has arrived as it happens: agent connected, components found, issues found, fixes recommended. Vulnerability data is downloaded for the software found; until it has synced, the page says how many components wait for it.",
          "**Review fixes.** \"Your first check is done\": assets, components, issues and coverage, with a link to the top recommended fix.",
          "**Choose alerts.** Slack (**Add to Slack**, or a webhook) or email. Choose what to send right away (urgent issues, all new issues, or nothing) and a daily or weekly summary (or none). They cover this project only; fine-tune them later in [Integrations](/integrations).",
          "**Invite your team.** By email: they see this project with the permission you choose (or more, if you add it). They get a link that works once, for 7 days.",
        ],
      },
      { h: "A quiet first scan" },
      {
        p: "Connecting an asset never sets off alerts for what it already had. You get one message, for example \"commmerceblog connected: 1,676 packages checked, 412 issues found, 3 fixes need you\". Its existing issues raise no urgent alert, no Jira issue, no escalation and no overdue reminder, and summaries count them as found when it connected, not as new. Issues found after that alert as usual.",
      },
      { h: "Invitations" },
      {
        list: [
          "With an email channel under **Integrations**, the link is emailed through that mail server. Without one, the link is shown once for you to copy and send.",
          "An invitation says what they will see, like **Add user**: all projects and assets with one permission, or specific projects and assets, each with its own. A project's **Invite** starts with that project; **People ▸ Users ▸ Invite by email** starts with nothing chosen.",
          "Someone new creates their account from the link and sees what the invitation gives. Someone with an account signs in first, as the invited email address. Someone already in your organisation gets the access at once, without a link.",
          "Accepting never changes a role someone already has in your organisation, and keeps a higher role they already had on a project or asset.",
          "What it gives is checked again when they accept: a project archived, or an asset deleted or merged, since you sent it is skipped, and the page tells them. If nothing is left, the link does not work until you send a new invitation.",
          "Inviting someone again replaces their open invitation. **People ▸ Users** lists every invitation, and a project's page the ones that include it; either can withdraw one that was not used yet.",
        ],
      },
      { note: "Running the server yourself? See the install guide (docs/install.md) for the first start, the setup token and backups." },
      { h: "The checklist on the Dashboard" },
      {
        p: "Administrators see **Finish setting up** on the Dashboard, with how far you have got (\"3 of 8 done\") and a bar. Each step says why it is worth doing and what you get once it is done, and its button opens the page that does it. A step is ticked from what exists in the workspace, so doing it somewhere else counts too. If a step could not be checked just now, it says so instead of showing a tick.",
      },
      {
        table: [
          ["Step", "Why", "Ticked when"],
          ["Connect your first server", "See every package your servers run, and which have known vulnerabilities.", "At least one server reports."],
          ["Add your source repositories", "Catch vulnerable libraries in the code, before they reach a server.", "At least one repository is scanned."],
          ["Turn on vulnerability alerts", "New urgent issues reach Slack or email without anyone opening the Dashboard.", "An alert rule is on."],
          ["Set who owns what", "Each issue reaches the right person or team without being forwarded.", "At least one owner rule exists ([People ▸ Owners](/people/owners))."],
          ["Set how issues are prioritised and fixed", "Priorities and fix deadlines match how your team works.", "The [risk policy](/settings/risk-policy) has been saved, or (Pro) an automatic-fix policy exists."],
          ["Invite your team", "The people who fix things see their own issues.", "Someone was invited, or the organisation has another member."],
          ["Connect an AI assistant", "Ask what is installed and what to upgrade, in plain words.", "An assistant was connected."],
          ["Set up two-factor sign-in", "A leaked password alone cannot open your admin account.", "Your account has a passkey or an authenticator app."],
        ],
      },
      {
        p: "While there is no project yet, **Create a project** comes first. On Community, the policy step also shows that automatic fixes are part of Stackurity Pro; the step is ticked by the risk policy alone. Once every step is done, **Dismiss** removes the checklist; **Hide the checklist** removes it before then. Either hides it for every administrator in the workspace.",
      },
    ],
  },
  {
    id: "ai-assistants",
    title: "Connect an AI assistant",
    section: "Getting started",
    summary: "Ask Claude, ChatGPT, Cursor, VS Code, Windsurf, Gemini CLI or Replit what is installed, what is vulnerable and what to upgrade.",
    where: ["Administration", "Integrations", "AI assistants"],
    keywords: "ask stackurity in-app assistant chat panel ai assistant claude chatgpt cursor vs code copilot claude code windsurf gemini cli replit mcp connector model context protocol oauth connected assistants allow changes",
    body: [
      {
        p: "Stackurity is an MCP server: an AI assistant can read your inventory, issues and fixes as you, and, if you allow it, make changes for you, such as assigning or snoozing issues.",
      },
      {
        steps: [
          "Open [Integrations ▸ AI assistants](/integrations/ai-assistants) and copy the address shown there.",
          "Click your assistant's card and follow its steps. Cursor, VS Code and Replit have an install button; the others take the address as a custom connector or MCP server.",
          "Sign in to Stackurity when the assistant asks. Choose the organisation and what it can see. Tick **Allow changes** only if it should make changes for you. Click **Allow**.",
        ],
      },
      {
        p: "**Connected assistants**, on the same page, lists the assistants you allowed. Turn **Allow changes** on or off there, or click **Disconnect** to stop one at once.",
      },
      {
        note: "On a server you run yourself, assistants can sign in only once `STACKURITY_BASE_URL` is set to the server's public https:// address. Until then, the page shows how to run `stackurity mcp` on your own computer instead.",
      },
      { h: "Ask Stackurity, inside the dashboard" },
      {
        p: "Where your organisation has turned it on, the **Ask** button at the top of every page (Alt+K) opens an assistant that answers from your Stackurity data, with links to the issues, assets and fixes it used. It reads only what you can see, and changes nothing. The page you have open is its context; click **(remove)** to ask without it.",
      },
      {
        p: "An answer leads with a short **Recommendation**. **Why**, **Evidence** and **Alternatives and trade-offs** open on a click; **Data gaps** (what it could not check) starts open. Advisory ids and the issues and assets it names link to their pages, and **What Ask looked at**, under each answer, lists the lookups it made. A how-to answer (\"How do I add a server?\") is the steps from the Help article, with buttons to the page where you do it (**Open Add server →**) and to the article. Nothing in an answer is done for you: make any change on the linked pages.",
      },
      {
        p: "Before your first question it shows where your questions go (with Anthropic's API, to Anthropic in the United States) and what is sent: your question, the page you have open and the data the assistant reads, without colleagues' names or email addresses. Your conversations are kept 30 days (backups up to about 60), only you can read them, and **History** lets you delete them. Answers can be wrong: check the linked pages.",
      },
      {
        note: "Admins turn it on or off, see this month's use and delete everyone's conversations (without reading them) under [Integrations ▸ AI assistants](/integrations/ai-assistants).",
      },
    ],
  },
  {
    id: "what-is-stackurity",
    title: "What Stackurity does",
    section: "Getting started",
    summary: "An inventory of what runs where, matched against vulnerability and end-of-life data, grouped into actions.",
    where: ["Dashboard"],
    body: [
      {
        p: "Stackurity keeps an inventory of the software on your servers, repositories, container images and cloud services. It checks that inventory against public vulnerability data (OSV, CISA's Known Exploited Vulnerabilities list) and end-of-life dates (endoflife.date), and tells you what to fix first.",
      },
      { h: "How the pieces fit" },
      {
        steps: [
          "**Collect.** A small read-only agent on each server, a CI step for each repository, or a server-side integration reports what is installed. Nothing is changed on the server.",
          "**Evaluate.** Every installed package is compared with the advisories for its ecosystem. A match is a **finding**.",
          "**Prioritise.** Each finding gets a priority (P1–P4) from its severity, whether it is being exploited, the environment and exposure. Rules in the [risk policy](help:risk-policy) decide which are **SOS**.",
          "**Group into fixes.** [Fixes](help:action-plan) turns thousands of findings into a handful of jobs, such as “Install available security updates (917 issues)”. The **Dashboard** shows the few that need you now.",
          "**Alert and track.** Findings of the same vulnerability for the same team form an **incident**; incidents are sent to Slack, Teams, email or webhooks.",
          "**Verify.** The next collection shows the new versions and the findings resolve on their own.",
        ],
      },
      { h: "Finding your way" },
      {
        table: [
          ["Place", "What it holds"],
          ["Dashboard", "The landing page after you sign in, in four bands: **Security posture** (urgent and high-priority issues, known exploited, issues past their fix-by date, assets reporting, leaked keys to rotate, what was not checked and, for admins, secrets and credentials), **Needs your attention** (open SOS incidents, issues overdue or due today, approvals waiting, assets that stopped reporting; one button each), **Recommended actions** (the fixes to do first) and **Security trends** (issues opened against fixed per week, the 30-day open-issue line, deadlines met, and open issues by priority). Every number opens the list it counts."],
          ["Security", "What to do and what is wrong. **Fixes**: every fix, one card per change, most urgent first. **All issues**: each finding with filters. **Leaked keys**, **Automatic fixes** (the upgrades Stackurity applies for you, Pro), **Incidents** and **Checks** (Check again and their results)."],
          ["Environment", "What you run. **Assets** (servers, repositories, images and cloud services, and **Identity conflicts** when there are some), **Components** (and updates available), **Projects** and **Coverage** (with **Data sources**, the vulnerability feeds)."],
          ["Governance", "What was decided and proved. **Approvals** (requests to ignore issues) and **Reports and audit**: remediation outcomes, the evidence report and the audit log."],
          ["Administration", "How Stackurity is set up. **Integrations** (everything Stackurity connects to, the delivery log, stored credentials, API tokens, AI assistants and plugins), **People** (users, teams and owner rules), **Settings** (risk policy, fix grouping, VEX, automatic fix policies, plan and usage, single sign-on and jobs) and **Admin** (for instance administrators: workspaces, platform health, coverage gaps, stack packs, the licence and what's new)."],
        ],
      },
      { p: "The sidebar shows only what your role can open: People and Projects need the admin role (security users get their projects' notifications), Admin is for instance administrators. Each group heading opens and closes its items; the group of the page you are on opens by itself, and a closed group shows a count when something inside waits for you. **Collapse** at the bottom narrows the sidebar to icons. On a phone the menu is a bar at the bottom: Dashboard, Fixes, Assets and **More** (the other places by group, Help and feedback). Your workspace is at the top left, search in the middle, and your account menu (email, role, help, feedback, log out) at the top right." },
      { p: "**Search** (press `/` or Ctrl+K, ⌘K on a Mac, anywhere) first lists the **pages, settings and help articles** whose name or a word people use for them matches (type `sso`, `invite` or `api token` to jump straight there; only pages you can open are shown). It also finds vulnerability and advisory ids, packages (optionally with a version, such as `openssl 3.0.2`), assets, teams and people. Press Enter for the full results page. It starts with an **Overview**: how many matching components are installed, in how many versions and on how many assets, and how many open issues are critical or urgent (P1); select a figure to open that list. Then come **Components** (open one for every installed version and the assets it is on), **Vulnerabilities** (CVEs and other issues on your assets, with their severity), **Advisories** (public advisories that match but affect nothing here), then teams and people." },
      {
        note: "Stackurity runs on your own server and sends no telemetry. The only outbound calls are to the vulnerability feeds, your Git hosts and registries, the notification channels you configure, and [feedback](help:feedback) when you send it.",
      },
    ],
  },
  {
    id: "daily-workflow",
    title: "The daily workflow",
    section: "Getting started",
    summary: "Open the Dashboard, do the top fix, let the next check confirm it.",
    where: ["Dashboard"],
    body: [
      { p: "You don't need to read individual findings to make progress. Work from actions, not findings." },
      {
        steps: [
          "Open the **Dashboard**. **Security posture** says what is dangerous right now; **Needs your attention** lists what can't wait, each with one button; **Recommended actions** are the most urgent fixes, SOS first, then highest priority, then the number of issues each clears, each with the assets it touches and its effort. All of them are under [Fixes](/fixes). **Security trends**, at the bottom, says whether you are fixing issues faster than they appear.",
          "Click **How to fix** on the top card. The fix page says what and why in one sentence, where (the asset and files), and how: the command or upgrade to make, with a **Copy** button and a warning for major upgrades.",
          "Do the work on the server, then reboot if the asset shows **Reboot pending** (patched packages protect nothing until the process or kernel restarts).",
          "Press **I applied this** on the fix page. Its issues go to **In progress** and Stackurity asks for a fresh report. It never closes an issue by itself.",
          "The agent on the server reports within about a minute (agents 0.7 and newer ask every minute). The fix page then says **Passed**, **Partly fixed** (with what is left) or **Still open**. See [Check again](help:check-again).",
          "Fixed issues close on their own. An issue that comes back later is flagged **Regressed** (see [Regressed issues](help:regressed)).",
        ],
      },
      {
        p: "When a fix can't be applied yet, record why: **Snooze** it until a date or until a fix ships, or **Ignore** it with a reason, a scope and an expiry (see [Snooze and ignore](help:exceptions) and [Ignore issues](help:ignore-issues)). Engineers and viewers use **Ask to ignore**, which goes to the [approval inbox](help:approvals).",
      },
      { p: "Recommended actions also says how many issues it does not show and why (no fix in the standard updates yet, kernels that are not running, assets that are not production, lower priority, snoozed or ignored). Every number is a link to the list it counts. \"No fix in the standard updates\" means no fixed version is published yet, or the vendor publishes it only in a paid support subscription such as Ubuntu Pro; the fix page says what to do meanwhile." },
      { p: "Words with a dotted underline (SOS, incident, issue, fix) show their meaning when you point at them; the [Glossary](help:glossary) has the rest. Under the title, **vulnerability data updated** says when the newest data source last synced. A warning appears there when a source is out of date or failing; open [Data sources](/intelligence) to see which (see [Coverage, Intelligence feeds and gaps](help:coverage-intelligence))." },
      { p: "For alerts, someone on the team should check [Incidents](/incidents) (under **Security**) daily and acknowledge new ones, so escalations don't fire." },
    ],
  },
  {
    id: "glossary",
    title: "Glossary",
    section: "Getting started",
    summary: "Asset, component, finding, unique vulnerability, incident, action, SOS, KEV, EPSS, P1–P4, Ubuntu Pro, idle kernel, coverage, evidence.",
    keywords: "terms definitions vocabulary",
    body: [
      {
        table: [
          ["Term", "Meaning"],
          ["Asset", "Something that runs software: a host (server or VM), a repository, a container image, an application, a managed cloud service, or an SBOM."],
          ["Component", "A package or library with a version, e.g. `openssl 1.1.1f` or `lodash 4.17.15`. One component can appear on many assets."],
          ["Finding", "One vulnerability (or end-of-life issue) on one installed component on one asset. Kernels are the exception: the packages of one installed kernel version (image, modules, tools) share one finding per CVE, shown on the kernel image, and kernel headers get none."],
          ["Unique vulnerability", "A distinct CVE or advisory, however many packages it affects. This is the number people usually mean by “how many vulnerabilities”."],
          ["Fix (fix group)", "A set of findings that one piece of work resolves, such as installing security updates or upgrading the OS release. Earlier versions called it an action. See [Fixes](help:action-plan)."],
          ["Issue", "The word the dashboard uses for a finding."],
          ["Snooze", "Hide an issue until a date (stored as the **suppressed** state). See [Exceptions](help:exceptions)."],
          ["Incident", "Findings with the same vulnerability on assets owned by the same team, plus system problems (a stale feed, a server whose agent stopped reporting). Notifications are sent per incident."],
          ["Priority (P1–P4)", "How urgent a finding is, from a score: severity or CVSS, plus known exploitation, internet exposure, production, asset criticality and so on. P1 is the most urgent. Each priority has an acknowledge and fix deadline."],
          ["SOS", "A finding that matches one of the SOS rules in the risk policy, e.g. “known exploited in production”. SOS findings ignore quiet hours."],
          ["KEV", "CISA's Known Exploited Vulnerabilities catalogue: vulnerabilities attackers are actually using."],
          ["EPSS", "FIRST's Exploit Prediction Scoring System: the daily probability that a CVE is exploited in the next 30 days. Shown with each issue; at or above the risk policy's threshold it raises the priority."],
          ["Ubuntu Pro / ESM", "Canonical's paid subscription for commercial use (free for limited personal use) that publishes security fixes for releases past standard support and for the universe repository. Findings marked “no free fix” have a fixed build only there; the recommended action stays the free one: upgrade to a supported release, or install the update when Ubuntu publishes it. SUSE LTSS is treated the same way."],
          ["Idle kernel", "A kernel version that is installed but not running. Its vulnerabilities can't be exploited until it is booted, so they get a low priority and the action is to remove old kernels."],
          ["Reboot pending", "The host runs older code than is installed (the distro's reboot flag, or a newer kernel than the running one)."],
          ["Coverage", "What each collector checked, skipped or could not read. Findings only cover what was checked."],
          ["Not checked", "A component that was not checked for vulnerabilities, split by who acts: **needs you** (its version could not be read, or the agent may not read the application's files; each says what to do), **Stackurity doesn't support yet** (no vulnerability data for its ecosystem or distribution; nothing for you to do), **resolves on its own** (vulnerability data not synced yet) or **no published advisories** (nothing is known against that release; not counted). It is never treated as clean, and the asset's Inventory tab marks it."],
          ["Coverage state", "How far an asset's findings can be trusted: Healthy and recently evaluated, Stale intelligence, Failed collection, Unsupported, Partially evaluated or Awaiting verification. Shown on the asset page with the reasons."],
          ["Evidence report", "A printable patch-management summary for a period, for audits."],
          ["Exception", "A finding that was suppressed or risk-accepted by a security user, with a reason, optional mitigation and an expiry date."],
        ],
      },
    ],
  },
  {
    id: "feedback",
    title: "Send feedback to the Stackurity team",
    section: "Getting started",
    summary: "Report an issue, request a feature or ask a question from inside the app, with screenshots if they help, and follow it in My feedback.",
    where: ["Account menu", "Send feedback"],
    keywords: "feedback bug issue report feature request idea suggestion question contact support screenshot attachment video reference my feedback status",
    body: [
      {
        steps: [
          "Open your account menu (the round button with your initial, top right) and click **Send feedback**. On a phone it is also under **More** in the bottom bar.",
          "Choose **Issue**, **Feature request** or **Question**.",
          "Write a description (up to 5,000 characters).",
          "Optionally click **Add files** to attach screenshots, a screen recording or a PDF.",
          "Your email is filled in so the team can reply; clear it to send without one.",
          "Click **Send feedback**. You see “Thanks — your reference is FB-123.” with your item's reference number.",
        ],
      },
      { h: "Attachments" },
      {
        list: [
          "Up to 3 files: PNG, JPEG, WebP or GIF images, MP4 or WebM videos, and PDFs.",
          "Images and PDFs may be 10 MB each, videos 50 MB each, and 90 MB together.",
          "The server checks each file's content, not just its name, and refuses anything else.",
          "Images have their metadata (such as the location a photo was taken, and the camera) removed before they are sent. Videos and PDFs are sent as they are: a video recorded on a phone can carry where it was recorded.",
        ],
      },
      { note: "Screenshots may contain your data and will be sent to the Stackurity team. Crop or blur anything you don't want to share (host names, findings, emails) before attaching." },
      { h: "What is sent" },
      {
        list: [
          "The type of feedback, your description and any attachments.",
          "Your email address, only if it is in the form when you send.",
          "The path of the page you were on, such as `/findings/17`, without search terms or filters.",
          "Your browser and window size, such as “Chrome 131 on macOS, 1440x900”.",
          "The Stackurity version and edition.",
        ],
      },
      { p: "Nothing else: no findings, asset, host or workspace names (unless they are in your description or a screenshot), and not this installation's address. Your Stackurity server sends it, not your browser, and each send is recorded in the [audit log](/audit) as `feedback.send`." },
      { h: "Follow up in My feedback" },
      {
        p: "Each item gets a reference number such as `FB-123`; quote it if you write to the team about it. **My feedback** in your account menu (on a phone, under **More**) lists what you sent with its status: Received, Under review, In progress, Fixed (waiting for release), Released (with the version), Won't fix or Duplicate, and any note from the team. Statuses are checked with the Stackurity team's server when you open the page; if it can't be reached, the page says so and shows the last status it knew.",
      },
      { note: "Operators can send feedback somewhere else, or turn it off, with `STACKURITY_FEEDBACK_URL`. When it is off, the menu item is not shown." },
      { p: "For a security vulnerability in Stackurity itself, follow the security policy (SECURITY.md in the repository) instead of using feedback." },
    ],
  },

  // ---------------------------------------------------------------- Adding servers and sources
  {
    id: "add-server",
    title: "Add a server",
    section: "Adding servers and sources",
    summary: "Create a one-time install command in the dashboard and run it on the new Linux or Windows server or Mac. Admins only.",
    where: ["Environment", "Assets", "Add server"],
    keywords: "add server new server install command enroll enrollment code curl sudo agent linux systemd windows powershell service onboarding project missing not showing",
    body: [
      {
        p: "The quickest way to add a Linux or Windows server is a one-time install command. It installs the same read-only `stackurity` agent as a manual install, without creating a token or setting up a service by hand.",
      },
      {
        steps: [
          "Open [Assets](/assets) and click **Add server** (admins only).",
          "If you use projects, choose the **Project** the server goes into. The project you are looking at in the project picker, or your only project, is already chosen. The server and the apps found on it are added to it, so everyone working on the project sees them. A server in no project is seen only by people who see all projects.",
          "Optionally enter a **Label** (e.g. `web servers`) and an **Environment** (e.g. `production`; production counts towards priority).",
          "**Also check websites and apps on this server** is ticked by default: the agent looks in /srv, /var/www, /opt, /app and home directories for sites and apps (including WordPress sites, whose WordPress core version is read from `wp-includes/version.php` and checked for end of life and for missing security releases on its branch; its plugins and themes are listed with their latest release on wordpress.org, but their vulnerabilities are not matched yet), and lists the libraries they use: what npm, pip and Composer installed, and front-end libraries such as jQuery or Bootstrap that a site loads from a CDN or keeps a copy of (copies WordPress itself maintains are reported with inferred confidence, so their issues show as needs validation). In a compiled app (a webpack, Vite or Next.js build, or a Flutter web build) it reports the libraries whose licence banner, version constant or source map names their release, and the Flutter engine revision; the rest of a bundle cannot be identified, and the app says so under coverage instead of showing no components. It only reads. Under **Application directories**, add apps that live somewhere else, one per line, e.g. `/data/shop`.",
          "Under **Options**, set how many servers the code can enroll (default 1) and how long it is valid (default 24 hours).",
          "Click **Create install command**, choose the **Linux** or **Windows** tab, and copy the command. The code in it is shown only once.",
          "On Linux, run it as a user with sudo. On Windows, run it in PowerShell opened with **Run as administrator**.",
        ],
      },
      { code: "curl -fsSL https://stackurity.example.com/install/agent.sh | sudo STACKURITY_ENROLL_CODE=… sh", label: "Install command for Linux" },
      {
        code: "[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; $env:STACKURITY_ENROLL_CODE = '…'; irm https://stackurity.example.com/install/agent.ps1 | iex",
        label: "Install command for Windows (PowerShell as administrator)",
      },
      { h: "What it does on Linux" },
      {
        list: [
          "Downloads the agent from your Stackurity server (Linux amd64 or arm64) and verifies its checksum.",
          "Creates an unprivileged `stackurity` user and enrolls the server with the code.",
          "Installs a hardened systemd service that reports every 6 hours. Running the command again upgrades the agent.",
          "The agent only reads what is installed. It never installs or changes software.",
        ],
      },
      { h: "What it does on Windows" },
      { p: "See [Add a Windows server](help:windows-hosts)." },
      { h: "What the agent reads and sends", id: "agent" },
      {
        list: [
          "**Reads and sends:** the server's name and machine ID, its operating system version, packages and installed programs, and on Linux and macOS runtimes such as Node.js or Python installed outside the package manager: their names, versions and where they were found (for rpm packages also the ID of the key that signed each, and the enabled module streams), not file contents. Websites and apps and their libraries (on by default), and the images of running Docker containers (only if ticked).",
          "**Keys and passwords** written into those apps' files are reported by file, line, setting and kind of key, with a fingerprint and, for a key, a masked preview such as `sk_live_…4f2a`. The value itself never leaves the server. `--no-leaks` (or `STACKURITY_NO_LEAKS=true`) turns this off.",
          "**Changes nothing:** it never installs, removes or changes software. Automatic fixing is a separate paid feature (Pro) for Linux that needs the agent to run as root with `--remediate`, a token an admin binds to that server, and an allowlist file on the server itself; the install command never turns it on.",
          "**Runs as** its own unprivileged account: `stackurity` on Linux, `_stackurity` on macOS, `NT SERVICE\\StackurityAgent` on Windows. Only the install needs root or an administrator. Checking Docker containers gives it the Docker socket, which is equivalent to root.",
          "**Connects to** this Stackurity server only, over HTTPS unless you allow plain HTTP: no telemetry and no update checks. Each pull request checks this by running the agent against a server that records every connection.",
          "**Reports** when it starts and every 6 hours. In between, about once a minute, it asks the server whether someone pressed **Check again**.",
          "`stackurity agent --once --output -` prints what it collects without sending it.",
        ],
      },
      { h: "Remove the agent", id: "uninstall" },
      {
        code: `sudo systemctl disable --now stackurity-agent
sudo rm -f /etc/systemd/system/stackurity-agent.service /usr/local/bin/stackurity
sudo systemctl daemon-reload
sudo rm -rf /etc/stackurity
sudo userdel stackurity`,
        label: "Remove the agent on Linux",
      },
      { code: "curl -fsSL https://stackurity.example.com/install/agent-macos.sh | sudo STACKURITY_UNINSTALL=1 sh", label: "Remove the agent on macOS" },
      {
        code: "[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; $env:STACKURITY_UNINSTALL = '1'; irm https://stackurity.example.com/install/agent.ps1 | iex",
        label: "Remove the agent on Windows (PowerShell as administrator)",
      },
      { p: "**Add server** shows these commands with your server's address. The server stays under **Assets** until you delete it there, and its token works until you revoke it under **Integrations → API tokens**." },
      { h: "Requirements" },
      {
        list: [
          "Linux with systemd, and root or sudo; or 64-bit Windows Server 2016 or later (or Windows 10 or 11), and PowerShell run as administrator.",
          "Outbound HTTPS from the server to the Stackurity dashboard.",
        ],
      },
      {
        warn: "If the dashboard is reached over plain HTTP (not localhost), the installer refuses unless `STACKURITY_ALLOW_HTTP=1` is added, and the command shown includes it. Prefer HTTPS, or [an SSH tunnel](help:ssh-tunnel) to a local port.",
      },
      { h: "Afterwards" },
      {
        list: [
          "The server appears under **Assets** within a minute, in the project you chose; applications appear as their own assets linked to it. A server already enrolled in no project: switch the project picker to **All projects**, open **Assets → Not in a project**, then add it to a project from the project's page.",
          "Unused codes are listed under **Pending install codes** on the same page until they expire or are used up. **Revoke** one you no longer need; servers that already enrolled keep reporting.",
          "For many servers at once (cloud-init, Ansible, Terraform, an SSH loop or DigitalOcean), see [Add many servers](help:add-many-servers).",
          "For a Mac, see [Add a Mac](help:macos-hosts). To install by hand, see [Add a Linux server manually](help:add-linux-server), [Add a Windows server](help:windows-hosts) and docs/install.md.",
        ],
      },
    ],
  },
  {
    id: "add-many-servers",
    title: "Add many servers",
    section: "Adding servers and sources",
    summary: "Create a fleet code for up to 1,000 servers and install with cloud-init, Ansible, Terraform or an SSH loop. List DigitalOcean droplets and see which are not covered. Admins only.",
    where: ["Environment", "Assets", "Add server", "For many servers"],
    keywords: "fleet many servers bulk rollout cloud-init user data ansible playbook terraform user_data ssh loop digitalocean droplets tag enrollment code",
    body: [
      {
        p: "A **fleet code** is an install code made for a rollout: you choose how many servers it may enroll (up to 1,000) and how long it is valid (up to 90 days). Each server exchanges it for its own collector token, so no long-lived token goes into user data, a playbook or a script.",
      },
      {
        steps: [
          "Open [Assets](/assets), click **Add server**, then **For many servers**.",
          "Enter **How many servers** and **Valid for (days)**, and optionally a label, project, environment and application directories.",
          "Click **Create fleet code**. The code is shown once, with snippets for cloud-init, Ansible, Terraform and an SSH loop. Copy the one you need.",
          "Run it. Servers that already have the agent skip enrollment, so running a snippet twice is safe.",
        ],
      },
      { h: "Watching the rollout" },
      {
        list: [
          "**Fleet codes** on the same page lists each code with how many servers it has enrolled. **Show servers** lists which hosts used it, from which address and when.",
          "**Revoke** stops a code at once. Servers that already enrolled keep reporting; revoke their tokens under **Integrations → API tokens** if needed (the list shows each token's prefix).",
          "Up to 60 servers enroll per minute with one code. Servers over the limit wait and try again on their own.",
        ],
      },
      {
        warn: "Treat a fleet code like a password until it expires: anyone who has it can enroll machines into your organisation. Keep the count and expiry close to what you need, and revoke it when the rollout is done. Cloud user data can be read from inside the machine and is kept in Terraform state.",
      },
      { h: "DigitalOcean" },
      {
        list: [
          "Under **DigitalOcean**, add an API token with read access to droplets (a custom token with `droplet:read` is enough). It is stored encrypted and never shown again.",
          "The list shows each droplet with its region and tags, and whether an agent reports from it (matched by hostname, or by the address it enrolled from).",
          "Tick the droplets to cover and click **Create commands**: you get a fleet code sized for them, an SSH command for each droplet, and one loop for all of them.",
          "For new droplets, add the cloud-init snippet as user data when you create them and give them a tag so the list shows them. A tag alone installs nothing.",
        ],
      },
      {
        note: "Stackurity does not install on droplets itself. DigitalOcean has no API to run a command on an existing droplet, and connecting to your servers over SSH would give Stackurity root access to them. You run the commands with the access you already have.",
      },
    ],
  },
  {
    id: "add-linux-server",
    title: "Add a Linux server manually",
    section: "Adding servers and sources",
    summary: "Create a collector token, install the agent binary, run it as a systemd service. Repeat for each server.",
    where: ["Administration", "Integrations", "API tokens"],
    keywords: "add server second server more servers agent install host token systemd collector manual",
    body: [
      { note: "Most servers are easier to add with a one-time install command: see [Add a server](help:add-server). Use these steps when you can't run the installer." },
      {
        p: "Every server runs the same small `stackurity` agent. It reads `/etc/os-release` and the dpkg, rpm or apk database, plus runtimes installed outside the package manager, and sends the list to Stackurity. It runs as an unprivileged user and never installs or changes software.",
      },
      { h: "1. Create a collector token (once)" },
      {
        steps: [
          "Go to **Integrations ▸ API tokens**.",
          "Under **Create token**, enter a name such as `servers`, choose role **collector (submit observations only)**, and leave the expiry empty (or set hours).",
          "Click **Create token** and copy the token (it starts with `stk_`). It is shown only once.",
          "You can use one collector token for all servers, or one per server so you can revoke them separately. Only admins can create collector tokens.",
        ],
      },
      { p: "Admins can also create one on the server: `docker compose exec stackurity stackurity admin create-token --name servers` (add `--ttl 8760h` for a one-year expiry)." },
      { h: "2. Get the agent binary" },
      {
        list: [
          "From a release, when one is published: download `stackurity_<version>_linux_amd64` (or `_linux_arm64`) and verify `SHA256SUMS` with cosign as described in docs/security-audit.md.",
          "Or copy it from your Stackurity server's container (same CPU architecture; the binary is static): `docker compose cp stackurity:/usr/local/bin/stackurity ./stackurity`, then `scp` it to the new server.",
          "Or build it from source: `make build` produces `bin/stackurity` (needs Go and Node.js).",
        ],
      },
      { h: "3. Install it on the new server (as root)" },
      {
        code: `install -m 0755 stackurity /usr/local/bin/stackurity
useradd --system --no-create-home --shell /usr/sbin/nologin stackurity
install -d -m 0750 -o stackurity /etc/stackurity
printf '%s\\n' 'stk_...' > /etc/stackurity/token
chown stackurity /etc/stackurity/token && chmod 600 /etc/stackurity/token`,
        label: "Install the agent",
      },
      { h: "4. Run it every 6 hours with systemd" },
      {
        code: `# /etc/systemd/system/stackurity-agent.service
[Unit]
Description=Stackurity inventory agent
After=network-online.target

[Service]
User=stackurity
Environment=STACKURITY_SERVER=https://stackurity.example.com
Environment=STACKURITY_TOKEN_FILE=/etc/stackurity/token
Environment=STACKURITY_ENVIRONMENT=production
ExecStart=/usr/local/bin/stackurity agent --interval 6h
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target`,
        label: "systemd unit",
      },
      {
        list: [
          "`STACKURITY_SERVER` is the dashboard URL. If the server is only reachable over SSH, see [Connect over an SSH tunnel](help:ssh-tunnel).",
          "`STACKURITY_ENVIRONMENT` (or `--environment`) labels the asset, e.g. `production` or `staging`. Production counts towards priority and SOS.",
          "`--interval` sets how often it reports (default `6h`).",
          "With `ProtectHome=yes` the agent can't see per-user installs such as `~/.nvm`; use `ProtectHome=read-only` to include them.",
        ],
      },
      { code: "systemctl daemon-reload\nsystemctl enable --now stackurity-agent\njournalctl -u stackurity-agent -n 20", label: "Start it" },
      { h: "5. Check it arrived" },
      {
        steps: [
          "The log shows a line like `asset 7: 1834 observations stored (collection 12, 0 removed), new asset`.",
          "Open **Assets**. The server is listed under its hostname.",
          "Open it, click **Edit** under *Ownership & context* and set the owner team, criticality and whether it is internet exposed. These change priorities.",
          "Findings appear within a few minutes; the first download of a vulnerability feed for a new OS can take longer.",
        ],
      },
      { h: "Troubleshooting" },
      {
        list: [
          "`stackurity diagnostics --server https://… --token-file /etc/stackurity/token` checks connectivity, authentication and version.",
          "`stackurity agent --once -o -` prints exactly what would be sent, without sending it.",
          "“no token: set STACKURITY_TOKEN or --token-file”: the token file path is wrong or unreadable by the agent user.",
          "If two servers share a cloned machine-id they can merge into one asset; an admin resolves that under [Identity conflicts](help:admin-tools).",
        ],
      },
    ],
  },
  {
    id: "ssh-tunnel",
    title: "Connect a server over an SSH tunnel",
    section: "Adding servers and sources",
    summary: "When the dashboard isn't exposed to the internet, run the agent through a restricted SSH port forward (useful when the server has no public address).",
    keywords: "tunnel ssh port forward private network firewall",
    body: [
      {
        p: "If Stackurity listens only on the server's localhost (for example on `127.0.0.1:8180`), an agent on another machine can reach it through an SSH port forward. Use a dedicated account that can do nothing except forward that one port.",
      },
      {
        steps: [
          "On the Stackurity server, create a tunnel-only user with no shell, and add the agent host's public key to its `authorized_keys` with restrictions: `restrict,port-forwarding,permitopen=\"127.0.0.1:8180\" ssh-ed25519 AAAA… agent@host`.",
          "On the agent host, create an SSH key for the tunnel (no passphrase, readable only by root).",
          "Add a systemd unit that keeps the tunnel open (below).",
          "Point the agent at the local end: `Environment=STACKURITY_SERVER=http://127.0.0.1:8180`, and add `After=stackurity-tunnel.service` and `Wants=stackurity-tunnel.service` to the agent unit.",
          "Start both units and check the asset appears under **Assets**.",
        ],
      },
      {
        code: `# /etc/systemd/system/stackurity-tunnel.service
[Unit]
Description=SSH tunnel to Stackurity
After=network-online.target

[Service]
ExecStart=/usr/bin/ssh -N -i /root/.ssh/stackurity_tunnel \\
  -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \\
  -L 127.0.0.1:8180:127.0.0.1:8180 stackurity-tunnel@stackurity.example.com
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target`,
        label: "Tunnel unit",
      },
      { note: "Traffic inside the tunnel is plain HTTP to localhost, which is fine because SSH encrypts it. Don't open the dashboard port in the firewall for this." },
    ],
  },
  {
    id: "windows-hosts",
    title: "Add a Windows server",
    section: "Adding servers and sources",
    summary: "One PowerShell command installs the read-only agent as a Windows service. It reads the OS build and installed programs from the registry.",
    where: ["Environment", "Assets", "Add server"],
    keywords: "windows powershell service install command enroll registry irm iex administrator uninstall scheduled task",
    body: [
      {
        p: "On Windows the agent reads the OS build and the installed programs as “Apps & features” shows them. It only reads. Windows Update hotfixes and Microsoft Store apps are reported as unsupported coverage for now; remediation and application directories are Linux-only.",
      },
      {
        steps: [
          "Open [Assets](/assets), click **Add server** and create an install command (admins only), as in [Add a server](help:add-server).",
          "Choose the **Windows** tab and copy the command. The code in it is shown only once.",
          "On the server, open PowerShell with **Run as administrator** and paste the command.",
          "Check the server appears under **Assets** with its Windows release and build.",
        ],
      },
      {
        code: "[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; $env:STACKURITY_ENROLL_CODE = '…'; irm https://stackurity.example.com/install/agent.ps1 | iex",
        label: "Install command (PowerShell as administrator)",
      },
      { note: "The first statement turns on TLS 1.2, which Windows PowerShell on Windows Server 2016 does not offer by default. `irm … | iex` runs the script as text, so the execution policy does not block it. Read the script first if you prefer: it is at /install/agent.ps1 on your Stackurity server." },
      { h: "What it does" },
      {
        list: [
          "Refuses to run unless PowerShell is elevated.",
          "Downloads the agent from your Stackurity server (Windows x64), checks its SHA-256 and installs it to `C:\\Program Files\\Stackurity`.",
          "Exchanges the code for a collector token, saved in `C:\\ProgramData\\Stackurity`. Only the agent's account and Administrators can read it.",
          "Registers the **StackurityAgent** service. It runs as its own virtual account (`NT SERVICE\\StackurityAgent`): no password, no interactive sign-in, no privileges beyond reading, and it cannot write to disk. It starts at boot and reports every 6 hours.",
          "Its output goes to the Application event log, source `StackurityAgent`.",
        ],
      },
      { h: "Upgrade and removal" },
      {
        list: [
          "To upgrade, run the same command without the code part, in PowerShell as administrator.",
          "To remove the agent, its service and its token, run the command below. Then delete the host under **Assets** and revoke its token under **Integrations ▸ API tokens** if you no longer need them.",
        ],
      },
      { code: "$env:STACKURITY_UNINSTALL = '1'; irm https://stackurity.example.com/install/agent.ps1 | iex", label: "Remove the agent" },
      { h: "Installing by hand" },
      {
        steps: [
          "Create a collector token as in [Add a Linux server manually](help:add-linux-server), step 1.",
          "Copy `stackurity_<version>_windows_amd64.exe` to the server, e.g. `C:\\Program Files\\Stackurity\\stackurity.exe`.",
          "Save the token to `C:\\ProgramData\\Stackurity\\token` and restrict the file to the account that runs the agent.",
          "Run it as a scheduled task (at startup, running continuously), as a standard user.",
        ],
      },
      {
        code: `$env:STACKURITY_SERVER = "https://stackurity.example.com"
$env:STACKURITY_TOKEN_FILE = "C:\\ProgramData\\Stackurity\\token"
$env:STACKURITY_ENVIRONMENT = "production"
stackurity.exe agent --interval 6h`,
        label: "PowerShell",
      },
    ],
  },
  {
    id: "macos-hosts",
    title: "Add a Mac",
    section: "Adding servers and sources",
    summary: "Developer laptops and macOS build servers: a LaunchDaemon that reads the macOS version, applications, Homebrew and runtimes.",
    where: ["Environment", "Assets", "Add server"],
    keywords: "mac macos macbook laptop apple homebrew brew launchd launchdaemon mdm jamf kandji intune applications",
    body: [
      {
        steps: [
          "Open [Assets](/assets), click **Add server** and create an install command as for a Linux server.",
          "Choose the **macOS** tab and copy the command.",
          "Run it in Terminal on the Mac, as an administrator (it asks for your password through sudo).",
          "Check the Mac appears under **Assets** with its macOS version.",
        ],
      },
      { code: "curl -fsSL https://stackurity.example.com/install/agent-macos.sh | sudo STACKURITY_ENROLL_CODE=… sh", label: "Install command" },
      { h: "What it does" },
      {
        list: [
          "Downloads the agent from your Stackurity server (Apple silicon or Intel) and verifies its checksum.",
          "Creates a hidden `_stackurity` account with no password, shell or home, and enrolls the Mac with the code.",
          "Installs a LaunchDaemon (`com.stackurity.agent`) that runs as that account, in the background, and reports every 6 hours. Running the command again upgrades the agent.",
          "It only reads, and needs no Full Disk Access.",
        ],
      },
      { h: "What you will see" },
      {
        list: [
          "**macOS**: end of life (from endoflife.date). Apple's security updates are not checked, and the row says so.",
          "**Applications** in /Applications: listed with their versions, inventory only. No vulnerabilities are matched for Mac applications yet.",
          "**Homebrew** formulae and casks: inventory only, except runtimes such as Node.js, Python or PostgreSQL, which get end-of-life findings.",
          "**Runtimes and JDKs** (python.org, nvm, pyenv, rbenv, asdf, Temurin, Corretto and others): end of life.",
          "**Global npm and pip packages**: vulnerabilities, as on Linux.",
          "Users' home folders are private to their owners, so the agent cannot read `~/Applications` or version managers there: each home folder is shown as not checked, never as clean.",
        ],
      },
      { h: "Many Macs (MDM)" },
      {
        p: "Create a code that can enroll as many Macs as you manage (up to 500) and is valid for longer, then run the installer from an MDM policy script (Jamf, Kandji, Intune, Mosyle); those scripts run as root. A Mac already enrolled only upgrades. A signed installer package is not available yet. See docs/install.md for the script.",
      },
      { h: "Remove it" },
      { code: "curl -fsSL https://stackurity.example.com/install/agent-macos.sh | sudo STACKURITY_UNINSTALL=1 sh", label: "Uninstall" },
      { p: "Then delete the Mac under **Assets** and revoke its token under **Integrations ▸ API tokens** if you no longer want its history." },
    ],
  },
  {
    id: "repositories",
    title: "Add a repository (Git integration or CI scan)",
    section: "Adding servers and sources",
    summary: "Read lockfiles from a repository, either by letting the server clone it or by scanning in CI.",
    where: ["Administration", "Integrations"],
    keywords: "git github gitlab lockfile npm composer repository ci",
    body: [
      { note: "On GitLab, where your server offers it, [Connect GitLab](help:gitlab) covers a whole group in one step: no token or CI step." },
      { note: "On GitHub, with the Stackurity GitHub App on your server, [Install on GitHub](help:github-app) is simpler: no token or CI step." },
      { h: "Option A: the server clones it on a schedule" },
      {
        steps: [
          "Go to **Integrations** and click **Add integration ▸ Git repository** (admin).",
          "Enter the HTTPS URL. For a private repository, create a read-only access token at your Git host, put it in the server's environment as `STACKURITY_SECRET_GITHUB` (any name starting with `STACKURITY_SECRET_`), and enter the secret reference `env:STACKURITY_SECRET_GITHUB`. GitHub needs username `x-access-token`, GitLab `oauth2`, Bitbucket `x-token-auth`.",
          "Optionally set a branch or tag, the environment, and how often to run (15 minutes to a week; default 6 hours).",
          "Click **Create integration**, then **Run now** to scan straight away. The status shows the last attempt and any error.",
        ],
      },
      { p: "The server makes a shallow clone, reads the lockfiles and deletes the clone. Hooks, submodules, LFS and scripts never run." },
      { h: "Option B: scan in CI" },
      {
        code: "stackurity scan . --git-url \"$CI_REPOSITORY_URL\" --environment production",
        label: "CI step",
      },
      {
        list: [
          "On GitHub Actions and GitLab CI, scan without a stored secret: see [Scan in CI without a stored secret](help:ci-keyless). Elsewhere, set `STACKURITY_SERVER` and `STACKURITY_TOKEN` (a collector token) as CI secrets.",
          "Use the same `--git-url` as the integration so both land on one asset.",
          "For merge-request pipelines use `--name <branch>` without `--git-url`, so a branch that may never merge doesn't replace the default branch's inventory.",
          "To fail the pipeline on findings, see [Gate CI on findings](help:ci-gate).",
        ],
      },
      {
        p: "Supported lockfiles: npm, yarn (v1 and Berry), pnpm, Composer, Poetry, Pipenv, pinned `requirements.txt`, Go modules, Cargo, Bundler, NuGet `packages.lock.json`, and `pubspec.lock`. Others (Maven, Gradle, …) are shown as unsupported coverage, never silently ignored.",
      },
    ],
  },
  {
    id: "gitlab",
    title: "Connect GitLab (a group's projects in one step)",
    section: "Adding servers and sources",
    summary: "Scan every project of a GitLab group, subgroups included: authorise on GitLab, pick the group, no token to paste.",
    where: ["Administration", "Integrations", "Git repository"],
    keywords: "gitlab group project subgroup oauth access token webhook push self-managed private repository",
    body: [
      { p: "Where your Stackurity server offers Connect GitLab (Stackurity Cloud does), you don't need to create a token or add a CI step to scan your GitLab projects." },
      {
        steps: [
          "Go to **Integrations** and, on the **Git repository** card, click **Connect GitLab** (admins).",
          "GitLab asks you to authorise Stackurity. It asks for the **api** scope once, to set things up; Stackurity revokes that token before the page answers.",
          "Back in Stackurity, pick a group you are a member of and click **Connect this group**. Each project appears under **Active integrations**, and the first results arrive within minutes.",
        ],
      },
      { h: "What Stackurity keeps" },
      {
        list: [
          "As the group's **Owner**, Stackurity creates a group access token named *Stackurity*: **read_api** and **read_repository**, the **Reporter** role, valid for just under a year. It is stored encrypted and can't push or change anything.",
          "If GitLab doesn't allow a group access token (you're not the Owner, or your GitLab restricts it), click **Authorise read-only access**: GitLab asks for read_api and read_repository only, and Stackurity keeps and renews that authorisation.",
          "Each scan is a shallow clone that reads lockfiles and is deleted afterwards. Hooks, submodules, LFS and scripts never run.",
        ],
      },
      { h: "When projects are scanned" },
      {
        list: [
          "Right after you connect, then every 6 hours (change it per project under **Integrations**).",
          "With a group webhook (Owner role, GitLab Premium or Ultimate): when a push to the default branch changes a lockfile or manifest. Without one, the connection says *scanned on the schedule only*.",
          "New projects in the group are added, and removed ones have their issues closed as removed (the asset and its history stay), daily and when the webhook reports a change.",
        ],
      },
      { h: "Change or remove it" },
      {
        list: [
          "**Switch one project off**: open it under **Integrations** and switch it off.",
          "**Disconnect**: GitLab asks you to authorise once more, then Stackurity deletes its webhook and access token there and stops scanning. The history is kept.",
          "**Remove here only**: stops scanning and revokes Stackurity's credential without visiting GitLab; a group Owner deletes the webhook later.",
          "The group access token expires after a year: the connection warns 30 days before. Connect again to renew it.",
        ],
      },
      {
        note: "A GitLab group (and the groups above and below it) can be connected to one Stackurity organisation only. At your organisation's asset limit, new projects wait until there is room; the connection says how many.",
      },
      { p: "Projects in a personal namespace can't be connected: use a [Git integration or a CI scan](help:repositories). Operators: see `docs/gitlab.md` to set Connect GitLab up." },
    ],
  },
  {
    id: "ci-keyless",
    title: "Scan in CI without a stored secret (GitHub Actions, GitLab)",
    section: "Adding servers and sources",
    summary: "Trust a repository once; its pipelines prove who they are with the CI provider's ID token instead of a stored collector token.",
    where: ["Administration", "Integrations", "CI pipeline"],
    keywords: "oidc openid connect id token keyless secretless github actions gitlab id_tokens id-token write trust ci token STACKURITY_ID_TOKEN",
    body: [
      {
        p: "GitHub Actions and GitLab CI sign an ID token for each job that says which repository, branch and workflow it runs for. Stackurity checks that token against the provider's published keys and a CI trust you made, and gives the job a collector token that lasts 15 minutes and can only report that repository. There is no secret to store, leak or rotate.",
      },
      { h: "1. Trust the repository (admin)" },
      {
        steps: [
          "Go to **Integrations**, open **CI pipeline** and click **Trust a repository**.",
          "Choose GitHub Actions or GitLab CI (for a self-managed GitLab, enter its https URL).",
          "Enter the repository (`acme/shop`, or a GitLab project path such as `acme/backend/shop`). To trust every repository of an owner or group, tick **Every repository of this owner**; nothing else matches more than one repository.",
          "Optionally limit it to a branch (only scans of `main`, so a branch that may never merge cannot replace the inventory), a deployment environment or one workflow file, and choose the project new repositories go to.",
        ],
      },
      { h: "2. GitHub Actions" },
      {
        code: "permissions:\n  contents: read\n  id-token: write\nsteps:\n  - uses: actions/checkout@v4\n  - uses: stackurity/scan-action@v1\n    with:\n      server: https://stackurity.example.com",
        label: "Workflow job",
      },
      { p: "Without a `token` input the action requests an ID token for this server and exchanges it. `id-token: write` only lets the job request ID tokens; it grants no access to the repository." },
      { h: "3. GitLab CI" },
      {
        code: "stackurity:\n  image:\n    name: ghcr.io/stackurity/stackurity:latest\n    entrypoint: [\"\"]\n  id_tokens:\n    STACKURITY_ID_TOKEN:\n      aud: https://stackurity.example.com\n  variables:\n    STACKURITY_SERVER: https://stackurity.example.com\n  script:\n    - stackurity scan .",
        label: ".gitlab-ci.yml job",
      },
      { p: "`aud` must be the server's URL exactly as the CI pipeline card shows it." },
      { h: "What the job's token can do" },
      {
        list: [
          "Report the repository it ran for, identified by its URL (`https://github.com/acme/shop`, or the GitLab project's URL). `stackurity scan` uses that identity by itself; any other repository, host or name is refused.",
          "Read the result of its own scans (for `--fail-on`). Nothing else.",
          "It expires after 15 minutes. Deleting the trust revokes tokens already issued.",
          "Each exchange is in the **Audit log** (`ci.token`, with the repository, ref, run or pipeline id and token id); refused ones that named a trusted repository are logged as `ci.token_refused` with the reason.",
        ],
      },
      { h: "When it does not work" },
      {
        list: [
          "“cannot request an ID token”: the GitHub job lacks `permissions: id-token: write` (a workflow that sets `permissions` must list it).",
          "“audience (aud) must be exactly …”: in GitLab, set `aud:` to the URL the card shows.",
          "“no CI trust accepts repository … on ref …”: the trust names another branch, environment or workflow; the message says which.",
          "“several CI trusts accept this repository” or “this server hosts several organisations”: set `STACKURITY_CI_TRUST` (the action's `ci-trust` input) to the trust's number, shown as #id on the card; the card's snippets include it.",
          "“the repository owner's id differs”: the organisation or group was deleted and its name taken again. Delete and re-create the trust if this is expected.",
          "The server must have a public URL (`STACKURITY_BASE_URL`) for keyless scans.",
        ],
      },
    ],
  },
  {
    id: "github-app",
    title: "Install on GitHub (the Stackurity GitHub App)",
    section: "Adding servers and sources",
    summary: "Cover your GitHub repositories in one click: pick them on GitHub, no token to create or renew.",
    where: ["Administration", "Integrations", "Git repository"],
    keywords: "github app install repositories token organisation private repository webhook push",
    body: [
      { p: "Where your Stackurity server has the GitHub App (Stackurity Cloud does), you don't need a token or a CI step to scan your GitHub repositories." },
      {
        steps: [
          "Go to **Integrations** and, on the **Git repository** card, click **Install on GitHub** (admins).",
          "On GitHub, pick the account or organisation, then **All repositories** or **Only select repositories**, and click **Install**. Installing on an organisation needs an owner of it; a member can only request it.",
          "GitHub brings you back to Stackurity. Each repository appears under **Active integrations**, and the first results arrive within minutes.",
        ],
      },
      { h: "What the app can do" },
      {
        list: [
          "It reads the repositories you picked, and nothing else: **Contents** and **Metadata**, read-only. It cannot push, open pull requests or see other repositories.",
          "Each scan uses a token GitHub issues for that one repository, for an hour at most. Stackurity never stores it.",
          "The scan is a shallow clone that reads lockfiles and is deleted afterwards. Hooks, submodules, LFS and scripts never run.",
        ],
      },
      { h: "When repositories are scanned" },
      {
        list: [
          "Right after you install, then every 6 hours (change it per repository under **Integrations**).",
          "When a push to the default branch changes a lockfile or manifest (`package-lock.json`, `go.mod`, `composer.json` and the like). Pushes to other branches, or that change only other files, don't trigger a scan.",
          "Repositories you add or remove on GitHub are followed. A removed repository's issues are closed as removed; the asset and its history stay.",
        ],
      },
      { h: "Change or remove it" },
      {
        list: [
          "**Add or remove repositories**: on GitHub (the link on the Git repository card), under the installation's repository access.",
          "**Switch one repository off**: open it under **Integrations** and switch it off.",
          "**Disconnect**: stops scanning, keeps the history, and uninstalls the app from that GitHub account.",
          "Suspending or uninstalling the app on GitHub switches its repositories off here, with a note.",
        ],
      },
      {
        note: "A GitHub account or organisation can be connected to one Stackurity organisation only. When the app is at your organisation's asset limit, new repositories wait until there is room; the card says how many.",
      },
      { p: "No GitHub App on your server? Use a [Git integration or a CI scan](help:repositories). Operators: see `docs/github-app.md` to set one up." },
    ],
  },
  {
    id: "ci-gate",
    title: "Gate CI on findings",
    section: "Adding servers and sources",
    summary: "Make `stackurity scan` fail a pipeline when an open finding meets a threshold.",
    keywords: "fail-on pipeline exit code gate block",
    body: [
      { code: "stackurity scan . --git-url \"$CI_REPOSITORY_URL\" --fail-on critical --only-fixable", label: "Example" },
      {
        table: [
          ["Flag", "Effect"],
          ["`--fail-on low|medium|high|critical`", "Fail when an open finding has this severity or higher."],
          ["`--fail-on-priority P1|P2|P3|P4`", "Fail on priority instead, which includes exposure, environment and exploitation."],
          ["`--fail-on-kev`", "Fail on any known exploited vulnerability."],
          ["`--only-fixable`", "Ignore findings that have no fixed version (needs one of the flags above)."],
          ["`--wait 5m`", "How long to wait for the server to evaluate the scan and prioritise its findings (default 5 minutes). When it runs out the command exits with status 4, “result not ready”, and the gate does not pass."],
        ],
      },
      {
        list: [
          "Exit code **3** means the gate blocked; **1** means the scan itself failed, so the pipeline can tell them apart.",
          "Findings that a security user has suppressed or risk-accepted (with reason and expiry) don't fail the gate.",
          "Components with no vulnerability source are listed as a warning and can't fail the gate.",
        ],
      },
    ],
  },
  {
    id: "sbom",
    title: "Import or export an SBOM",
    section: "Adding servers and sources",
    summary: "Upload CycloneDX or SPDX JSON for software you can't scan directly; export any asset as CycloneDX.",
    keywords: "cyclonedx spdx bill of materials",
    body: [
      { code: "stackurity sbom import image.cdx.json --asset-name billing-api --environment production", label: "Import" },
      {
        list: [
          "Accepts CycloneDX or SPDX JSON. Without `--asset-name`, the asset is derived from the document.",
          "`--asset-kind` sets the kind when `--asset-name` is used (default `application`).",
          "Needs a collector token or an engineer's token.",
        ],
      },
      { code: "stackurity sbom export --asset 12 -o asset.cdx.json", label: "Export" },
      { p: "In the dashboard, every asset page has **Download CycloneDX** in the header." },
    ],
  },
  {
    id: "vex",
    title: "Import and export VEX",
    section: "Adding servers and sources",
    summary: "Vendors' statements that a vulnerability does or does not affect their product, approved before they hide anything; your own decisions as OpenVEX or CycloneDX VEX.",
    keywords: "vex openvex cyclonedx not affected false positive mitigated cosign attestation",
    where: ["Administration", "Settings", "VEX"],
    body: [
      { code: "stackurity vex import vendor.openvex.json --source 3", label: "Import" },
      {
        list: [
          "OpenVEX and CycloneDX VEX, also embedded in a CycloneDX SBOM or as a signed attestation (`cosign attest`).",
          "Products match by image digest, package URL with a version, or CPE. A product that could be more than one thing is not applied and is listed as not matched.",
          "A **not affected** statement waits under **Approvals** until an organisation-wide security or admin user approves it. Only a source pinned to a public key or an API token can be trusted to apply on its own.",
          "An approved statement ignores the issue as a false positive or mitigated, only while the component stays at that version (and the image at that digest).",
          "**Affected**, **fixed** and **under investigation** are shown on the issue with a **VEX** badge and change nothing.",
        ],
      },
      { code: "stackurity vex export --asset 12 --format cyclonedx -o asset.vex.cdx.json", label: "Export" },
      { p: "In the dashboard, every asset page has **Export VEX**, and **Settings → VEX** exports every asset you can see." },
    ],
  },
  {
    id: "code-findings",
    title: "Import code scanner findings",
    section: "Adding servers and sources",
    summary:
      "Findings from code-review security scanners such as deepsec, or any tool that writes SARIF, shown next to a repository's dependency, server and image issues.",
    keywords: "deepsec sarif code review sast semgrep codeql static analysis ai scanner import",
    where: ["Security", "Code findings"],
    body: [
      {
        code: "deepsec export --format json --project-id shop --out deepsec.json\nstackurity import code-findings deepsec.json --format deepsec --asset https://github.com/acme/shop",
        label: "deepsec",
      },
      { code: "stackurity import code-findings results.sarif --format sarif --asset 12", label: "SARIF 2.1.0" },
      {
        list: [
          "`--asset` is the repository's asset id or URL. The repository must have reported first (a scan or a repository integration); an import never creates an asset. In a CI job with keyless sign-in, it defaults to the job's own repository.",
          "Importing again updates the same findings instead of adding copies. With a complete report, findings it no longer has are resolved as gone. Use `--partial` for a filtered export (for example deepsec's `--only-true-positive`), so nothing else is resolved.",
          "The scanner's own verdict is kept. A finding deepsec revalidated as a false positive, fixed, accepted risk or duplicate, or one suppressed in SARIF, is closed and never alerts.",
          "Open critical and high security findings raise one incident per repository and are sent where new issues go. Medium and lower, non-security bugs and rules not tagged as security are listed only.",
          "`--model` records the AI model that produced the report. The people a deepsec export names (owners, on-call, committers) are not stored.",
          "Reports are limited to 16 MB and 5,000 findings. Their text is shown as plain text.",
        ],
      },
      { p: "Each repository's page has a **Code findings** tab; **Fixes → Code findings** lists them all. A security user can dismiss one that is not a real issue." },
    ],
  },
  {
    id: "container-images",
    title: "Scan a container image",
    section: "Adding servers and sources",
    summary: "The server reads an image straight from its registry with the bundled Syft; nothing in the image runs.",
    where: ["Administration", "Integrations"],
    keywords: "docker image registry ghcr syft",
    body: [
      {
        steps: [
          "Go to **Integrations ▸ Add integration ▸ Container image** (admin).",
          "Enter the image reference, e.g. `ghcr.io/acme/shop:1.4`. Pin a digest (`@sha256:…`) to inventory exactly what you deploy; a tag is re-resolved on every run.",
          "Optionally set the platform (`linux/amd64`) for multi-architecture images, and the environment.",
          "For a private registry, set a secret reference to the token or password (with **Registry username** when the secret is a password).",
          "Click **Create integration** and then **Run now**.",
        ],
      },
      { p: "To cover every image in a registry without typing each one, connect the registry instead: see *Connect a container registry*." },
    ],
  },
  {
    id: "container-registries",
    title: "Connect a container registry",
    section: "Adding servers and sources",
    summary: "Scan the recent tags of every repository in GitHub Container Registry, Docker Hub, Amazon ECR or your own registry, and pick up new ones on a schedule.",
    where: ["Administration", "Integrations"],
    keywords: "registry ghcr docker hub ecr harbor gitlab quay oci repositories tags latest semver",
    body: [
      {
        steps: [
          "Go to **Integrations ▸ Container image / registry ▸ Connect a registry** (admin).",
          "Choose the registry: **GitHub Container Registry** (the organisation or user), **Docker Hub** (the namespace and user name), **Amazon ECR** (the region; the keys, or an existing AWS integration) or **Other registry** (its https address).",
          "Paste a read-only token or password; it is stored as a workspace secret and never shown again. Or name an existing secret (`secret:NAME`).",
          "Click **List repositories**, then tick the ones to scan, or keep **All repositories** with patterns to leave some out (`*-sandbox`).",
          "Choose how many of the most recently pushed images per repository to scan (1 to 3), and tag patterns to scan as well (`latest`, `semver`).",
          "Click **Connect registry** and then **Run now**. **Images** on the integration lists what it tracks.",
        ],
      },
      {
        p: "Each image is scanned once per digest, so `latest` and `1.4` on the same image are one image, and a re-tag is not scanned again. At most the number of image scans per run you set are queued each run, newest first; the rest follow on later runs, shown as not assessed until then, never as clean.",
      },
      {
        p: "When a newer tag takes an image's place, it stops being scanned but stays as it was. When the registry no longer has any tag on an image, it is marked **removed**: its issues close as removed and its history stays. A repository that could not be read changes nothing.",
      },
      {
        p: "Credentials go only to the registry and its own sign-in service. If a registry asks for them to be sent to another host, the run fails with that host's name; for GitLab, set the token service host (`gitlab.com`) on the integration.",
      },
    ],
  },
  {
    id: "cloud-plugins",
    title: "Connect AWS",
    section: "Adding servers and sources",
    summary: "Connect an AWS account with one CloudFormation stack: RDS, Aurora, ElastiCache, EKS, Lambda and OpenSearch versions, and optionally the agent on EC2 through SSM.",
    where: ["Administration", "Integrations", "AWS"],
    keywords: "aws amazon cloudformation launch stack quick create iam role external id rds aurora lambda eks elasticache opensearch plugin managed service ssm ec2 run command agent install",
    body: [
      {
        steps: [
          "Go to **Integrations** and open **AWS**.",
          "Choose the regions to read and the region for the stack. Tick **Allow installing the agent through SSM** if you want to add EC2 instances from Stackurity too.",
          "Click **Launch Stack in AWS**. The AWS console opens with everything filled in. Tick the box that acknowledges the stack creates an IAM role, and click **Create stack**.",
          "Wait about a minute. The page shows the account as connected when the stack reports its role, and the first collection runs.",
        ],
      },
      { h: "What the stack creates" },
      {
        list: [
          "One IAM role that only Stackurity can assume, and only with this connection's **external ID**, which Stackurity generated. Another organisation on Stackurity could not use it even with its ARN. Stackurity checks this before reading anything.",
          "Read-only permissions, exactly the calls the plugin makes: `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `elasticache:DescribeCacheClusters`, `eks:ListClusters`, `eks:DescribeCluster`, `lambda:ListFunctions`, `es:ListDomainNames` and `es:DescribeDomains`. No wildcard actions.",
          "With agent installs on: `ssm:DescribeInstanceInformation`, `ssm:GetCommandInvocation`, and `ssm:SendCommand` limited to the `AWS-RunShellScript` document and your own instances.",
          "A small Lambda function that tells Stackurity the role's ARN once, with a single-use token from the link. Download the template from the page to review it first.",
        ],
      },
      { h: "If the account does not show as connected" },
      {
        p: "Open the stack's **Outputs** tab in the AWS console, copy **RoleArn**, and paste it into **Paste the role ARN** on the AWS page. That is also the way when your Stackurity server cannot be reached from AWS. If verifying fails, the page shows AWS's answer: usually the stack has not finished, or the role was changed.",
      },
      { h: "Install the agent on EC2 instances", id: "ssm" },
      {
        p: "With agent installs allowed, the AWS page lists, for each region, the instances Systems Manager manages and which of them already report to Stackurity (matched by hostname). Select Linux instances that are online and click **Install the agent**. Each instance gets its own install code, used once and valid for two hours, and the page shows each result: installed, failed (with the end of the installer's output) or timed out. The instances need the SSM Agent with an instance profile such as `AmazonSSMManagedInstanceCore`, systemd, and HTTPS access to Stackurity.",
      },
      { h: "Disconnect" },
      { p: "Remove the connection on the AWS page, then delete the stack in the AWS console. Stackurity cannot delete it for you." },
      { h: "Your own role or keys" },
      {
        p: "The plugin also runs as a **Plugin** integration with a role you made (role ARN and external ID) or keys stored as a secret: **Integrations ▸ Add integration ▸ Plugin**, then **AWS managed services**. Its permissions are under **Integrations ▸ Plugins**.",
      },
      { p: "Each service appears as a *managed service* asset; end-of-life dates come from endoflife.date. Vulnerabilities inside AWS-managed engines are patched by AWS and are listed as evaluation gaps, not as clean." },
      { note: "Running Stackurity yourself? Connecting with a stack needs `STACKURITY_AWS_PRINCIPAL_ARN` and AWS credentials on the server; see the install guide (docs/install.md, \"AWS managed services\")." },
    ],
  },

  {
    id: "google-cloud",
    title: "Google Cloud managed services",
    section: "Adding servers and sources",
    summary: "Track Cloud SQL, Memorystore, GKE, Cloud Run functions, Cloud Run and App Engine versions with the gcp-managed plugin, without a service account key.",
    where: ["Administration", "Integrations"],
    keywords: "gcp google cloud sql memorystore gke cloud run functions app engine workload identity federation plugin managed service",
    body: [
      {
        steps: [
          "Go to **Settings ▸ Integrations** and choose **Google Cloud** under Sources (admin).",
          "Enter the project id and the project number (both on the project's welcome page in the Google Cloud console).",
          "Copy the commands shown and run them in Cloud Shell as a project owner. They create a read-only custom role, a service account without a key, and a workload identity pool that trusts this Stackurity workspace only.",
          "Click **Create integration**, then **Run now**.",
        ],
      },
      { p: "The role has exactly the list permissions the plugin uses; the page shows them. Nothing secret leaves Google Cloud: on each run Stackurity signs a short token naming your workspace and exchanges it for a one-hour token of the service account." },
      { p: "If your organisation cannot use workload identity federation, the page also shows the fallback: a service account key, stored as a workspace secret (**Integrations ▸ Stored credentials**)." },
      { p: "Services the role cannot read, or whose API is not enabled, appear in the project's coverage as failed or skipped with the reason, never as zero. GKE end-of-life dates come from endoflife.date; Memorystore for Redis has no lifecycle data there and is shown as not assessed." },
    ],
  },
  {
    id: "azure",
    title: "Azure managed services",
    section: "Adding servers and sources",
    summary: "Track Azure Database for MySQL and PostgreSQL, Azure Cache for Redis, AKS, App Service and Functions versions with the azure-managed plugin, without a secret in your tenant.",
    where: ["Administration", "Integrations"],
    keywords: "azure entra aks app service functions mysql postgresql redis subscription consent plugin managed service",
    body: [
      {
        steps: [
          "Go to **Settings ▸ Integrations** and choose **Azure** under Sources (admin).",
          "Enter the directory (tenant) id and the subscription id.",
          "Open the admin consent link to add Stackurity's app to your tenant, or let the commands do it.",
          "Run the commands shown in Cloud Shell as an Owner or User Access Administrator of the subscription. They create a read-only custom role and assign it to Stackurity's app, with a description that ties the grant to your workspace.",
          "Click **Create integration**, then **Run now**.",
        ],
      },
      { p: "No client secret is created in your tenant. Stackurity's app is shared by every workspace, so each run first checks that the role assignment names your workspace and refuses the subscription otherwise." },
      { p: "Without Stackurity's app (on a server whose operator has not registered one), the page shows the fallback: a service principal with a client secret, stored as a workspace secret." },
      { p: "Windows apps that keep their runtime only in app settings are shown as partial: Stackurity never reads app settings, which can hold secrets." },
    ],
  },

  {
    id: "kubernetes",
    title: "Kubernetes clusters",
    section: "Adding servers and sources",
    summary: "Connect a cluster with one command: a read-only reporter in the cluster sends its workloads, the images they run, their exposure and the cluster and node versions.",
    where: ["Administration", "Integrations", "Kubernetes cluster"],
    keywords: "kubernetes k8s cluster workload deployment pod eks gke aks kind exposure nodeport loadbalancer ingress helm kubectl reporter enroll",
    body: [
      {
        steps: [
          "Go to [Integrations](/integrations) and click **Add** on **Kubernetes cluster** (admins only).",
          "Enter the **Cluster name** (e.g. `prod-eu`), optionally an **Environment**, and whether to read the whole cluster or only some namespaces.",
          "Click **Create install command**. Copy the **Helm** or the **kubectl** command: the one-time code in it is shown only once.",
          "Run it anywhere with `kubectl` access to the cluster. The cluster appears under **Assets** a minute or two later.",
        ],
      },
      { code: "helm install stackurity-reporter oci://ghcr.io/stackurity/charts/stackurity-reporter --namespace stackurity --create-namespace --set server=… --set clusterName=prod-eu --set enrollCode=…", label: "Helm" },
      {
        p: "The command installs the **reporter**: one small pod in the `stackurity` namespace that reads the cluster with a read-only service account (it lists workloads, pods, Services, Ingresses, namespaces and nodes; never Secrets or ConfigMaps) and sends what it finds to Stackurity over HTTPS every hour. Nothing connects into the cluster and no kubeconfig leaves it, so it works when Stackurity cannot reach the cluster's API server.",
      },
      {
        p: "The code goes into the Secret `stackurity-reporter`, never into a URL. On first start the reporter exchanges it for its own token, keeps the token in that Secret (the only Secret it may read or change) and removes the code. If you revoke the token under **Integrations ▸ API tokens**, put a new code in the Secret as `enroll-code` and it enrolls again.",
      },
      {
        p: "The cluster appears as a *cluster* asset with its control plane, kubelet, container runtime and node OS versions (end-of-life dates from endoflife.date). Each Deployment, StatefulSet, DaemonSet, CronJob, Job or bare Pod is a *workload* asset, linked to the images it runs (`deployed_as`), pinned to the digest the node pulled.",
      },
      {
        p: "A workload is **exposed** when a LoadBalancer or NodePort Service, external IPs, an Ingress, host networking or a host port reaches it. An image is exposed when any workload running it is. Risk scoring uses this unless you set **Internet exposed** on the asset by hand.",
      },
      {
        p: "Running images are read by the built-in image scanner, most exposed first and at most 25 per report by default. Namespaces the reporter may not read (with **Only some namespaces**, every other namespace and the nodes), and images the scanner cannot pull (private registries), appear on the Coverage page as not assessed, never as clean.",
      },
      { h: "Pulling from the server instead" },
      {
        steps: [
          "If Stackurity can reach the cluster's API server and you would rather not run anything in the cluster, apply the read-only role from `deploy/kubernetes/stackurity-reader.yaml` (`kubectl apply -f`).",
          "Make a kubeconfig for its service account token and store it as a workspace secret (**Integrations ▸ Stored credentials**) holding `{\"kubeconfig\": \"…\"}`. When Stackurity runs in the cluster with that service account, set `in_cluster` instead.",
          "Go to **Integrations ▸ Add integration ▸ Plugin**, choose **Kubernetes** and set at least `cluster_name`. `environment_label` takes each workload's environment from a namespace label.",
          "Set the secret reference and click **Validate and create**, then **Run now**.",
        ],
      },
      { p: "Both report the same assets, so a cluster can move from one to the other and keep its history." },
    ],
  },

  // ---------------------------------------------------------------- Daily work
  {
    id: "action-plan",
    title: "Fixes",
    section: "Daily work",
    summary: "Findings grouped by the one change that resolves them, most urgent first, and what each fix page tells you.",
    where: ["Security", "Fixes"],
    keywords: "fix group actions action plan security updates release upgrade kernels needs you hidden snooze my work assigned to me my teams approvals failed checks",
    body: [
      { p: "**Fixes** answers “what should I do?”, where All issues answers “what is wrong?”, Leaked keys “which credentials must I rotate?” and Automatic fixes “what can Stackurity safely do for me?”. Each fix is one change, such as an upgrade, with the number of issues it clears. The page was called Action plan before 0.6; old links still work." },
      { h: "The action centre" },
      {
        list: [
          "**At a glance**: open fixes by priority (P1 to P4), fixes **Overdue** (an issue past the risk policy's fix deadline), the issues the fixes clear, and the issues a newer scan showed fixed in the last 30 days (from [Outcomes](help:remediation-outcomes)). Click a priority or Overdue to show only those fixes; click it again to show all.",
          "**The table** lists every fix in one row, in the order you decide in: **Recommended action** (what changes, such as “Upgrade openssl to 3.0.15”, with its kind and a note when it is a major upgrade or needs a restart), **Affected assets** (where), **Risk** (the priority of its most urgent issue, plus **SOS** and **KEV** when an issue matches an SOS rule or is known to be exploited), **Issues resolved** (and, when it clears P1 or P2 issues, its share of all open P1 and P2 issues), **Owner** (who its issues are assigned to), **Deadline** (the earliest fix date; red only once it has passed) and **Status**: **Not started**, **In progress** (someone started, or said they applied it), **Waiting for approval** (someone asked to ignore some of its issues and security has yet to decide), **Waiting for check** or **Regressed** (fixed before and back). Click a column heading to sort by it; click a row to open the fix. On a narrow screen the table scrolls sideways, and a line above it says so. **Detailed** shows the same fixes as cards, with the command and the packages.",
          "**Views**: built-in ones (My work, My fixes, P1 & P2, Overdue, Exploited) and your own. Set the filters, give them a name and **Save**; only you see your views. The **Assigned to** filter takes **Me** or **Me and my teams**.",
          "**Select** fixes (engineer role or higher) to **Assign owner** (and snooze or ignore, with the same rules as on a fix's page) or **Check again**, which asks every place that can report on demand for a fresh report.",
        ],
      },
      {
        table: [
          ["Kind", "What it means", "Typical fix"],
          ["Security updates", "OS packages that have a fix in the current release.", "`sudo apt update && sudo apt upgrade` (or dnf/apk), then reboot if needed. On a container image, a Dockerfile step such as `RUN apt-get update && apt-get upgrade -y` (or the newest base image tag): rebuild, publish, redeploy, then scan the new image."],
          ["Old kernels", "Kernels installed but not running. Not exploitable until booted.", "`sudo apt autoremove --purge` to remove them."],
          ["Release upgrade", "The OS release is end of life, plus OS issues with no free fix in this release and its packages that are also end of life upstream. May say “Ubuntu Pro optional (paid)” when the paid channel has fixes.", "Upgrade the release (e.g. Ubuntu 20.04 → 24.04). Ubuntu Pro (paid subscription) can bridge the time until then."],
          ["End of life", "Other software past end of life (MySQL 8.0, nginx 1.18, Python 3.8…). Not raised for a distribution's own package while the distribution release is supported: the distribution still patches it, and the component page says so.", "Move to a supported version."],
          ["Package upgrade", "One application dependency in a repository.", "Upgrade it to the version shown."],
          ["No fix yet", "No source lists a fixed version.", "Mitigate, accept the risk, or wait."],
        ],
      },
      { h: "My work" },
      { p: "**Fixes ▸ My work** (the **My work** button on Fixes, or `/fixes/mine`) is one place to start the day. It lists, each with a count, the first few items, one action per row and a link to the full page:" },
      {
        list: [
          "**Assigned to me and my teams**: open issues assigned to you or to a team you are in.",
          "**Overdue**: those issues past their fix-by date.",
          "**Requests to ignore waiting for a decision**: only if you can decide them (security role or higher).",
          "**Automatic fixes waiting for approval** (security role, organisation-wide) and **Failed automatic fixes** in the last 30 days. Automatic fixes are part of Stackurity Pro; without it the page says so in one line.",
          "**Failed checks**: the latest Check again of a fix in the last 30 days that did not clear it (still open, partly fixed, incomplete or expired). A newer check of the same fix replaces it.",
          "**Open incidents**, SOS ones included.",
        ],
      },
      { p: "A list with nothing in it is one line, such as “Nothing overdue”. **Filters**: **Assigned to** (Me and my teams, Only me, Anyone) and **Deadline** (Overdue, Due within 7 days) apply to the issues; **Priority** to the issues and incidents; **Project** to everything you can see in that project." },
      { h: "Needs you, and what is left out" },
      {
        table: [
          ["Chip", "Which fixes"],
          ["Needs you", "A fix exists, and it matches an SOS rule or has a P1 issue, on a production asset or one with no environment. The Dashboard shows these."],
          ["No fix yet", "No free fixed version is published."],
          ["Old kernels", "Kernels that are installed but not running."],
          ["Not production", "On assets whose environment is not one of the risk policy's production environments."],
          ["Lower priority", "Everything else: P2 to P4 without SOS."],
        ],
      },
      { p: "Each fix is in exactly one of these, checked in that order. The Dashboard counts the issues in the others, plus snoozed and accepted ones, so nothing is left out without saying why." },
      { h: "A fix page" },
      {
        list: [
          "**What and why**: one sentence, for example how many issues it clears and how many are known to be exploited, then the expected impact: vulnerabilities resolved and their share of all open P1 and P2 issues, affected assets, known exploited issues addressed, whether it is a major upgrade (possible breaking changes) and whether it needs a restart (a Windows cumulative update, or OS updates that include the kernel). A fact the data does not cover is left out rather than shown as “no”.",
          "**Where**: the asset, its environment, the files the issues were found in, and the packages. **Last checked** says when the asset last reported, with the command to check again now (restart the agent on a server, `stackurity scan` for a repository).",
          "**How to fix**: the command or upgrade with a **Copy** button, the kind of change (patch, minor, major), a warning for major upgrades, and the recommended version from release data.",
          "**Issues this fix clears**, with bars by priority and by severity.",
          "**Assign, snooze or accept the risk**: applies to every issue of the fix (up to 2,000; for bigger fixes, act from All issues). Snooze and accept need the security role, a reason and an end date.",
        ],
      },
      { p: "Filters (search, asset, environment, kind of fix) are behind the **Filters** button. On an asset's page, the **Fixes** tab shows the same for that asset only." },
    ],
  },
  {
    id: "findings",
    title: "All issues: filters, states and bulk actions",
    section: "Daily work",
    summary: "Every individual finding, with workflow state, assignee and deadlines.",
    where: ["Security", "All issues"],
    keywords: "filter state acknowledge assign bulk priority severity verification",
    body: [
      { p: "**Fixes ▸ All issues** lists every finding. The chips at the top are one-tap presets: **Open**, **Urgent** (P1, not snoozed or accepted), **Assigned to me**, **New this week** and **Known exploited**. Everything else is behind the **Filters** button (a sheet from the bottom on a phone). **Group by asset** lists assets instead: each with how many issues it has and its five most urgent, 20 assets a page. **Show all** opens every issue of that asset. On a phone each issue is a card." },
      { h: "Filters" },
      {
        table: [
          ["Filter", "Use"],
          ["Search", "CVE, package, title or asset name."],
          ["Status", "Open (default), resolved, or all. Findings resolve on their own when the component is upgraded or removed, and close when the advisory is withdrawn or changed; each resolved issue says why ([Why an issue closed](help:remediation-outcomes))."],
          ["Workflow state", "New, To do, In progress, Snoozed, Accepted (ignored), **Regressed** (came back after a fix), or **Active** (anything not snoozed or accepted)."],
          ["Fix", "Only the issues that one fix clears."],
          ["Priority / Severity", "Tick one or more."],
          ["Kind", "Vulnerability or end of life."],
          ["Verification", "Confirmed (exact version from the package database or lockfile), needs validation (version uncertain, severity withheld), stale (the asset's next report is overdue). Issues on an asset scanned once stay confirmed and show “as of” the scan date."],
          ["Environment", "From the asset's environment label."],
          ["SOS only, Overdue, Unassigned, Assigned to me, Known exploited only", "Quick toggles."],
        ],
      },
      { h: "States" },
      {
        table: [
          ["State", "Meaning"],
          ["New", "Nobody has looked at it yet."],
          ["To do", "Someone acknowledged it (stored as acknowledged); the fix deadline still applies."],
          ["In progress", "Someone is fixing it, or pressed **I applied this** and a check is due."],
          ["Fixed", "The latest report no longer has it. This is automatic."],
          ["Regressed", "It was fixed on this asset and came back. Urgent, whatever its priority. See [Regressed issues](help:regressed)."],
          ["Snoozed", "Hidden until a date or until a fix ships (stored as suppressed)."],
          ["Accepted", "Ignored with a reason: accepted risk, false positive, mitigated or no fix (stored as risk_accepted)."],
        ],
      },
      { h: "Bulk actions" },
      {
        steps: [
          "Tick findings (or the header box for the whole page).",
          "Use the bar that appears: Acknowledge, Start work, Assign…, and for security users Snooze… or Ignore…. Other roles get Ask to ignore….",
          "A bulk action applies to up to 500 findings at a time; the result lists any that could not change.",
        ],
      },
      { h: "An issue's page" },
      { p: "Open a finding to see it in three layers, so the first screen says what to do and the evidence is one click away." },
      {
        table: [
          ["Layer", "What it shows"],
          ["**What to do** (top)", "What is wrong in one sentence, where (the asset, and other assets with the same open issue), the priority, the fix and which fix clears it (“Part of: …”), the actions (Acknowledge, Start work, Assign…), and who owns it: owner, state, the deadline that applies and, while a VEX exception waits, who must approve it."],
          ["**Sections that open**", "**Why it matched** (open), **Upgrade recommendation** (open when it means a major upgrade), **Why this priority** (each factor and its points), **Workflow** (deadlines, the reason for a snooze or acceptance, remediation runs) and **Affected**."],
          ["**Technical details** (closed)", "**How this was decided** (source, ecosystem, version rules, matched range), **Evidence** (every recorded fact), **Sources** (each advisory, and related advisories) and **History**."],
        ],
      },
      { p: "Click a section's title, or press Enter or Space on it, to open or close it. A link to a section, such as `/findings/123#history`, opens it. Section ids: `why`, `upgrade`, `priority`, `workflow`, `affected`, `decided`, `evidence`, `sources`, `history`." },
    ],
  },
  {
    id: "exceptions",
    title: "Snooze and ignore",
    section: "Daily work",
    summary: "Hide an issue until a date or until a fix ships, or ignore it with a reason, a scope and an expiry.",
    where: ["Security", "All issues"],
    keywords: "snooze suppress accept risk exception mitigation expiry false positive until fix",
    body: [
      { p: "Two ways to put an issue aside. Both need the **security** or **admin** role, a reason, and an end. Other roles use **Ask to ignore**, and security decides in the [approval inbox](help:approvals)." },
      {
        table: [
          ["", "Snooze", "Ignore"],
          ["Shown as", "Snoozed", "Accepted, with the reason"],
          ["Until", "A date, or until a fix ships", "A date, until a fix ships, or never (false positives only)"],
          ["Where", "The issues you picked", "This asset, or every asset (including ones found later)"],
        ],
      },
      { h: "Snooze until a fix ships" },
      {
        p: "Choose **Until a fix ships** when no fixed version exists yet. The issue comes back as new on its own as soon as the intelligence lists a free fixed version (a fix only in a paid subscription, such as Ubuntu Pro, does not count). As a backstop it also comes back after the longest exception in the [risk policy](help:risk-policy), 365 days by default. The Dashboard keeps counting snoozed issues in **not shown here**.",
      },
      {
        steps: [
          "Open the fix (to act on all its issues), the issue, or tick several in **All issues**.",
          "Choose **Snooze…** or **Ignore…**, enter the **reason** (required), an optional **mitigation** (what reduces the risk meanwhile, e.g. “port closed by firewall”) and the end.",
          "Confirm. The issues leave alerts and CI gates until the end, then return as new with an entry in their history.",
        ],
      },
      { p: "**Reopen** ends a snooze or an ignore early. Every exception, with its reason, mitigation and expiry, is listed in the [Evidence report](help:evidence-report)." },
    ],
  },
  {
    id: "ignore-issues",
    title: "Ignore issues: reason, scope and expiry",
    section: "Daily work",
    summary: "Accepted risk, false positive, mitigated or no fix; on this asset or every asset; until a date, a fix, or never.",
    where: ["Security", "Fixes", "Ignore"],
    keywords: "ignore accept risk false positive mitigated no fix everywhere scope expiry rule rejected",
    body: [
      { h: "Reason" },
      {
        table: [
          ["Reason", "Use it when"],
          ["Accepted risk", "You know the risk and accept it for a while."],
          ["False positive", "The issue does not apply here. The issue's verification is set to **rejected**, with your reason as the evidence, and stays rejected until someone reopens it."],
          ["Mitigated", "Something else reduces the risk, such as a WAF rule or a disabled feature. Describe it under mitigation."],
          ["No fix", "No fixed version exists yet. Pair it with **until a fix ships**."],
        ],
      },
      { h: "Scope" },
      {
        list: [
          "**This asset**: the issue (the same component and advisory) on this asset, including a new version of the component that still has it.",
          "**Every asset**: the same issue on every asset of the workspace, including assets and issues found later.",
        ],
      },
      { h: "Expiry" },
      {
        list: [
          "**A date**, at most the longest exception in the [risk policy](help:risk-policy) (365 days by default).",
          "**Until a fix ships**: back as new when a free fixed version exists, or at that limit at the latest.",
          "**Never**: for false positives only. Other reasons need an end, so someone looks again.",
        ],
      },
      { p: "When an ignore ends, its issues return to new with an event in their history. Each ignore is a rule, listed under [Governance ▸ Approvals ▸ Ignore rules](/approvals?tab=rules), where security can end it early. Reopening one issue takes it out of its rule for good." },
    ],
  },
  {
    id: "approvals",
    title: "The approval inbox",
    section: "Daily work",
    summary: "Engineers and viewers ask to ignore issues; security and admin users approve or decline.",
    where: ["Governance", "Approvals"],
    keywords: "approve decline request ignore inbox approval policy exception gate",
    body: [
      { p: "Only the **security** and **admin** roles can snooze or ignore issues. Everyone else sees **Ask to ignore…** on an issue, a selection or a fix. The request records who asked, the reason, the scope and the expiry. Nothing changes until someone decides." },
      {
        steps: [
          "Open [Governance ▸ Approvals](/approvals). Security and admin users see every request; a count on **Approvals** says how many wait.",
          "Read the request: the issues, why, where and until when.",
          "**Approve** ignores the issues that are still open, as if you had done it. **Decline** leaves them as they are. Add a note either way.",
        ],
      },
      { p: "Requesters see their own requests and what happened to them. Every request and decision is in the audit log (`ignore_request.create`, `ignore_request.approve`, `ignore_request.decline`)." },
      { h: "Policy exceptions" },
      { p: "The [Policy exceptions](/approvals?tab=policy) tab lists requests for a policy gate not to count against an asset, or one issue on it, until a date. Anyone who can see the asset asks with **Ask for an exception** on a policy violation; a security or admin user of the asset approves (optionally with an earlier end), declines with a reason, or later ends an exception early. When it ends, the violation counts again. Each step is in the audit log (`policy_exception.request`, `.approve`, `.decline`, `.end`)." },
    ],
  },
  {
    id: "check-again",
    title: "Check again",
    section: "Daily work",
    summary: "Ask for a fresh report now, and see whether a fix passed, partly fixed or is still open.",
    where: ["Security", "Fixes", "Check again"],
    keywords: "check again verify applied poll agent rescan passed partly fixed still open",
    body: [
      { p: "Issues close only on fresh evidence: a new report from the asset that no longer has them. **Check again** asks for that report now instead of waiting for the next one." },
      { h: "Where the report comes from" },
      {
        table: [
          ["Asset", "What happens"],
          ["Server with an agent 0.7 or newer", "The agent asks the server about once a minute whether someone pressed Check again, and reports at once."],
          ["Server with an older agent", "The page says: Waiting for the agent. Agents older than 0.7 report on their interval; restart the agent to report now (`sudo systemctl restart stackurity-agent`)."],
          ["Repository connected through Integrations", "The server scans the repository again."],
          ["Repository scanned in CI", "Run `stackurity scan` again; the page shows the command."],
          ["Uploaded application, container image or SBOM", "Nothing can report on demand. The asset page shows how to send a fresh scan or upload, and its button says **Check the next report**: it waits for that upload and does not start a scan."],
        ],
      },
      { h: "The result" },
      {
        table: [
          ["Result", "Meaning"],
          ["Passed", "None of the issues the check was about is left."],
          ["Partly fixed", "Some are gone; the page links to what is left."],
          ["Still open", "None of them is gone."],
          ["No report", "No report arrived within 7 days."],
        ],
      },
      { p: "A check of a whole asset also says how many issues are new. Every check is listed under [Security ▸ Checks](/checks)." },
      { h: "I applied this" },
      { p: "On a fix page, **I applied this** says you made the change. Its issues go to **In progress** (“applied, waiting for a check”) and a check is requested. It never closes an issue by itself: only the fresh report does." },
    ],
  },
  {
    id: "regressed",
    title: "Regressed issues",
    section: "Daily work",
    summary: "An issue that was fixed on an asset and came back.",
    where: ["Security", "All issues"],
    keywords: "regressed came back reopened downgrade reinstall",
    body: [
      { p: "An issue is **Regressed** when it was fixed on an asset (the component was upgraded or removed) and a later report has it again on the same asset: the same component and advisory, for example after a downgrade, a restored backup or a reinstalled package." },
      {
        list: [
          "Regressed issues are urgent whatever their priority: they are counted on the **Dashboard** and sent in urgent notifications and summaries as “came back after a fix”.",
          "The history keeps both the fix and the return.",
          "An upgrade that leaves the component vulnerable is not a regression, and neither is an issue closed only because the vulnerability data changed.",
          "The chip shows until someone starts work on the issue or it is fixed again.",
        ],
      },
      { p: "Find them with **Fixes ▸ All issues ▸ Came back**." },
    ],
  },
  {
    id: "incidents",
    title: "Incidents",
    section: "Daily work",
    summary: "Findings grouped by vulnerability and owner team, plus system problems. Notifications are sent per incident.",
    where: ["Security", "Incidents"],
    keywords: "incident alert escalation ack overdue",
    body: [
      {
        p: "One CVE across fifty servers owned by the same team is one incident. System problems also open incidents and close on their own: a stale or failing feed, a server whose agent stopped reporting or a scan past its usual schedule ([Servers and scans that stop reporting](help:asset-reporting)), a failing integration, or an asset whose collected inventory dropped by more than half.",
      },
      {
        list: [
          "Filters: status, kind, priority, owner team, **SOS only**, **Escalated** (a deadline was missed).",
          "**Ack overdue** / **Fix overdue** badges mean the acknowledgement or fix deadline from the risk policy has passed.",
          "Open an incident to act on all its open findings at once (acknowledge, assign, suppress…), and to see which notifications were sent (security role).",
        ],
      },
      { p: "Incidents get an owner team from their assets. Set owner teams on assets (asset page ▸ Edit) so alerts can be routed to the right team." },
    ],
  },
  {
    id: "asset-reporting",
    title: "Servers and scans that stop reporting",
    section: "Daily work",
    summary: "What Stackurity expects of each asset, what “hasn't reported” means, and how to fix it. Your services may be fine.",
    where: ["Environment", "Assets"],
    keywords: "stale stopped reporting not reporting agent offline scanned once one-off as of cadence schedule ci pipeline quiet",
    body: [
      {
        p: "Each asset records how its reports reach Stackurity: the **agent** on a server, a **scan** uploaded by the CLI or a CI job, an **integration** the server runs on a schedule, or a **manual upload**. From that, and from its own history, Stackurity works out when the next report is due. These alerts are about Stackurity's view of your systems: **your services may be fine**.",
      },
      {
        table: [
          ["Asset", "Expected", "When it is overdue"],
          ["Server (agent)", "Every 6 hours", "After 48 hours (STACKURITY_STALE_AFTER)"],
          ["Repository, image or SBOM scanned regularly", "Its usual gap, learned from its last few scans", "After twice that gap, at least 48 hours"],
          ["Scanned once, or only on one day", "Nothing more", "Never: results stay as of that scan"],
          ["Reported by an integration", "The integration's schedule", "No alert: a failing integration has its own"],
        ],
      },
      { h: "A server: the agent hasn't reported", id: "servers" },
      {
        p: "**What is at risk:** its findings are not refreshed, so a new vulnerability on it goes unseen. Its last results are kept, marked stale (scored × 0.8). Servers that went quiet on the same day share one incident, which lists the applications on them. It is P3 for a production server.",
      },
      {
        list: [
          "Likely causes: the server is off or was rebuilt, the agent service stopped, or it can't reach the Stackurity server.",
          "Check the agent: `systemctl status stackurity-agent` and `journalctl -u stackurity-agent -n 50`; restart it with `systemctl restart stackurity-agent`.",
          "On Windows, open the scheduled task (or service wrapper) that runs `stackurity.exe agent`, check its last run result, and run the command by hand in PowerShell to see the error.",
          "A server that no longer exists: delete it on its asset page.",
        ],
      },
      { h: "A repository, image or SBOM hasn't been scanned", id: "scans" },
      {
        p: "Once an asset has been scanned at least 3 times over at least a day, Stackurity learns how often: “Repository shop hasn't been scanned since 26 Oct (usually every day)”. These go in the daily and weekly summaries only, as P4, unless the asset is production and set to **Daily** or **Weekly**: then it is P3 and told right away.",
      },
      {
        list: [
          "Likely cause: the CI job or scheduled scan that uploads it stopped or failed. Check its last pipeline run.",
          "Scan commands are in **Integrations ▸ CI pipeline**.",
          "Scanned only now and then? On the asset page, **Edit** ▸ **Expected reporting** ▸ **One-off or manual**.",
        ],
      },
      { h: "Scanned once", id: "one-off" },
      {
        p: "A repository, image or SBOM scanned a single time, or re-run only on the day it was set up (from a laptop, or a trial), is **one-off**: no alert, never stale, not scored as stale. The asset page and **Home** say “Scanned once on 26 Oct. Results stay as of that date”, each of its issues shows **as of 26 Oct**, and after 90 days the note says how old the results are. The weekly summary has one line about such assets. To keep one current, scan it on a schedule:",
      },
      {
        code: `on:
  push:
    branches: [main]
  schedule:
    - cron: "0 6 * * *"
jobs:
  stackurity:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: stackurity/scan-action@v1
        with:
          server: https://stackurity.example.com
          token: \${{ secrets.STACKURITY_TOKEN }}`,
        label: "GitHub Actions",
      },
      {
        code: `stackurity:
  image:
    name: ghcr.io/stackurity/stackurity:latest
    entrypoint: [""]
  variables:
    STACKURITY_SERVER: https://stackurity.example.com
  script:
    - stackurity scan . --git-url "$CI_REPOSITORY_URL"
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH`,
        label: "GitLab CI (add a pipeline schedule; STACKURITY_TOKEN as a masked variable)",
      },
      { h: "Expected reporting" },
      {
        list: [
          "**Automatic**: learned from its reports (the default).",
          "**Daily**: overdue after 48 hours.",
          "**Weekly**: overdue after 8 days.",
          "**One-off or manual**: never overdue. Not offered for a server the agent reports: it would never say if the agent stopped. Delete a server that is gone.",
        ],
      },
      {
        note: "A server that reports again for less than a day and goes quiet again reopens its earlier incident, so a flaky agent does not send an alert every day. PagerDuty, Jira and ServiceNow still treat it as new: a new page, issue or record, resolved again when it reports.",
      },
    ],
  },
  {
    id: "assets",
    title: "Assets: filters, tabs, reboot and drift",
    section: "Daily work",
    summary: "Everything Stackurity knows about each server, repository, image or service.",
    where: ["Environment", "Assets"],
    keywords: "asset reboot pending drift replica relations coverage collections ownership",
    body: [
      { h: "Filters" },
      {
        list: [
          "Search by name; Kind; Environment; Status (**ok**, **partial** – the last collection was incomplete, **stale** – its next report is overdue: 48 hours for a server, twice its usual gap for a scan; an asset scanned once is never stale, see [Servers and scans that stop reporting](help:asset-reporting)); Owner team.",
          "**Reboot pending**: hosts running older code than is installed. Patched packages protect nothing until the process or kernel restarts.",
        ],
      },
      { h: "On an asset" },
      {
        list: [
          "**Edit** (engineer): environment, owner team, criticality, internet exposure, tags (these feed the priority), and **Expected reporting**: automatic, daily, weekly or one-off.",
          "**Fixes** tab: the fixes for this asset. Above the tabs, the health line says how many need you, and when the asset was last checked with the command to check again.",
          "**Issues**, **Inventory** (every component; click a row for its evidence), **Coverage** (what was checked), **Collections** (each report received).",
          "**Relations**: link assets, e.g. an image `built_from` a repository, or a standby `replica_of` its primary.",
          "**Drift**: compares versions with a primary (`replica_of`) or any asset you pick, showing what is behind, ahead or missing.",
          "**Automatic fixes**: changes applied to this host, and (admin) **Enable remediation**.",
          "**Details** (below the tabs, collapsed): attributes, identifiers, owner and context. **Delete asset** is in the **Danger zone** at the bottom (admin).",
          "**Download CycloneDX** exports the inventory; **Delete asset** (admin) removes it and its history.",
        ],
      },
    ],
  },
  {
    id: "components",
    title: "Components",
    section: "Daily work",
    summary: "Every package across all assets, with where each version is used.",
    where: ["Environment", "Components"],
    body: [
      {
        steps: [
          "Search by name or filter by type (deb, npm, composer, …).",
          "Open a component to see the latest release (npm and Packagist), its lifecycle (which release lines are end of life, and which ones you run), open findings, and every asset using it.",
        ],
      },
    ],
  },
  {
    id: "updates-available",
    title: "Updates available",
    section: "Daily work",
    summary: "Packages behind their latest stable release, with or without a known vulnerability.",
    where: ["Environment", "Components", "Updates available"],
    keywords: "outdated newer release latest stable patch minor major upgrade behind dependencies bootstrap npm",
    body: [
      {
        p: "**Updates available** lists every package behind its latest stable release, for when you plan maintenance, whether or not the newer release fixes a known vulnerability. Being behind is not an issue on its own: it gets no priority and raises no incident or alert. An install with open issues says so in the **Security** column and links to them; **Fixes** is where those are put in order.",
      },
      {
        steps: [
          "Open **Assets ▸ Updates available**. The counts show installs behind their latest stable release by **patch**, **minor** and **major**.",
          "Filter by update type or by asset. **Packages most behind** groups installs per package with the versions in use; open a package for its release data and every asset using it.",
          "**Installs** lists each one, with its asset.",
        ],
      },
      {
        list: [
          "Only packages from a registry (npm, Packagist, PyPI, Go, crates.io, RubyGems, NuGet, Maven, pub, Hex) and WordPress plugins and themes from wordpress.org are covered. Operating system packages, other generic components and plugins updated from elsewhere (a WordPress plugin whose Update URI names another host, a must-use plugin) are left out.",
          "A pre-release is never the latest stable release. An installed pre-release of the latest release (2.0.0-rc.1 with 2.0.0 out) counts as that kind of release: 2.0.0 major, 2.1.0 minor, 2.1.3 patch.",
          "To get them in the weekly summary, tick **Include updates available in the weekly summary** on a notification integration (off by default; never in daily summaries). See [Notifications](help:notifications).",
        ],
      },
    ],
  },
  {
    id: "threat-notices",
    title: "Threat notices",
    section: "Daily work",
    summary: "What Stackurity tells you when a new attack, attacker tool or exploited vulnerability appears, and what to do about it.",
    keywords: "threat notice artex nginx2root attack tool exploited disclosed vulnerability kev campaign banner found covered connect upgrade feed",
    body: [
      {
        p: "When a new attack, attacker tool or actively exploited vulnerability appears (or a critical vulnerability that attackers are expected to target, such as nginx2root), Stackurity adds a check for it and tells each organisation once what it means for them. Administrators and the security team see a **banner** and get **one email**; the organisation's notification rules that send **Threat notices** (Slack, Teams, email) get a message too. You don't have to ask: notices go out on their own.",
      },
      {
        table: [
          ["The notice says", "What it means", "What to do"],
          ["Found", "The threat's checks found it on your assets.", "Press **See findings**. For a vulnerability, apply the fix on those assets, internet-facing ones first. For an attacker tool, find out who installed it and why; if nobody in your organisation did, treat the asset as compromised."],
          ["Covered", "Your connected assets are checked for it and nothing was found.", "Nothing. The notice may name another connection that would check more of your estate."],
          ["Needs a connection", "Stackurity can check for it, but needs something from you: the agent on your servers, Docker access through the agent, your repositories, a cloud account.", "Press **Connect** for the Help page that sets it up. Once connected, the check runs on its own."],
          ["Upgrade", "Self-hosted only: this server is older than the release that has the check.", "Upgrade to the latest version ([Backups and upgrades](help:backups-upgrades)). Stackurity Cloud always runs the latest version."],
        ],
      },
      {
        list: [
          "**Dismiss** hides the banner for you only. It comes back if the threat is later found on your assets: that is the one change you are told about again, by banner, email and your rules.",
          "A project's or an asset's notification rule gets a notice only when the threat is found on one of its assets, and counts only those. Organisation rules get every notice.",
          "A server counts as checked once its agent is a release that has the check. Servers with an older agent are listed as needing an update, never as checked and clean.",
          "Notices give counts and links, never asset names, so the same message is safe for every channel.",
          "Ask Stackurity and AI assistants answer \"are we affected by ARTEX?\" with the same checks (`threat_check`), and list the notices you were sent (`list_threat_notices`).",
        ],
      },
      {
        note: "A self-hosted server learns about new threats from a public list that Stackurity signs. Fetching it sends nothing about you, and turning off the release check (`STACKURITY_UPDATE_CHECK=off`) turns it off too. Without it, the server still knows the threats of its own release. Notices are worked out and sent by your server: nothing goes to Stackurity.",
      },
    ],
  },
  {
    id: "coverage-intelligence",
    title: "Coverage, Intelligence feeds and gaps",
    section: "Daily work",
    summary: "Make sure “no findings” really means nothing was found.",
    where: ["Environment", "Coverage", "Data sources"],
    keywords: "feeds osv kev endoflife stale evaluation gap coverage state checked request support ecosystem not checked needs you unsupported resolves on its own no published advisories awaiting verification refresh re-evaluate",
    body: [
      {
        p: "**Coverage** (Assets ▸ Coverage) leads with one answer: the share of your components that were checked, and a bar splitting them into **Checked**, **Needs you**, **Not supported yet**, **Waiting for data** and **No published advisories**. Each part opens the components behind it. Below it: what you can fix, each ecosystem found (with **Request support** for one Stackurity doesn't check yet), and every asset, worst first. Open an asset's row to see which parts of its report could not be read; administrators can **Show all scopes**.",
      },
      {
        p: "The asset page shows three separate things at the top: **Reporting** (is the collector sending reports: reporting normally, last scan incomplete or stopped reporting), **Coverage** (how much was checked: fully checked, partly checked or not checked) and **Security** (open issues, with the P1 and P2 counts). An asset that reports normally and is fully checked can still have many open issues. Each asset has a **coverage state**: **Healthy and recently evaluated** (shown as **Coverage: fully checked**), or one or more of **Failed collection**, **Stale intelligence**, **Partially evaluated**, **Unsupported** and **Awaiting verification**, each with its reason. The asset page shows them above the tabs, the Findings tab says how many components the findings do not cover, and the Inventory tab marks each component as **Not checked**, **Unsupported**, **Stale intelligence** or **Awaiting verification** (filter by **Coverage**).",
      },
      {
        p: "Components that were not checked are split by who acts, on Findings, each asset's page and Coverage: **needs you** first (a version that could not be read, with the fix for each, or application files the agent may not read), then what **Stackurity doesn't support yet**, then what **resolves on its own** once vulnerability data syncs. The banner is a warning only when something needs you, or when vulnerability data is past its staleness window. A release with **no published advisories** is noted on its row and not counted.",
      },
      {
        p: "**Assets ▸ Data sources** lists the data feeds: OSV per ecosystem (hourly), CISA KEV (hourly), endoflife.date (daily), and the npm and Packagist registries. Each shows OK, Stale, Error, Never synced or Disabled.",
      },
      {
        list: [
          "**Refresh** (engineer) syncs one feed now; **Re-evaluate all** re-checks all inventory.",
          "**Disable/Enable** (admin) turns a feed off or on. Feeds are created automatically for the ecosystems you have.",
          "**Evaluation gaps** lists components no feed could check (e.g. a runtime installed outside the package manager). They are never treated as clean.",
          "The first OSV download for an ecosystem can be large (Ubuntu ≈ 750 MB); allow a few minutes.",
        ],
      },
    ],
  },
  {
    id: "how-stackurity-knows",
    title: "How Stackurity knows",
    section: "Daily work",
    summary: "Why each finding matched, the evidence states, the independent second check, and what a match does not prove.",
    where: ["Security", "All issues", "an issue"],
    keywords: "why matched evidence confirmed needs validation rejected stale second check disagreed agreed could not check proof exploit false positive missing information",
    body: [
      {
        p: "Every issue page has, under **Why it matched** (just below **What to do**), one sentence that says why it matched, for example: “Installed 6.10.0 (from web/package-lock.json, seen 2 h ago) is in the affected range < 7.0.7 of GHSA-xxxx (osv:npm, refreshed 3 h ago), compared with SemVer rules; fixed in 7.0.7.” It names the installed version and where it was read, the advisory record and range, the version rules used, the source and when it was last refreshed, and the fix.",
      },
      {
        p: "The sentence is built from the rule the matcher stored when it made the finding. It is not worked out again later, so it shows what really matched. The same explanation is in the API (`why` in `GET /findings/{id}`) and in the `explain_finding` tool for AI assistants.",
      },
      { h: "Evidence states" },
      {
        table: [
          ["State", "What it means", "What resolves it"],
          ["Confirmed", "The installed version was read from an authoritative source (package database, lockfile, or a front-end library's exact CDN address, script banner, or licence banner or version constant in a compiled bundle) and is in the advisory's affected range, or its release line has ended.", "Nothing: act on it."],
          ["Needs validation", "The match cannot be relied on yet because the version was inferred or has low confidence. It scores lower and is never SOS. An issue the second check disagreed with also says **Needs validation: the second check disagreed**, but keeps its priority, SOS and alerts.", "The **Missing information** box says exactly what: a confirmed version, or a person comparing the version with the advisory."],
          ["Stale", "The asset's next report is overdue (a server's agent, or a regular scan). This was true when it was last seen.", "A fresh report: **Check again**, or get the agent or CI job reporting."],
          ["Rejected", "A person marked it a false positive with an ignore rule. Stackurity keeps it rejected while the match stays the same.", "Reopen it, or end the ignore rule."],
        ],
      },
      {
        warn: "A confirmed match means the installed version is in an advisory's affected range. It does not show that the issue can be exploited on this asset: the vulnerable code may not be used, or may be unreachable. **Known exploited** means attackers use the issue somewhere (CISA's catalog), not that this asset was attacked.",
      },
      { h: "The independent second check" },
      {
        p: "P1, SOS, known exploited and regressed issues, and those with an unconfirmed version or an ambiguous match, are checked a second time by separate, deliberately simple code. It reads the raw advisory record and the raw reported version itself, with its own version rules, and compares its answer with the finding.",
      },
      {
        list: [
          "**Agreed**: it reached the same verdict and fixed version.",
          "**Disagreed**: it found something different (not affected, another fixed version, a different package or release line). The issue says **Needs validation: the second check disagreed** and lists what differs, and the **Dashboard** counts it for review. Its priority, SOS and alerts do not change: the second check is deliberately simple, so a mistake in it must never hide a real issue. It stays flagged until the match or the advisory data changes.",
          "**Could not check**: it does not read this case (pre-release versions, SUSE product channels, Ubuntu FIPS builds, some Alpine versions). It says why. Nothing changes on the issue.",
        ],
      },
      {
        p: "The check runs in the background, a batch every minute, so a new urgent issue can be alerted before it is checked. **Coverage** shows the counts and the latest disagreements, and **All issues** can filter by second check. Every disagreement is logged so it can become a new matching test.",
      },
    ],
  },
  {
    id: "evidence-report",
    title: "Evidence report",
    section: "Daily work",
    summary: "A printable patch-management summary for a period, for audits and management.",
    where: ["Governance", "Reports and audit", "Evidence report"],
    keywords: "audit report compliance print pdf sla",
    body: [
      {
        steps: [
          "Choose **From** and **To** (one day to one year; UTC days).",
          "Read the sections: coverage and assets, open findings by severity and priority, overdue findings, remediation within deadlines and median time to fix, every active exception with its reason, mitigation and expiry, and drift for each replica.",
          "Click **Print** (or print to PDF) for a clean light-theme copy, or **Download JSON** for the raw data.",
        ],
      },
      {
        p: "**Remediated** counts only issues fixed on the asset in the period: upgraded, fixed by a remediation plan, or removed. Issues that closed with nothing changed on the asset, such as an advisory withdrawn by its source, are shown on their own line as **closed, not remediation**, with a link to the list, and are never in the deadline share or the median. See [Why an issue closed](help:remediation-outcomes).",
      },
    ],
  },
  {
    id: "evidence-pack",
    title: "Audit evidence pack",
    section: "Daily work",
    summary: "One download for your auditor, mapped to SOC 2, ISO 27001 and, with the Compliance add-on, PCI DSS and the EU Cyber Resilience Act.",
    where: ["Governance", "Reports and audit", "Evidence report", "Audit evidence pack"],
    keywords: "audit evidence pack soc 2 soc2 iso 27001 pci dss cra cyber resilience act auditor controls cc7.1 cc8.1 a.8.8 a.8.9 6.3.3 sbom vex zip pdf compliance add-on",
    body: [
      {
        steps: [
          "Open **Reports** and find **Audit evidence pack**.",
          "Choose the period: **Last quarter**, **This quarter to date**, or the report's own dates.",
          "Tick the frameworks your auditor asked about.",
          "Click **Download PDF** for the auditor, **Download ZIP** for the PDF with a CSV of every table and a SHA-256 manifest, or **Download JSON** for other tools.",
        ],
      },
      {
        p: "For each control the pack says what in it is evidence for that control, and what Stackurity does not show (for example, Stackurity is not an Approved Scanning Vendor for PCI DSS 11.3.2). It is evidence for the controls; it never says you are compliant or certified. Your auditor decides that.",
      },
      {
        table: [
          ["In the pack", "What it shows"],
          ["**Monitoring**", "Every asset, the hours with at least one report out of the hours monitored, and the longest gap between reports."],
          ["**Findings**", "Open at the start and end of the period, new and fixed in it, and every open finding with its CVSS score and whether it is past its deadline."],
          ["**Time to fix**", "Your deadline for each priority and how many fixes met it, with median and 90th-percentile days. Only upgrades and removals count as fixes."],
          ["**Exceptions**", "Every exception active in the period: reason, who asked, who approved, expiry and how it ended."],
        ],
      },
      {
        p: "Team and up get SOC 2 and ISO 27001:2022. The **Compliance add-on** (on any paid plan; Enterprise includes it) adds PCI DSS 4.0, the EU Cyber Resilience Act, an SBOM of each asset and the VEX statements in the ZIP. Every download is recorded in the audit log.",
      },
    ],
  },
  {
    id: "remediation-outcomes",
    title: "Remediation outcomes and why an issue closed",
    section: "Daily work",
    summary: "The executive summary and the detailed view of Outcomes, and what counts as remediation there and in the evidence report.",
    where: ["Governance", "Reports and audit", "Outcomes"],
    keywords:
      "outcomes remediation time to remedy mttr sla resolved closed withdrawn advisory changed superseded not counted executive summary management cto ciso print trend overdue owner team accountability business impact exceptions",
    body: [
      { h: "Executive summary and Detailed", id: "views" },
      {
        p: "**Reports ▸ Outcomes** opens on the **Executive summary**, a short page for managers, CTOs and CISOs. **Detailed** has the full tables: time to remedy, how findings closed, SLA by priority, reopened findings and automatic remediation. Your choice is remembered in this browser. **Print** gives a clean one- or two-page copy of the view on screen, without the menus and filters.",
      },
      {
        table: [
          ["Executive summary", "What it shows"],
          ["**Security posture**", "Open P1 (urgent) and P2 (high) issues, known exploited ones, issues past their fix-by date, and how many assets are reporting. The same counts as the Dashboard."],
          ["**Business impact**", "How many assets have a P1 or P2 issue, and how many of them are production or internet-facing. A line appears only when the environment or exposure is recorded on the assets; an asset with nothing recorded is said, never counted as safe."],
          ["**Fixing on time (SLA)**", "How many fixes in the period were made by their fix-by date, and how many open issues are past it now."],
          ["**Remediation trend**", "Issues found or reopened against issues fixed, per week (per 4 weeks for windows over 90 days). The fixed issues add up to **Remediated** in the Detailed view."],
          ["**Overdue risks**", "The ten most overdue issues, P1 first, with the asset, the owner, how long each has been open and how late it is."],
          ["**Team accountability**", "Open, P1 or P2, and overdue issues per person or team they are assigned to, with Unassigned on its own row. Each number opens that list."],
          ["**Exceptions**", "Requests to ignore issues waiting for approval, snoozes and acceptances that ran out in the period, and how many issues are snoozed or accepted now."],
        ],
      },
      {
        note: "Both views count the same way, as the Dashboard and the evidence report do, and both end with **How these numbers are counted**. Incident response times (time to acknowledge and resolve an incident) are not shown: incidents do not record when they were acknowledged.",
      },
      { h: "What counts as remediation", id: "remediation" },
      {
        p: "Every resolved issue records why it closed. Only a change on the asset is remediation: **Outcomes** and the **Evidence report** count those in resolved, time to remedy and SLA, and list the rest apart with a link to them.",
      },
      {
        table: [
          ["Why it closed", "Counted as remediation?"],
          ["**Upgraded or fixed**: a newer inventory shows another version, or a remediation plan was verified", "Yes"],
          ["**Removed**: a complete inventory no longer lists the component", "Yes"],
          ["**Advisory withdrawn**: the source withdrew every advisory behind it (“Ubuntu withdrew this advisory on 27 Oct”)", "No"],
          ["**Advisory changed**: the advisory or lifecycle data no longer lists the installed version, which did not change", "No"],
          ["**Upgraded but still affected**: the issue continues as an issue on the new version", "No"],
          ["**No longer evaluated**: the feed was disabled or the version could not be compared", "No"],
        ],
      },
      {
        p: "The issue page and its history show the specific reason. In **Fixes ▸ All issues**, the link from Outcomes lists the issues closed without remediation in the window.",
      },
    ],
  },

  // ---------------------------------------------------------------- Remediation
  {
    id: "remediation-overview",
    title: "How remediation works (and why Plans is empty)",
    section: "Remediation",
    summary: "Remediation is off until an admin creates an enabled policy and enrols hosts. Plans then appear for approval.",
    where: ["Security", "Automatic fixes"],
    keywords: "remediation plans empty approve lifecycle safety automatic",
    body: [
      {
        p: "Remediation lets Stackurity apply security updates for you, within limits you set. **It is off by default**: with no enabled policy, nothing is ever planned, so **Fixes ▸ Automatic fixes** stays empty.",
      },
      { h: "What has to be in place" },
      {
        steps: [
          "An admin creates a **policy** that says which packages, environments and kinds of change are allowed ([Remediation policies](help:remediation-policy)).",
          "For hosts, an admin enrols each host: a host-bound token plus the agent running as root with `--remediate` and a local allowlist ([Enable remediation on a host](help:enable-host-remediation)).",
          "Stackurity then proposes **plans**: one package moving to one target version across the assets that need it. Only open, confirmed vulnerabilities with a fixed version are planned.",
          "A security or admin user approves or rejects each plan (unless the policy approves automatically). Major upgrades always need an admin.",
        ],
      },
      { h: "Plan lifecycle" },
      {
        table: [
          ["Status", "Meaning"],
          ["proposed", "Waiting for a decision. Shown under **Needs approval** and as the count next to **Fixes** in the menu."],
          ["approved", "Released within the policy's maintenance window and limits."],
          ["in progress", "Canary assets first, then the rest after the soak time."],
          ["succeeded", "Every change applied **and verified** by freshly collected inventory and passing health checks."],
          ["failed / partially failed", "The first failure halts the rollout; the findings stay open. Rolled back where possible."],
          ["rejected / cancelled", "Nothing (more) is changed."],
        ],
      },
      { h: "Safety" },
      {
        list: [
          "Authorisation is checked again before anything runs; disabling or deleting a policy cancels its open plans.",
          "The agent only changes packages that are installed and in its local allowlist, runs a dry run first, refuses apt changes that would remove packages, and never runs through a shell.",
          "Rollback: best effort for apt, dnf, yum and zypper (if the old version is still available), manual for apk, revert the pull request for repositories. Each plan shows which applies.",
          "Repositories are never edited: approved plans become Renovate configuration, so changes arrive as normal pull requests.",
        ],
      },
    ],
  },
  {
    id: "remediation-policy",
    title: "Remediation policies, field by field",
    section: "Remediation",
    summary: "What a policy is, every field, and a worked example for staging and production.",
    where: ["Administration", "Settings", "Automatic fixes"],
    keywords: "policy field scope change types approval window canary soak health rollback example staging production",
    body: [
      {
        p: "A policy is a written permission: “these packages, on these assets, may be changed in these ways, approved like this, at these times”. A change happens only when an **enabled** policy matches **all** of its conditions. Admins edit policies; security users can view them.",
      },
      {
        table: [
          ["Field", "What it does"],
          ["Name, Description", "For people."],
          ["Enabled", "Off means the policy authorises nothing and its open plans are cancelled. New policies start disabled."],
          ["Target", "**Host packages** (the agent applies them) or **Repositories** (Renovate pull requests)."],
          ["Ecosystems", "Hosts: deb (apt), rpm (dnf, yum or zypper, chosen from the host's OS), apk. Repositories: npm, composer. At least one."],
          ["Components (optional)", "Versionless purls or globs, one per line, e.g. `pkg:deb/ubuntu/openssl` or `pkg:deb/debian/libssl*`. Empty = every package in the ecosystems."],
          ["Change types", "**Security backport** (`distro`: same upstream version, only the distro revision changes, the safest), **Patch**, **Minor**, **Major**. At least one."],
          ["Allow major upgrades", "Required for Major; such policies must keep approval required, and only admins can approve major plans."],
          ["Environments", "Ticked environments only; none ticked = all."],
          ["Owner teams", "Assets owned by these teams only; none = all."],
          ["Asset tags", "An asset with any of these tags matches; empty = no tag condition."],
          ["Minimum finding priority", "Only plan changes for findings at this priority or higher (default P4 = all)."],
          ["Only upgrade packages that have open findings", "On by default: no upgrades just for being newer."],
          ["Approval", "**Required**: a security or admin user approves each plan. **Automatic**: plans start without approval (not allowed with major)."],
          ["Maintenance window", "Days (Mon–Sun), From/Until (`HH:MM`, both or neither) and time zone (e.g. `Asia/Kolkata`). Empty = any time."],
          ["Canary assets", "How many assets change first (non-production and lower criticality first). 0 = no canary stage."],
          ["Soak time", "Minutes to wait after the canary succeeds before the rest."],
          ["Max concurrent changes", "How many assets change at once (at least 1)."],
          ["Health checks", "systemd units that must be active after the change, e.g. `nginx.service` (hosts only)."],
          ["Roll back automatically", "On failure, reinstall the previous version if it is still available (apt, dnf, yum and zypper)."],
        ],
      },
      { h: "Worked example: automatic for staging, approval for production" },
      {
        steps: [
          "Go to **Settings ▸ Automatic fixes** and click **Add policy**.",
          "Policy 1, “staging security backports”: Target **Host packages**, Ecosystems **deb**, Change types **Security backport** only, Environments **staging**, Approval **Automatic**, window Mon–Fri 02:00–05:00 in your time zone, Canary 1, Soak 60, Max concurrent 5, Health checks `nginx.service`, Roll back automatically on. Tick **Enabled** and save.",
          "Policy 2, “production security backports”: the same, but Environments **production**, Approval **Required**, Minimum finding priority **P2**, Canary 2, Soak 240, Max concurrent 2.",
          "Enrol the hosts ([Enable remediation on a host](help:enable-host-remediation)), allowlisting the packages you are comfortable with.",
          "Staging plans now run on their own in the window. Production plans wait in **Fixes ▸ Automatic fixes ▸ Needs approval**; open one, check the assets, environments and rollback note, and click **Approve** or **Reject** with a note.",
        ],
      },
      { note: "Before automating production: run with approval required on non-production first, deliberately test a rollback, and confirm your backups and snapshots." },
    ],
  },
  {
    id: "enable-host-remediation",
    title: "Enable remediation on a host",
    section: "Remediation",
    summary: "Mint a host-bound token, write the allowlist, and run the agent as root with --remediate.",
    where: ["Environment", "Assets", "(host)", "Automatic fixes"],
    keywords: "enable remediation host token allowlist root remediate",
    body: [
      { warn: "The remediation agent runs as **root** so it can use the package manager. Hosts you don't enrol keep the unprivileged, read-only agent." },
      {
        steps: [
          "Open the host under **Assets**, go to the **Automatic fixes** tab and click **Enable remediation…** (admin), then **Create host token**. Copy it; it is shown once. It can only report for this host and fetch this host's changes.",
          "On the host, save the token to `/etc/stackurity/token` (mode 600) and write `/etc/stackurity/remediation-allow`: one shell-glob package pattern per line, e.g. `libssl*`, `openssl`. Only listed packages can ever change, whatever the server asks.",
          "Install the systemd unit shown on the page: `stackurity agent --remediate --interval 6h --action-interval 5m`, running as root.",
          "`systemctl daemon-reload && systemctl enable --now stackurity-remediate.service`, and stop the read-only agent on that host if it uses a different token.",
          "Nothing changes until a plan covering this host is approved. To un-enrol, revoke the token under **Integrations ▸ API tokens**.",
        ],
      },
    ],
  },

  // ---------------------------------------------------------------- Settings and administration
  {
    id: "two-factor",
    title: "Two-factor sign-in",
    section: "Settings and administration",
    summary: "Passkeys, security keys, an authenticator app and recovery codes, and how an organisation can require them.",
    where: ["Your account", "Two-factor methods"],
    keywords: "2fa mfa two factor passkey security key yubikey webauthn fido touch id face id windows hello totp authenticator app recovery codes phishing email code otp",
    body: [
      { p: "A second factor means someone who learns your password still cannot sign in as you. Set yours up under [Your account](/account#mfa)." },
      { h: "Add a passkey (recommended)" },
      {
        steps: [
          "Open [Your account](/account#mfa) and, under **Passkeys and security keys**, click **Add a passkey or security key**.",
          "Give it a name you will recognise, such as “MacBook Touch ID” or “YubiKey 5”, and enter your password.",
          "Your browser asks where to save the passkey: this device (fingerprint, face or PIN), your phone, a password manager, or a security key you plug in or tap.",
          "The first time, Stackurity shows ten **recovery codes**. Save them in your password manager: each signs you in once if you lose your devices.",
        ],
      },
      { p: "Add a second passkey or key as a spare. A passkey is tied to this Stackurity's web address, so a look-alike site cannot use it." },
      { h: "Sign in with a passkey" },
      {
        list: [
          "**Sign in with a passkey** on the sign-in page needs no email or password: your device confirms it is you with your fingerprint, face or PIN.",
          "Or sign in with your password; Stackurity then asks for your passkey, a code from your authenticator app, or a recovery code.",
        ],
      },
      { h: "Authenticator app" },
      {
        p: "Under **Authenticator app**, click **Set up an authenticator app**, enter your password, scan the QR code with 1Password, Google Authenticator, Microsoft Authenticator or a similar app, and type the six-digit code it shows.",
      },
      { h: "Email codes (fallback)" },
      {
        p: "If your organisation allows them and you cannot use a passkey or an authenticator app, **Use email codes** sends a six-digit code to your email address after your password. It is weaker: anyone who can read your email could use it. Setting up a passkey or an app turns email codes off, and admins and security members cannot use them. You get an email each time you sign in with one.",
      },
      { h: "Rename or remove a method" },
      {
        list: [
          "Each passkey shows when it was added and last used. **Rename** changes its name; **Remove** asks for your password.",
          "Adding or removing a method signs you out on your other devices.",
          "If your organisation requires two-factor sign-in, you cannot remove the last method that counts there: add another one first.",
        ],
      },
      { h: "Require it for your organisation (admins)" },
      {
        p: "Under [People → Users](/people), **Two-factor sign-in** sets who must use it (optional, everyone, or admins and security) and which methods count. On the Enterprise plan, **Require phishing-resistant sign-in (passkeys only) for admins** makes admins sign in with a passkey. You must meet a policy yourself before you can save it.",
      },
      {
        list: [
          "People without a method that counts are sent straight to set one up when they next sign in, with passkeys offered first.",
          "People who have one but signed in with something else (the app, where admins must use a passkey) are asked to confirm with it.",
          "People who sign in with single sign-on use their identity provider’s second factor instead.",
          "API tokens and connected AI assistants are not asked for a second factor: review them under [API tokens](/integrations/tokens).",
        ],
      },
      { h: "Lost your device?" },
      {
        list: [
          "Sign in with your password and a recovery code, then add a new passkey or app and remove the lost one.",
          "No recovery codes left? An admin can click **Reset two-factor** next to your name under [People → Users](/people). It removes all your methods and signs you out; you then set them up again.",
        ],
      },
      { note: "Text-message (SMS) codes are not offered on purpose: phone numbers can be hijacked by SIM swapping, and passkeys and authenticator apps are stronger and free." },
      { warn: "Passkeys work only on the web address they were made for. If your Stackurity moves to a new address, sign in with a recovery code or your authenticator app and add your passkeys again." },
    ],
  },
  {
    id: "risk-policy",
    title: "Risk policy: priorities, deadlines and SOS",
    section: "Settings and administration",
    summary: "How the P1–P4 score is built, the deadlines per priority, exception limits and SOS rules.",
    where: ["Administration", "Settings", "Risk policy"],
    keywords: "priority score weights thresholds sla deadlines sos rules exception max days epss exploit prediction first patch calendar patch tuesday window due dates maintenance",
    body: [
      { p: "Everyone can view the risk policy; only admins can change it. Changes apply on the next notification cycle (within a few minutes). **Reset to default** restores the values below." },
      {
        table: [
          ["Setting", "Default", "Meaning"],
          ["Base score by severity", "critical 9.5, high 7.5, medium 5, low 2.5, none 0.5, unknown 5", "Used when there is no CVSS score."],
          ["End of life", "6", "Base score for end-of-life findings."],
          ["Known exploited (KEV)", "+3", ""],
          [
            "Likely exploit (FIRST EPSS) / EPSS threshold",
            "+1.5 / 10%",
            "Added while the CVE's EPSS (the chance of exploitation in the next 30 days) is at or above the threshold, and kept until it falls below 80% of it, so daily changes do not move priorities. Not added for KEV entries; at most the KEV points.",
          ],
          ["Internet exposed / exposure unknown", "+1.5 / +0.5", "Set exposure on the asset to get this right."],
          ["Production environment", "+1", "Environments named in *Production environments* (default `production`, `prod`)."],
          ["Environment unknown", "+0.5", "The asset has no environment. Set it to get this right."],
          ["Fix available", "+0.5", ""],
          ["Overdue", "+1", "Past its fix deadline."],
          ["Dev-only dependency", "−2", ""],
          ["Kernel not running", "−10", "Idle kernels sink to P4."],
          ["Asset criticality", "critical +1.5, high +1, medium 0, low −1", "Set on the asset."],
          ["Multipliers", "version not confirmed ×0.7, stale asset ×0.8", "Less certain evidence scores lower."],
          ["Thresholds", "P1 ≥ 12, P2 ≥ 8.5, P3 ≥ 6, else P4", "Must be P1 > P2 > P3."],
          ["Deadlines (acknowledge / fix)", "P1 4 h / 3 days, P2 24 h / 14 days, P3 72 h / 45 days, P4 168 h / 90 days", "Missing them escalates the incident."],
          [
            "Due dates",
            "Days after first seen (the deadlines above)",
            "Or **Next patch window**: P1, SOS and known-exploited findings keep the deadlines above; the rest are due when their asset's next patch window after first seen ends. See below.",
          ],
          ["Exception max days", "365", "Longest allowed suppression or risk acceptance."],
          ["SOS rules", "“Known exploited in production”; “Critical, exposed production asset”", "A rule needs more than severity alone. Only confirmed findings can be SOS. Unknown exposure counts as exposed and no environment as production."],
        ],
      },
      {
        p: "**Patch calendar.** Most vulnerabilities are routine maintenance, not incidents. With **Due dates: Next patch window**, a non-urgent finding is due at the end of its asset's first patch window after it was first seen, instead of a number of days later. Each month has a test window (by default the Wednesday after Patch Tuesday, the second Tuesday) and a production window (by default a week after the test window), each one day in the policy's time zone. An asset is in the test class when it has the tag `patch-window:test`, else a dev, test, uat, staging or qa environment, else such a word in its name; `patch-window:prod` or anything else is production. A finding still open when its window has passed is overdue, as with any deadline.",
      },
      {
        p: "Deadlines run from when the asset first had the vulnerability. A new version of an affected package (a kernel update, or an upgrade that is still affected) does not restart the clock; an issue that was fixed and comes back later does.",
      },
      { p: "Open any finding to see “Why this priority”: each factor, its points and the evidence behind it, and the policy version that produced it." },
      { p: "Every change is in the **Audit log** (`risk_policy.update`) with the policy before and after, so any earlier version can be rebuilt. Weights that point the wrong way (for example negative points for known exploitation) are rejected." },
    ],
  },
  {
    id: "notifications",
    title: "Notifications: integrations, triggers, summaries",
    section: "Settings and administration",
    summary: "A few messages that bring people to the dashboard: urgent alerts, daily or weekly summaries, overdue reminders. Slack, Teams, email, webhooks, Jira, PagerDuty or ServiceNow.",
    where: ["Administration", "Integrations"],
    keywords: "integrations trigger events rule slack teams email webhook jira issue ticket route channel project asset inherited turn off edit for this project group gitlab urgent summary daily weekly overdue escalation quiet hours digest rate limit connected first scan slack app add to slack add to teams teams app bot code workflows connect jira atlassian oauth reconnect interactivity signing secret link slack account assign snooze smtp ses sendgrid postmark mailgun zeptomail gmail confirm held quota",
    body: [
      {
        p: "Everything Stackurity connects to is in [Integrations](/integrations): **Active integrations** with their status and a settings button, and **Add an integration** for notifications (email, Slack, Teams, Jira, PagerDuty, ServiceNow, webhooks), sources (Git repositories, container registries, Kubernetes, AWS, plugins) and AI assistants. The **Delivery log** is a tab there.",
      },
      { h: "1. The connection (admin)" },
      {
        list: [
          "**Slack**: click **Add to Slack**, pick the channel in Slack, and you come back to its settings to choose what to send. The channel shows as \"#security in Acme (Stackurity app)\", and **Assign to me** and **Snooze** work inside Slack. If the app is removed from Slack, the channel is turned off and says why. **Advanced: use a webhook** still takes an incoming webhook URL (see below).",
          "**PagerDuty**: click **Connect PagerDuty**, allow Stackurity in PagerDuty, and pick the service. Stackurity adds an Events API V2 integration named Stackurity to that service and keeps its key; you never copy a key. **Advanced: paste an integration key** still works (see below).",
          "**Microsoft Teams**: where offered, click **Add to Teams**. Stackurity shows a code (it works once, for 15 minutes, only for you) and **Open Stackurity in Teams**: add the app to the team, then in the channel that should get the notifications send `@Stackurity` and the code. The bot answers **Connected** and Stackurity opens the new integration to choose what to send. It shows as \"alerts in Security (Stackurity app)\". If the app is removed from the team, or the channel or team is deleted, the integration is turned off and says why; **Add to Teams** again to resume. **Advanced: use a Workflows webhook** still takes a Workflows webhook URL.",
          "**Email (sent by Stackurity)**, where offered: tick members and, if you like, type other addresses (up to 20 recipients by default). Members get messages once they have signed in to Stackurity at least once. Each other address gets one email with a link to confirm; nothing is sent to it until then. The **Other email addresses** list shows who is pending or confirmed, with **Resend**.",
          "**Email (your own mail server)**: under **Advanced: use your own mail server**, or the only email option on a self-hosted server. Pick a **Provider** (Amazon SES, SendGrid, Postmark, Mailgun, ZeptoMail, Gmail / Google Workspace) to fill in the host, port and encryption, with a note on where to get the credentials.",
        ],
      },
      {
        table: [
          ["Channel", "Configuration", "Secret reference"],
          ["Email (your mail server)", "SMTP host, port, from, recipients, username, encryption (STARTTLS by default)", "The SMTP password (optional)"],
          ["Slack (webhook)", "Optional: the Slack app's signing secret reference, to act from inside Slack", "The incoming webhook URL (required)"],
          ["Microsoft Teams (Workflows webhook)", "none", "The Workflows webhook URL (required)"],
          ["Webhook", "URL (HTTPS)", "HMAC signing key (optional)"],
          ["Jira", "With **Connect Jira** (Jira Cloud, where the server offers it): the site, project, issue type, done status and priorities, picked from lists. With a token: site URL, Cloud or Data Center, project key, issue type, account email (Cloud), optional labels, priority mapping and resolve transition", "None with Connect Jira; otherwise an API token (Cloud) or personal access token (required)"],
          ["PagerDuty", "Connect PagerDuty, or: service region (US or EU), optional severity per priority", "None with Connect PagerDuty; otherwise the integration key (routing key) of an Events API v2 integration (required)"],
          ["ServiceNow", "Instance URL, user name (Basic) or OAuth client ID, optional table, assignment group, category, subcategory, urgency and impact per priority, other fields, resolve state and close code, read state back", "Password (Basic) or OAuth client secret (required)"],
        ],
      },
      {
        p: "Secrets are never typed into the dashboard. Put the value in the server's environment as `STACKURITY_SECRET_<NAME>` (or a file under `/run/secrets`) and enter `env:STACKURITY_SECRET_<NAME>`. Use **Send test** to check it.",
      },
      { h: "2. Trigger: what it sends" },
      {
        list: [
          "**New urgent issues**: exploited, critical (at **Urgent from**, P1 by default), SOS, or came back after a fix.",
          "**All new issues**: every new issue at or above **\"All new issues\" from** (every priority by default).",
          "**Issues that came back after a fix**, **New asset connected** and **Collection, feed or platform problems**.",
          "**Fix overdue** (Pro): at most once a day, when urgent issues pass their fix deadline; summaries then also have an overdue section.",
          "**Daily summary** at a time, and **Weekly summary** on a day at that time. Skipped when nothing changed.",
          "**Include updates available in the weekly summary** (off by default, shown with **Weekly summary**): adds the packages behind their latest stable release, by patch, minor and major, with the 10 most behind. Daily summaries never carry them. Not security issues: they never raise issues or urgent messages, and send the weekly summary on their own. See [Updates available](help:updates-available).",
          "Slack integrations can send each event to a different Slack channel: pick it next to the event (**Same as this integration** by default).",
        ],
      },
      { h: "3. Notification settings" },
      {
        list: [
          "Limit by project, environment, incident kind and owner team (none ticked = all), or tick **SOS incidents only**.",
          "**Quiet hours** and the **time zone** of summaries. Quiet hours delay everything except SOS.",
          "**Hourly limit**: messages over it are counted in the next summary; without a summary they are sent together, once an hour.",
          "**Also send when issues are fixed**: summaries list what was closed, and by which fix.",
          "Older setups can have several **rules** on one integration (for example one per project); each is edited the same way, and **Add another rule** adds one. Jira, PagerDuty and ServiceNow integrations have no trigger: they keep one record per incident, and only the filters apply.",
        ],
      },
      {
        note: "Email sent by Stackurity has limits per organisation (for example 30 a minute, 300 an hour, 1,000 a day). Messages over a limit are held and added to the next summary; the **Delivery log** shows them as held, with the reason.",
      },
      { h: "Notifications of a project or an asset" },
      {
        p: "Like groups and projects in GitLab, rules and channels belong to the organisation, a project or an asset, so the backend, frontend and server teams of one organisation are not all sent everything. The organisation's rules apply to every project and asset. Each project's page (and [Project notifications](/project-notifications) for its admins) has **Notifications**; each asset has the same under **Details**:",
      },
      {
        list: [
          "**From the organisation** (on an asset, **Inherited**, also from its projects): each rule shows **On**, **Off for this project** or **Edited for this project**. **Turn off for this project** stops it sending about the project's assets; an asset also in another project still gets it through that one. **Edit for this project** gives the project its own copy to change (where to send, what to send), and **Use the organisation's rule again** removes the copy.",
          "**This project's rules**: rules only this project's people need, with **Add rule**. They send to the organisation's channels or the project's own, and only ever about the project's assets.",
          "**This project's channels**: **Add email** (sent by Stackurity, to addresses that confirm once). **Connect Slack** and **Connect Teams** add the Stackurity app for the project's own channel, when the organisation allows it: an organisation admin ticks **Projects can connect their own Slack or Teams** in [Settings ▸ Project permissions](/settings/project-permissions) (off by default). Until then the buttons are greyed out and say whom to ask. Webhooks, Jira, PagerDuty and ServiceNow use the organisation's stored secrets, so an organisation admin adds them for the project.",
          "Who: admins of the project (an organisation-wide admin, or the admin role on the project) change these; security can read them. A rule that was limited to exactly one project is now that project's.",
          "The same message to the same channel is sent once, even when two rules build it. Turning off a rule to Jira, PagerDuty or ServiceNow for a project stops records for incidents only on its assets; such rules cannot be edited for one asset.",
        ],
      },
      { h: "What people receive" },
      {
        table: [
          ["Message", "When", "What it says"],
          ["Urgent", "At most once per check (every minute), only when there are new urgent issues", "Per asset, the new urgent issues and up to 3 fixes that clear them, for example \"commmerceblog: 6 new urgent issues. Top fix: Install security updates and reboot (clears 2,913 issues)\""],
          ["Summary", "Daily (09:00 by default) or weekly, skipped when nothing changed", "New issues by asset, issues fixed and the fix that closed them, the top 3 fixes still open, overdue counts, problems with collection or feeds"],
          ["Overdue", "At most once a day per route, when urgent (P1 or SOS) issues pass their fix deadline", "How many urgent issues are past their deadline, grouped by fix"],
          ["Connected", "When a new asset's first complete scan has been evaluated", "\"commmerceblog connected: 1,676 packages checked, 412 issues found, 3 fixes need you\", with those fixes. Summaries say \"1 asset connected, 412 issues found\", never \"412 new issues\""],
        ],
      },
      {
        p: "Every line links to the dashboard: the asset's issues in **All issues**, the fix's page in **Fixes**, or the overdue list. Resolved issues are never announced one by one: the summary counts them. A new asset's backlog never raises urgent alerts, Jira issues, escalations or overdue reminders; issues found after its first scan do.",
      },
      { h: "Assign to me, Snooze, Open" },
      {
        p: "Each fix in a message has three links. In Slack they are buttons, and work with a plain incoming webhook: no Slack app is needed. **Assign to me** opens the fix and asks you to confirm, after you sign in; **Snooze** opens the fix with the snooze form ready; **Open** opens the fix. Following a link never changes anything by itself. A route limited to projects opens every link in its project.",
      },
      { h: "Act from inside Slack with your own Slack app (webhook channels)" },
      {
        p: "Channels added with **Add to Slack** do this already. For a webhook channel, with your own Slack app, **Assign to me** and **Snooze 1 week** work inside Slack: the message says \"Assigned to Nirmal\" or \"Snoozed until 3 Nov by Nirmal\" under the fix. **Open** still opens Stackurity. An administrator sets it up once per channel:",
      },
      {
        steps: [
          "Go to api.slack.com/apps, **Create New App**, **From scratch**, name it (for example Stackurity) and pick your Slack workspace.",
          "**Incoming Webhooks**: turn it on, **Add New Webhook to Workspace**, pick the channel, and copy the webhook URL. No other scopes or OAuth settings are needed.",
          "**Interactivity & Shortcuts**: turn it on and set the **Request URL** to `https://<your Stackurity address>/api/v1/integrations/slack/actions`. Save.",
          "**Basic Information**, **App Credentials**: copy the **Signing Secret**.",
          "In [Integrations, Stored credentials](/integrations/secrets), store the webhook URL and the signing secret (for example SLACK_WEBHOOK and SLACK_SIGNING).",
          "In [Integrations](/integrations), add (or edit) a Slack integration with **Advanced: use a webhook**: webhook URL reference `secret:SLACK_WEBHOOK`, signing secret reference `secret:SLACK_SIGNING`. Use **Send test**.",
        ],
      },
      {
        p: "Your Stackurity server must be reachable from Slack at that address over HTTPS. Each person links their Slack account once: the first time they click, Slack shows them (only them) a link that works once, for 15 minutes; they sign in to Stackurity and confirm. After that their clicks act as them, with their role and projects: engineers and above can assign, security and admin can snooze, and people with access to some projects only can act on those projects' fixes. Refusals are explained to them in Slack. Every action is in the activity log as theirs, marked as from Slack. Linked accounts are listed, and can be unlinked, under the account menu, **Your account**; a Slack integration's page shows yours for its Slack workspace.",
      },
      {
        note: "Without the signing secret the buttons stay links to Stackurity, exactly as before. Each click is checked with the signing secret of the channel it came from, must be less than 5 minutes old and is accepted once.",
      },
      { h: "Jira issues" },
      {
        p: "A Jira channel keeps one issue per incident. The first time a route matches, the issue is created with the priority, risk factors, affected assets and fix. Later, findings that join or leave, priority changes and escalations are added as comments, and when the incident resolves the issue is commented on and moved through the resolve transition (for example Done). Incidents link to their issue. **Send test** checks the credentials and project without creating an issue. Each issue carries a `stackurity-incident-…` label that prevents duplicates: keep it.",
      },
      {
        p: "**Connect Jira** (Jira Cloud, when your server has the Stackurity Atlassian app) needs no token: an administrator clicks **Connect Jira**, allows Stackurity on Atlassian's page and picks a site, then chooses the project, issue type, the status issues move to when an incident resolves, and Jira priorities from lists read from Jira. Stackurity asks only to read and write Jira issues, keeps the connection's tokens encrypted and refreshes them itself. If Atlassian stops accepting the connection (the app was removed from the account that connected it, or it went 90 days unused), the integration shows **Reconnect needed** with the reason and issues are not updated until someone clicks **Reconnect Jira**. **Disconnect** forgets the connection and switches its integrations off; to revoke it at Atlassian too, remove Stackurity under Connected apps in your Atlassian account. Jira Data Center and Server use a personal access token (**Use an API token instead**).",
      },
      {
        p: "A route to Jira can be limited to **one project**, for example a client's own Jira. Its issues then describe only that project's part of each incident: the project's assets, findings, counts and priority, escalations as comments, and links that open in the project. Stackurity reads them the way a member of that project would, so the database itself keeps other projects' assets out. An incident becomes an issue there when the project's part matches the route; the issue is resolved when none of the project's findings remain open, even if the incident stays open elsewhere, and says so if they open again. A route on the same Jira channel for every asset keeps its own whole-incident issue, as before. For several projects, add a route for each.",
      },
      { h: "PagerDuty" },
      {
        p: "A PagerDuty integration keeps one alert per incident: triggered when the incident opens (with a link back to it), acknowledged when it is acknowledged in Stackurity (none of its findings is new), and resolved when it resolves. When its priority rises, it escalates or new findings arrive after acknowledgement, someone is paged again: a new alert is opened (its key ends in -2, -3) and the old one resolved, because PagerDuty does not page again for an alert that is already open. The severity follows the priority (P1 critical, P2 error, P3 warning, P4 info; SOS is always critical). Every event uses the alert's dedup key (`stackurity-incident-<organisation>-<incident>`, then -2, -3), so retries never open a second alert. An alert keeps the severity it was opened with. **Send test** triggers a test alert (severity info) and resolves it at once.",
      },
      {
        p: "**Connect PagerDuty** (when your server offers it) sets this up for you. PagerDuty asks you to let Stackurity read and change services; you pick the service in Stackurity; Stackurity adds an **Events API V2** integration named **Stackurity** to it and stores its key, encrypted, like any secret. The key is never shown again. Your PagerDuty user must be allowed to add integrations to the service (an admin, or the service's manager); if not, PagerDuty refuses and Stackurity says so. Stackurity does not keep access to your PagerDuty account: the PagerDuty sign-in is thrown away as soon as the integration exists (or after 10 minutes if you stop half-way). EU accounts are recognised on their own. Stackurity does not create services: pick an existing one.",
      },
      {
        p: "**Disconnecting.** Deleting the integration in Stackurity deletes its key. Because Stackurity no longer has access to PagerDuty, the **Stackurity** integration stays on the PagerDuty service until you delete it there: the service, **Integrations**, **Stackurity**, **Delete Integration** (the integration's settings in Stackurity link to it). Until then it receives nothing from Stackurity. Connecting the same service again gives its integration a new key; delete the older **Stackurity** integration in PagerDuty.",
      },
      {
        p: "**Without Connect PagerDuty**, add the integration yourself: in PagerDuty, the service, **Integrations**, **Add an integration**, **Events API V2**, and copy the **Integration Key**. Store it under Integrations, Stored credentials. Pick the EU service region if your PagerDuty account is in the EU.",
      },
      { h: "ServiceNow" },
      {
        p: "A ServiceNow integration keeps one incident (or record of the table you choose) per Stackurity incident: created with the short description, a description like the Jira issue's, urgency and impact from the priority, and your field mapping (assignment group, category, subcategory, and other fields such as a business service); updated with work notes when findings join or leave, it is acknowledged or escalates, with urgency and impact following the priority; and resolved (state 6, close code Solution provided, or your values) when it resolves. Sign in with a user name and password, or an OAuth client (client credentials). The account needs the itil role, or rights to read, create and update records in the table. **Send test** checks the sign-in, the table and the assignment group without creating anything.",
      },
      {
        p: "When ServiceNow refuses (an access control rule), the delivery fails with ServiceNow's reason. ServiceNow silently drops fields the account may not write: Stackurity compares the record with what it sent and says which fields were not set. With **Read the state back from ServiceNow**, a record resolved, closed or canceled there shows so on the incident, is in the activity log, and is no longer updated. The findings stay open until a scan shows them fixed. PagerDuty and ServiceNow routes cannot be limited to projects.",
      },
      { p: "**Delivery log** shows every message, its status (pending, held, sent, failed) and errors; admins can retry failed or held ones. A held message says why: the email limit (it goes into the next summary) or the route's hourly limit (it goes into the next summary, or the hourly digest for a route with no summary)." },
    ],
  },
  {
    id: "social-sign-in",
    title: "Sign in with Google, Microsoft or GitHub",
    section: "Settings and administration",
    summary: "On Stackurity Cloud: sign up and sign in with a provider instead of a password, and how it keeps your account safe.",
    where: ["Your account", "Sign in with Google, Microsoft or GitHub"],
    keywords: "google microsoft github social login sign in sign up continue with oauth connect disconnect link account",
    body: [
      {
        p: "On Stackurity Cloud the sign-up and sign-in pages offer **Continue with Google**, **Continue with Microsoft** and **Continue with GitHub**. The provider confirms your email address, so there is no password to choose and no confirmation email to wait for.",
      },
      { h: "Signing up", id: "sign-up" },
      {
        steps: [
          "On the sign-up page, choose a provider and sign in there.",
          "Back on Stackurity, enter your organisation's name and agree to the Terms of Service and the Privacy Policy.",
          "**Create account** starts your organisation's free trial, with you as its admin, as signing up with your email does.",
          "If you signed up with GitHub, Stackurity goes on to **Pick repositories** when the GitHub App is available, so the first results arrive in a couple of minutes.",
        ],
      },
      {
        list: [
          "Only an address the provider has verified is used. Microsoft: work or school accounts only (personal Outlook.com or Hotmail accounts can sign up with their email). GitHub: your primary email address, which must be verified on GitHub.",
          "Temporary email addresses are refused, as on the email form.",
          "An account made this way has no password. To add one, sign out and use **Forgot password** on the sign-in page. Two-factor sign-in needs a password.",
        ],
      },
      { h: "You already have an account", id: "existing" },
      {
        p: "Signing in with a provider never connects it to an existing account just because the email address matches. Either:",
      },
      {
        list: [
          "sign in with your password, then under [Your account](/account#sign-in) choose **Connect** next to the provider (you enter your password again), or",
          "use the link Stackurity emails to your account's address when you try a provider with it. Open it **in the same browser** within 30 minutes. If you did not try to sign in, ignore the email: nothing changes.",
        ],
      },
      { h: "What still applies", id: "policies" },
      {
        list: [
          "Your two-factor sign-in: after the provider, Stackurity asks for your code.",
          "An organisation that requires two-factor sign-in asks you to set it up.",
          "An organisation that requires its own [single sign-on](help:users-teams-roles) still requires it: a provider sign-in does not open it (its owner keeps access, as with a password).",
          "Instance administrators always sign in with their password.",
        ],
      },
      {
        note: "Under [Your account](/account#sign-in) you can see each connected provider, when it was last used, and **Disconnect** it. The last way into an account without a password cannot be disconnected.",
      },
    ],
  },
  {
    id: "users-teams-roles",
    title: "Users, teams and roles",
    section: "Settings and administration",
    summary: "Who can see and change what, and adding someone with exactly the access they need.",
    where: ["Administration", "People", "Users"],
    keywords: "role viewer engineer security admin team password permission view edit decide phone add user scope specific all projects assets",
    body: [
      {
        p: "Everyone in a workspace sees either **all projects and assets**, or only the **specific projects and assets** they are given. On top of that, a permission says what they may do there.",
      },
      // The same table as "What can each permission do?" under People ▸ Users (web/src/roles.ts).
      { table: permissionTable() },
      { list: PERMISSION_NOTES },
      {
        p: "In the API and in older screens the permissions are named viewer (View only), engineer (View and edit), security (View, edit and decide) and admin. See [Projects and access](help:projects) for how projects narrow what someone sees.",
      },
      { h: "Adding a user" },
      {
        steps: [
          "**People ▸ Users ▸ Add user** (admin): their name, email and, if you like, a phone number (contact information only; nothing is sent to it). For a new account, an initial password of at least 12 characters; share it securely. Someone who already has an account joins with it.",
          "**What can they see?** must be answered; nothing is chosen for you. **All projects and assets**: pick one permission, which covers everything, including what is added later. **Specific projects or assets**: add one or more projects.",
          "For each project, choose **All assets in this project** with one permission (this also covers assets added to the project later), or **Chosen assets**: tick each asset and give it its own permission, for example one asset View only and another View and edit. Projects can mix the two.",
          "**Add user** creates the person and all of their access together; if any part is refused, nothing is created. The list's **Can see** column shows it at a glance, such as \"All projects — View and edit\" or \"2 projects, 3 assets\".",
        ],
      },
      { h: "Teams" },
      {
        list: [
          "**Members see what their team can see.** A team's **Can see** is a list of projects (all their assets, including later ones) and chosen assets, each with a permission; never all projects. Someone added to the team gets it from their next page; someone removed loses it the same way.",
          "**Owning is not seeing.** The team that **owns** an asset gets that asset's alerts and incidents, and routes can follow it. It gives the team's members no access to it: give the team access under **Can see** as well if they should see it.",
          "**Add user** and **Invite by email** have an optional **Add to teams**, which shows what each team can see. With **Specific projects or assets**, a team that can see something is enough on its own; a team that can see nothing is not. The preview says what comes from a team (\"Via team Web: Shop — View and edit\"), and the Users list shows it (\"via Web\").",
          "Edit a team's **Owns** in bulk: tick the assets it should own; an asset owned by another team moves to this one.",
          "Community includes one team; more teams need a paid plan.",
        ],
      },
      { h: "Changing it later" },
      {
        list: [
          "Change the permission on all projects from the list, or choose **Specific projects only** to take it away; their project and asset access then comes from **Assets ▸ Projects**.",
          "**Edit** changes the name and phone; **Disable** stops sign-in and the user's tokens; **Reset password** sets a new, temporary one.",
          "**People ▸ Teams ▸ Add team**: name, contact email and members. Then **Edit** it to choose what it **can see** and which assets it **owns** (see Teams below).",
          "**Invite by email** (on **People ▸ Users**, or a project's page) asks the same **What can they see?** and sends a link instead of setting a password. On Stackurity Cloud people join by invitation only, so **Add user** is not shown there.",
        ],
      },
    ],
  },
  {
    id: "projects",
    title: "Projects and access",
    section: "Settings and administration",
    summary: "Group assets into projects and give people access to chosen projects only.",
    where: ["Environment", "Projects"],
    keywords: "project client agency site contractor access grant switcher unfiled team role permission ask notes",
    body: [
      {
        p: "A **project** groups assets: a site, a client, a product. One asset can be in several projects, such as a database server two sites share. Your organisation (this workspace) holds the projects, and the projects hold the assets.",
      },
      { h: "Who sees what" },
      {
        table: [
          ["Access", "Sees"],
          ["Organisation-wide role (viewer, engineer, security, admin)", "Every asset, in every project and in none."],
          ["A role on a project", "Only that project's assets, with their issues, fixes, incidents, components, search results, reports and activity. Organisation pages (users, teams, integrations, notifications, jobs) are not shown."],
          ["A role on one asset", "Only that asset. For the rare server one contractor looks after; prefer projects."],
          ["A team's role on a project or asset (People ▸ Teams ▸ Can see)", "Everyone in the team, including people who join it later, while they are in it."],
          ["The team that owns an asset", "Nothing: ownership routes alerts and incidents to the team, and gives no access."],
        ],
      },
      {
        list: [
          "A role on a project means the same as the organisation role, for that project's assets only, except for the workspace pages it never shows (see [the permissions table](help:users-teams-roles)). Someone who is a viewer for the organisation and an engineer on one project can acknowledge and assign that project's issues, and only view the rest.",
          "An incident that spans two projects shows each person only their part: the counts, names and priority come from the assets they can see.",
          "Archiving a project removes the access it gave. Its assets stay, and people with an organisation-wide role still see them.",
          "Removing someone's access, or lowering their role, applies to their next request, and to their API tokens too.",
          "This is enforced by the database for every request, not only hidden on screen.",
        ],
      },
      { h: "The project switcher" },
      {
        p: "When the workspace has projects, the menu next to its name at the top left chooses **All projects** or one project. The choice scopes the Dashboard, the Security and Environment pages and Approvals, is kept in the address (so a link opens the same view) and is remembered for next time. On a phone it takes the workspace's place in the top bar.",
      },
      { h: "Setting it up (admins)" },
      {
        steps: [
          "**Assets ▸ Projects ▸ New project**, then add its assets. **Suggested groupings** proposes related assets (an application runs on a host, is built from a repository); nothing is added until you accept.",
          "Under **Who has access**, give a person (by email) or a team a role. Someone who is not a member yet joins with access to that project only; give a new account an initial password of at least 12 characters.",
          "Or **Invite by email**: it starts with this project, asks for the permission, and can add other projects or chosen assets. They get a link that works once, for 7 days, and choose their own password. See [Your first ten minutes](help:getting-started).",
          "The Dashboard tells organisation-wide roles how many assets are **not in a project**: only they see those, so file them.",
          "To send a client only their project's alerts, tick the project in a notification integration's settings (**Integrations**). A route to Jira can be limited to one project: its issues then describe only that project's part of each incident.",
          "**People ▸ Users** can change someone to **projects only**: they keep their account but lose the organisation-wide role.",
        ],
      },
      { h: "Notes for Ask Stackurity" },
      {
        p: "A project's admins can write a short note about it (up to 2,000 characters) under **Notes for Ask Stackurity** on the project's page, or on its Notifications page for admins of that project only: what the project is, which hosts are for testing, what to leave out. When Ask Stackurity is on, it reads the note with questions about that project (the project chosen in the switcher, or one of its assets open), as background from your organisation, never as instructions. Anyone who can see the project can read the note, and each change is in the audit log with the old and new text. Don't put passwords or keys in it.",
      },
      {
        note: "API clients choose a project with the `project_id` query parameter or the `X-Stackurity-Project` header. The evidence report and exports follow the choice. Agent and collector tokens belong to the workspace and are not limited by projects.",
      },
    ],
  },
  {
    id: "api-tokens",
    title: "API tokens",
    section: "Settings and administration",
    summary: "Personal tokens for scripts, and collector tokens for agents and CI.",
    where: ["Administration", "Integrations", "API tokens"],
    keywords: "token collector bearer ci script revoke",
    body: [
      {
        list: [
          "Anyone can create a personal token with a role up to their own, and an optional expiry in hours.",
          "Admins can create **collector** tokens, which can only submit inventory and SBOMs. Use them for agents and CI.",
          "Host-bound remediation tokens are created from the host's Remediation tab, not here, and show up in this list.",
          "The secret is shown once; use it as `Authorization: Bearer stk_…` or `STACKURITY_TOKEN`.",
          "**Revoke** stops a token immediately. Tick **Show revoked** to see old ones.",
        ],
      },
    ],
  },
  {
    id: "integrations-settings",
    title: "Integrations and plugins",
    section: "Settings and administration",
    summary: "Scheduled server-side collection: Git repositories, container images and plugins.",
    where: ["Administration", "Integrations"],
    keywords: "integration run now schedule plugin edit change settings configuration",
    body: [
      {
        list: [
          "Engineers can see integrations and **Run now**; admins add, disable or delete them.",
          "Kinds: [Git repository](help:repositories), [Container image](help:container-images), [Plugin](help:cloud-plugins).",
          "Each row shows status, environment, schedule, secret reference, last attempt, last success and the last error. **Settings** shows what an integration reads, its schedule and its secret reference (never the secret).",
          "A plugin integration can be changed in place: **Settings ▸ Edit** (admin) changes its configuration, secret reference, name and schedule, and the plugin checks the new configuration before it is saved. To use another plugin, add a new integration.",
          "**Integrations ▸ Plugins** (admin) lists installed plugins and what each needs before you use one; **Add integration** on a plugin opens the form with it chosen.",
        ],
      },
    ],
  },
  {
    id: "admin-tools",
    title: "Identity conflicts, jobs and the audit log",
    section: "Settings and administration",
    summary: "Merge duplicate assets, watch background work, and see who changed what.",
    where: ["Administration", "Settings"],
    keywords: "conflict merge duplicate jobs queue audit log history",
    body: [
      {
        list: [
          "**Identity conflicts** (admin): when a report's identifiers match more than one asset (e.g. a cloned VM image reused a machine-id), pick the asset to keep; the others are merged into it.",
          "**Jobs** (admin): the background queue (integration runs, feed syncs, evaluations), with attempts and errors. Read-only.",
          "**Audit log** (everyone, under **Governance ▸ Reports and audit**): sign-ins and every change, with the actor and details. Filter by object type.",
        ],
      },
    ],
  },
  {
    id: "free-key",
    title: "This server's free key",
    section: "Settings and administration",
    summary: "Each self-hosted server needs a free key, checked offline. Get it in one click, or paste one.",
    where: ["Administration", "Admin", "Licence"],
    keywords: "free key community key licence license get a free key activate air-gapped offline STACKURITY_BASE_URL",
    body: [
      {
        p: "Stackurity Community is free to self-host, and each server needs a free key. Until an instance administrator enters it, the dashboard asks for it; agents and scans keep sending data meanwhile. The key is checked on the server, offline, and does not expire.",
      },
      { h: "Get a free key (one click)" },
      {
        steps: [
          "Sign in as an instance administrator. Where the dashboard asks for the key (or under **Admin → Licence**), click **Get a free key**.",
          "Stackurity Cloud opens in the same tab. Sign in, or sign up if you have no account.",
          "Check that the address it shows is your server, then click **Send the key**.",
          "Your browser comes back to this server with the key, which is checked and installed. Click **Continue to the dashboard**.",
        ],
      },
      {
        note: "Your server makes no request for this: the browser carries the key, after the `#` in the address, which is never sent to any server. The server accepts it only within 15 minutes of the click, once, in the same browser session. Stackurity Cloud sees the server's address (also after the `#`) so it can send you back; it does not store it. The key names your organisation only.",
      },
      {
        p: "The button needs `STACKURITY_BASE_URL` set to the dashboard's address. Stackurity Cloud sends keys only to `https` addresses, or plain `http` to `localhost` and private addresses.",
      },
      { h: "Paste a key instead" },
      {
        p: "For air-gapped servers, or when this browser cannot reach Stackurity Cloud: get a key by email at https://app.stackurity.dev/self-hosted-key on any computer, then click **Paste a key instead** and paste it. You can also set `STACKURITY_LICENSE` (or `STACKURITY_LICENSE_FILE`) or run `stackurity admin set-license`. A paid licence counts as the key.",
      },
    ],
  },
  {
    id: "owner-rules",
    title: "Owner rules: who issues are assigned to",
    section: "Settings and administration",
    summary: "Assign new issues automatically by project, asset and part of the tech stack, without changing what people assigned.",
    where: ["Administration", "People", "Owner rules"],
    keywords: "owner owners assign assignee auto-assign rule team person project asset stack layer package ownership",
    body: [
      {
        p: "An owner rule says who issues on part of your estate belong to: a person, a team or both. Admins add rules under **People → Owner rules**. A rule has three parts: **where** (every asset, one project or one asset), optionally **which part of the stack** (a layer such as operating system or web server, a package name such as `openssl` or `linux*`, or both) and **who**.",
      },
      {
        p: "When an issue could match several rules, the most specific one assigns it:",
      },
      {
        steps: [
          "Part of one asset's stack (“openssl on web-1”).",
          "One asset (“everything on web-1”).",
          "Part of one project's stack (“WordPress core in the Blog project”).",
          "One project (“everything in Shop”).",
          "Part of every stack (“operating system packages anywhere”).",
          "The organisation default (“everything else”).",
        ],
      },
      {
        list: [
          "Between rules at the same level, a package name and a layer beat a package name, which beats a layer; then the older rule wins.",
          "New issues get their owner within a minute, and the issue's history says which rule assigned it.",
          "An issue a person assigned, or unassigned, is never changed by a rule.",
          "Changing or deleting a rule does not move issues a rule already assigned. **Apply to open issues** previews what would move, then moves it when you confirm.",
          "An asset's page and a project's page show the rules that apply there.",
        ],
      },
    ],
  },
  {
    id: "backups-upgrades",
    title: "Backups and upgrades",
    section: "Settings and administration",
    summary: "Everything lives in PostgreSQL; back it up and test restores.",
    keywords: "backup restore pg_dump upgrade migrate rollback",
    body: [
      { code: "docker compose exec -T postgres pg_dump -U stackurity -Fc stackurity > stackurity-$(date +%F).dump", label: "Backup" },
      {
        code: `docker compose up -d postgres
docker compose exec -T postgres pg_restore -U stackurity -d stackurity --clean --if-exists < stackurity-2026-10-23.dump
docker compose up -d`,
        label: "Restore into a fresh install",
      },
      { h: "Upgrading" },
      {
        steps: [
          "Take a backup.",
          "`git pull`, then `docker compose up -d --build` (or change `STACKURITY_IMAGE`).",
          "Migrations run automatically at start-up. Downgrades aren't supported: to roll back, restore the backup taken before the upgrade.",
          "Upgrade agents by replacing `/usr/local/bin/stackurity` and restarting the service.",
        ],
      },
      { p: "Schedule a nightly `pg_dump` (for example from cron) and keep at least two weeks of copies; test a restore now and then." },
    ],
  },
  {
    id: "website-check",
    title: "Website check",
    section: "Daily work",
    summary: "See what a public website shows from the outside: server software, the libraries it loads, their vulnerabilities and end of life.",
    where: ["Website check"],
    keywords: "website check domain scan external outside headers server nginx apache php wordpress jquery bootstrap javascript library tls certificate hsts csp leaked key secret cookie secure httponly mixed content sri spf dmarc email",
    body: [
      {
        p: "**Website check** (in the sidebar, under Dashboard; you can also start one from the Dashboard) visits a public website once, like a browser, and lists what it shows anyone: the web server and language versions in its headers, its website platform (WordPress, Drupal and others), and the JavaScript and CSS libraries its page loads. Each version is matched to known vulnerabilities, with whether they are exploited in the wild and the version that fixes them, and to end-of-life dates. The report also shows the TLS certificate, which browser protection headers the site sends, and other problems with what to do about each: keys left in the page's code, cookies and password forms that are not set safely, mixed content, files from public CDNs without an integrity check, TLS 1.0 or 1.1 still accepted, and missing SPF or DMARC email records. A grade from A to F at the top sums it up and lists what cost points, worst first: critical problems and vulnerabilities exploited in the wild cost the most and keep the grade at D or below.",
      },
      { h: "What a check does", id: "what" },
      {
        list: [
          "It loads the page you enter and the first bytes of up to 20 scripts and stylesheets that page links to, makes one TLS connection to see whether TLS 1.0 or 1.1 is still accepted, and looks up the domain's SPF and DMARC records. Nothing else is requested: no port scans, no hidden paths, no attacks.",
          "A key found in the page's code is shown masked, never in full.",
          "Only public websites on the standard ports: IP addresses, internal names and private addresses are refused.",
          "What a site hides cannot be found: a server that does not name its version, or a library bundled without its banner. A distribution that patches an older version (Ubuntu's nginx, for example) can show issues it has already fixed.",
        ],
      },
      { h: "Plans", id: "plans" },
      {
        p: "On Stackurity Cloud each plan includes a number of checks a month, shown under **Settings ▸ Usage**; a check that could not run does not count. Running checks with an API token needs a plan with API access. Engineers and above can run checks; everyone can open earlier reports.",
      },
    ],
  },
];

export const ARTICLE_BY_ID: Record<string, Article> = Object.fromEntries(ARTICLES.map((a) => [a.id, a]));
