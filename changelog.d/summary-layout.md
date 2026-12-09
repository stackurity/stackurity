### Changed

- **Daily and weekly summaries say what to do first, and count each issue once.** A summary opens with **Do these first**: the open fixes, urgent ones first, with a fix needed on several assets on one line ("Upgrade lodash 4.17.10 → 4.18.1 on 9 assets (clears 72 issues)") and no Assign/Snooze/Open buttons under each one (the line opens the fix). New and fixed issues on several assets are one line each ("431 new issues (12 urgent) on web-1, web-2, db-1 and 3 more assets"). Assets connected with nothing to fix (an empty image, a staging deploy) are no longer listed, and "N assets connected, M issues found" is in the title only when nothing else happened, so it no longer reads as a second count beside the new issues. In webhooks, `sections[].title` `Top fixes still open` is now `Do these first` and comes first; `counts` are unchanged.

### Fixed

- **A new CVE on several packages of one asset is one new issue in summaries, not one per package.** One kernel CVE matches every installed kernel's packages: on 8 Dec 2026, 416 new Ubuntu kernel CVEs read as 884 new issues on a host with a second kernel installed and waiting for a reboot. The issue is counted at its most urgent finding (the running kernel's).
