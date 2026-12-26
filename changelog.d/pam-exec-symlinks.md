### Fixed

- **The PAM hook check reads `/etc/pam.d` files that are symbolic links.** On RHEL and Fedora, authselect makes `system-auth` and `password-auth` links into `/etc/authselect` (NixOS links every PAM file), and `pam-exec-hidden-script` skipped them, so a `pam_exec` line added there was not reported. Links are followed as other host checks follow them: on a mounted root, not out of it.
