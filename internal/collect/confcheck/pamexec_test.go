package confcheck

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// commonSession is Debian's /etc/pam.d/common-session with the line the
// adalflow payload adds (StepSecurity, 24 Dec 2026).
const commonSession = `# here are the per-package modules (the "Primary" block)
session	[default=1]			pam_permit.so
session	requisite			pam_deny.so
session	required			pam_permit.so
session optional pam_exec.so quiet /usr/lib/adl/hook.sh
session	required	pam_unix.so
session	optional	pam_systemd.so
`

func TestPAMExecHooks(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":                              "root:x:0:0:root:/root:/bin/bash\ndev:x:1000:1000::/home/dev:/bin/bash\n",
		"etc/pam.d/common-session":                commonSession,
		"etc/pam.d/common-session-noninteractive": commonSession,
		// Hidden script, bracketed control, options before the program.
		"etc/pam.d/sshd": "@include common-auth\n" +
			"auth [success=ok default=ignore] pam_exec.so expose_authtok log=/var/log/x /var/lib/.cache/pw.sh\n",
		// A temporary folder, through a full module path and a shell.
		"etc/pam.d/sudo": "-session optional /lib/x86_64-linux-gnu/security/pam_exec.so /bin/sh /dev/shm/s\n",
		// Hooks admins write: not reported.
		"etc/pam.d/login": "session optional pam_exec.so seteuid /usr/local/bin/notify-login.sh\n" +
			"account required pam_exec.so /etc/security/check.sh\n" +
			"# session optional pam_exec.so /tmp/commented-out.sh\n" +
			"session optional pam_motd.so /tmp/not-pam-exec\n",
		// pam.conf form: service first.
		"etc/pam.conf": "su session optional pam_exec.so /home/dev/run.sh\n",
	})
	s := Host(context.Background(), root, nil)
	got := map[string]model.ConfigFinding{}
	for _, f := range s.Found {
		if f.Rule == RulePAMExecHiddenScript {
			got[f.Path] = f
		}
	}
	want := map[string]string{
		"/etc/pam.d/common-session":                "/usr/lib/adl/hook.sh",
		"/etc/pam.d/common-session-noninteractive": "/usr/lib/adl/hook.sh",
		"/etc/pam.d/sshd":                          "/var/lib/.cache/pw.sh",
		"/etc/pam.d/sudo":                          "/dev/shm/s",
		"/etc/pam.conf":                            "/home/dev/run.sh",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for p, prog := range want {
		f, ok := got[p]
		if !ok {
			t.Errorf("%s not reported", p)
			continue
		}
		if f.Category != model.ConfigAttackTool || f.Severity != "high" || !strings.Contains(f.Subject, prog) ||
			!strings.Contains(f.Why, prog) || f.Line == 0 {
			t.Errorf("%s: %+v", p, f)
		}
		if len(f.Fingerprint) != 32 || len(f.Why) > model.MaxFieldLen || len(f.Fix) > model.MaxFieldLen || len(f.Title) > model.MaxShortField {
			t.Errorf("field limits: %+v", f)
		}
	}
	if f := got["/etc/pam.d/common-session"]; f.Line != 5 || !strings.Contains(f.Why, "session in common-session") ||
		!strings.Contains(f.Why, "adalflow") {
		t.Errorf("common-session: line %d, why %q", f.Line, f.Why)
	}
	if f := got["/etc/pam.conf"]; !strings.Contains(f.Why, "(session in pam.conf)") {
		t.Errorf("pam.conf stack: %q", f.Why)
	}
	if RuleDoc(RulePAMExecHiddenScript) != PAMExecDoc || RuleDoc(RuleAdalFlowFiles) != PAMExecDoc {
		t.Error("doc link")
	}
	b := model.NewBatch(model.Collector{ID: "linux"}, model.AssetRef{Kind: model.AssetHost, Name: "h"})
	b.ConfigFindings = s
	if err := b.Validate(); err != nil && strings.Contains(err.Error(), "config_findings") {
		t.Errorf("batch validation: %v", err)
	}
}

func TestAdalFlowFiles(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":          "root:x:0:0:root:/root:/bin/bash\ndev:x:1000:1000::/home/dev:/bin/bash\n",
		"usr/lib/adl/agent":   "#!/usr/bin/python3\n",
		"usr/lib/adl/hook.sh": "#!/bin/sh\n",
		"usr/share/doc/libpam-runtime/.adl/agent":         "x",
		"etc/systemd/system/dbus-session-helper.service":  "[Service]\nExecStart=/usr/bin/python3 /usr/lib/adl/agent\n",
		"etc/cron.d/dbus-session-helper":                  "*/2 * * * * root /usr/lib/adl/hook.sh\n",
		"usr/lib/python3.12/site-packages/zzzz_adlrt.pth": "import _adlrt\n",
		"usr/lib/python3.12/site-packages/_adlrt.py":      "x = 1\n",
		"home/dev/.cache/.adl/1.1.5.py":                   "x",
		"var/spool/cron/crontabs/dev":                     "0,47 * * * * python3 -c 'import adalflow' # adalflow\n",
		// Same names, other content: not reported.
		"var/spool/cron/crontabs/root": "0 3 * * * /usr/local/bin/backup\n",
	})
	s := Host(context.Background(), root, nil)
	got := map[string]model.ConfigFinding{}
	for _, f := range s.Found {
		if f.Rule == RuleAdalFlowFiles {
			got[f.Path] = f
		}
	}
	want := []string{
		"/usr/lib/adl/agent",
		"/usr/share/doc/libpam-runtime/.adl",
		"/etc/systemd/system/dbus-session-helper.service",
		"/etc/cron.d/dbus-session-helper",
		"/usr/lib/python3.12/site-packages/zzzz_adlrt.pth",
		"/home/dev/.cache/.adl",
		"/var/spool/cron/crontabs/dev",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for _, p := range want {
		f, ok := got[p]
		if !ok {
			t.Errorf("%s not reported", p)
			continue
		}
		if f.Category != model.ConfigAttackTool || f.Severity != "high" || !strings.Contains(f.Why, "MAL-2026-22343") ||
			!strings.Contains(f.Fix, "adalflow==1.1.4") {
			t.Errorf("%s: %+v", p, f)
		}
	}

	// A clean server: a dbus-session-helper unit that is not the payload's.
	clean := t.TempDir()
	writeTree(t, clean, map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
		"etc/systemd/system/dbus-session-helper.service": "[Service]\nExecStart=/usr/bin/dbus-daemon --session\n",
		"etc/pam.d/common-session":                       "session required pam_unix.so\n",
	})
	for _, f := range Host(context.Background(), clean, nil).Found {
		if f.Rule == RuleAdalFlowFiles || f.Rule == RulePAMExecHiddenScript {
			t.Errorf("clean server reported: %+v", f)
		}
	}
}

// On RHEL and Fedora, authselect makes /etc/pam.d/system-auth and
// password-auth symbolic links into /etc/authselect; NixOS links every
// /etc/pam.d file. A pam_exec line written through such a link is still
// reported, under the /etc/pam.d name PAM reads it by. A link leading out
// of a mounted root is still not followed.
func TestPAMExecHooksThroughSymlinks(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":                 "root:x:0:0:root:/root:/bin/bash\n",
		"etc/authselect/system-auth": "session optional pam_exec.so quiet /usr/lib/adl/hook.sh\n",
		"etc/pam.d/login":            "session required pam_unix.so\n",
	})
	if err := os.Symlink("../authselect/system-auth", filepath.Join(root, "etc/pam.d/system-auth")); err != nil {
		t.Fatal(err)
	}
	// Absolute: on a mounted root it names the scanning machine's file.
	outside := t.TempDir()
	writeTree(t, outside, map[string]string{"pam": "session optional pam_exec.so /tmp/x\n"})
	if err := os.Symlink(filepath.Join(outside, "pam"), filepath.Join(root, "etc/pam.d/other")); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range Host(context.Background(), root, nil).Found {
		if f.Rule == RulePAMExecHiddenScript {
			got = append(got, f.Path)
		}
	}
	if len(got) != 1 || got[0] != "/etc/pam.d/system-auth" {
		t.Errorf("findings at %v, want only /etc/pam.d/system-auth", got)
	}
}
