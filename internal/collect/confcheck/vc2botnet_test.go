package confcheck

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// vc2Findings are the Linux/VC2 findings of a host scan, by path and line.
func vc2Findings(t *testing.T, root string) (map[string]model.ConfigFinding, *model.ConfigScan) {
	t.Helper()
	scan := Host(context.Background(), root, nil)
	got := map[string]model.ConfigFinding{}
	for _, f := range scan.Found {
		if f.Rule == RuleVC2Persistence || f.Rule == RuleVC2Name {
			key := f.Path
			if f.Line > 0 {
				key += ":" + strconv.Itoa(f.Line)
			}
			got[key] = f
		}
	}
	return got, scan
}

const vc2Unit = "[Unit]\nDescription=sshd\nAfter=network.target\n\n[Service]\nExecStart=/root/.vc/sshd\nRestart=always\nRestartSec=20\n"

// The paths and names come from MalwareMustDie's MMD-074-2026 report
// (sections 5.1.1 and 5.1.2, and its YARA and Sigma rules).
func TestVC2Botnet(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
		// Start-up files by their exact names.
		"etc/cron.d/.vc2":           "@reboot root /root/.vc/.kc.sh\n* * * * * root /root/.vc/.kc.sh\n",
		"etc/init.d/S99vc2":         "#!/bin/sh\n/root/.vc/.kc.sh &\n",
		"root/.vc/.kc.sh":           "#!/bin/sh\n",
		"root/.vc/sshd":             "\x7fELF",
		"var/lib/.httpd_cache/sshd": "\x7fELF",
		// A crontab and rc.local line calling the helper script, here in the
		// bot's working folder rather than a candidate.
		"var/spool/cron/crontabs/root": "# m h dom mon dow command\n0 3 * * * /usr/bin/backup\n@reboot /opt/x/.kc.sh >/dev/null 2>&1\n",
		"etc/rc.local":                 "#!/bin/sh\nexit 0\n/var/tmp/.vc/.kc.sh &\n",
		// The bot's systemd unit, and another dot unit with its variables.
		"etc/systemd/system/.b.service":     vc2Unit,
		"etc/systemd/system/.x.service":     "[Service]\nEnvironment=VC2_NOSLEEP=1\nEnvironment=VC2_G=1\nExecStart=/home/.vc/sshd\n",
		"etc/systemd/system/vc2b-1.service": "[Service]\nExecStart=/bin/true\n",
		// Name only: a candidate folder without the files, and lock files.
		"usr/local/bin/.vc/notes": "x",
		"tmp/.l.h":                "1\n1798333246\n",
		"dev/shm/.l12.h":          "1\n1798333246\n",
		// Clean: a normal unit described as sshd but not hidden, a hidden
		// unit with another description, a commented crontab line, a .kc.sh
		// named only in a comment, similar lock names and files elsewhere.
		"etc/systemd/system/ssh.service":     "[Unit]\nDescription=sshd\n[Service]\nExecStart=/usr/sbin/sshd -D\n",
		"etc/systemd/system/.hidden.service": "[Unit]\nDescription=OpenBSD Secure Shell server\n",
		"etc/systemd/system/nginx.service":   "[Unit]\nDescription=nginx\n",
		"var/spool/cron/crontabs/alice":      "# * * * * * /root/.vc/.kc.sh\n* * * * * /home/alice/kc.sh\n",
		"etc/cron.d/backup":                  "0 1 * * * root /usr/local/bin/backup.sh\n",
		"etc/init.d/S99other":                "#!/bin/sh\n",
		"tmp/.l13.h":                         "x",
		"tmp/.l1.h":                          "x",
		"tmp/l.h":                            "x",
		"var/tmp/.l.h":                       "x",
		"root/.vc2/sshd":                     "x",
		"usr/local/bin/sshd":                 "x",
	})
	// A folder named sshd is not the bot's copy.
	if err := os.MkdirAll(filepath.Join(root, "home/.vc/sshd"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, _ := vc2Findings(t, root)
	want := map[string]string{
		"/etc/cron.d/.vc2":                   RuleVC2Persistence,
		"/etc/init.d/S99vc2":                 RuleVC2Persistence,
		"/root/.vc/.kc.sh":                   RuleVC2Persistence,
		"/root/.vc/sshd":                     RuleVC2Persistence,
		"/var/lib/.httpd_cache/sshd":         RuleVC2Persistence,
		"/var/spool/cron/crontabs/root:3":    RuleVC2Persistence,
		"/etc/rc.local:3":                    RuleVC2Persistence,
		"/etc/systemd/system/.b.service:2":   RuleVC2Persistence,
		"/etc/systemd/system/.x.service:2":   RuleVC2Persistence,
		"/etc/systemd/system/vc2b-1.service": RuleVC2Name,
		"/usr/local/bin/.vc":                 RuleVC2Name,
		"/home/.vc":                          RuleVC2Name,
		"/tmp/.l.h":                          RuleVC2Name,
		"/dev/shm/.l12.h":                    RuleVC2Name,
	}
	if len(got) != len(want) {
		t.Errorf("got %d findings, want %d", len(got), len(want))
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected finding %s: %+v", k, got[k])
		}
	}
	for k, rule := range want {
		f, ok := got[k]
		if !ok {
			t.Errorf("%s not reported", k)
			continue
		}
		sev := "high"
		if rule == RuleVC2Name {
			sev = "medium"
		}
		if f.Rule != rule || f.Severity != sev || f.Category != model.ConfigAttackTool ||
			!strings.Contains(f.Why, "MMD-074-2026") || !strings.Contains(f.Fix, ".b.service") || len(f.Fingerprint) != 32 ||
			len(f.Why) > model.MaxFieldLen || len(f.Fix) > model.MaxFieldLen || len(f.Title) > model.MaxShortField {
			t.Errorf("%s: %+v", k, f)
		}
	}
	// The crontab finding names the script, never the rest of the line.
	if f := got["/var/spool/cron/crontabs/root:3"]; f.Subject != "/opt/x/.kc.sh" || strings.Contains(f.Why, "dev/null") {
		t.Errorf("crontab finding: %+v", f)
	}
	// /etc/cron.d/.vc2 is reported once, by its name.
	for k := range got {
		if strings.HasPrefix(k, "/etc/cron.d/.vc2:") {
			t.Errorf("%s reported twice", k)
		}
	}
	if RuleDoc(RuleVC2Persistence) != VC2Doc || RuleDoc(RuleVC2Name) != VC2Doc {
		t.Error("doc link")
	}
}

// A clean server has no Linux/VC2 findings and the check does not make
// the scan incomplete.
func TestVC2BotnetClean(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":                        "root:x:0:0:root:/root:/bin/bash\n",
		"etc/crontab":                       "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n",
		"etc/rc.local":                      "#!/bin/sh -e\nexit 0\n",
		"etc/systemd/system/ssh.service":    "[Unit]\nDescription=OpenBSD Secure Shell server\n",
		"etc/systemd/system/.b.service.bak": "[Unit]\nDescription=sshd\n",
		"root/.vim/sshd":                    "x",
		"var/lib/misc/.l.h.old":             "x",
	})
	got, scan := vc2Findings(t, root)
	if len(got) != 0 {
		t.Errorf("clean host: %+v", got)
	}
	if !scan.Complete {
		t.Errorf("clean host scan incomplete: %s", scan.Reason)
	}
}

// .b.service that is not described as sshd and sets no VC2_ variables is
// reported by name only.
func TestVC2BotnetUnitNameOnly(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":                    "root:x:0:0:root:/root:/bin/bash\n",
		"etc/systemd/system/.b.service": "[Unit]\nDescription=backup\n[Service]\nExecStart=/usr/local/bin/b\n",
	})
	got, _ := vc2Findings(t, root)
	if f, ok := got["/etc/systemd/system/.b.service"]; !ok || len(got) != 1 || f.Rule != RuleVC2Name || f.Severity != "medium" {
		t.Errorf("got %+v", got)
	}
}

// The number of findings is bounded and the scan says it is incomplete.
func TestVC2BotnetBounded(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"}
	for i := 0; i < 40; i++ {
		files["var/spool/cron/crontabs/u"+strconv.Itoa(i)] = "* * * * * /root/.vc/.kc.sh\n"
	}
	writeTree(t, root, files)
	scan := Host(context.Background(), root, nil)
	n := 0
	for _, f := range scan.Found {
		if f.Rule == RuleVC2Persistence {
			n++
		}
	}
	if n != maxVC2Findings || scan.Complete || !strings.Contains(scan.Reason, "Linux/VC2") {
		t.Errorf("%d findings, complete %v, reason %q", n, scan.Complete, scan.Reason)
	}
}
