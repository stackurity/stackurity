package confcheck

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// Made-up tokens in the formats GitHub uses.
const (
	tokRoot   = "gho_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	tokDeploy = "gho_" + "ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210"
	tokPAT    = "ghp_" + "0123456789AbCdEfGhIjKlMnOpQrStUvWxYz"
	tokBare   = "ghp_" + "9876543210ZyXwVuTsRqPoNmLkJiHgFeDcBa"
)

func TestPlaintextGitTokens(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n" +
			"deploy:x:1000:1000::/home/deploy:/bin/bash\n" +
			"keyring:x:1001:1001::/home/keyring:/bin/bash\n" +
			"svc:x:999:999::/home/svc:/usr/sbin/nologin\n",
		// gh before 2.40: the token beside user.
		"root/.config/gh/hosts.yml": "github.com:\n    oauth_token: " + tokRoot + "\n    user: octocat\n    git_protocol: https\n",
		// gh 2.40 and later: one entry per login under users.
		"home/deploy/.config/gh/hosts.yml": "github.com:\n    users:\n        deploy-bot:\n            oauth_token: " + tokDeploy +
			"\n    git_protocol: https\n    user: deploy-bot\n",
		// The token is in the system keyring: nothing in the file.
		"home/keyring/.config/gh/hosts.yml": "github.com:\n    users:\n        alice:\n    git_protocol: ssh\n    user: alice\n",
		"home/deploy/.git-credentials": "https://deploy:" + tokPAT + "@github.com\n" +
			"https://" + tokBare + "@github.com\n" +
			"https://gitlab.example.com\n" +
			"https://deploy:" + tokPAT + "@github.com\n",
		// An account that cannot log in is not read.
		"home/svc/.git-credentials": "https://svc:" + tokPAT + "@github.com\n",
	})
	if err := os.Chmod(filepath.Join(root, "home/deploy/.git-credentials"), 0o644); err != nil {
		t.Fatal(err)
	}

	scan := Host(context.Background(), root, nil)
	type want struct{ rule, sev, path, subject string }
	wants := []want{
		{RuleGHCLIToken, "medium", "/root/.config/gh/hosts.yml", "gh token for github.com as octocat (root)"},
		{RuleGHCLIToken, "medium", "/home/deploy/.config/gh/hosts.yml", "gh token for github.com as deploy-bot (deploy)"},
		{RuleGitCredentials, "high", "/home/deploy/.git-credentials", "git credential for github.com as deploy (deploy)"},
		{RuleGitCredentials, "high", "/home/deploy/.git-credentials", "git credential for github.com (deploy)"},
	}
	var got []model.ConfigFinding
	for _, f := range scan.Found {
		if f.Rule == RuleGHCLIToken || f.Rule == RuleGitCredentials {
			got = append(got, f)
		}
	}
	if len(got) != len(wants) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(wants), got)
	}
	for _, w := range wants {
		found := false
		for _, f := range got {
			if f.Rule == w.rule && f.Path == w.path && f.Subject == w.subject {
				found = true
				if f.Severity != w.sev || f.Category != model.ConfigCI {
					t.Errorf("%s: severity %s category %s, want %s ci", w.subject, f.Severity, f.Category, w.sev)
				}
				if len(f.Fingerprint) != 32 || len(f.Why) > model.MaxFieldLen || len(f.Fix) > model.MaxFieldLen {
					t.Errorf("field limits: %+v", f)
				}
				if !strings.Contains(f.Why, "1Password") || !strings.Contains(f.Fix, "0600") && w.rule == RuleGHCLIToken {
					t.Errorf("why/fix: %q %q", f.Why, f.Fix)
				}
				if w.sev == "high" && !strings.Contains(f.Why, "mode 644") {
					t.Errorf("why does not say the file is readable by others: %q", f.Why)
				}
			}
		}
		if !found {
			t.Errorf("missing %+v in %+v", w, got)
		}
	}
	for _, f := range got {
		if f.Rule == RuleGitCredentials && f.Subject == "git credential for github.com as deploy (deploy)" && f.Line != 1 {
			t.Errorf("line %d, want 1", f.Line)
		}
	}
	// No token is ever sent, in any field.
	raw, _ := json.Marshal(scan)
	for _, tok := range []string{tokRoot, tokDeploy, tokPAT, tokBare, tokBare[4:12]} {
		if strings.Contains(string(raw), tok) {
			t.Errorf("token %q in the scan: %s", tok, raw)
		}
	}
}

func TestPlaintextGitTokensIgnoresOtherFiles(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":                "root:x:0:0:root:/root:/bin/bash\n",
		"root/.config/gh/hosts.yml": "not: [valid yaml",
		"root/.git-credentials":     "# comment\nhttps://github.com\nhttps://user:@github.com\nnot a url\n",
	})
	if got := (&hostFS{Root: root}).plaintextGitTokens((&hostFS{Root: root}).accounts()); len(got) != 0 {
		t.Fatalf("want nothing, got %+v", got)
	}
}
