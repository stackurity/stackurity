package confcheck

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// Made-up credentials in the registries' formats.
const (
	tokCargo    = "cio" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
	tokCargoAlt = "kellnr" + "ZyXwVuTsRqPoNmLkJiHg"
	tokGem      = "rubygems_" + "0123456789abcdef0123456789abcdef0123456789abcdef"
	tokGemHost  = "gemhost" + "9876543210fedcba"
	tokComposer = "ghp_" + "2222222222AbCdEfGhIjKlMnOpQrStUvWxYz"
	composerPW  = "s3cret-" + "packagist-pass"
)

func TestLangRegistryTokens(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n" +
			"deploy:x:1000:1000::/home/deploy:/bin/bash\n" +
			"svc:x:999:999::/home/svc:/usr/sbin/nologin\n",
		"root/.cargo/credentials.toml": "[registry]\ntoken = \"" + tokCargo + "\"\n\n[registries.internal]\ntoken = \"" + tokCargoAlt +
			"\"\n\n[registries.empty]\ntoken = \"\"\n",
		"home/deploy/.gem/credentials": "---\n:rubygems_api_key: " + tokGem + "\nhttps://gems.example.com: " + tokGemHost +
			"\n:empty_key: ''\n",
		"home/deploy/.config/composer/auth.json": `{"http-basic":{"repo.packagist.com":{"username":"deploy","password":"` + composerPW +
			`"},"nopass.example":{"username":"x","password":""}},"github-oauth":{"github.com":"` + tokComposer +
			`"},"gitlab-token":{"gitlab.example.com":{"username":"x","token":"` + tokComposer + `"}}}`,
		// An account that cannot log in is not read.
		"home/svc/.cargo/credentials.toml": "[registry]\ntoken = \"" + tokCargo + "\"\n",
	})
	if err := os.Chmod(filepath.Join(root, "home/deploy/.gem/credentials"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "root/.cargo/credentials.toml"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "home/deploy/.config/composer/auth.json"), 0o600); err != nil {
		t.Fatal(err)
	}

	scan := Host(context.Background(), root, nil)
	type want struct{ rule, sev, path, subject string }
	wants := []want{
		{RuleCargoToken, "medium", "/root/.cargo/credentials.toml", "cargo token for crates.io (root)"},
		{RuleCargoToken, "medium", "/root/.cargo/credentials.toml", "cargo token for the internal registry (root)"},
		{RuleRubyGemsKey, "high", "/home/deploy/.gem/credentials", "gem key for rubygems.org (deploy)"},
		{RuleRubyGemsKey, "high", "/home/deploy/.gem/credentials", "gem key for gems.example.com (deploy)"},
		{RuleComposerAuth, "medium", "/home/deploy/.config/composer/auth.json", "composer http-basic for repo.packagist.com (deploy)"},
		{RuleComposerAuth, "medium", "/home/deploy/.config/composer/auth.json", "composer github-oauth for github.com (deploy)"},
		{RuleComposerAuth, "medium", "/home/deploy/.config/composer/auth.json", "composer gitlab-token for gitlab.example.com (deploy)"},
	}
	var got []model.ConfigFinding
	for _, f := range scan.Found {
		switch f.Rule {
		case RuleCargoToken, RuleRubyGemsKey, RuleComposerAuth:
			got = append(got, f)
		}
	}
	if len(got) != len(wants) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(wants), got)
	}
	for _, w := range wants {
		found := false
		for _, f := range got {
			if f.Rule != w.rule || f.Path != w.path || f.Subject != w.subject {
				continue
			}
			found = true
			if f.Severity != w.sev || f.Category != model.ConfigCI {
				t.Errorf("%s: severity %s category %s, want %s ci", w.subject, f.Severity, f.Category, w.sev)
			}
			if len(f.Fingerprint) != 32 || len(f.Why) > model.MaxFieldLen || len(f.Fix) > model.MaxFieldLen {
				t.Errorf("field limits: %+v", f)
			}
			if !strings.Contains(f.Fix, "0600") {
				t.Errorf("fix: %q", f.Fix)
			}
			if w.sev == "high" && !strings.Contains(f.Why, "mode 640") {
				t.Errorf("why does not say the file is readable by others: %q", f.Why)
			}
		}
		if !found {
			t.Errorf("missing %+v in %+v", w, got)
		}
	}
	// No credential is ever sent, in any field.
	raw, _ := json.Marshal(scan)
	for _, secret := range []string{tokCargo, tokCargoAlt, tokGem, tokGem[9:24], tokGemHost, tokComposer, composerPW} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("credential %q in the scan: %s", secret, raw)
		}
	}
}

func TestLangRegistryTokensIgnoresOtherFiles(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":                      "root:x:0:0:root:/root:/bin/bash\n",
		"root/.cargo/credentials.toml":    "[registry\ntoken = ",
		"root/.cargo/credentials":         "[registry]\ntoken = \"\"\n[source.crates-io]\nreplace-with = \"x\"\n",
		"root/.gem/credentials":           "---\n:rubygems_api_key: $GEM_HOST_API_KEY\nnot-a-url: abc\nhttps://u:p@gems.example/: k\n",
		"root/.config/composer/auth.json": `{"http-basic":{"h.example":{"username":"x"}},"github-oauth":{"github.com":""},"other":{"h":"t"}}`,
		"root/.composer/auth.json":        "{not json",
	})
	h := &hostFS{Root: root}
	if got := h.langRegistryTokens(h.accounts()); len(got) != 0 {
		t.Fatalf("want nothing, got %+v", got)
	}
}

// One file gives at most maxCredEntries findings.
func TestLangRegistryTokensCapped(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"bearer":{`)
	for i := 0; i < 3*maxCredEntries; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"h%03d.example":"tok%03d"`, i, i)
	}
	b.WriteString("}}")
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":                      "root:x:0:0:root:/root:/bin/bash\n",
		"root/.config/composer/auth.json": b.String(),
	})
	h := &hostFS{Root: root}
	if got := h.langRegistryTokens(h.accounts()); len(got) != maxCredEntries {
		t.Fatalf("got %d findings, want %d", len(got), maxCredEntries)
	}
}

// Composer writes a section it emptied (composer config --global --unset)
// as [], and people edit auth.json by hand: one section that is not an
// object must not hide the credentials in the others.
func TestComposerAuthOtherSectionNotObject(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
		"root/.config/composer/auth.json": `{"bitbucket-oauth":[],"gitlab-token":"oops","github-oauth":{"github.com":"` + tokComposer +
			`"},"http-basic":{"repo.packagist.com":{"username":"deploy","password":"` + composerPW + `"}}}`,
	})
	if err := os.Chmod(filepath.Join(root, "root/.config/composer/auth.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	var subjects []string
	for _, f := range Host(context.Background(), root, nil).Found {
		if f.Rule == RuleComposerAuth {
			subjects = append(subjects, f.Subject)
		}
	}
	want := []string{"composer http-basic for repo.packagist.com (root)", "composer github-oauth for github.com (root)"}
	if fmt.Sprint(subjects) != fmt.Sprint(want) {
		t.Errorf("composer findings = %q, want %q", subjects, want)
	}
}
