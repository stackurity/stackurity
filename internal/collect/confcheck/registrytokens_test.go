package confcheck

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// Made-up credentials in the registries' formats.
const (
	tokNPM     = "npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	tokNPMGH   = "ghp_" + "1111111111AbCdEfGhIjKlMnOpQrStUvWxYz"
	tokPyPI    = "pypi-" + "AgEIcHlwaS5vcmcCJDAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMAACKlszLCJ"
	dockerPass = "dckr_pat_" + "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1"
)

func TestRegistryTokens(t *testing.T) {
	dockerAuth := base64.StdEncoding.EncodeToString([]byte("deploy:" + dockerPass))
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n" +
			"deploy:x:1000:1000::/home/deploy:/bin/bash\n" +
			"ci:x:1001:1001::/home/ci:/bin/bash\n" +
			"svc:x:999:999::/usr/lib/svc:/usr/sbin/nologin\n",
		"root/.npmrc": "# written by npm login\n//registry.npmjs.org/:_authToken=" + tokNPM + "\n" +
			"//npm.pkg.github.com/:_authToken=" + tokNPMGH + "\n" +
			"@acme:registry=https://npm.pkg.github.com\n" +
			// Same registry again: one finding.
			"//registry.npmjs.org/:_authToken=" + tokNPM + "\n",
		// Taken from the environment: not stored.
		"home/ci/.npmrc": "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n_auth=\nalways-auth=true\n",
		"home/deploy/.pypirc": "[distutils]\nindex-servers =\n    pypi\n    internal\n    testpypi\n\n" +
			"[pypi]\nusername = __token__\npassword = " + tokPyPI + "\n\n" +
			"[internal]\nrepository = https://pypi.internal.example:8443/simple/\nusername = deploy\npassword: hunter2-but-longer\n\n" +
			"[testpypi]\nusername = __token__\n",
		"home/deploy/.docker/config.json": `{"auths":{"https://index.docker.io/v1/":{"auth":"` + dockerAuth + `"},` +
			`"ghcr.io":{"auth":""},"registry.example:5000":{"identitytoken":"` + dockerPass + `"}},"credHelpers":{"ghcr.io":"pass"}}`,
		// A credential helper keeps them: nothing in the file.
		"home/ci/.docker/config.json": `{"auths":{"ghcr.io":{}},"credsStore":"pass"}`,
		// An account that cannot log in is not read.
		"usr/lib/svc/.npmrc": "//registry.npmjs.org/:_authToken=" + tokNPM + "\n",
	})
	if err := os.Chmod(filepath.Join(root, "home/deploy/.docker/config.json"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "home/deploy/.pypirc"), 0o600); err != nil {
		t.Fatal(err)
	}

	scan := Host(context.Background(), root, nil)
	type want struct {
		rule, sev, path, subject string
		line                     int
	}
	wants := []want{
		{RuleNPMToken, "", "/root/.npmrc", "npm token for registry.npmjs.org (root)", 2},
		{RuleNPMToken, "", "/root/.npmrc", "npm token for npm.pkg.github.com (root)", 3},
		{RulePyPIToken, "medium", "/home/deploy/.pypirc", "pypi token for upload.pypi.org (deploy)", 9},
		{RulePyPIToken, "medium", "/home/deploy/.pypirc", "pypi token for pypi.internal.example (deploy)", 14},
		{RuleDockerConfig, "high", "/home/deploy/.docker/config.json", "docker login for docker.io (deploy)", 0},
		{RuleDockerConfig, "high", "/home/deploy/.docker/config.json", "docker login for registry.example:5000 (deploy)", 0},
	}
	var got []model.ConfigFinding
	for _, f := range scan.Found {
		switch f.Rule {
		case RuleNPMToken, RulePyPIToken, RuleDockerConfig:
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
			if w.sev != "" && f.Severity != w.sev || f.Category != model.ConfigCI || f.Line != w.line {
				t.Errorf("%s: severity %s category %s line %d, want %s ci %d", w.subject, f.Severity, f.Category, f.Line, w.sev, w.line)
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
	for _, secret := range []string{tokNPM, tokNPMGH, tokPyPI, tokPyPI[5:20], dockerPass, dockerAuth, "hunter2"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("credential %q in the scan: %s", secret, raw)
		}
	}
}

func TestRegistryTokensIgnoresOtherFiles(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":               "root:x:0:0:root:/root:/bin/bash\n",
		"root/.npmrc":              "registry=https://registry.npmjs.org/\n; _authToken=commented\n_authToken=\"$NPM_TOKEN\"\nemail=a@b.c\n",
		"root/.pypirc":             "password = before-any-section\n[distutils]\npassword = x\n[pypi]\npassword = %PYPI_TOKEN%\n",
		"root/.docker/config.json": "{not json",
	})
	h := &hostFS{Root: root}
	if got := h.registryTokens(h.accounts()); len(got) != 0 {
		t.Fatalf("want nothing, got %+v", got)
	}
	for _, k := range []string{"", "https://user:pw@registry.example/"} {
		if got := dockerRegistryHost(k); got != "" {
			t.Errorf("dockerRegistryHost(%q) = %q", k, got)
		}
	}
}
