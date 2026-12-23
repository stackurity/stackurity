package confcheck

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func keyFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "signingkeys", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOpenPGPFingerprints(t *testing.T) {
	for _, tc := range []struct {
		file string
		want []string
	}{
		// Primary key and its encryption subkey, as gpg --show-keys prints them.
		{"redis-old-5F4349D6BF53AA0C.asc", []string{"54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C", "48263292D8DFBB86A26755E63EC92F655F459FA5"}},
		{"redis-old-5F4349D6BF53AA0C.gpg", []string{"54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C", "48263292D8DFBB86A26755E63EC92F655F459FA5"}},
		{"redis-deb-1DAFBC586C45B649.asc", []string{"7D18B3118601AE8E7164060C1DAFBC586C45B649"}},
		{"redis-deb-1DAFBC586C45B649.gpg", []string{"7D18B3118601AE8E7164060C1DAFBC586C45B649"}},
	} {
		got := openPGPFingerprints([]byte(keyFixture(t, tc.file)))
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: fingerprints %v, want %v", tc.file, got, tc.want)
		}
	}
	// Two keys in one armoured file, and garbage, do not panic.
	two := keyFixture(t, "redis-deb-1DAFBC586C45B649.asc") + keyFixture(t, "redis-old-5F4349D6BF53AA0C.asc")
	if got := openPGPFingerprints([]byte(two)); len(got) != 3 {
		t.Errorf("two armoured keys: %v", got)
	}
	for _, junk := range []string{"", "\x99", "\xc6\xff\xff", "\x99\xff\xff\x04", "not a key"} {
		_ = openPGPFingerprints([]byte(junk))
	}
}

func TestRevokedSigningKeys(t *testing.T) {
	oldASC := keyFixture(t, "redis-old-5F4349D6BF53AA0C.asc")
	oldGPG := keyFixture(t, "redis-old-5F4349D6BF53AA0C.gpg")
	newASC := keyFixture(t, "redis-deb-1DAFBC586C45B649.asc")
	newGPG := keyFixture(t, "redis-deb-1DAFBC586C45B649.gpg")

	// The inline form of deb822 Signed-By: each line indented, "." for an empty line.
	var inline strings.Builder
	inline.WriteString("Types: deb\nURIs: https://packages.redis.io/deb\nSuites: noble\nComponents: main\nSigned-By:\n")
	for _, l := range strings.Split(strings.TrimRight(oldASC, "\n"), "\n") {
		if strings.TrimSpace(l) == "" {
			l = "."
		}
		inline.WriteString(" " + l + "\n")
	}

	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":                                   "root:x:0:0:root:/root:/bin/bash\n",
		"etc/apt/trusted.gpg.d/redis.gpg":              oldGPG,
		"usr/share/keyrings/redis-archive-keyring.gpg": oldGPG,
		"etc/apt/keyrings/redis.asc":                   oldASC,
		"etc/apt/sources.list.d/redis.sources":         inline.String(),
		"etc/pki/rpm-gpg/redis-archive-keyring.gpg":    oldASC,
		"etc/yum.repos.d/redis.repo": "[Redis]\nname=Redis\nbaseurl=https://packages.redis.io/rpm/rockylinux9\n" +
			"enabled=1\ngpgcheck=1\ngpgkey=https://packages.redis.io/gpg\n",
		// Replaced already: the new keys and the new URL are not reported.
		"etc/apt/trusted.gpg.d/redis-new.gpg":    newGPG,
		"usr/share/keyrings/redis-new.asc":       newASC,
		"etc/yum.repos.d/redis-new.repo":         "[Redis]\ngpgkey=https://packages.redis.io/keys/rpm\n",
		"etc/apt/sources.list.d/other.sources":   "Types: deb\nURIs: https://example.com\nSigned-By: /usr/share/keyrings/redis-new.asc\n",
		"etc/apt/trusted.gpg.d/ignored.txt":      oldGPG, // APT reads only .gpg and .asc there
		"etc/yum.repos.d/redis-gpgkeys.repo.bak": "gpgkey=https://packages.redis.io/gpg\n",
	})

	scan := Host(context.Background(), root, nil)
	got := map[string]string{}
	for _, f := range scan.Found {
		if f.Rule != RuleRevokedSigningKey {
			continue
		}
		got[f.Path] = f.Severity
		if f.Category != "ci" || !strings.Contains(f.Why, "compromised") || !strings.Contains(f.Fix, "packages.redis.io/keys/") {
			t.Errorf("%s: unexpected finding %+v", f.Path, f)
		}
		if f.Path == "/etc/yum.repos.d/redis.repo" && (f.Line != 6 || !strings.Contains(f.Fix, "rpm -e gpg-pubkey-bf53aa0c")) {
			t.Errorf("repo finding: line %d, fix %q", f.Line, f.Fix)
		}
	}
	want := map[string]string{
		"/etc/apt/trusted.gpg.d/redis.gpg":              "high",
		"/usr/share/keyrings/redis-archive-keyring.gpg": "medium",
		"/etc/apt/keyrings/redis.asc":                   "medium",
		"/etc/apt/sources.list.d/redis.sources":         "medium",
		"/etc/pki/rpm-gpg/redis-archive-keyring.gpg":    "medium",
		"/etc/yum.repos.d/redis.repo":                   "medium",
	}
	for p, sev := range want {
		if got[p] != sev {
			t.Errorf("%s: severity %q, want %q", p, got[p], sev)
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("unexpected finding in %s", p)
		}
	}
}

func TestRevokedSigningKeyAptTrustedGPG(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":          "root:x:0:0:root:/root:/bin/bash\n",
		"etc/apt/trusted.gpg": keyFixture(t, "redis-deb-1DAFBC586C45B649.gpg") + keyFixture(t, "redis-old-5F4349D6BF53AA0C.gpg"),
	})
	n := 0
	for _, f := range Host(context.Background(), root, nil).Found {
		if f.Rule == RuleRevokedSigningKey {
			n++
			if f.Severity != "high" || !strings.Contains(f.Fix, "apt-key del 5F4349D6BF53AA0C") {
				t.Errorf("trusted.gpg finding %+v", f)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d findings for /etc/apt/trusted.gpg, want 1", n)
	}
}
