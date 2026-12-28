package apps

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// adminerFile is the start of a compiled Adminer release file, as the
// 4.8.1, 5.5.1 and 6.3.4 release files start.
func adminerFile(version string) string {
	return `<?php
/** Adminer - Compact database management
* @link https://www.adminer.org/
* @author Jakub Vrana, https://www.vrana.cz/
* @copyright 2007 Jakub Vrana
* @license https://www.apache.org/licenses/LICENSE-2.0 Apache License, Version 2.0
* @license https://www.gnu.org/licenses/gpl-2.0.html GNU General Public License, version 2 (one or other)
* @version ` + version + `
*/namespace
Adminer;const
VERSION="` + version + `";error_reporting(24575);
`
}

func TestParseAdminerVersion(t *testing.T) {
	for _, c := range []struct {
		name, php, want string
		adminer         bool
	}{
		{"6.3.3", adminerFile("6.3.3"), "6.3.3", true},
		{"4.8.1", adminerFile("4.8.1"), "4.8.1", true},
		{"dev", adminerFile("6.3.5-dev"), "6.3.5-dev", true},
		// Adminer's header, but no release this reader can trust.
		{"odd release", adminerFile("6.3"), "", true},
		{"no version", "<?php\n/** Adminer - Compact database management\n* @link https://www.adminer.org/\n*/\n", "", true},
		{"unclosed", "<?php\n/** Adminer - Compact database management\n* @version 6.3.3\n", "", true},
		// Adminer Editor, a page that mentions Adminer, and other PHP files.
		{"editor", "<?php\n/** Adminer Editor - Customizable data editor\n* @version 6.3.3\n*/\n", "", false},
		{"mention", "<?php\n// see Adminer - Compact database management\n/**\n* @version 6.3.3\n*/\n", "", false},
		{"index", "<?php\nfunction adminer_object() { return new Adminer\\Plugins([]); }\ninclude './adminer.php';\n", "", false},
		{"empty", "", "", false},
	} {
		got, ok := parseAdminerVersion([]byte(c.php))
		if got != c.want || ok != c.adminer {
			t.Errorf("%s: %q %v, want %q %v", c.name, got, ok, c.want, c.adminer)
		}
	}
}

// Adminer copied into a site, renamed or not, and the official adminer
// image's /var/www/html/adminer.php are reported as pkg:composer/vrana/adminer,
// so the Packagist records for Adminer match them.
func TestAdminerRelease(t *testing.T) {
	tr := newTree(t)
	tr.file("var/www/shop/index.php", "<?php\n")
	tr.file("var/www/shop/db-7f3a.php", adminerFile("4.8.1"))
	tr.file("var/www/html/index.php", "<?php\nfunction adminer_object() {}\ninclude './adminer.php';\n")
	tr.file("var/www/html/adminer.php", adminerFile("6.3.3"))
	tr.file("var/www/html/plugins/dump-json.php", adminerFile("6.3.3")) // not top-level
	s := &Scanner{Root: tr.root}
	found := s.Discover()
	for dir, want := range map[string]struct{ version, file string }{
		"/var/www/shop": {"4.8.1", "/var/www/shop/db-7f3a.php"},
		"/var/www/html": {"6.3.3", "/var/www/html/adminer.php"},
	} {
		if !slices.Contains(found, dir) {
			t.Errorf("%s not discovered: %v", dir, found)
		}
		a := s.ScanApp(context.Background(), dir)
		var got []model.Observation
		for _, o := range a.Observations {
			if strings.HasPrefix(o.Purl, "pkg:composer/vrana/adminer@") {
				got = append(got, o)
			}
		}
		if len(got) != 1 {
			t.Fatalf("%s: Adminer %v, want one at %s", dir, keys(purls(a.Observations)), want.version)
		}
		o := got[0]
		if o.Purl != "pkg:composer/vrana/adminer@"+want.version || o.Version != want.version || o.Location != want.file ||
			o.Confidence != model.ConfidenceConfirmed || o.Direct == nil || !*o.Direct ||
			o.Evidence["product"] != "Adminer" || o.Evidence["source"] != "version-file" {
			t.Errorf("%s: %+v", dir, o)
		}
		validate(t, a)
	}
}

// A project that requires vrana/adminer through Composer is reported from
// its Composer files only. A header whose release cannot be read is
// coverage, never a release; a linked file, and one an OS package
// installed, are not read.
func TestAdminerNotRead(t *testing.T) {
	tr := newTree(t)
	tr.file("var/www/app/composer.json", `{"name":"acme/app","require":{"vrana/adminer":"^6.3"}}`)
	tr.file("var/www/app/composer.lock", `{"packages":[{"name":"vrana/adminer","version":"v6.3.2"}],"packages-dev":[]}`)
	tr.file("var/www/app/index.php", "<?php\n")
	tr.file("var/www/app/adminer.php", adminerFile("6.3.3"))
	tr.file("srv/odd/index.php", "<?php\n")
	tr.file("srv/odd/adminer.php", adminerFile("6.x"))
	tr.file("secret/adminer.php", adminerFile("6.3.1"))
	tr.file("srv/linked/index.php", "<?php\n")
	tr.link("srv/linked/adminer.php", tr.root+"/secret/adminer.php")
	tr.file("usr/share/adminer/index.php", "<?php\n")
	tr.file("usr/share/adminer/adminer.php", adminerFile("4.8.1"))
	s := &Scanner{Root: tr.root, Owned: func(p string) bool { return strings.HasPrefix(p, "/usr/share/adminer/") }}

	var ad []string
	for p := range purls(s.ScanApp(context.Background(), "/var/www/app").Observations) {
		if strings.HasPrefix(p, "pkg:composer/vrana/adminer") {
			ad = append(ad, p)
		}
	}
	if len(ad) != 1 || ad[0] != "pkg:composer/vrana/adminer@6.3.2" {
		t.Errorf("Adminer required through Composer: %v, want only the composer.lock release", ad)
	}

	a := s.ScanApp(context.Background(), "/srv/odd")
	for p := range purls(a.Observations) {
		if strings.HasPrefix(p, "pkg:composer/vrana/adminer") {
			t.Errorf("unknown release reported as %s", p)
		}
	}
	found := false
	for _, c := range a.Coverage {
		if c.Scope == AdminerScope+"/srv/odd/adminer.php" && c.Status == "failed" && strings.Contains(c.Reason, "not known") {
			found = true
		}
	}
	if !found {
		t.Errorf("no coverage for the unreadable release: %+v", a.Coverage)
	}

	for _, dir := range []string{"/srv/linked", "/usr/share/adminer"} {
		for p := range purls(s.ScanApp(context.Background(), dir).Observations) {
			if strings.HasPrefix(p, "pkg:composer/vrana/adminer") {
				t.Errorf("%s: reported %s", dir, p)
			}
		}
	}
}

// A repository that commits Adminer's release file, under any name and
// folder the repository walk reads, reports it, so a repository
// integration or `stackurity scan DIR` matches GHSA-ppcf-545x-q33p.
func TestRepoAdminer(t *testing.T) {
	dir := t.TempDir()
	writeRepoFile(t, dir, "public/tools/db.php", adminerFile("6.3.3"))
	writeRepoFile(t, dir, "adminer-4.8.1.php", adminerFile("4.8.1"))
	writeRepoFile(t, dir, "public/index.php", "<?php echo 'hello';")
	writeRepoFile(t, dir, "broken/adminer.php", adminerFile("6.3"))
	// Not what the site serves: tests, dependencies and hidden folders.
	writeRepoFile(t, dir, "tests/fixtures/adminer.php", adminerFile("4.7.0"))
	writeRepoFile(t, dir, "node_modules/x/adminer.php", adminerFile("4.6.0"))
	writeRepoFile(t, dir, ".cache/adminer.php", adminerFile("4.5.0"))

	obs, _, more := RepoWebAssets(context.Background(), dir, nil, nil)
	got := map[string]model.Observation{}
	for _, o := range obs {
		got[o.Purl] = o
	}
	want := map[string]string{
		"pkg:composer/vrana/adminer@6.3.3": "public/tools/db.php",
		"pkg:composer/vrana/adminer@4.8.1": "adminer-4.8.1.php",
	}
	if len(got) != len(want) {
		t.Errorf("got %v, want %v", keys(got), want)
	}
	for purl, loc := range want {
		o, ok := got[purl]
		if !ok {
			t.Errorf("%s not reported (got %v)", purl, keys(got))
			continue
		}
		if o.Location != loc || o.Confidence != model.ConfidenceConfirmed || o.Evidence["product"] != "Adminer" || !model.Usable(o) {
			t.Errorf("%s: %+v", purl, o)
		}
	}
	// The file whose release is not one Adminer writes is coverage.
	i := slices.IndexFunc(more, func(c model.CoverageItem) bool { return c.Scope == AdminerScope+"broken/adminer.php" })
	if i < 0 || more[i].Status != "failed" {
		t.Errorf("unreadable release not reported as coverage: %+v", more)
	}

	// Adminer also required through Composer at the same release is
	// reported once, from the lock file; another committed release is not
	// hidden by it.
	manifest := []model.Observation{{Purl: "pkg:composer/vrana/adminer@v6.3.3", Version: "v6.3.3"}}
	obs, _, _ = RepoWebAssets(context.Background(), dir, manifest, nil)
	var purls []string
	for _, o := range obs {
		purls = append(purls, o.Purl)
	}
	if slices.Contains(purls, "pkg:composer/vrana/adminer@6.3.3") || !slices.Contains(purls, "pkg:composer/vrana/adminer@4.8.1") {
		t.Errorf("with composer.lock: %v", purls)
	}
}

// A deployed application's Adminer is read by Scanner.adminer only: the
// web asset walk of a host application does not report it a second time.
func TestHostWebAssetsSkipAdminer(t *testing.T) {
	root := t.TempDir()
	writeRepoFile(t, root, "srv/app/sub/adminer.php", adminerFile("6.3.3"))
	w := &webAssets{s: &Scanner{Root: root}, dir: "/srv/app", seen: map[string]bool{}, denied: &denied{}}
	w.walk(context.Background(), "/srv/app")
	for _, o := range w.obs {
		if strings.Contains(o.Purl, "adminer") {
			t.Errorf("host web assets reported %s", o.Purl)
		}
	}
}
