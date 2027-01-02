package apps

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// dolibarrFileFuncFile is the part of htdocs/filefunc.inc.php that names the
// release up to 22.0, as in the 18.0.0 and 22.0.4 tags.
func dolibarrFileFuncFile(v string) string {
	return `<?php
/**
 *	\file       htdocs/filefunc.inc.php
 * 	\ingroup	core
 *  \brief      File that include conf.php file and commons lib like functions.lib.php
 */

if (!defined('DOL_APPLICATION_TITLE')) {
	define('DOL_APPLICATION_TITLE', 'Dolibarr');
}
if (!defined('DOL_VERSION')) {
	define('DOL_VERSION', '` + v + `'); // a.b.c-alpha, a.b.c-beta, a.b.c-rcX or a.b.c
}

if (!defined('EURO')) {
	define('EURO', chr(128));
}
`
}

// dolibarrFileFuncNew is the same part from 23.0, which loads
// version.inc.php instead.
const dolibarrFileFuncNew = `<?php
require_once 'version.inc.php';		// Define the DOL_VERSION

if (!defined('EURO')) {
	define('EURO', chr(128));
}
`

// dolibarrVersionFile is htdocs/version.inc.php (23.0 on), as in the 23.0.2
// and 24.0.5 tags.
func dolibarrVersionFile(major, minor string) string {
	return `<?php
/**
 *	\file       htdocs/version.inc.php
 * 	\ingroup	core
 */

if (!defined('DOL_APPLICATION_TITLE')) {
	define('DOL_APPLICATION_TITLE', 'Dolibarr');
}

// The major version of Dolibarr
define('DOL_MAJOR_VERSION', '` + major + `');
define('DOL_MINOR_VERSION', '` + minor + `');


define('DOL_VERSION', constant('DOL_MAJOR_VERSION').'.'.constant('DOL_MINOR_VERSION'));
// DOL_VERSION is now a.b.c-alpha, a.b.c-beta, a.b.c-rcX or a.b.c
`
}

// dolibarrTree writes a Dolibarr htdocs directory: layout "old" (up to
// 22.0) defines v in filefunc.inc.php; "new" (23.0 on) splits it into
// version.inc.php.
func dolibarrTree(tr *tree, dir, layout, v string) {
	tr.file(dir+"/main.inc.php", "<?php\n")
	tr.file(dir+"/master.inc.php", "<?php\n")
	tr.file(dir+"/index.php", "<?php\n")
	tr.file(dir+"/core/modules/oauth/google_oauthcallback.php", "<?php\n")
	switch layout {
	case "old":
		tr.file(dir+"/filefunc.inc.php", dolibarrFileFuncFile(v))
	case "new":
		major, minor, _ := strings.Cut(v, ".")
		tr.file(dir+"/filefunc.inc.php", dolibarrFileFuncNew)
		tr.file(dir+"/version.inc.php", dolibarrVersionFile(major, minor))
	}
}

func TestParseDolibarrVersion(t *testing.T) {
	for _, c := range []struct {
		name, data string
		parts      bool
		want, why  string
	}{
		{"18.0.0", dolibarrFileFuncFile("18.0.0"), false, "18.0.0", ""},
		{"22.0.4", dolibarrFileFuncFile("22.0.4"), false, "22.0.4", ""},
		{"24.0.5", dolibarrVersionFile("24", "0.5"), true, "24.0.5", ""},
		{"23.0.2", dolibarrVersionFile("23", "0.2"), true, "23.0.2", ""},
		{"beta", dolibarrVersionFile("25", "0.0-beta"), true, "", "not a release"},
		{"rc", dolibarrFileFuncFile("22.0.0-rc2"), false, "", "not a release"},
		{"alpha", dolibarrFileFuncFile("19.0.0-alpha"), false, "", "not a release"},
		{"short", dolibarrVersionFile("24", "0"), true, "", "not a release"},
		{"literal in version.inc.php", "<?php\ndefine('DOL_VERSION', '23.0.1');\n", true, "23.0.1", ""},
		{"disagree", dolibarrVersionFile("24", "0.5") + "define('DOL_VERSION', '24.0.4');\n", true, "", "disagree"},
		{"new filefunc", dolibarrFileFuncNew, false, "", "does not define DOL_VERSION"},
		{"no parts", "<?php\ndefine('DOL_MAJOR_VERSION', '24');\n", true, "", "neither"},
		{"empty", dolibarrFileFuncFile(""), false, "", "not a release"},
		{"commented", "<?php\n// define('DOL_VERSION', '20.0.0');\n", false, "", "does not define"},
	} {
		got, why := parseDolibarrVersion([]byte(c.data), c.parts)
		if got != c.want || !strings.Contains(why, c.why) || (c.want == "" && why == "") {
			t.Errorf("%s: %q %q", c.name, got, why)
		}
	}
}

// A Dolibarr install is found by filefunc.inc.php beside main.inc.php and
// master.inc.php wherever the walk reaches it: its htdocs directory in a web
// root, the top of an unpacked release archive (whose pyproject.toml does
// not make it a Python project), and /var/www/html as the dolibarr/dolibarr
// image lays it out. Its release is read from version.inc.php (23.0 on) or
// filefunc.inc.php (up to 22.0). A pre-release, or a 23.0 install with
// version.inc.php missing, is failed coverage, never a release; a directory
// with only some of the files is not Dolibarr, and a link named htdocs is
// not followed.
func TestDolibarrRelease(t *testing.T) {
	tr := newTree(t)
	dolibarrTree(tr, "var/www/html", "new", "24.0.4") // the dolibarr/dolibarr image
	tr.file("var/www/documents/install.lock", "")
	tr.link("var/www/htdocs", "html")
	dolibarrTree(tr, "var/www/dolibarr/htdocs", "old", "22.0.4")
	tr.file("var/www/dolibarr/pyproject.toml", "[tool.codespell]\n")
	tr.file("var/www/dolibarr/scripts/cron/cron_run_jobs.php", "<?php\n")
	dolibarrTree(tr, "srv/sites/erp/dolibarr/htdocs", "new", "24.0.5")
	dolibarrTree(tr, "srv/dev", "new", "25.0.0")
	tr.file("srv/dev/version.inc.php", dolibarrVersionFile("25", "0.0-beta"))
	dolibarrTree(tr, "opt/broken/htdocs", "", "")
	tr.file("opt/broken/htdocs/filefunc.inc.php", dolibarrFileFuncNew) // 23.0 without version.inc.php
	tr.file("srv/other/main.inc.php", "<?php\n")
	tr.file("srv/other/master.inc.php", "<?php\n")
	tr.file("srv/other/index.php", "<?php\n")
	dolibarrTree(tr, "home/erp/real/htdocs", "old", "20.0.0")
	tr.link("home/erp/linked/htdocs", "../real/htdocs")

	s := &Scanner{Root: tr.root}
	found := s.Discover()
	for _, want := range []string{"/var/www/html", "/var/www/dolibarr/htdocs", "/srv/sites/erp/dolibarr/htdocs", "/srv/dev", "/opt/broken/htdocs", "/home/erp/real/htdocs"} {
		if !slices.Contains(found, want) {
			t.Errorf("%s not discovered: %v", want, found)
		}
	}
	for _, not := range []string{"/var/www/dolibarr", "/var/www/htdocs", "/home/erp/linked", "/home/erp/linked/htdocs"} {
		if slices.Contains(found, not) {
			t.Errorf("%s discovered: %v", not, found)
		}
	}

	for dir, c := range map[string]struct{ version, loc string }{
		"/var/www/html":                  {"24.0.4", "/var/www/html/version.inc.php"},
		"/var/www/dolibarr/htdocs":       {"22.0.4", "/var/www/dolibarr/htdocs/filefunc.inc.php"},
		"/srv/sites/erp/dolibarr/htdocs": {"24.0.5", "/srv/sites/erp/dolibarr/htdocs/version.inc.php"},
	} {
		a := s.ScanApp(context.Background(), dir)
		validate(t, a)
		o := findPurl(a, "pkg:generic/dolibarr@")
		if o == nil {
			t.Fatalf("%s: no Dolibarr: %+v %+v", dir, a.Observations, a.Coverage)
		}
		if o.Purl != "pkg:generic/dolibarr@"+c.version || o.Location != c.loc || o.Confidence != model.ConfidenceConfirmed ||
			o.Evidence["kind"] != KindWebrootApp || o.Evidence["product"] != "Dolibarr ERP/CRM" || o.Evidence["source"] != "version-file" {
			t.Errorf("%s: %+v", dir, *o)
		}
		for _, cov := range a.Coverage {
			if strings.HasPrefix(cov.Scope, DolibarrScope) {
				t.Errorf("%s: coverage beside a release: %+v", dir, cov)
			}
		}
	}

	for dir, c := range map[string]struct{ file, why string }{
		"/srv/dev":           {"/srv/dev/version.inc.php", "not a release"},
		"/opt/broken/htdocs": {"/opt/broken/htdocs/filefunc.inc.php", "version.inc.php is not there"},
	} {
		a := s.ScanApp(context.Background(), dir)
		validate(t, a)
		if o := findPurl(a, "pkg:generic/dolibarr@"); o != nil {
			t.Errorf("%s: reported as %s", dir, o.Purl)
		}
		var cov *model.CoverageItem
		for i := range a.Coverage {
			if a.Coverage[i].Scope == DolibarrScope+c.file {
				cov = &a.Coverage[i]
			}
		}
		if cov == nil || cov.Status != "failed" || !strings.Contains(cov.Reason, c.why) {
			t.Errorf("%s: want failed coverage: %+v", dir, a.Coverage)
		}
	}
	if obs, cv := s.dolibarr("/srv/other", nil); obs != nil || cv != nil {
		t.Errorf("without filefunc.inc.php: %+v %+v", obs, cv)
	}
	if s.dolibarrDir("/home/erp/linked") != "" {
		t.Error("a link named htdocs was followed")
	}

	// Files an OS package installed are left to the package database.
	owned := &Scanner{Root: tr.root, Owned: func(p string) bool { return p == "/var/www/html/version.inc.php" }}
	if obs, cv := owned.dolibarr("/var/www/html", nil); obs != nil || cv != nil {
		t.Errorf("package-owned: %+v %+v", obs, cv)
	}
}
