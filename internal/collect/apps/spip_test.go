package apps

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// spipIncVersion is the part of ecrire/inc_version.php that gives the
// release, as SPIP writes it (4.4.20: single quotes; 3.2.19 and 4.0.0:
// double quotes).
func spipIncVersion(assign string) string {
	return `<?php

/***************************************************************************\
 *  SPIP, Système de publication pour l'internet                           *
\***************************************************************************/

if (defined('_ECRIRE_INC_VERSION')) {
	return;
}
define('_ECRIRE_INC_VERSION', '1');

global
	$spip_version_branche,
	$spip_version_code,
	$spip_version_affichee;

// version de SPIP
// le _SPIP_VERSION_ID est un nombre entier représentant le numéro de version (2 chiffres pour chaque 04 + 04 + 20 = 40420
` + assign + `
define('_SPIP_VERSION_ID', 40420);

$spip_version_code = 2026_08_17;
$spip_version_affichee = "$spip_version_branche";
`
}

// spip5Version is SPIP 5's ecrire/src/SpipVersion.php (master, unreleased).
func spip5Version(v string) string {
	return `<?php

declare(strict_types=1);

namespace Spip;

final class SpipVersion
{
	/**
	 * Ex: 2.0.0, 2.0.0-dev, 2.0.0-beta, 2.0.0-beta2
	 */
	public const string VERSION = '` + v + `';

	public const int ID = 50000;
}
`
}

func TestParseSPIPVersion(t *testing.T) {
	for _, c := range []struct {
		name, php, want string
		spip            bool
	}{
		{"4.4", spipIncVersion(`$spip_version_branche = '4.4.20';`), "4.4.20", true},
		{"3.2, double quotes", spipIncVersion(`$spip_version_branche = "3.2.19";`), "3.2.19", true},
		{"alpha", spipIncVersion(`$spip_version_branche = '4.2.0-alpha2';`), "4.2.0-alpha2", true},
		{"rc", spipIncVersion(`$spip_version_branche = '4.1.0-rc';`), "4.1.0-rc", true},
		// SPIP's variable, but no release this reader can trust.
		{"computed", spipIncVersion(`$spip_version_branche = SPIP_BRANCHE;`), "", true},
		{"odd form", spipIncVersion(`$spip_version_branche = '4.4';`), "", true},
		{"odd suffix", spipIncVersion(`$spip_version_branche = '4.4.20-patched';`), "", true},
		{"assigned twice", spipIncVersion("$spip_version_branche = '4.4.20';\n$spip_version_branche = '4.4.21';"), "", true},
		// Other PHP files, and SPIP 5's inc_version.php, are not read for it.
		{"SPIP 5 inc_version.php", "<?php\ndefine('_ECRIRE_INC_VERSION', '1');\n# define('_DEV_VERSION_SPIP_COMPAT', '4.4.99');\n", "", false},
		{"empty", "", "", false},
	} {
		got, ok := parseSPIPVersion([]byte(c.php))
		if got != c.want || ok != c.spip {
			t.Errorf("%s: %q %v, want %q %v", c.name, got, ok, c.want, c.spip)
		}
	}
	for _, c := range []struct {
		name, php, want string
		spip            bool
	}{
		{"5 beta", spip5Version("5.0.0-beta"), "5.0.0-beta", true},
		{"5", spip5Version("5.0.0"), "5.0.0", true},
		{"odd", spip5Version("5.x"), "", true},
		{"other class", "<?php\nfinal class Version { const VERSION = '1.0.0'; }\n", "", false},
	} {
		got, ok := parseSPIP5Version([]byte(c.php))
		if got != c.want || ok != c.spip {
			t.Errorf("%s: %q %v, want %q %v", c.name, got, ok, c.want, c.spip)
		}
	}
}

// A SPIP site deployed from its release archive is discovered by its
// index.php (SPIP 3.x and 4.0 to 4.3 have no composer.json) and reports its
// release from ecrire/inc_version.php as pkg:composer/spip/spip, so the
// curated Packagist records for SPIP match it.
func TestSPIPRelease(t *testing.T) {
	tr := newTree(t)
	for dir, assign := range map[string]string{
		"var/www/journal": `$spip_version_branche = "3.2.19";`,
		"var/www/site":    `$spip_version_branche = '4.3.9';`,
	} {
		tr.file(dir+"/index.php", "<?php\ninclude __DIR__ . '/spip.php';\n")
		tr.file(dir+"/spip.php", "<?php\ninclude_once 'ecrire/inc_version.php';\n")
		tr.file(dir+"/ecrire/index.php", "<?php\n")
		tr.file(dir+"/ecrire/inc_version.php", spipIncVersion(assign))
	}
	tr.file("var/www/next/composer.json", `{"name":"spip/spip","type":"project"}`)
	tr.file("var/www/next/index.php", "<?php\n")
	tr.file("var/www/next/ecrire/inc_version.php", "<?php\ndefine('_ECRIRE_INC_VERSION', '1');\n")
	tr.file("var/www/next/ecrire/src/SpipVersion.php", spip5Version("5.0.0-beta"))
	s := &Scanner{Root: tr.root}
	found := s.Discover()
	for dir, want := range map[string]string{"/var/www/journal": "3.2.19", "/var/www/site": "4.3.9", "/var/www/next": "5.0.0-beta"} {
		if !slices.Contains(found, dir) {
			t.Errorf("%s not discovered: %v", dir, found)
		}
		a := s.ScanApp(context.Background(), dir)
		o, ok := purls(a.Observations)["pkg:composer/spip/spip@"+want]
		if !ok {
			t.Fatalf("%s: SPIP %s missing from %v", dir, want, keys(purls(a.Observations)))
		}
		file := dir + "/ecrire/inc_version.php"
		if want == "5.0.0-beta" {
			file = dir + "/ecrire/src/SpipVersion.php"
		}
		if o.Version != want || o.Location != file || o.Confidence != model.ConfidenceConfirmed ||
			o.Direct == nil || !*o.Direct || o.Evidence["kind"] != KindCMS || o.Evidence["product"] != "SPIP" ||
			o.Evidence["source"] != "version-file" {
			t.Errorf("%s: %+v", dir, o)
		}
		validate(t, a)
	}
	for _, d := range found {
		if strings.Contains(d, "/ecrire") {
			t.Errorf("SPIP's ecrire directory discovered as an application: %v", found)
		}
	}
}

// SPIP 4.4's release archive ships Composer files naming the core as
// spip/ecrire: the site is reported from them only. An inc_version.php whose
// release cannot be read is coverage, never a release; a linked ecrire
// directory or inc_version.php, and one an OS package installed, are not
// read.
func TestSPIPNotRead(t *testing.T) {
	tr := newTree(t)
	tr.file("var/www/site/composer.json", `{"name":"spip/spip","type":"project","require":{"spip/ecrire":"^4.4"}}`)
	tr.file("var/www/site/composer.lock", `{"packages":[{"name":"spip/ecrire","version":"4.4.19","type":"spip-ecrire"}],"packages-dev":[]}`)
	tr.file("var/www/site/index.php", "<?php\n")
	tr.file("var/www/site/ecrire/inc_version.php", spipIncVersion(`$spip_version_branche = '4.4.19';`))
	tr.file("srv/odd/index.php", "<?php\n")
	tr.file("srv/odd/ecrire/inc_version.php", spipIncVersion(`$spip_version_branche = SPIP_BRANCHE;`))
	tr.file("secret/ecrire/inc_version.php", spipIncVersion(`$spip_version_branche = '4.4.1';`))
	tr.file("srv/linked/index.php", "<?php\n")
	tr.link("srv/linked/ecrire", tr.root+"/secret/ecrire")
	tr.file("srv/linkedfile/index.php", "<?php\n")
	tr.link("srv/linkedfile/ecrire/inc_version.php", tr.root+"/secret/ecrire/inc_version.php")
	tr.file("usr/share/spip/index.php", "<?php\n")
	tr.file("usr/share/spip/ecrire/inc_version.php", spipIncVersion(`$spip_version_branche = '4.4.2';`))
	s := &Scanner{Root: tr.root, Owned: func(p string) bool { return strings.HasPrefix(p, "/usr/share/spip/") }}

	var sp []string
	for p := range purls(s.ScanApp(context.Background(), "/var/www/site").Observations) {
		if strings.HasPrefix(p, "pkg:composer/spip/") {
			sp = append(sp, p)
		}
	}
	if len(sp) != 1 || sp[0] != "pkg:composer/spip/ecrire@4.4.19" {
		t.Errorf("SPIP 4.4 with its composer.lock: %v, want only spip/ecrire 4.4.19", sp)
	}

	a := s.ScanApp(context.Background(), "/srv/odd")
	for p := range purls(a.Observations) {
		if strings.HasPrefix(p, "pkg:composer/spip/") {
			t.Errorf("unknown release reported as %s", p)
		}
	}
	found := false
	for _, c := range a.Coverage {
		if c.Scope == SPIPScope+"/srv/odd/ecrire/inc_version.php" && c.Status == "failed" && strings.Contains(c.Reason, "not known") {
			found = true
		}
	}
	if !found {
		t.Errorf("no coverage for the unreadable release: %+v", a.Coverage)
	}

	for _, dir := range []string{"/srv/linked", "/srv/linkedfile", "/usr/share/spip"} {
		for p := range purls(s.ScanApp(context.Background(), dir).Observations) {
			if strings.HasPrefix(p, "pkg:composer/spip/") {
				t.Errorf("%s: reported %s", dir, p)
			}
		}
	}
}
