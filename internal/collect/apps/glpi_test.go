package apps

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// glpiDefineFile is the part of inc/define.php (up to 10.0) or
// src/autoload/constants.php (11.0 on) that names the release, as in the
// 10.0.18 and 11.0.14 release tarballs.
func glpiDefineFile(v string) string {
	return `<?php

/**
 * ---------------------------------------------------------------------
 * GLPI - Gestionnaire Libre de Parc Informatique
 * ---------------------------------------------------------------------
 */

use Glpi\SocketModel;

// Current version of GLPI
define('GLPI_VERSION', '` + v + `');

$schema_file = sprintf('%s/install/mysql/glpi-empty.sql', GLPI_ROOT);
define(
    "GLPI_SCHEMA_VERSION",
    GLPI_VERSION . (is_readable($schema_file) ? '@' . sha1_file($schema_file) : '')
);
`
}

// goSetup is the start of GenericObject's setup.php (2.14.15, 3.0.3).
func goSetup(v string) string {
	return "<?php\n\nuse Glpi\\Plugin\\Hooks;\n\ndefine('PLUGIN_GENERICOBJECT_VERSION', '" + v + "');\n\n// Minimal GLPI version, inclusive\ndefine('PLUGIN_GENERICOBJECT_MIN_GLPI', '10.0.0');\n"
}

func glpiTree(tr *tree, dir, layout, v string) {
	tr.file(dir+"/inc/includes.php", "<?php\n")
	tr.file(dir+"/inc/relation.constant.php", "<?php\n")
	switch layout {
	case "9":
		tr.file(dir+"/inc/define.php", glpiDefineFile(v))
		tr.file(dir+"/index.php", "<?php\n")
	case "10":
		tr.file(dir+"/inc/define.php", glpiDefineFile(v))
		tr.file(dir+"/index.php", "<?php\n")
		tr.file(dir+"/version/"+v, "{\n    \"algorithm\": \"crc32c\",\n    \"files\": {}\n}\n")
	case "11":
		tr.file(dir+"/src/autoload/constants.php", glpiDefineFile(v))
		tr.file(dir+"/public/index.php", "<?php\n")
		tr.file(dir+"/index.html", "<html></html>")
		tr.file(dir+"/version/"+v, "{\n    \"algorithm\": \"crc32c\",\n    \"files\": {}\n}\n")
	}
}

func TestParseGLPIDefine(t *testing.T) {
	for _, c := range []struct {
		name, data, want string
		found            bool
	}{
		{"10.0.18", glpiDefineFile("10.0.18"), "10.0.18", true},
		{"9.5.1", glpiDefineFile("9.5.1"), "9.5.1", true},
		{"dev", glpiDefineFile("11.1.0-dev"), "", true},
		{"other", "<?php\ndefine('GLPI_ROOT', __DIR__);\n", "", false},
	} {
		got, found, _ := parseDefine(glpiDefine, []byte(c.data), false)
		if got != c.want || found != c.found {
			t.Errorf("%s: %q %v", c.name, got, found)
		}
	}
	if v, ok, _ := parseDefine(goDefine, []byte(goSetup("2.14.14")), true); v != "2.14.14" || !ok {
		t.Errorf("GenericObject: %q %v", v, ok)
	}
}

// A GLPI install is found by inc/includes.php beside inc/relation.constant.php
// wherever the walk reaches it, whatever its layout (9.5 and 10.0 with
// index.php, 11.0 with only public/index.php at its top), and its release
// and its GenericObject plugin's are read. A release the version/ manifest
// contradicts is failed coverage, never a release; a directory with only
// inc/includes.php is not GLPI.
func TestGLPIRelease(t *testing.T) {
	tr := newTree(t)
	glpiTree(tr, "var/www/glpi", "11", "11.0.14")
	tr.file("var/www/glpi/marketplace/genericobject/setup.php", goSetup("3.0.3"))
	tr.file("var/www/html/index.html", "<html>intranet</html>")
	glpiTree(tr, "var/www/html/glpi", "10", "10.0.18")
	tr.file("var/www/html/glpi/plugins/genericobject/setup.php", goSetup("2.14.14"))
	glpiTree(tr, "srv/helpdesk", "9", "9.5.1")
	glpiTree(tr, "srv/bad", "10", "10.0.17")
	tr.file("srv/bad/inc/define.php", glpiDefineFile("10.0.18"))
	tr.file("srv/other/inc/includes.php", "<?php\n")

	s := &Scanner{Root: tr.root}
	found := s.Discover()
	for _, want := range []string{"/var/www/glpi", "/var/www/html/glpi", "/srv/helpdesk", "/srv/bad"} {
		if !slices.Contains(found, want) {
			t.Errorf("%s not discovered: %v", want, found)
		}
	}
	if slices.Contains(found, "/srv/other") {
		t.Errorf("/srv/other discovered as GLPI: %v", found)
	}

	for dir, c := range map[string]struct{ version, loc, goVersion, goLoc string }{
		"/var/www/glpi":      {"11.0.14", "/var/www/glpi/src/autoload/constants.php", "3.0.3", "/var/www/glpi/marketplace/genericobject/setup.php"},
		"/var/www/html/glpi": {"10.0.18", "/var/www/html/glpi/inc/define.php", "2.14.14", "/var/www/html/glpi/plugins/genericobject/setup.php"},
		"/srv/helpdesk":      {"9.5.1", "/srv/helpdesk/inc/define.php", "", ""},
	} {
		a := s.ScanApp(context.Background(), dir)
		validate(t, a)
		o := findPurl(a, "pkg:generic/glpi@")
		if o == nil {
			t.Fatalf("%s: no GLPI: %+v %+v", dir, a.Observations, a.Coverage)
		}
		if o.Purl != "pkg:generic/glpi@"+c.version || o.Location != c.loc || o.Confidence != model.ConfidenceConfirmed ||
			o.Evidence["kind"] != KindWebrootApp || o.Evidence["product"] != "GLPI" || o.Evidence["source"] != "version-file" {
			t.Errorf("%s: %+v", dir, *o)
		}
		g := findPurl(a, "pkg:generic/glpi-genericobject@")
		switch {
		case c.goVersion == "" && g != nil:
			t.Errorf("%s: GenericObject %+v", dir, *g)
		case c.goVersion != "" && (g == nil || g.Version != c.goVersion || g.Location != c.goLoc || g.Evidence["kind"] != KindWebrootApp):
			t.Errorf("%s: GenericObject %+v", dir, g)
		}
		for _, cov := range a.Coverage {
			if strings.HasPrefix(cov.Scope, GLPIScope) {
				t.Errorf("%s: coverage beside a release: %+v", dir, cov)
			}
		}
	}

	a := s.ScanApp(context.Background(), "/srv/bad")
	validate(t, a)
	if o := findPurl(a, "pkg:generic/glpi@"); o != nil {
		t.Errorf("contradicted release reported as %s", o.Purl)
	}
	var cov *model.CoverageItem
	for i := range a.Coverage {
		if a.Coverage[i].Scope == GLPIScope+"/srv/bad/inc/define.php" {
			cov = &a.Coverage[i]
		}
	}
	if cov == nil || cov.Status != "failed" || !strings.Contains(cov.Reason, "disagree") {
		t.Errorf("want failed coverage: %+v", a.Coverage)
	}
	if obs, cv := s.glpi("/srv/other", nil); obs != nil || cv != nil {
		t.Errorf("inc/includes.php alone: %+v %+v", obs, cv)
	}
}
