package apps

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// mtModule is the start of lib/MT.pm as Movable Type writes it: perl is
// $VERSION as a Perl number, name and code are the values the build puts
// in place of __PRODUCT_NAME__ and __PRODUCT_CODE__, release the third value.
// The 9.x and 8.x files also assign $RELEASE_VERSION_ID; 6.x does not.
func mtModule(perl, name, code, release string, releaseVersionID bool) string {
	lhs := "    (   $PRODUCT_NAME, $PRODUCT_CODE,   $PRODUCT_VERSION,\n        $VERSION_ID,   $RELEASE_NUMBER, $PORTAL_URL,\n"
	rhs := "        '" + name + "',   '" + code + "',\n        '" + release + "',              '" + release + "',\n        '0', 'https://www.movabletype.org/'"
	if releaseVersionID {
		lhs += "        $RELEASE_VERSION_ID\n"
		rhs += ",\n        ''"
	}
	return `# Movable Type (r) (C) Six Apart Ltd. All Rights Reserved.

package MT;

use strict;
use warnings;
use base qw( MT::ErrorHandler );

our ( $VERSION, $SCHEMA_VERSION );
our (
    $PRODUCT_NAME,   $PRODUCT_CODE, $PRODUCT_VERSION, $VERSION_ID,
    $RELEASE_NUMBER, $PORTAL_URL,   $RELEASE_VERSION_ID
);

our $plugins_installed;

BEGIN {
    $plugins_installed = 0;

    ( $VERSION, $SCHEMA_VERSION ) = ( '` + perl + `', '9.0003' );
` + lhs + `        )
        = (
` + rhs + `
        );

    if ( $PRODUCT_NAME eq '__PRODUCT' . '_NAME__' ) {
        $PRODUCT_NAME = 'Movable Type';
    }
}

sub version_number     {$VERSION}
sub product_version    {$PRODUCT_VERSION}
1;
`
}

func TestParseMovableTypeVersion(t *testing.T) {
	for _, c := range []struct {
		name, data, want string
		isMT             bool
		why              string
	}{
		{"9.3.3", mtModule("9.003003", "Movable Type", "MT", "9.3.3", true), "9.3.3", true, ""},
		{"9.0.12 Advanced", mtModule("9.000012", "Movable Type Advanced", "MT", "9.0.12", true), "9.0.12", true, ""},
		{"8.8.7", mtModule("8.008007", "Movable Type", "MTP", "8.8.7", true), "8.8.7", true, ""},
		// The git source, before the build fills the placeholders.
		{"source", mtModule("9.003002", "__PRODUCT_NAME__", "__PRODUCT_CODE__", "9.3.2", true), "9.3.2", true, ""},
		// Before 8.0, $VERSION is shorter and not compared.
		{"7.8.0", mtModule("7.8", "Movable Type", "MT", "7.8.0", true), "7.8.0", true, ""},
		{"6.8.1", mtModule("6.8", "Movable Type", "MT", "6.8.1", false), "6.8.1", true, ""},
		{"disagree", mtModule("9.003003", "Movable Type", "MT", "9.3.2", true), "", true, "disagree"},
		{"not a release", mtModule("9.004000", "Movable Type", "MT", "9.4.0-beta1", true), "", true, "not in the form"},
		{"not MT", "package MT;\nour $VERSION = '1.0';\n1;\n", "", false, ""},
	} {
		got, isMT, why := parseMovableTypeVersion([]byte(c.data))
		if got != c.want || isMT != c.isMT || (c.why != "" && !strings.Contains(why, c.why)) {
			t.Errorf("%s: %q %v %q", c.name, got, isMT, why)
		}
	}
}

// A Movable Type install (mt.cgi beside lib/MT.pm) is found wherever the
// walk reaches it, in a cgi-bin below /var/www or below a site, and its
// release is read from lib/MT.pm. An MT.pm whose release cannot be read is
// coverage, never a release; mt.cgi alone, or lib/MT.pm alone, is not an
// install.
func TestMovableTypeRelease(t *testing.T) {
	tr := newTree(t)
	tr.file("var/www/cgi-bin/mt/mt.cgi", "#!/usr/bin/perl -w\nuse MT::Bootstrap App => 'MT::App::CMS';\n")
	tr.file("var/www/cgi-bin/mt/lib/MT.pm", mtModule("9.003002", "Movable Type", "MT", "9.3.2", true))
	tr.file("var/www/cgi-bin/mt/mt-wizard.cgi", "#!/usr/bin/perl -w\n")
	tr.file("var/www/html/index.html", "<html>blog</html>")
	tr.file("var/www/html/mt/mt.cgi", "#!/usr/bin/perl -w\n")
	tr.file("var/www/html/mt/lib/MT.pm", mtModule("8.008009", "Movable Type Advanced", "MT", "8.8.9", true))
	tr.file("home/blog/public_html/mt/mt.cgi", "#!/usr/bin/perl -w\n")
	tr.file("home/blog/public_html/mt/lib/MT.pm", mtModule("9.003003", "Movable Type", "MT", "9.3.2", true))
	tr.file("srv/cgi/mt.cgi", "#!/usr/bin/perl -w\n")
	tr.file("srv/lib-only/lib/MT.pm", mtModule("9.003003", "Movable Type", "MT", "9.3.3", true))

	s := &Scanner{Root: tr.root}
	found := s.Discover()
	for _, want := range []string{"/var/www/cgi-bin/mt", "/var/www/html/mt", "/home/blog/public_html/mt"} {
		if !slices.Contains(found, want) {
			t.Errorf("%s not discovered: %v", want, found)
		}
	}
	for _, not := range []string{"/srv/cgi", "/srv/lib-only"} {
		if slices.Contains(found, not) {
			t.Errorf("%s discovered as Movable Type: %v", not, found)
		}
	}

	for dir, c := range map[string]struct{ version, loc string }{
		"/var/www/cgi-bin/mt": {"9.3.2", "/var/www/cgi-bin/mt/lib/MT.pm"},
		"/var/www/html/mt":    {"8.8.9", "/var/www/html/mt/lib/MT.pm"},
	} {
		a := s.ScanApp(context.Background(), dir)
		validate(t, a)
		o := findPurl(a, "pkg:generic/movabletype@")
		if o == nil {
			t.Fatalf("%s: no Movable Type: %+v %+v", dir, a.Observations, a.Coverage)
		}
		if o.Purl != "pkg:generic/movabletype@"+c.version || o.Version != c.version || o.Location != c.loc || o.Confidence != model.ConfidenceConfirmed ||
			o.Evidence["kind"] != KindWebrootApp || o.Evidence["product"] != "Movable Type" || o.Evidence["source"] != "version-file" {
			t.Errorf("%s: %+v", dir, *o)
		}
		for _, cov := range a.Coverage {
			if strings.HasPrefix(cov.Scope, MovableTypeScope) {
				t.Errorf("%s: coverage beside a release: %+v", dir, cov)
			}
		}
	}

	a := s.ScanApp(context.Background(), "/home/blog/public_html/mt")
	validate(t, a)
	if o := findPurl(a, "pkg:generic/movabletype"); o != nil {
		t.Errorf("unreadable release reported as %s", o.Purl)
	}
	var cov *model.CoverageItem
	for i := range a.Coverage {
		if a.Coverage[i].Scope == MovableTypeScope+"/home/blog/public_html/mt/lib/MT.pm" {
			cov = &a.Coverage[i]
		}
	}
	if cov == nil || cov.Status != "failed" || !strings.Contains(cov.Reason, "disagree") {
		t.Errorf("want failed coverage: %+v", a.Coverage)
	}

	if obs, cv := s.movableType("/srv/cgi", nil); obs != nil || cv != nil {
		t.Errorf("mt.cgi alone: %+v %+v", obs, cv)
	}
}
