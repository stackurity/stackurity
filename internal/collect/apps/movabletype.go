package apps

// Movable Type is a Perl CGI application unpacked into a web root or a
// cgi-bin directory (/var/www/cgi-bin/mt, /var/www/html/mt, an account's
// public_html/mt), never installed as a package, so no package database or
// lockfile names it. Its directory holds mt.cgi beside lib/MT.pm, and
// lib/MT.pm sets the release in a BEGIN block:
//
//	( $VERSION, $SCHEMA_VERSION ) = ( '9.003003', '9.0003' );
//	(   $PRODUCT_NAME, $PRODUCT_CODE,   $PRODUCT_VERSION,
//	    $VERSION_ID,   $RELEASE_NUMBER, $PORTAL_URL,
//	    $RELEASE_VERSION_ID
//	    )
//	    = (
//	    '__PRODUCT_NAME__',   '__PRODUCT_CODE__',
//	    '9.3.3',              '__PRODUCT_VERSION_ID__',
//	    ...
//
// The third value is the release. Six Apart's build (Makefile) replaces only
// the __PLACEHOLDERS__, so a shipped MT.pm keeps that literal; $VERSION is
// the same release as a Perl number (9.003003) from 8.0 on, and a shorter
// one before (7.8 for 7.8.0, 6.8 for 6.8.1). Checked in lib/MT.pm of the
// mt9.3.3, mt9.0.13, mt8.8.9, mt-7.8.0-1-1 and mt-6.8.1-1-1 tags of
// github.com/movabletype/movabletype.
//
// The release is reported as pkg:generic/movabletype and matched against
// NVD's records for sixapart:movable_type (internal/javaapps), which name
// every Movable Type CVE, including CVE-2026-139968 and CVE-2026-125615 in
// CISA's KEV catalogue. lib/MT.pm is read as text, within its first 64 KB,
// and never run. An install whose release cannot be read is a failed
// movabletype:<file> coverage item, never a release.

import (
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/stackurity/stackurity/internal/model"
)

const (
	movableTypeProduct = "movabletype"
	movableTypeLabel   = "Movable Type"
	movableTypeCGI     = "mt.cgi"
	movableTypeModule  = "lib/MT.pm"
	// movableTypeSize bounds what is read of lib/MT.pm: the release is in
	// its first 3 KB of about 130 KB.
	movableTypeSize = 64 << 10
	// MovableTypeScope starts the coverage scope (followed by the file) of
	// a Movable Type install whose release is not known.
	MovableTypeScope = "movabletype:"
	// KindWebrootApp is the evidence kind of a web application unpacked
	// into a web root and identified by its own files, matched like a Java
	// web application (javaapps.KindWebroot on the server).
	KindWebrootApp = "webroot-app"
)

var (
	// The product values assigned in MT.pm's BEGIN block: name, code and
	// then the release.
	mtProductVersion = regexp.MustCompile(`\(\s*\$PRODUCT_NAME\s*,\s*\$PRODUCT_CODE\s*,\s*\$PRODUCT_VERSION\b[^()]*\)\s*=\s*\(\s*'[^'\n]{0,64}'\s*,\s*'[^'\n]{0,64}'\s*,\s*'([^'\n]{0,64})'`)
	// $VERSION as a Perl number (9.003003, 7.8).
	mtPerlVersion = regexp.MustCompile(`\(\s*\$VERSION\s*,\s*\$SCHEMA_VERSION\s*\)\s*=\s*\(\s*'(\d{1,3})\.(\d{1,6})'`)
	mtRelease     = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}$`)
)

// parseMovableTypeVersion returns the release lib/MT.pm gives; isMT reports
// whether the file sets Movable Type's product values at all.
func parseMovableTypeVersion(data []byte) (version string, isMT bool, why string) {
	m := mtProductVersion.FindSubmatch(data)
	if m == nil {
		return "", false, ""
	}
	v := string(m[1])
	if !mtRelease.MatchString(v) {
		return "", true, fmt.Sprintf("the release %q is not in the form Movable Type writes", clip(v))
	}
	// From 8.0 on $VERSION carries the same release as major.00minor00patch;
	// a file whose two disagree is not believed.
	if p := mtPerlVersion.FindSubmatch(data); p != nil && len(p[2]) == 6 {
		frac := string(p[2])
		minor, _ := strconv.Atoi(frac[:3])
		patch, _ := strconv.Atoi(frac[3:])
		perl := fmt.Sprintf("%s.%d.%d", p[1], minor, patch)
		if perl != v {
			return "", true, fmt.Sprintf("$PRODUCT_VERSION %s and $VERSION %s.%s disagree", v, p[1], frac)
		}
	}
	return v, true, ""
}

// movableTypeHome reports whether host directory dir is a Movable Type
// install: mt.cgi beside lib/MT.pm.
func (s *Scanner) movableTypeHome(dir string) bool {
	return s.marker(dir, []string{movableTypeCGI}) != "" && s.marker(dir, []string{movableTypeModule}) != ""
}

// movableType reads the release of the Movable Type install at host
// directory dir, if it is one.
func (s *Scanner) movableType(dir string, den *denied) ([]model.Observation, []model.CoverageItem) {
	if !s.movableTypeHome(dir) {
		return nil, nil
	}
	host := path.Join(dir, movableTypeModule)
	if s.Owned != nil && s.Owned(host) {
		return nil, nil
	}
	fail := func(why string) ([]model.Observation, []model.CoverageItem) {
		return nil, []model.CoverageItem{{Scope: clipScope(MovableTypeScope + host), Status: "failed",
			Reason: clipScope(fmt.Sprintf("the Movable Type release in %s is not known: %s", host, why))}}
	}
	f, err := openRegular(s.path(host))
	if den.note(host, err) {
		return nil, nil // reported with the other unreadable files
	}
	if err != nil {
		return fail(err.Error())
	}
	data, _ := io.ReadAll(io.LimitReader(f, movableTypeSize))
	f.Close()
	v, ok, why := parseMovableTypeVersion(data)
	switch {
	case !ok:
		return fail("it does not set Movable Type's product version")
	case v == "":
		return fail(why)
	}
	return []model.Observation{{
		Purl: packageurl.NewPackageURL("generic", "", movableTypeProduct, v, nil, "").ToString(), Version: v,
		Location: clip(host), Direct: boolp(true), Scope: "runtime", Confidence: model.ConfidenceConfirmed,
		Evidence: map[string]string{"kind": KindWebrootApp, "product": movableTypeLabel, "source": "version-file"},
	}}, nil
}

// CGIBins are cgi-bin directories outside DiscoverBases where Movable Type
// is unpacked: Debian's and Ubuntu's Apache serve /usr/lib/cgi-bin as
// /cgi-bin/, and the official httpd image /usr/local/apache2/cgi-bin.
// (/var/www/cgi-bin, RHEL's, is below a base.) Only a Movable Type install
// is taken from them: other CGI programs there are not applications the
// agent can read.
var CGIBins = []string{"/usr/lib/cgi-bin", "/usr/local/apache2/cgi-bin"}

// discoverCGIBins reports each Movable Type install that is a cgi-bin
// directory of CGIBins or a directory directly in one (/usr/lib/cgi-bin/mt).
// Links are not followed, and the walk's budget and application limit
// apply.
func (s *Scanner) discoverCGIBins(w *walk) {
	for _, base := range CGIBins {
		if !s.realDir(base) {
			continue
		}
		dirs := []string{base}
		if entries, err := os.ReadDir(s.path(base)); err == nil {
			for _, e := range entries {
				if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
					dirs = append(dirs, path.Join(base, e.Name()))
				}
			}
		}
		for _, dir := range dirs {
			if w.seen[dir] {
				continue
			}
			if w.budget <= 0 || len(w.out) >= w.maxApps {
				w.full = false
				return
			}
			w.budget--
			if s.movableTypeHome(dir) {
				w.seen[dir] = true
				w.out = append(w.out, Discovered{Dir: dir, By: []string{movableTypeCGI}})
			}
		}
	}
}
