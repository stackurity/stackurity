package apps

// Dolibarr ERP/CRM is unpacked from its release archive into a web root
// (/var/www/dolibarr/htdocs, /var/www/html/dolibarr/htdocs, the web server
// serving htdocs/), or comes in the dolibarr/dolibarr image, which copies
// htdocs/ to /var/www/html; no package source names it. The directory the
// web server serves, htdocs/, holds filefunc.inc.php beside main.inc.php and
// master.inc.php (checked in the 18.0.0, 20.0.0, 21.0.0, 22.0.0, 22.0.4,
// 23.0.0, 23.0.2, 24.0.4 and 24.0.5 tags of github.com/Dolibarr/dolibarr).
// Up to 22.0 the release is defined in filefunc.inc.php as
//
//	if (!defined('DOL_VERSION')) {
//		define('DOL_VERSION', '22.0.4'); // a.b.c-alpha, a.b.c-beta, a.b.c-rcX or a.b.c
//
// and from 23.0 in version.inc.php beside it, as two parts:
//
//	define('DOL_MAJOR_VERSION', '24');
//	define('DOL_MINOR_VERSION', '0.5');
//	define('DOL_VERSION', constant('DOL_MAJOR_VERSION').'.'.constant('DOL_MINOR_VERSION'));
//
// A development or pre-release build carries a suffix (develop's
// DOL_MINOR_VERSION is '0.0-beta'); it is not a release, so it is a failed
// coverage item rather than a version matched against release ranges.
//
// The release is reported as pkg:generic/dolibarr and matched against NVD's
// records for dolibarr:dolibarr_erp\/crm and dolibarr:dolibarr
// (internal/javaapps), with Stackurity's curated record for CVE-2026-162901
// (Google login bypass, 18.0.0 up to 24.0.4), which NVD has deferred. Files
// are read as text, within their first 64 KB, and never run. An install
// whose release cannot be read is a failed dolibarr:<file> coverage item,
// never a release. Files an OS package installed (the dolibarr.org .deb and
// .rpm put htdocs in /usr/share/dolibarr) are left to the package database.

import (
	"fmt"
	"os"
	"path"
	"regexp"

	"github.com/stackurity/stackurity/internal/model"
)

const (
	dolibarrProduct  = "dolibarr"
	dolibarrLabel    = "Dolibarr ERP/CRM"
	dolibarrFileFunc = "filefunc.inc.php"
	dolibarrVersion  = "version.inc.php"
	// dolibarrHtdocs is the directory of a release archive (or a clone)
	// that the web server serves.
	dolibarrHtdocs = "htdocs"
	// DolibarrScope starts the coverage scope (followed by the file) of a
	// Dolibarr install whose release is not known.
	DolibarrScope = "dolibarr:"
)

// dolibarrMarkers are the files of Dolibarr's htdocs directory that
// identify it.
var dolibarrMarkers = []string{dolibarrFileFunc, "main.inc.php", "master.inc.php"}

var (
	dolibarrDefine = regexp.MustCompile(`(?m)^\s*define\(\s*['"]DOL_VERSION['"]\s*,\s*['"]([^'"\n]{0,64})['"]\s*\)`)
	dolibarrMajor  = regexp.MustCompile(`(?m)^\s*define\(\s*['"]DOL_MAJOR_VERSION['"]\s*,\s*['"]([^'"\n]{0,64})['"]\s*\)`)
	dolibarrMinor  = regexp.MustCompile(`(?m)^\s*define\(\s*['"]DOL_MINOR_VERSION['"]\s*,\s*['"]([^'"\n]{0,64})['"]\s*\)`)
	// dolibarrRelease is a.b.c: a suffixed build (-alpha, -beta, -rcX) is
	// not a release.
	dolibarrRelease = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}$`)
)

// parseDolibarrVersion reads the release from version.inc.php (parts is
// true: DOL_MAJOR_VERSION and DOL_MINOR_VERSION, or a literal DOL_VERSION)
// or filefunc.inc.php (a literal DOL_VERSION). why says what is wrong when
// no release is read.
func parseDolibarrVersion(data []byte, parts bool) (version, why string) {
	literal := dolibarrDefine.FindSubmatch(data)
	var v string
	switch major, minor := dolibarrMajor.FindSubmatch(data), dolibarrMinor.FindSubmatch(data); {
	case parts && major != nil && minor != nil:
		v = string(major[1]) + "." + string(minor[1])
		if literal != nil && string(literal[1]) != v {
			return "", fmt.Sprintf("DOL_VERSION %q and DOL_MAJOR_VERSION.DOL_MINOR_VERSION %q disagree", clip(string(literal[1])), clip(v))
		}
	case literal != nil:
		v = string(literal[1])
	case parts:
		return "", "it defines neither DOL_MAJOR_VERSION and DOL_MINOR_VERSION nor DOL_VERSION"
	default:
		return "", "it does not define DOL_VERSION"
	}
	if !dolibarrRelease.MatchString(v) {
		return "", fmt.Sprintf("the release %q is not a release (a development or pre-release build?)", clip(v))
	}
	return v, ""
}

// dolibarrHome reports whether host directory dir is a Dolibarr htdocs
// directory.
func (s *Scanner) dolibarrHome(dir string) bool {
	for _, m := range dolibarrMarkers {
		if s.marker(dir, []string{m}) == "" {
			return false
		}
	}
	return true
}

// dolibarrDir returns the Dolibarr htdocs directory that host directory
// dir is or holds as htdocs/ (the top of a release archive or a clone,
// /var/www/dolibarr), or "". A link named htdocs is not followed.
func (s *Scanner) dolibarrDir(dir string) string {
	if s.dolibarrHome(dir) {
		return dir
	}
	if h := path.Join(dir, dolibarrHtdocs); s.realDir(h) && s.dolibarrHome(h) {
		return h
	}
	return ""
}

func dolibarrFail(host, why string) []model.CoverageItem {
	return []model.CoverageItem{{Scope: clipScope(DolibarrScope + host), Status: "failed",
		Reason: clipScope(fmt.Sprintf("the %s release in %s is not known: %s", dolibarrLabel, host, why))}}
}

// dolibarr reads the release of the Dolibarr install at host directory dir
// (its htdocs directory), if it is one.
func (s *Scanner) dolibarr(dir string, den *denied) ([]model.Observation, []model.CoverageItem) {
	if !s.dolibarrHome(dir) {
		return nil, nil
	}
	host, parts := path.Join(dir, dolibarrVersion), true
	if fi, err := os.Lstat(s.path(host)); err != nil || !fi.Mode().IsRegular() {
		host, parts = path.Join(dir, dolibarrFileFunc), false // up to 22.0
	}
	if s.Owned != nil && s.Owned(host) {
		return nil, nil // the dolibarr.org .deb or .rpm: matched as that package
	}
	data, err := s.readHead(host)
	if den.note(host, err) {
		return nil, nil // reported with the other unreadable files
	}
	if err != nil {
		return nil, dolibarrFail(host, err.Error())
	}
	v, why := parseDolibarrVersion(data, parts)
	if v == "" {
		if !parts && why == "it does not define DOL_VERSION" {
			why = "it does not define DOL_VERSION and " + dolibarrVersion + " is not there"
		}
		return nil, dolibarrFail(host, why)
	}
	return []model.Observation{webrootObservation(dolibarrProduct, dolibarrLabel, v, host)}, nil
}
