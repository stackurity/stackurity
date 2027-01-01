package apps

// PaperCut NG and PaperCut MF (print management servers) run on Linux from
// their own installation directory, not a servlet container, and no package
// source names them. PaperCut's Linux install guide recommends /home/papercut
// (the papercut user's home), with /opt/papercut and /usr/local/papercut as
// alternatives, and names ~/server/server.properties and ~/server/data in
// it. The installer (pcng-setup-<release>.<build>.sh, a shell header over a
// gzipped tar of a papercut/ directory that becomes the installation
// directory) also writes server/version.txt, an INI file:
//
//	[version]
//	name-with-version=PaperCut NG 25.0.11 (Build 75758)
//	name=PaperCut NG
//	version-major=25
//	version-minor=0
//	version-patch=11
//	version-suffix=
//	version-build=75758
//
// Checked in pcng-setup-25.0.11.75758.sh from PaperCut's CDN (May 2026),
// read as data and never run. name is PaperCut NG or PaperCut MF, which NVD
// lists as two products (papercut:papercut_ng, papercut:papercut_mf) with the
// same ranges. The release is reported as pkg:generic/papercut-ng or
// pkg:generic/papercut-mf and matched against those records
// (internal/javaapps), which include CVE-2026-94182, CVE-2026-160616,
// CVE-2026-160618 and CVE-2026-160619, in CISA's KEV catalogue since
// 30 December 2026.
//
// Discovery takes any directory holding server/version.txt beside
// server/server.properties, also a home directory itself (/home/papercut,
// a discovery base), and /usr/local/papercut. The file is read as text
// within its first 64 KB. A version.txt that names another product, or no
// release, is a failed papercut:<file> coverage item, never a release.

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

const (
	paperCutVersionFile = "server/version.txt"
	paperCutProperties  = "server/server.properties"
	// PaperCutScope starts the coverage scope (followed by the file) of a
	// PaperCut installation whose release is not known.
	PaperCutScope = "papercut:"
)

// PaperCutHomes are PaperCut installation directories outside the
// discovery bases that PaperCut's Linux install guide names.
var PaperCutHomes = []string{"/usr/local/papercut"}

// paperCutProducts maps version.txt's name to the catalogue product.
var paperCutProducts = map[string]struct{ id, label string }{
	"PaperCut NG": {"papercut-ng", "PaperCut NG"},
	"PaperCut MF": {"papercut-mf", "PaperCut MF"},
}

var (
	paperCutNum   = regexp.MustCompile(`^\d{1,4}$`)
	paperCutBuild = regexp.MustCompile(`^\d{1,9}$`)
)

// parsePaperCutVersion reads server/version.txt: the product name and the
// release major.minor.patch. A release with a suffix (a beta or
// pre-release) or without a build number is not taken.
func parsePaperCutVersion(data []byte) (name, version, why string) {
	kv := map[string]string{}
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section != "[version]" {
			continue
		}
		kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	name = kv["name"]
	if _, ok := paperCutProducts[name]; !ok {
		if name == "" {
			return "", "", "it names no product"
		}
		return name, "", fmt.Sprintf("it names %q, not PaperCut NG or MF", clip(name))
	}
	major, minor, patch, build := kv["version-major"], kv["version-minor"], kv["version-patch"], kv["version-build"]
	for _, n := range []string{major, minor, patch} {
		if !paperCutNum.MatchString(n) {
			return name, "", "it gives no release"
		}
	}
	if kv["version-suffix"] != "" {
		return name, "", fmt.Sprintf("the release has the suffix %q (a pre-release build?)", clip(kv["version-suffix"]))
	}
	if !paperCutBuild.MatchString(build) {
		return name, "", "it gives no build number"
	}
	return name, major + "." + minor + "." + patch, ""
}

// paperCutHome reports whether host directory dir is a PaperCut NG or MF
// installation: server/version.txt beside server/server.properties.
func (s *Scanner) paperCutHome(dir string) bool {
	return s.marker(dir, []string{paperCutVersionFile}) != "" && s.marker(dir, []string{paperCutProperties}) != ""
}

// discoverPaperCut adds the PaperCut installations in PaperCutHomes.
func (s *Scanner) discoverPaperCut(w *walk) {
	for _, dir := range PaperCutHomes {
		if w.seen[dir] || !s.realDir(dir) {
			continue
		}
		if w.budget <= 0 || len(w.out) >= w.maxApps {
			w.full = false
			return
		}
		w.budget--
		if s.paperCutHome(dir) {
			w.seen[dir] = true
			w.out = append(w.out, Discovered{Dir: dir, By: []string{paperCutVersionFile}})
		}
	}
}

// paperCut reads the release of the PaperCut NG or MF installation at host
// directory dir, if it is one.
func (s *Scanner) paperCut(dir string, den *denied) ([]model.Observation, []model.CoverageItem) {
	if !s.paperCutHome(dir) {
		return nil, nil
	}
	host := path.Join(dir, paperCutVersionFile)
	if s.Owned != nil && s.Owned(host) {
		return nil, nil
	}
	fail := func(why string) []model.CoverageItem {
		return []model.CoverageItem{{Scope: clipScope(PaperCutScope + host), Status: "failed",
			Reason: clipScope(fmt.Sprintf("the PaperCut release in %s is not known: %s", host, why))}}
	}
	if fi, err := os.Lstat(s.path(host)); err != nil || !fi.Mode().IsRegular() {
		return nil, nil
	}
	data, err := s.readHead(host)
	if den.note(host, err) {
		return nil, nil // reported with the other unreadable files
	}
	if err != nil {
		return nil, fail(err.Error())
	}
	name, v, why := parsePaperCutVersion(data)
	if v == "" {
		return nil, fail(why)
	}
	p := paperCutProducts[name]
	return []model.Observation{javaAppObservation(p.id, p.label, v, host, "")}, nil
}
