package apps

// Adminer, the single-file database manager, is deployed by copying its
// release file (adminer-6.3.4.php, adminer-6.3.4-mysql-en.php) into a site,
// often renamed (adminer.php, db.php, or a site's index.php), so it is in no
// Composer file and no package database. Its compiled file starts with a
// header comment that names it and its release:
//
//	<?php
//	/** Adminer - Compact database management
//	* @link https://www.adminer.org/
//	...
//	* @version 6.3.4
//	*/
//
// The official adminer image keeps it as /var/www/html/adminer.php beside
// an index.php that loads it. The release read here is reported as
// pkg:composer/vrana/adminer, the package Adminer's GitHub advisories name,
// so OSV's and Stackurity's curated Packagist records match it.
//
// Only the top-level .php files of an application directory are looked at,
// at most adminerMaxFiles of them, and only their first adminerHead bytes
// are read, as text; nothing is run. Links are not followed. A file an OS
// package installed (Debian's adminer) is left to the package database, and
// a project that requires vrana/adminer through Composer is reported from
// its Composer files only. Adminer Editor (editor-*.php) has its own header
// and is not reported as Adminer. A file with Adminer's header whose
// release cannot be read is reported as coverage, never as a release.

import (
	"bytes"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/stackurity/stackurity/internal/model"
)

const (
	// adminerHead bounds what is read of each file: the header ends within
	// its first 400 bytes.
	adminerHead = 2 << 10
	// adminerMaxFiles bounds how many top-level .php files of one
	// application are opened.
	adminerMaxFiles = 500
	// AdminerScope starts the coverage scope (followed by the file) of an
	// Adminer file whose release is not known.
	AdminerScope   = "adminer:"
	adminerVendor  = "vrana"
	adminerPackage = "adminer"
)

var (
	// Adminer's header comment, as the compiled file starts.
	adminerHeader  = regexp.MustCompile(`\A<\?php\s*/\*\*\s*Adminer - Compact database management\b`)
	adminerVersion = regexp.MustCompile(`(?m)^\*\s*@version\s+(\S{1,64})\s*$`)
	// An Adminer release: x.y.z, with -dev for a build from Git.
	adminerRelease = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}(?:-dev)?$`)
)

// parseAdminerVersion returns the release in the header of an Adminer file;
// isAdminer reports whether the file starts with Adminer's header at all.
func parseAdminerVersion(data []byte) (version string, isAdminer bool) {
	if !adminerHeader.Match(data) {
		return "", false
	}
	end := bytes.Index(data, []byte("*/"))
	if end < 0 {
		return "", true // the header comment does not end within what was read
	}
	all := adminerVersion.FindAllSubmatch(data[:end], -1)
	if len(all) != 1 || !adminerRelease.Match(all[0][1]) {
		return "", true
	}
	return string(all[0][1]), true
}

// adminer reads the release of every Adminer file among the top-level .php
// files of the application at host directory dir, unless obs (what the
// application's Composer files gave) already has vrana/adminer.
func (s *Scanner) adminer(dir string, obs []model.Observation, den *denied) ([]model.Observation, []model.CoverageItem) {
	for _, o := range obs {
		if p, err := packageurl.FromString(o.Purl); err == nil && p.Type == "composer" && p.Namespace == adminerVendor &&
			p.Name == adminerPackage && composerRelease.MatchString(p.Version) {
			return nil, nil
		}
	}
	entries, err := os.ReadDir(s.path(dir))
	if err != nil {
		den.note(dir, err)
		return nil, nil
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.EqualFold(path.Ext(e.Name()), ".php") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out []model.Observation
	var cov []model.CoverageItem
	if len(names) > adminerMaxFiles {
		cov = append(cov, model.CoverageItem{Scope: clipScope(AdminerScope + dir), Status: "partial",
			Reason: clipScope("only the first 500 top-level .php files of " + dir + " were checked for Adminer")})
		names = names[:adminerMaxFiles]
	}
	for _, name := range names {
		host := path.Join(dir, name)
		if s.Owned != nil && s.Owned(host) {
			continue
		}
		fh, err := openRegular(s.path(host))
		if err != nil {
			den.note(host, err)
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(fh, adminerHead))
		fh.Close()
		v, ok := parseAdminerVersion(data)
		switch {
		case !ok:
			continue
		case v == "":
			cov = append(cov, model.CoverageItem{Scope: clipScope(AdminerScope + host), Status: "failed",
				Reason: clipScope("the Adminer release in " + host + " is not in the form Adminer writes, so it is not known")})
			continue
		}
		out = append(out, model.Observation{
			Purl:    packageurl.NewPackageURL("composer", adminerVendor, adminerPackage, v, nil, "").ToString(),
			Version: v, Location: clip(host), Direct: boolp(true), Scope: "runtime", Confidence: model.ConfidenceConfirmed,
			Evidence: map[string]string{"product": "Adminer", "source": "version-file"},
		})
	}
	return out, cov
}

// repoAdminer reports an Adminer release file committed to a repository
// (RepoWebAssets), anywhere the repository walk reads .php files, not only
// at the top of an application: a repository keeps it in public/ or
// tools/. data is what consider already read of the file at host (a
// template's first bytes), so no file is opened twice. A file with
// Adminer's header whose release cannot be read is coverage, never a
// release.
func (w *webAssets) repoAdminer(host string, data []byte) {
	v, ok := parseAdminerVersion(data)
	switch {
	case !ok:
		return
	case v == "":
		rel := strings.TrimPrefix(host, "/")
		w.adminerCov = append(w.adminerCov, model.CoverageItem{Scope: clipScope(AdminerScope + rel), Status: "failed",
			Reason: clipScope("the Adminer release in " + rel + " is not in the form Adminer writes, so it is not known")})
		return
	}
	purl := packageurl.NewPackageURL("composer", adminerVendor, adminerPackage, v, nil, "").ToString()
	if w.seen[purl] {
		return
	}
	w.seen[purl] = true
	w.obs = append(w.obs, model.Observation{
		Purl: purl, Version: v, Location: clip(host), Direct: boolp(true), Scope: "runtime",
		Confidence: model.ConfidenceConfirmed, Evidence: map[string]string{"product": "Adminer", "source": "version-file"},
	})
}
