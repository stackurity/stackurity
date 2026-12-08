package apps

// OpenMage (the maintained fork of Magento 1, Composer package
// openmage/magento-lts) is usually deployed as a clone or release archive
// of its own repository, so its own release is in no composer.lock or
// vendor/composer/installed.json: the store's root composer.json is
// OpenMage's, and it has no version. OpenMage keeps its release in
// app/Mage.php, in Mage::getOpenMageVersionInfo(), which returns an array of
// 'major', 'minor', 'patch' and 'stability' strings. The 20.x releases
// keep two such arrays (the 20 branch and the old 19 branch) and pick one
// by Mage::getOpenMageMajorVersion(), which returns the branch's major
// number as a literal. The release read here is reported as
// pkg:composer/openmage/magento-lts, the package OpenMage's GitHub
// advisories name, so OSV's and Stackurity's curated Packagist records
// match it.
//
// app/Mage.php is read as text, within its first 64 KB, and never run. An
// install whose openmage/magento-lts release a Composer file already gives
// (OpenMage required by a project's composer.json) is reported from that
// file only. A Mage.php with OpenMage's version function whose release
// cannot be read is reported as coverage, never as a release.

import (
	"io"
	"path"
	"regexp"
	"strconv"

	"github.com/package-url/packageurl-go"

	"github.com/stackurity/stackurity/internal/model"
)

const (
	openMageFile = "app/Mage.php"
	// openMageSize bounds what is read of app/Mage.php: the version
	// functions are in its first 7 KB of about 29 KB.
	openMageSize = 64 << 10
	// OpenMageScope starts the coverage scope (followed by the file) of an
	// OpenMage install whose release is not known.
	OpenMageScope   = "openmage:"
	openMageVendor  = "openmage"
	openMagePackage = "magento-lts"
)

var (
	openMageInfoFunc  = regexp.MustCompile(`function\s+getOpenMageVersionInfo\s*\(`)
	openMageMajorFunc = regexp.MustCompile(`function\s+getOpenMageMajorVersion\s*\(\s*\)\s*(?::\s*int\s*)?\{\s*return\s+(\d{1,3})\s*;`)
	// One release array, as OpenMage writes it.
	openMageRelease = regexp.MustCompile(`'major'\s*=>\s*'(\d{1,3})'\s*,\s*'minor'\s*=>\s*'(\d{1,3})'\s*,\s*'patch'\s*=>\s*'(\d{1,3})'\s*,\s*'stability'\s*=>\s*'((?:alpha|beta|rc)\d{0,3})?'`)
	// The next function after getOpenMageVersionInfo ends its body.
	phpFunction = regexp.MustCompile(`\bfunction\s+\w+\s*\(`)
)

// parseOpenMageVersion returns the OpenMage release app/Mage.php gives;
// isOpenMage reports whether it has OpenMage's version function at all.
func parseOpenMageVersion(data []byte) (version string, isOpenMage bool) {
	loc := openMageInfoFunc.FindIndex(data)
	if loc == nil {
		return "", false
	}
	body := data[loc[1]:]
	if next := phpFunction.FindIndex(body); next != nil {
		body = body[:next[0]]
	}
	releases := openMageRelease.FindAllSubmatch(body, -1)
	var pick [][]byte
	switch {
	case len(releases) == 1:
		pick = releases[0]
	case len(releases) > 1:
		m := openMageMajorFunc.FindSubmatch(data)
		if m == nil {
			return "", true
		}
		for _, r := range releases {
			if string(r[1]) == string(m[1]) {
				if pick != nil {
					return "", true // two arrays for the same branch
				}
				pick = r
			}
		}
	}
	if pick == nil {
		return "", true
	}
	for _, n := range pick[1:4] {
		if _, err := strconv.Atoi(string(n)); err != nil {
			return "", true
		}
	}
	version = string(pick[1]) + "." + string(pick[2]) + "." + string(pick[3])
	if len(pick[4]) > 0 {
		version += "-" + string(pick[4])
	}
	return version, true
}

// openMage reads the release of an OpenMage install at host directory dir,
// unless obs (what the application's Composer files gave) already has it.
func (s *Scanner) openMage(dir string, obs []model.Observation, den *denied) ([]model.Observation, []model.CoverageItem) {
	for _, o := range obs {
		if p, err := packageurl.FromString(o.Purl); err == nil && p.Type == "composer" && p.Namespace == openMageVendor && p.Name == openMagePackage {
			return nil, nil
		}
	}
	host := path.Join(dir, openMageFile)
	if s.Owned != nil && s.Owned(host) {
		return nil, nil
	}
	f, err := openRegular(s.path(host))
	if err != nil {
		den.note(host, err)
		return nil, nil
	}
	data, _ := io.ReadAll(io.LimitReader(f, openMageSize))
	f.Close()
	v, ok := parseOpenMageVersion(data)
	switch {
	case !ok:
		return nil, nil
	case v == "":
		return nil, []model.CoverageItem{{Scope: clipScope(OpenMageScope + host), Status: "failed",
			Reason: clipScope("the OpenMage release in " + host + " is not in the form OpenMage writes, so it is not known")}}
	}
	return []model.Observation{{
		Purl:    packageurl.NewPackageURL("composer", openMageVendor, openMagePackage, v, nil, "").ToString(),
		Version: v, Location: clip(host), Direct: boolp(true), Scope: "runtime", Confidence: model.ConfidenceConfirmed,
		Evidence: map[string]string{"kind": KindCMS, "product": "OpenMage", "source": "version-file"},
	}}, nil
}
