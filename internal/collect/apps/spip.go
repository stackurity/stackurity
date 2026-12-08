package apps

// SPIP (Système de Publication pour l'Internet) is deployed from its release
// archive or with spip_loader, so a site's release is usually in no Composer
// file: SPIP 3.x and 4.0 to 4.3 have no composer.lock naming it, and spip/spip
// is not on Packagist. SPIP keeps its release in ecrire/inc_version.php, as
// $spip_version_branche = '4.4.20'; (double quotes in SPIP 3.x and 4.0,
// pre-releases as '4.2.0-alpha2' or '4.1.0-rc'). SPIP 5, not released yet,
// moves it to ecrire/src/SpipVersion.php (const string VERSION =
// '5.0.0-beta'), which is read when inc_version.php has no release. The
// release read here is reported as pkg:composer/spip/spip, so Stackurity's
// curated Packagist records for SPIP match it.
//
// The files are read as text, within their first 64 KB, and never run; the
// ecrire directory must be a directory, not a link. SPIP 4.4's release
// archive ships a composer.lock naming the core as spip/ecrire with the
// SPIP release as its version (4.4.20 in 4.4.20): a site whose Composer
// files give spip/spip or spip/ecrire is reported from them only, and the
// curated records name both packages. A file that is SPIP's but whose
// release cannot be read is reported as coverage, never as a release.

import (
	"io"
	"os"
	"path"
	"regexp"

	"github.com/package-url/packageurl-go"

	"github.com/stackurity/stackurity/internal/model"
)

const (
	spipDir         = "ecrire"
	spipVersionFile = "ecrire/inc_version.php"
	spip5File       = "ecrire/src/SpipVersion.php"
	// spipSize bounds what is read of each file: the release is about
	// 16 KB into inc_version.php's 19.5 KB.
	spipSize = 64 << 10
	// SPIPScope starts the coverage scope (followed by the file) of a SPIP
	// site whose release is not known.
	SPIPScope   = "spip:"
	spipVendor  = "spip"
	spipPackage = "spip"
	spipCore    = "ecrire"
)

var (
	// The assignment, as SPIP writes it, whatever its value.
	spipBranche = regexp.MustCompile(`\$spip_version_branche\s*=\s*(?:'([^'\n]{0,64})'|"([^"\n]{0,64})")\s*;`)
	spipAssign  = regexp.MustCompile(`\$spip_version_branche\s*=`)
	spip5Class  = regexp.MustCompile(`\bfinal\s+class\s+SpipVersion\b`)
	spip5Const  = regexp.MustCompile(`\bconst\s+(?:string\s+)?VERSION\s*=\s*'([^'\n]{0,64})'\s*;`)
	// A SPIP release: x.y.z, and for a pre-release -alpha, -beta, -rc or
	// -dev with an optional number.
	spipRelease = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}(?:-(?:alpha|beta|rc|dev)\d{0,3})?$`)
	// A Composer version that is a release rather than a branch (5.x-dev).
	composerRelease = regexp.MustCompile(`^v?\d+\.\d+`)
)

// parseSPIPVersion returns the SPIP release ecrire/inc_version.php gives;
// isSPIP reports whether it assigns $spip_version_branche at all.
func parseSPIPVersion(data []byte) (version string, isSPIP bool) {
	if !spipAssign.Match(data) {
		return "", false
	}
	all := spipBranche.FindAllSubmatch(data, -1)
	if len(all) != 1 || len(spipAssign.FindAllIndex(data, -1)) != 1 {
		return "", true // computed, or assigned more than once
	}
	v := string(all[0][1]) + string(all[0][2])
	if !spipRelease.MatchString(v) {
		return "", true
	}
	return v, true
}

// parseSPIP5Version returns the release SPIP 5's ecrire/src/SpipVersion.php
// gives; isSPIP reports whether it is SPIP's version class.
func parseSPIP5Version(data []byte) (version string, isSPIP bool) {
	if !spip5Class.Match(data) {
		return "", false
	}
	all := spip5Const.FindAllSubmatch(data, -1)
	if len(all) != 1 || !spipRelease.Match(all[0][1]) {
		return "", true
	}
	return string(all[0][1]), true
}

// spip reads the release of a SPIP site at host directory dir, unless obs
// (what the application's Composer files gave) already has it.
func (s *Scanner) spip(dir string, obs []model.Observation, den *denied) ([]model.Observation, []model.CoverageItem) {
	for _, o := range obs {
		if p, err := packageurl.FromString(o.Purl); err == nil && p.Type == "composer" && p.Namespace == spipVendor &&
			(p.Name == spipPackage || p.Name == spipCore) && composerRelease.MatchString(p.Version) {
			return nil, nil
		}
	}
	if fi, err := os.Lstat(s.path(path.Join(dir, spipDir))); err != nil || !fi.IsDir() {
		den.note(path.Join(dir, spipDir), err)
		return nil, nil
	}
	for _, f := range []struct {
		file  string
		parse func([]byte) (string, bool)
	}{{spipVersionFile, parseSPIPVersion}, {spip5File, parseSPIP5Version}} {
		host := path.Join(dir, f.file)
		if s.Owned != nil && s.Owned(host) {
			return nil, nil
		}
		fh, err := openRegular(s.path(host))
		if err != nil {
			den.note(host, err)
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(fh, spipSize))
		fh.Close()
		v, ok := f.parse(data)
		switch {
		case !ok:
			continue
		case v == "":
			return nil, []model.CoverageItem{{Scope: clipScope(SPIPScope + host), Status: "failed",
				Reason: clipScope("the SPIP release in " + host + " is not in the form SPIP writes, so it is not known")}}
		}
		return []model.Observation{{
			Purl:    packageurl.NewPackageURL("composer", spipVendor, spipPackage, v, nil, "").ToString(),
			Version: v, Location: clip(host), Direct: boolp(true), Scope: "runtime", Confidence: model.ConfidenceConfirmed,
			Evidence: map[string]string{"kind": KindCMS, "product": "SPIP", "source": "version-file"},
		}}, nil
	}
	return nil, nil
}
