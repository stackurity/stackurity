package apps

// GLPI (IT asset management and helpdesk) is unpacked from its release
// tarball into a web root (/var/www/glpi, /var/www/html/glpi) or comes in the
// glpi/glpi image under /var/www/glpi; the tarball carries no composer.json,
// so no manifest names it. Its directory holds inc/includes.php beside
// inc/relation.constant.php (9.4 to 12.0), and the release is defined as
//
//	// Current version of GLPI
//	define('GLPI_VERSION', '10.0.18');
//
// in inc/define.php up to 10.0 and in src/autoload/constants.php from 11.0.
// Release tarballs from 10.0 on also carry version/<release>, a checksum
// manifest named after the release; when it is there it must agree. Checked
// in the glpi-10.0.18.tgz and glpi-11.0.14.tgz release assets and in the
// 9.4.6, 9.5.1 and 9.5.13 tags of github.com/glpi-project/glpi.
//
// The release is reported as pkg:generic/glpi and matched against NVD's
// records for glpi-project:glpi (internal/javaapps), which include
// CVE-2020-15175, in CISA's KEV catalogue since 29 December 2026. The
// GenericObject plugin, in plugins/genericobject or marketplace/genericobject,
// is reported as pkg:generic/glpi-genericobject from the
// PLUGIN_GENERICOBJECT_VERSION its setup.php defines, for CVE-2026-52728 (KEV
// the same day). Files are read as text, within their first 64 KB, and never
// run. An install whose release cannot be read is a failed glpi:<file>
// coverage item, never a release.

import (
	"fmt"
	"io"
	"os"
	"path"
	"regexp"

	"github.com/package-url/packageurl-go"

	"github.com/stackurity/stackurity/internal/model"
)

const (
	glpiProduct          = "glpi"
	glpiLabel            = "GLPI"
	glpiIncludes         = "inc/includes.php"
	glpiRelationConstant = "inc/relation.constant.php"
	glpiVersionDir       = "version"
	glpiGenericObject    = "glpi-genericobject"
	glpiGenericLabel     = "GLPI GenericObject plugin"
	// glpiSize bounds what is read of a file that defines a version: the
	// define is in the first 2 KB of inc/define.php (about 30 KB).
	glpiSize = 64 << 10
	// GLPIScope starts the coverage scope (followed by the file) of a GLPI
	// install or plugin whose release is not known.
	GLPIScope = "glpi:"
)

// glpiVersionFiles define GLPI_VERSION: 11.0 on, then up to 10.0.
var glpiVersionFiles = []string{"src/autoload/constants.php", "inc/define.php"}

// glpiPluginDirs are where GLPI loads plugins from.
var glpiPluginDirs = []string{"plugins", "marketplace"}

var (
	glpiDefine   = regexp.MustCompile(`(?m)^\s*define\(\s*'GLPI_VERSION'\s*,\s*'([^'\n]{0,64})'\s*\)`)
	goDefine     = regexp.MustCompile(`(?m)^\s*define\(\s*'PLUGIN_GENERICOBJECT_VERSION'\s*,\s*'([^'\n]{0,64})'\s*\)`)
	glpiRelease  = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}$`)
	glpiShortRel = regexp.MustCompile(`^\d{1,3}\.\d{1,3}(\.\d{1,3}){0,2}$`)
)

// parseDefine returns the value re captures; found reports whether the file
// defines it at all.
func parseDefine(re *regexp.Regexp, data []byte, short bool) (version string, found bool, why string) {
	m := re.FindSubmatch(data)
	if m == nil {
		return "", false, ""
	}
	v := string(m[1])
	ok := glpiRelease.MatchString(v)
	if short {
		ok = glpiShortRel.MatchString(v)
	}
	if !ok {
		return "", true, fmt.Sprintf("the release %q is not a release (a development or pre-release build?)", clip(v))
	}
	return v, true, ""
}

// glpiHome reports whether host directory dir is a GLPI install.
func (s *Scanner) glpiHome(dir string) bool {
	return s.marker(dir, []string{glpiIncludes}) != "" && s.marker(dir, []string{glpiRelationConstant}) != ""
}

// readHead reads the first glpiSize bytes of a regular host file.
func (s *Scanner) readHead(host string) ([]byte, error) {
	f, err := openRegular(s.path(host))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, glpiSize))
}

// glpiManifestRelease returns the release version/ names, if it holds
// exactly one file named as a release.
func (s *Scanner) glpiManifestRelease(dir string) string {
	entries, err := os.ReadDir(s.path(path.Join(dir, glpiVersionDir)))
	if err != nil {
		return ""
	}
	v := ""
	for _, e := range entries {
		if !e.Type().IsRegular() || !glpiRelease.MatchString(e.Name()) {
			continue
		}
		if v != "" {
			return "" // more than one: not believed
		}
		v = e.Name()
	}
	return v
}

// glpi reads the release of the GLPI install at host directory dir, if it
// is one, and of its GenericObject plugin.
func (s *Scanner) glpi(dir string, den *denied) ([]model.Observation, []model.CoverageItem) {
	if !s.glpiHome(dir) {
		return nil, nil
	}
	obs, cov := s.glpiCore(dir, den)
	for _, pd := range glpiPluginDirs {
		o, c := s.glpiGenericObject(path.Join(dir, pd, "genericobject"), den)
		obs = append(obs, o...)
		cov = append(cov, c...)
	}
	return obs, cov
}

func glpiFail(host, label, why string) []model.CoverageItem {
	return []model.CoverageItem{{Scope: clipScope(GLPIScope + host), Status: "failed",
		Reason: clipScope(fmt.Sprintf("the %s release in %s is not known: %s", label, host, why))}}
}

func (s *Scanner) glpiCore(dir string, den *denied) ([]model.Observation, []model.CoverageItem) {
	var host string
	for _, name := range glpiVersionFiles {
		p := path.Join(dir, name)
		if fi, err := os.Lstat(s.path(p)); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		host = p
		break
	}
	if host == "" {
		return nil, glpiFail(path.Join(dir, glpiVersionFiles[1]), glpiLabel, "neither "+glpiVersionFiles[0]+" nor "+glpiVersionFiles[1]+" is there")
	}
	if s.Owned != nil && s.Owned(host) {
		return nil, nil // a distribution's package (Fedora, EPEL): matched as that
	}
	data, err := s.readHead(host)
	if den.note(host, err) {
		return nil, nil // reported with the other unreadable files
	}
	if err != nil {
		return nil, glpiFail(host, glpiLabel, err.Error())
	}
	v, ok, why := parseDefine(glpiDefine, data, false)
	switch {
	case !ok:
		return nil, glpiFail(host, glpiLabel, "it does not define GLPI_VERSION")
	case v == "":
		return nil, glpiFail(host, glpiLabel, why)
	}
	if m := s.glpiManifestRelease(dir); m != "" && m != v {
		return nil, glpiFail(host, glpiLabel, fmt.Sprintf("GLPI_VERSION %s and %s/%s disagree", v, glpiVersionDir, m))
	}
	return []model.Observation{webrootObservation(glpiProduct, glpiLabel, v, host)}, nil
}

func (s *Scanner) glpiGenericObject(pdir string, den *denied) ([]model.Observation, []model.CoverageItem) {
	host := path.Join(pdir, "setup.php")
	if fi, err := os.Lstat(s.path(host)); err != nil || !fi.Mode().IsRegular() {
		return nil, nil
	}
	data, err := s.readHead(host)
	if den.note(host, err) {
		return nil, nil
	}
	if err != nil {
		return nil, glpiFail(host, glpiGenericLabel, err.Error())
	}
	v, ok, why := parseDefine(goDefine, data, true)
	switch {
	case !ok:
		return nil, glpiFail(host, glpiGenericLabel, "it does not define PLUGIN_GENERICOBJECT_VERSION")
	case v == "":
		return nil, glpiFail(host, glpiGenericLabel, why)
	}
	return []model.Observation{webrootObservation(glpiGenericObject, glpiGenericLabel, v, host)}, nil
}

// webrootObservation is a web application identified by its own version
// file, matched by the curated catalogue (KindWebrootApp).
func webrootObservation(product, label, v, host string) model.Observation {
	return model.Observation{
		Purl: packageurl.NewPackageURL("generic", "", product, v, nil, "").ToString(), Version: v,
		Location: clip(host), Direct: boolp(true), Scope: "runtime", Confidence: model.ConfidenceConfirmed,
		Evidence: map[string]string{"kind": KindWebrootApp, "product": label, "source": "version-file"},
	}
}
