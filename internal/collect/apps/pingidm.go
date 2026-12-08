package apps

// PingIDM (formerly ForgeRock Identity Management, OpenIDM) is a Java
// server that runs its own OSGi framework from an installation directory,
// not a servlet container. Its release zip unpacks to an openidm directory
// with startup.sh at the top and its modules in bundle/, each named
// openidm-<module>-<release>.jar: Ping's install guide shows
// IDM-8.0.3.zip extracting openidm/bundle/openidm-audit-8.0.3.jar and
// starting /path/to/openidm/startup.sh. The installation directory may be
// renamed, so discovery takes any directory holding startup.sh and a
// bundle directory with such a JAR (pingIDMHome). Its release is the one
// the openidm-* JARs' names agree on; JARs naming different releases (a
// half-finished upgrade) leave the release unknown, which is reported as
// coverage, never as a release. It is reported as pkg:generic/pingidm and
// matched against NVD's records for pingidentity:pingidm
// (internal/javaapps).
//
// Only directory entries are listed and names compared: no JAR is opened
// and nothing is run.

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

const (
	pingIDMProduct = "pingidm"
	pingIDMLabel   = "PingIDM"
	pingIDMStart   = "startup.sh"
	pingIDMBundle  = "bundle"
	// PingIDMScope starts the coverage scope (followed by the bundle
	// directory) of a PingIDM installation whose release is not known.
	PingIDMScope = "pingidm:"
	// maxPingIDMEntries bounds the entries of bundle/ compared; an 8.0
	// installation has a few hundred.
	maxPingIDMEntries = 5_000
)

// openidmJar is one of PingIDM's own modules in bundle/, its release at
// the end of the name: openidm-audit-8.0.3.jar, openidm-api-servlet-7.5.0.jar.
var openidmJar = regexp.MustCompile(`^openidm-[a-z0-9]+(?:-[a-z0-9]+)*?-(\d+\.\d+(?:\.\d+){0,2})\.jar$`)

// pingIDMJars lists the openidm-* JARs of bundle (host path) and the
// releases their names give, sorted; err is the listing's error.
func (s *Scanner) pingIDMJars(bundle string) (jars []string, releases []string, err error) {
	f, err := os.Open(s.path(bundle))
	if err != nil {
		return nil, nil, err
	}
	entries, err := f.ReadDir(maxPingIDMEntries)
	f.Close()
	seen := map[string]bool{}
	for _, e := range entries {
		m := openidmJar.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		jar := path.Join(bundle, e.Name())
		if s.Owned != nil && s.Owned(jar) {
			continue
		}
		jars = append(jars, jar)
		if !seen[m[1]] {
			seen[m[1]] = true
			releases = append(releases, m[1])
		}
	}
	sort.Strings(jars)
	sort.Strings(releases)
	if len(entries) > 0 {
		err = nil // a short read of a long directory still lists what it read
	}
	return jars, releases, err
}

// pingIDMHome reports whether host directory dir is a PingIDM
// installation: startup.sh beside a bundle directory with at least one
// openidm-<module>-<release>.jar.
func (s *Scanner) pingIDMHome(dir string) bool {
	if s.marker(dir, []string{pingIDMStart}) == "" || !s.realDir(path.Join(dir, pingIDMBundle)) {
		return false
	}
	jars, _, _ := s.pingIDMJars(path.Join(dir, pingIDMBundle))
	return len(jars) > 0
}

// pingIDM reads the release of a PingIDM installation at host directory
// dir, if it is one.
func (s *Scanner) pingIDM(dir string, den *denied) ([]model.Observation, []model.CoverageItem) {
	if s.marker(dir, []string{pingIDMStart}) == "" {
		return nil, nil
	}
	bundle := path.Join(dir, pingIDMBundle)
	if !s.realDir(bundle) {
		return nil, nil
	}
	jars, releases, err := s.pingIDMJars(bundle)
	den.note(bundle, err)
	switch {
	case len(jars) == 0:
		return nil, nil
	case len(releases) > 1:
		return nil, []model.CoverageItem{{Scope: clipScope(PingIDMScope + bundle), Status: "failed",
			Reason: clipScope(fmt.Sprintf("the openidm JARs in %s name different releases (%s), so the PingIDM release is not known", bundle, strings.Join(releases, ", ")))}}
	}
	o := javaAppObservation(pingIDMProduct, pingIDMLabel, releases[0], jars[0], "")
	o.Evidence["source"] = "file-name"
	return []model.Observation{o}, nil
}
