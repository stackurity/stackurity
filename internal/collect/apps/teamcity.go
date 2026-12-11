package apps

// JetBrains TeamCity On-Premises runs its own Tomcat from its installation
// directory (TeamCity/ from the release tarball, /opt/teamcity by custom),
// with the server deployed as the web application webapps/ROOT. Discovery
// finds that application like any other in a webapps directory the walk of
// the bases reaches.
//
// The server records its release in WEB-INF/lib/build-version.jar, in
// serverVersion.properties.xml at the JAR's root, a java.util.Properties
// XML file: Display_Version is the release shown in the UI (2026.2.3) and
// Build_Number the build (239430). Checked in the 2026.2.3 tarball from
// download.jetbrains.com (build 239430, 30 November 2026), whose JAR also
// carries META-INF/maven/org.jetbrains.teamcity/build-version/pom.properties
// (version=2026.2-239430). It is reported as pkg:generic/teamcity and
// matched against NVD's records for jetbrains:teamcity
// (internal/javaapps).
//
// The JAR is read as data (archive/zip, bounded like the other Java web
// application archives), never run. A build-version.jar that cannot be
// read, or whose properties name no release, is a failed teamcity:<jar>
// coverage item, never a release.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

const (
	teamCityProduct = "teamcity"
	teamCityLabel   = "TeamCity"
	// teamCityJar is the JAR in WEB-INF/lib holding the release;
	// teamCityProps the properties file at its root.
	teamCityJar   = "build-version.jar"
	teamCityProps = "serverVersion.properties.xml"
	// TeamCityScope starts the coverage scope (followed by the JAR) of a
	// TeamCity server whose release could not be read.
	TeamCityScope = "teamcity:"
)

// teamCityRelease is a release as TeamCity names it: 2026.2.3, 2023.05.4,
// 2024.12, and before 2017 10.0.5. A build number alone (239430) is not.
var teamCityRelease = regexp.MustCompile(`^\d{1,4}\.\d{1,2}(?:\.\d{1,3})?$`)

// parseTeamCityVersion reads Display_Version from serverVersion.properties.xml,
// only when it is a release and the file also gives a Build_Number, as
// TeamCity's own does.
func parseTeamCityVersion(data []byte) (string, bool) {
	var p struct {
		Entries []struct {
			Key   string `xml:"key,attr"`
			Value string `xml:",chardata"`
		} `xml:"entry"`
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	if err := dec.Decode(&p); err != nil {
		return "", false
	}
	v, build := "", ""
	for _, e := range p.Entries {
		switch e.Key {
		case "Display_Version":
			v = strings.TrimSpace(e.Value)
		case "Build_Number":
			build = strings.TrimSpace(e.Value)
		}
	}
	if !teamCityRelease.MatchString(v) || build == "" {
		return "", false
	}
	return v, true
}

// teamCityExploded reads TeamCity's release in an exploded application's
// WEB-INF (host path), from WEB-INF/lib/build-version.jar. found is false
// when there is no such JAR; a JAR that gives no release is a failed
// coverage item.
func (s *Scanner) teamCityExploded(webInf string, den *denied) (o model.Observation, cov []model.CoverageItem, found bool) {
	jar := path.Join(webInf, "lib", teamCityJar)
	if !s.realDir(path.Dir(jar)) || (s.Owned != nil && s.Owned(jar)) {
		return o, nil, false
	}
	f, err := openRegular(s.path(jar))
	if errors.Is(err, fs.ErrNotExist) {
		return o, nil, false
	}
	gap := func(why string) []model.CoverageItem {
		return []model.CoverageItem{{Scope: clipScope(TeamCityScope + jar), Status: "failed",
			Reason: clipScope(why + ", so the TeamCity release is not known")}}
	}
	if err != nil {
		den.note(jar, err)
		return o, gap(jar + " could not be read"), true
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return o, gap(jar + " could not be read"), true
	}
	zr, err := openZip(f, fi.Size())
	if err != nil {
		return o, gap(jar + ": " + err.Error()), true
	}
	for _, e := range zr.File {
		if e.Name != teamCityProps || !e.Mode().IsRegular() {
			continue
		}
		data, err := readZipEntry(e, maxPropertiesSize)
		if err != nil {
			return o, gap(jar + ": " + err.Error()), true
		}
		v, ok := parseTeamCityVersion(data)
		if !ok {
			return o, gap(teamCityProps + " in " + jar + " names no release"), true
		}
		return javaAppObservation(teamCityProduct, teamCityLabel, v, jar, teamCityProps), nil, true
	}
	return o, gap(jar + " has no " + teamCityProps), true
}
