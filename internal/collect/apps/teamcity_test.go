package apps

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// teamCityProperties is serverVersion.properties.xml as TeamCity 2026.2.3
// ships it (testdata, from build-version.jar in the release tarball).
func teamCityProperties(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "teamcity", "serverVersion-2026.2.3.properties.xml"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// teamCityJar is WEB-INF/lib/build-version.jar with the given properties
// file at its root.
func teamCityVersionJar(t *testing.T, props []byte) []byte {
	return zipOf(t, map[string][]byte{teamCityProps: props, "build.number": []byte("239430"),
		"META-INF/maven/org.jetbrains.teamcity/build-version/pom.properties": pomProps("org.jetbrains.teamcity", "build-version", "2026.2-239430"),
		"jetbrains/buildServer/ServerVersion.class":                          []byte("cafe")})
}

// A TeamCity server is found as the ROOT application of the webapps
// directory in its installation, and its release is read from
// serverVersion.properties.xml in WEB-INF/lib/build-version.jar. A
// build-version.jar that gives no release is a failed coverage item, never
// a release; another application without the JAR is not TeamCity.
func TestTeamCityRelease(t *testing.T) {
	props := teamCityProperties(t)
	tr := newTree(t)
	tr.file("opt/teamcity/BUILD_239430", "")
	tr.file("opt/teamcity/webapps/ROOT/WEB-INF/web.xml", "<web-app/>")
	tr.file("opt/teamcity/webapps/ROOT/WEB-INF/lib/build-version.jar", string(teamCityVersionJar(t, props)))
	tr.file("opt/teamcity/webapps/ROOT/WEB-INF/lib/common-api.jar", "PK")
	old := strings.Replace(strings.Replace(string(props), "2026.2.3", "2023.05.4", 1), "239430", "129421", 1)
	tr.file("srv/ci/TeamCity/webapps/ROOT/WEB-INF/web.xml", "<web-app/>")
	tr.file("srv/ci/TeamCity/webapps/ROOT/WEB-INF/lib/build-version.jar", string(teamCityVersionJar(t, []byte(old))))
	tr.file("opt/broken/webapps/ROOT/WEB-INF/web.xml", "<web-app/>")
	tr.file("opt/broken/webapps/ROOT/WEB-INF/lib/build-version.jar", "not a zip")
	tr.file("opt/norelease/webapps/ROOT/WEB-INF/web.xml", "<web-app/>")
	tr.file("opt/norelease/webapps/ROOT/WEB-INF/lib/build-version.jar", string(teamCityVersionJar(t,
		[]byte(strings.Replace(string(props), "2026.2.3", "${version}", 1)))))
	tr.file("opt/tomcat/webapps/shop/WEB-INF/web.xml", "<web-app/>")
	tr.file("opt/tomcat/webapps/shop/WEB-INF/lib/shop-1.0.jar", "PK")

	s := &Scanner{Root: tr.root}
	found := s.Discover()
	for _, want := range []string{"/opt/teamcity/webapps/ROOT", "/srv/ci/TeamCity/webapps/ROOT"} {
		if !slices.Contains(found, want) {
			t.Errorf("%s not discovered: %v", want, found)
		}
	}
	for dir, version := range map[string]string{"/opt/teamcity/webapps/ROOT": "2026.2.3", "/srv/ci/TeamCity/webapps/ROOT": "2023.05.4"} {
		a := s.ScanApp(context.Background(), dir)
		validate(t, a)
		o := findPurl(a, "pkg:generic/teamcity@")
		if o == nil {
			t.Fatalf("%s: no TeamCity: %+v %+v", dir, a.Observations, a.Coverage)
		}
		jar := dir + "/WEB-INF/lib/build-version.jar"
		if o.Purl != "pkg:generic/teamcity@"+version || o.Version != version || o.Location != jar || o.Confidence != model.ConfidenceConfirmed ||
			o.Evidence["kind"] != KindJavaWebapp || o.Evidence["product"] != "TeamCity" || o.Evidence["archive_path"] != teamCityProps ||
			o.Evidence["source"] != "version-file" || o.Evidence["app_dir"] != dir {
			t.Errorf("%s: %+v", dir, *o)
		}
		for _, c := range a.Coverage {
			if strings.HasPrefix(c.Scope, TeamCityScope) {
				t.Errorf("%s: coverage gap with a release read: %+v", dir, c)
			}
		}
	}
	for _, dir := range []string{"/opt/broken/webapps/ROOT", "/opt/norelease/webapps/ROOT"} {
		a := s.ScanApp(context.Background(), dir)
		validate(t, a)
		if o := findPurl(a, "pkg:generic/teamcity"); o != nil {
			t.Errorf("%s: a release from an unreadable JAR: %+v", dir, *o)
		}
		gap := false
		for _, c := range a.Coverage {
			if c.Scope == TeamCityScope+dir+"/WEB-INF/lib/build-version.jar" && c.Status == "failed" && strings.Contains(c.Reason, "TeamCity release is not known") {
				gap = true
			}
		}
		if !gap {
			t.Errorf("%s: no failed teamcity: coverage item: %+v", dir, a.Coverage)
		}
	}
	a := s.ScanApp(context.Background(), "/opt/tomcat/webapps/shop")
	if findPurl(a, "pkg:generic/teamcity") != nil {
		t.Errorf("shop read as TeamCity: %+v", a.Observations)
	}
	for _, c := range a.Coverage {
		if strings.HasPrefix(c.Scope, TeamCityScope) {
			t.Errorf("shop: %+v", c)
		}
	}
}

func TestParseTeamCityVersion(t *testing.T) {
	real := string(teamCityProperties(t))
	entry := func(k, v string) string { return `<entry key="` + k + `">` + v + `</entry>` }
	doc := func(entries ...string) string { return "<properties>" + strings.Join(entries, "") + "</properties>" }
	for in, want := range map[string]string{
		real: "2026.2.3",
		doc(entry("Display_Version", "2024.12"), entry("Build_Number", "174331")):    "2024.12",
		doc(entry("Display_Version", "10.0.5"), entry("Build_Number", "42677")):      "10.0.5",
		doc(entry("Display_Version", "2026.2.3")):                                    "",
		doc(entry("Display_Version", "239430"), entry("Build_Number", "239430")):     "",
		doc(entry("Display_Version", "2026.2 EAP"), entry("Build_Number", "1")):      "",
		doc(entry("Server_Version", "17.2.0.0"), entry("Build_Number", "239430")):    "",
		doc(entry("Display_Version", "2026.2.3<x"), entry("Build_Number", "239430")): "",
		"Display_Version=2026.2.3\nBuild_Number=239430\n":                            "",
	} {
		got, ok := parseTeamCityVersion([]byte(in))
		if got != want || ok != (want != "") {
			t.Errorf("%q = %q %v, want %q", in, got, ok, want)
		}
	}
}
