package apps

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// A PingIDM installation is found by startup.sh beside bundle/openidm-*.jar,
// wherever it was unpacked or renamed, and its release is the one its
// modules' names agree on. Modules naming different releases leave the
// release unknown (coverage, not a release); a directory with startup.sh
// and no openidm module, or openidm modules without startup.sh, is not
// PingIDM.
func TestPingIDMRelease(t *testing.T) {
	tr := newTree(t)
	tr.file("opt/openidm/startup.sh", "#!/bin/sh\n")
	tr.file("opt/openidm/bundle/openidm-audit-8.0.2.jar", "PK")
	tr.file("opt/openidm/bundle/openidm-api-servlet-8.0.2.jar", "PK")
	tr.file("opt/openidm/bundle/openidm-system-8.0.2.jar", "PK")
	tr.file("opt/openidm/bundle/jackson-core-2.17.1.jar", "PK")
	tr.file("srv/idm/pingidm-7.5/startup.sh", "#!/bin/sh\n")
	tr.file("srv/idm/pingidm-7.5/bundle/openidm-core-7.5.3.jar", "PK")
	tr.file("home/idm/openidm/startup.sh", "#!/bin/sh\n")
	tr.file("home/idm/openidm/bundle/openidm-core-8.1.1.jar", "PK")
	tr.file("home/idm/openidm/bundle/openidm-system-8.1.2.jar", "PK")
	tr.file("opt/other/startup.sh", "#!/bin/sh\n")
	tr.file("opt/other/bundle/felix-7.0.5.jar", "PK")
	tr.file("opt/jars/bundle/openidm-core-8.0.2.jar", "PK")

	s := &Scanner{Root: tr.root}
	found := s.Discover()
	for _, want := range []string{"/opt/openidm", "/srv/idm/pingidm-7.5", "/home/idm/openidm"} {
		if !slices.Contains(found, want) {
			t.Errorf("%s not discovered: %v", want, found)
		}
	}
	for _, not := range []string{"/opt/other", "/opt/jars", "/opt/openidm/bundle"} {
		if slices.Contains(found, not) {
			t.Errorf("%s discovered as PingIDM: %v", not, found)
		}
	}

	for dir, c := range map[string]struct{ version, loc string }{
		"/opt/openidm":         {"8.0.2", "/opt/openidm/bundle/openidm-api-servlet-8.0.2.jar"},
		"/srv/idm/pingidm-7.5": {"7.5.3", "/srv/idm/pingidm-7.5/bundle/openidm-core-7.5.3.jar"},
	} {
		a := s.ScanApp(context.Background(), dir)
		validate(t, a)
		o := findPurl(a, "pkg:generic/pingidm@")
		if o == nil {
			t.Fatalf("%s: no PingIDM: %+v %+v", dir, a.Observations, a.Coverage)
		}
		if o.Purl != "pkg:generic/pingidm@"+c.version || o.Version != c.version || o.Location != c.loc || o.Confidence != model.ConfidenceConfirmed ||
			o.Evidence["kind"] != KindJavaWebapp || o.Evidence["product"] != "PingIDM" || o.Evidence["source"] != "file-name" {
			t.Errorf("%s: %+v", dir, *o)
		}
	}

	a := s.ScanApp(context.Background(), "/home/idm/openidm")
	validate(t, a)
	if o := findPurl(a, "pkg:generic/pingidm"); o != nil {
		t.Errorf("mixed releases reported as %s", o.Purl)
	}
	var cov *model.CoverageItem
	for i := range a.Coverage {
		if strings.HasPrefix(a.Coverage[i].Scope, PingIDMScope) {
			cov = &a.Coverage[i]
		}
	}
	if cov == nil || cov.Status != "failed" || !strings.Contains(cov.Reason, "8.1.1, 8.1.2") {
		t.Errorf("no coverage for mixed releases: %+v", a.Coverage)
	}

	for _, dir := range []string{"/opt/other", "/opt/jars"} {
		a := s.ScanApp(context.Background(), dir)
		if o := findPurl(a, "pkg:generic/pingidm"); o != nil {
			t.Errorf("%s: read PingIDM where it must not: %+v", dir, *o)
		}
	}
}

func TestOpenIDMJarName(t *testing.T) {
	for name, want := range map[string]string{
		"openidm-audit-8.0.3.jar":       "8.0.3",
		"openidm-api-servlet-7.5.0.jar": "7.5.0",
		"openidm-core-8.1.jar":          "8.1",
		"openidm-repo-jdbc-7.3.3.jar":   "7.3.3",
		"openidm-core-8.1-SNAPSHOT.jar": "",
		"openidm-core.jar":              "",
		"openidm-8.0.3.jar":             "",
		"felix-openidm-core-8.0.3.jar":  "",
		"openidm-core-8.0.3.jar.bak":    "",
		"openidm-Core-8.0.3.jar":        "",
	} {
		got := ""
		if m := openidmJar.FindStringSubmatch(name); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}
