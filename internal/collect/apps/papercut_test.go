package apps

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// paperCutVersionTxt is server/version.txt as pcng-setup-25.0.11.75758.sh
// installs it, for product name ("PaperCut NG", "PaperCut MF") and release.
func paperCutVersionTxt(name, major, minor, patch, suffix string) string {
	return "[version]\nname-with-version=" + name + " " + major + "." + minor + "." + patch + " (Build 75758)\nname=" + name +
		"\nversion-major=" + major + "\nversion-minor=" + minor + "\nversion-patch=" + patch +
		"\nversion-suffix=" + suffix + "\nversion-build=75758\n"
}

func paperCutTree(tr *tree, dir, version string) {
	tr.file(dir+"/server/version.txt", version)
	tr.file(dir+"/server/server.properties", "# PaperCut Application Server configuration\nserver.port=9191\n")
	tr.file(dir+"/release/version.txt", version)
}

func TestParsePaperCutVersion(t *testing.T) {
	for _, c := range []struct {
		name, data, product, want string
	}{
		{"ng 25.0.11", paperCutVersionTxt("PaperCut NG", "25", "0", "11", ""), "PaperCut NG", "25.0.11"},
		{"mf 26.0.7", paperCutVersionTxt("PaperCut MF", "26", "0", "7", ""), "PaperCut MF", "26.0.7"},
		{"crlf", strings.ReplaceAll(paperCutVersionTxt("PaperCut MF", "24", "1", "10", ""), "\n", "\r\n"), "PaperCut MF", "24.1.10"},
		{"beta", paperCutVersionTxt("PaperCut NG", "26", "1", "0", "beta1"), "PaperCut NG", ""},
		{"other product", paperCutVersionTxt("PaperCut Hive", "1", "2", "3", ""), "PaperCut Hive", ""},
		{"no release", "[version]\nname=PaperCut NG\nversion-build=75758\n", "PaperCut NG", ""},
		{"no build", "[version]\nname=PaperCut NG\nversion-major=25\nversion-minor=0\nversion-patch=11\n", "PaperCut NG", ""},
		{"other section", "[client]\nname=PaperCut NG\nversion-major=25\nversion-minor=0\nversion-patch=11\nversion-build=1\n", "", ""},
	} {
		name, v, why := parsePaperCutVersion([]byte(c.data))
		if name != c.product || v != c.want || (v == "") == (why == "") {
			t.Errorf("%s: %q %q %q", c.name, name, v, why)
		}
	}
}

// A PaperCut installation is found by server/version.txt beside
// server/server.properties: as the papercut user's home (/home/papercut, a
// discovery base itself), in /opt and in /usr/local/papercut. NG and MF are
// reported as their own products; a version.txt without a release is failed
// coverage, never a release; version.txt alone is not PaperCut.
func TestPaperCutRelease(t *testing.T) {
	tr := newTree(t)
	paperCutTree(tr, "home/papercut", paperCutVersionTxt("PaperCut NG", "25", "0", "11", ""))
	paperCutTree(tr, "opt/papercut", paperCutVersionTxt("PaperCut MF", "26", "0", "7", ""))
	paperCutTree(tr, "usr/local/papercut", paperCutVersionTxt("PaperCut MF", "26", "0", "8", ""))
	paperCutTree(tr, "srv/print", paperCutVersionTxt("PaperCut NG", "26", "1", "0", "beta1"))
	tr.file("srv/other/server/version.txt", paperCutVersionTxt("PaperCut NG", "25", "0", "11", ""))
	tr.file("home/alice/notes.txt", "hello")

	s := &Scanner{Root: tr.root}
	found := s.Discover()
	for _, want := range []string{"/home/papercut", "/opt/papercut", "/usr/local/papercut", "/srv/print"} {
		if !slices.Contains(found, want) {
			t.Errorf("%s not discovered: %v", want, found)
		}
	}
	if slices.Contains(found, "/srv/other") {
		t.Errorf("/srv/other discovered as PaperCut: %v", found)
	}

	for dir, c := range map[string]struct{ purl, label string }{
		"/home/papercut":      {"pkg:generic/papercut-ng@25.0.11", "PaperCut NG"},
		"/opt/papercut":       {"pkg:generic/papercut-mf@26.0.7", "PaperCut MF"},
		"/usr/local/papercut": {"pkg:generic/papercut-mf@26.0.8", "PaperCut MF"},
	} {
		a := s.ScanApp(context.Background(), dir)
		validate(t, a)
		o := findPurl(a, "pkg:generic/papercut-")
		if o == nil {
			t.Fatalf("%s: no PaperCut: %+v %+v", dir, a.Observations, a.Coverage)
		}
		if o.Purl != c.purl || o.Location != dir+"/server/version.txt" || o.Confidence != model.ConfidenceConfirmed ||
			o.Evidence["kind"] != KindJavaWebapp || o.Evidence["product"] != c.label || o.Evidence["source"] != "version-file" {
			t.Errorf("%s: %+v", dir, *o)
		}
		for _, cov := range a.Coverage {
			if strings.HasPrefix(cov.Scope, PaperCutScope) {
				t.Errorf("%s: coverage beside a release: %+v", dir, cov)
			}
		}
	}

	a := s.ScanApp(context.Background(), "/srv/print")
	validate(t, a)
	if o := findPurl(a, "pkg:generic/papercut-"); o != nil {
		t.Errorf("pre-release reported as %s", o.Purl)
	}
	var cov *model.CoverageItem
	for i := range a.Coverage {
		if a.Coverage[i].Scope == PaperCutScope+"/srv/print/server/version.txt" {
			cov = &a.Coverage[i]
		}
	}
	if cov == nil || cov.Status != "failed" || !strings.Contains(cov.Reason, "beta1") {
		t.Errorf("want failed coverage: %+v", a.Coverage)
	}
	if obs, cv := s.paperCut("/srv/other", nil); obs != nil || cv != nil {
		t.Errorf("version.txt alone: %+v %+v", obs, cv)
	}
}
