package confcheck

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

func paperCutFindings(s *model.ConfigScan) map[string]model.ConfigFinding {
	got := map[string]model.ConfigFinding{}
	for _, f := range s.Found {
		if f.Rule == RulePaperCutLibExt {
			got[f.Path] = f
		}
	}
	return got
}

// paperCutInstall is what the Linux installer leaves (pcng-setup-25.0.11.75758.sh):
// server/version.txt, server/server.properties and lib-ext holding only
// data-integrations.
func paperCutInstall(dir string) map[string]string {
	return map[string]string{
		dir + "/server/version.txt":       "[version]\nname=PaperCut NG\nversion-major=25\nversion-minor=0\nversion-patch=11\nversion-build=75758\n",
		dir + "/server/server.properties": "server.port=9191\n",
		dir + "/server/lib-ext/data-integrations/data-integrations.properties.template": "# template\n",
	}
}

func TestPaperCutLibExt(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"}
	for k, v := range paperCutInstall("home/papercut") {
		files[k] = v
	}
	lib := "home/papercut/server/lib-ext/"
	files[lib+"pc-helper.jar"] = "PK"
	files[lib+"mysql-connector-j-9.1.0.jar"] = "PK"
	files[lib+"ojdbc11.jar"] = "PK"
	files[lib+"x/Shell.class"] = "\xca\xfe"
	files[lib+"data-integrations/data-integrations.properties"] = "enabled=true\n"
	files[lib+"data-integrations/data/users.csv"] = "a,b\n"
	files[lib+"data-integrations/evil.jsp"] = "<% %>"
	// A copy of the server's files outside an installation (no
	// server.properties) is not a PaperCut server.
	files["opt/papercut/server/version.txt"] = paperCutInstall("x")["x/server/version.txt"]
	files["opt/papercut/server/lib-ext/a.jar"] = "PK"
	writeTree(t, root, files)
	if err := os.Symlink("/tmp/payload.jar", filepath.Join(root, lib, "link.jar")); err != nil {
		t.Fatal(err)
	}

	s := Host(context.Background(), root, nil)
	got := paperCutFindings(s)
	want := map[string]string{
		"/" + lib + "pc-helper.jar":               "high",
		"/" + lib + "mysql-connector-j-9.1.0.jar": "medium",
		"/" + lib + "ojdbc11.jar":                 "medium",
		"/" + lib + "x":                           "high",
		"/" + lib + "link.jar":                    "high",
		"/" + lib + "data-integrations/evil.jsp":  "high",
	}
	for p, sev := range want {
		f, ok := got[p]
		if !ok {
			t.Errorf("%s not reported", p)
			continue
		}
		if f.Severity != sev {
			t.Errorf("%s: severity %s, want %s", p, f.Severity, sev)
		}
		if f.Category != model.ConfigAttackTool || RuleDoc(f.Rule) != PaperCutLibExtDoc {
			t.Errorf("%s: category %s, doc %s", p, f.Category, RuleDoc(f.Rule))
		}
		if !strings.Contains(f.Why, "CVE-2026-160619") || !strings.Contains(f.Fix, "/home/papercut") {
			t.Errorf("%s: why %q fix %q", p, f.Why, f.Fix)
		}
		if len(f.Why) > model.MaxFieldLen || len(f.Fix) > model.MaxFieldLen {
			t.Errorf("%s: text over the field limit", p)
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("%s reported, but PaperCut ships it or it is not an installation", p)
		}
	}
	if !s.Complete {
		t.Errorf("scan incomplete: %q", s.Reason)
	}
}

// A fresh installation has nothing to report, found through the apps
// scanner's directory as well as the default homes, once.
func TestPaperCutLibExtCleanInstall(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"}
	for k, v := range paperCutInstall("srv/print/papercut") {
		files[k] = v
	}
	files["srv/print/papercut/server/lib-ext/added.jar"] = "PK"
	for k, v := range paperCutInstall("usr/local/papercut") {
		files[k] = v
	}
	writeTree(t, root, files)
	got := paperCutFindings(Host(context.Background(), root, []string{"/srv/print/papercut", "/srv/print/papercut/"}))
	if len(got) != 1 {
		t.Fatalf("%d findings, want only added.jar: %v", len(got), got)
	}
	if _, ok := got["/srv/print/papercut/server/lib-ext/added.jar"]; !ok {
		t.Errorf("added.jar in the application directory not reported: %v", got)
	}
}

// Files sprayed into lib-ext stop at the host's bound, and the scan says
// it was not fully checked.
func TestPaperCutLibExtLimit(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"}
	for k, v := range paperCutInstall("home/papercut") {
		files[k] = v
	}
	for i := 0; i < maxPaperCutFound+5; i++ {
		files[fmt.Sprintf("home/papercut/server/lib-ext/p%03d.jar", i)] = "PK"
	}
	writeTree(t, root, files)
	s := Host(context.Background(), root, nil)
	if n := len(paperCutFindings(s)); n != maxPaperCutFound {
		t.Errorf("%d findings, want %d", n, maxPaperCutFound)
	}
	if s.Complete || !strings.Contains(s.Reason, "lib-ext") {
		t.Errorf("a stopped look must be incomplete: %v %q", s.Complete, s.Reason)
	}
}
