package confcheck

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// Sliver (github.com/BishopFox/sliver): go.mod declares
// github.com/bishopfox/sliver; sliver-server and sliver-client are built
// from it.
func TestSliverModules(t *testing.T) {
	// 0: no match, 1: name only (medium), 2: the tool's module (high).
	for in, want := range map[string]int{
		"github.com/bishopfox/sliver":                2,
		"github.com/BishopFox/sliver":                2,
		"github.com/bishopfox/sliver/server":         2,
		"github.com/bishopfox/sliver/client/cli":     2,
		"github.com/someone/sliver":                  1,
		"sliver":                                     1,
		"sliver-server":                              1,
		"github.com/bishopfox/sliver2":               0,
		"github.com/acme/app/sliver":                 0,
		"github.com/acme/silverware":                 0,
		"github.com/bishopfox/sliver-docs-generator": 0,
	} {
		tool, _, strong, ok := toolForModule(in)
		got := 0
		if ok {
			got = 1
			if strong {
				got = 2
			}
			if tool.name != "Sliver" {
				t.Errorf("toolForModule(%q) = %s, want Sliver", in, tool.name)
			}
		}
		if got != want {
			t.Errorf("toolForModule(%q) = %d, want %d", in, got, want)
		}
	}

	f, ok := GoBinaryAttackTool("/root/sliver-server", "github.com/bishopfox/sliver/server", "github.com/bishopfox/sliver")
	if !ok || f.Rule != RuleAttackToolSliver || f.Severity != "high" || f.Category != model.ConfigAttackTool ||
		!strings.Contains(f.Why, "Sliver") {
		t.Errorf("binary finding = %+v, %v", f, ok)
	}
	f, ok = GoBinaryAttackTool("/tmp/x", "github.com/someone/sliver", "github.com/someone/sliver")
	if !ok || f.Rule != RuleAttackToolSliverName || f.Severity != "medium" {
		t.Errorf("name-only binary finding = %+v, %v", f, ok)
	}
	if RuleDoc(RuleAttackToolSliver) != AttackToolsDoc {
		t.Error("Sliver rule has no doc link")
	}
}

func TestSliverImagesAndRepo(t *testing.T) {
	for _, ref := range []string{"acme/sliver:latest", "ghcr.io/someone/sliver-server:1.5", "sliver"} {
		if got := ImageAttackTools(ref); len(got) != 1 || got[0].Rule != RuleAttackToolSliverName || got[0].Severity != "medium" {
			t.Errorf("ImageAttackTools(%q) = %+v", ref, got)
		}
	}
	if got := ImageAttackTools("acme/silver:1", "acme/sliver-docs"); len(got) != 0 {
		t.Errorf("unrelated images reported: %+v", got)
	}

	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"go.mod": "module github.com/bishopfox/sliver\n\ngo 1.27.3\n"})
	got := byRule(Repo(context.Background(), dir).Found)
	if fs := got[RuleAttackToolSliver]; len(fs) != 1 || fs[0].Path != "go.mod" || fs[0].Line != 1 || fs[0].Severity != "high" {
		t.Errorf("go.mod finding: %+v", got)
	}
	// A project that only depends on Sliver's protobufs is not a copy.
	other := t.TempDir()
	writeTree(t, other, map[string]string{"go.mod": "module example.com/c2-dashboard\n\nrequire github.com/bishopfox/sliver v1.5.42\n"})
	if got := Repo(context.Background(), other).Found; len(byRule(got)[RuleAttackToolSliver]) != 0 {
		t.Errorf("dependent project reported: %+v", got)
	}
}

// A real Go executable built from the Sliver module path, where an
// intruder would leave it.
func TestHostSliver(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command")
	}
	src := t.TempDir()
	writeTree(t, src, map[string]string{
		"go.mod":         "module github.com/bishopfox/sliver\n\ngo 1.22\n",
		"server/main.go": "package main\n\nfunc main() {}\n",
	})
	out := filepath.Join(t.TempDir(), "sliver-server")
	cmd := exec.Command("go", "build", "-trimpath", "-o", out, "./server")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=-mod=mod", "GOPROXY=off", "GOWORK=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %s", b)
	}
	bin, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	writeTree(t, root, map[string]string{"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"})
	full := filepath.Join(root, "opt/sliver/sliver-server")
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, bin, 0o755); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range Host(context.Background(), root, nil).Found {
		if f.Category == model.ConfigAttackTool {
			got[f.Path] = f.Rule
		}
	}
	if got["/opt/sliver/sliver-server"] != RuleAttackToolSliver {
		t.Errorf("sliver-server: %v", got)
	}
}
