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

// AdaptixC2 (github.com/Adaptix-Framework/AdaptixC2): the team server's
// AdaptixServer/go.mod declares "AdaptixServer"; its extenders declare
// adaptix_agent_* and adaptix_listener_* modules.
func TestAdaptixC2Modules(t *testing.T) {
	// 0: no match, 1: name only (medium), 2: the tool's module (high).
	for in, want := range map[string]int{
		"AdaptixServer":                          2,
		"adaptixserver":                          2,
		"AdaptixServer/core/server":              2,
		"adaptix_agent_gopher":                   2,
		"adaptix_agent_beacon":                   2,
		"adaptix_listener_beacon_http":           2,
		"adaptix_listener_gopher_tcp":            2,
		"github.com/someone/adaptixc2":           1,
		"github.com/Adaptix-Framework/AdaptixC2": 1,
		"adaptixc2":                              1,
		// Too ordinary to be evidence: the implant's and one listener's
		// own module names, and similar names.
		"gopher":                            0,
		"beacon_listener_dns":               0,
		"adaptix":                           0,
		"adaptixserver2":                    0,
		"github.com/acme/app/adaptixc2":     0,
		"github.com/Adaptix-Framework/axc2": 0,
	} {
		tool, _, strong, ok := toolForModule(in)
		got := 0
		if ok {
			got = 1
			if strong {
				got = 2
			}
			if tool.name != "AdaptixC2" {
				t.Errorf("toolForModule(%q) = %s, want AdaptixC2", in, tool.name)
			}
		}
		if got != want {
			t.Errorf("toolForModule(%q) = %d, want %d", in, got, want)
		}
	}

	f, ok := GoBinaryAttackTool("/opt/adaptix/adaptixserver", "AdaptixServer", "AdaptixServer")
	if !ok || f.Rule != RuleAttackToolAdaptixC2 || f.Severity != "high" || f.Category != model.ConfigAttackTool ||
		!strings.Contains(f.Why, "AdaptixC2") {
		t.Errorf("binary finding = %+v, %v", f, ok)
	}
	f, ok = GoBinaryAttackTool("/tmp/x", "github.com/someone/adaptixc2", "github.com/someone/adaptixc2")
	if !ok || f.Rule != RuleAttackToolAdaptixC2Name || f.Severity != "medium" {
		t.Errorf("name-only binary finding = %+v, %v", f, ok)
	}
	if RuleDoc(RuleAttackToolAdaptixC2) != AttackToolsDoc {
		t.Error("AdaptixC2 rule has no doc link")
	}
}

func TestAdaptixC2ImagesAndRepo(t *testing.T) {
	for _, ref := range []string{"acme/adaptixc2:latest", "ghcr.io/someone/adaptixserver:1", "adaptixc2"} {
		if got := ImageAttackTools(ref); len(got) != 1 || got[0].Rule != RuleAttackToolAdaptixC2Name || got[0].Severity != "medium" {
			t.Errorf("ImageAttackTools(%q) = %+v", ref, got)
		}
	}
	if got := ImageAttackTools("acme/adaptix:1", "acme/adaptixc2-docs"); len(got) != 0 {
		t.Errorf("unrelated images reported: %+v", got)
	}

	// A clone: the team server's go.mod is in AdaptixServer/, beside the
	// Qt client.
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"AdaptixServer/go.mod":         "module AdaptixServer\n\ngo 1.25.4\n",
		"AdaptixClient/CMakeLists.txt": "project(AdaptixClient)\n",
	})
	got := byRule(Repo(context.Background(), dir).Found)
	if fs := got[RuleAttackToolAdaptixC2]; len(fs) != 1 || fs[0].Path != "AdaptixServer/go.mod" || fs[0].Line != 1 || fs[0].Severity != "high" {
		t.Errorf("AdaptixServer/go.mod finding: %+v", got)
	}
	// Another project's go.mod in a folder of that name is not reported.
	other := t.TempDir()
	writeTree(t, other, map[string]string{"AdaptixServer/go.mod": "module example.com/shop/server\n"})
	if got := Repo(context.Background(), other).Found; len(byRule(got)[RuleAttackToolAdaptixC2]) != 0 {
		t.Errorf("unrelated server reported: %+v", got)
	}
}

// A real Go executable built from the AdaptixServer module, where its
// build puts it and where an intruder would leave it.
func TestHostAdaptixC2(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command")
	}
	src := t.TempDir()
	writeTree(t, src, map[string]string{
		"go.mod":  "module AdaptixServer\n\ngo 1.22\n",
		"main.go": "package main\n\nfunc main() {}\n",
	})
	out := filepath.Join(t.TempDir(), "adaptixserver")
	cmd := exec.Command("go", "build", "-trimpath", "-o", out, ".")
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
	writeTree(t, root, map[string]string{
		"etc/passwd":                         "root:x:0:0:root:/root:/bin/bash\n",
		"opt/AdaptixC2/AdaptixServer/go.mod": "module AdaptixServer\n\ngo 1.25.4\n",
	})
	for _, p := range []string{"opt/adaptix/adaptixserver", "tmp/.cache"} {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, bin, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]string{}
	for _, f := range Host(context.Background(), root, nil).Found {
		if f.Category == model.ConfigAttackTool {
			got[f.Path] = f.Rule
		}
	}
	for _, p := range []string{"/opt/adaptix/adaptixserver", "/opt/AdaptixC2/AdaptixServer/go.mod"} {
		if got[p] != RuleAttackToolAdaptixC2 {
			t.Errorf("%s: rule %q, want %q (all: %v)", p, got[p], RuleAttackToolAdaptixC2, got)
		}
	}
}
