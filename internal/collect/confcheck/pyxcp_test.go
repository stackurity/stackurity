package confcheck

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

func TestPyxcpBinaries(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":        "root:x:0:0:root:/root:/bin/bash\n",
		"tmp/pyxcp-tcg.bin": "\x7fELF",
		"tmp/systemd-private-0a1b-myapp.service-Xy/tmp/pyxcp-tcg.bin": "\x7fELF",
		// Not the payload's name or place: not reported.
		"tmp/pyxcp-tcg.bin.txt":               "x",
		"var/tmp/pyxcp-tcg.bin":               "x",
		"tmp/build/pyxcp-tcg.bin":             "x",
		"tmp/systemd-private-other/notes.txt": "x",
	})
	// A folder with the payload's name is not the binary.
	if err := os.MkdirAll(filepath.Join(root, "tmp/systemd-private-dir/tmp/pyxcp-tcg.bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	got := map[string]model.ConfigFinding{}
	for _, f := range Host(context.Background(), root, nil).Found {
		if f.Rule == RulePyxcpBinary {
			got[f.Path] = f
		}
	}
	want := []string{"/tmp/pyxcp-tcg.bin", "/tmp/systemd-private-0a1b-myapp.service-Xy/tmp/pyxcp-tcg.bin"}
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for _, p := range want {
		f, ok := got[p]
		if !ok {
			t.Errorf("%s not reported", p)
			continue
		}
		if f.Category != model.ConfigAttackTool || f.Severity != "high" || !strings.Contains(f.Why, "MAL-2026-22224") ||
			!strings.Contains(f.Fix, "pyxcp==0.31.0") || len(f.Fingerprint) != 32 || len(f.Why) > model.MaxFieldLen ||
			len(f.Fix) > model.MaxFieldLen || len(f.Title) > model.MaxShortField {
			t.Errorf("%s: %+v", p, f)
		}
	}
	if RuleDoc(RulePyxcpBinary) != PyxcpDoc {
		t.Error("doc link")
	}

	// A link named like the payload is not followed out of a mounted root.
	clean := t.TempDir()
	writeTree(t, clean, map[string]string{"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n", "tmp/x": "x"})
	elsewhere := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(elsewhere, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(clean, "tmp/pyxcp-tcg.bin")); err != nil {
		t.Fatal(err)
	}
	for _, f := range Host(context.Background(), clean, nil).Found {
		if f.Rule == RulePyxcpBinary {
			t.Errorf("clean server reported: %+v", f)
		}
	}
}
