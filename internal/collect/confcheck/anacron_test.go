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

func anacronFindings(t *testing.T, root string) (map[string]model.ConfigFinding, *model.ConfigScan) {
	t.Helper()
	scan := Host(context.Background(), root, nil)
	got := map[string]model.ConfigFinding{}
	for _, f := range scan.Found {
		if f.Rule == RuleAnacronTrigger {
			got[f.Path] = f
		}
	}
	return got, scan
}

func TestAnacronTriggers(t *testing.T) {
	page := strings.Repeat("x", 4096)
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":          "root:x:0:0:root:/root:/bin/bash\n",
		"tmp/anacron-a1B2c3D": page,
		"tmp/anacron-Zz9":     page,
		// Not the trigger's size, name or place: not reported.
		"tmp/anacron-short":    "x",
		"tmp/anacron-big":      page + "x",
		"tmp/anacron-x.sh":     page,
		"tmp/anacron-":         page,
		"tmp/anacron":          page,
		"tmp/my-anacron-aaaa":  page,
		"var/tmp/anacron-aaaa": page,
		"tmp/sub/anacron-aaaa": page,
	})
	// A folder with the trigger's name is not the trigger.
	if err := os.MkdirAll(filepath.Join(root, "tmp/anacron-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, _ := anacronFindings(t, root)
	want := []string{"/tmp/anacron-a1B2c3D", "/tmp/anacron-Zz9"}
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for _, p := range want {
		f, ok := got[p]
		if !ok {
			t.Errorf("%s not reported", p)
			continue
		}
		if f.Category != model.ConfigAttackTool || f.Severity != "high" || !strings.Contains(f.Why, "CVE-2026-159651") ||
			!strings.Contains(f.Fix, "2.3-53.1") || len(f.Fingerprint) != 32 || len(f.Why) > model.MaxFieldLen ||
			len(f.Fix) > model.MaxFieldLen || len(f.Title) > model.MaxShortField {
			t.Errorf("%s: %+v", p, f)
		}
	}
	if RuleDoc(RuleAnacronTrigger) != AnacronDoc {
		t.Error("doc link")
	}

	// A link named like the trigger is not followed out of a mounted root.
	clean := t.TempDir()
	writeTree(t, clean, map[string]string{"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n", "tmp/x": "x"})
	elsewhere := filepath.Join(t.TempDir(), "page")
	if err := os.WriteFile(elsewhere, []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(clean, "tmp/anacron-link")); err != nil {
		t.Fatal(err)
	}
	if got, _ := anacronFindings(t, clean); len(got) != 0 {
		t.Errorf("clean server reported: %+v", got)
	}
}

// A /tmp full of trigger-shaped files gives at most 10 findings and says so.
func TestAnacronTriggersCapped(t *testing.T) {
	page := strings.Repeat("x", 4096)
	files := map[string]string{"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"}
	for i := 0; i < 15; i++ {
		files[fmt.Sprintf("tmp/anacron-f%02d", i)] = page
	}
	root := t.TempDir()
	writeTree(t, root, files)
	got, scan := anacronFindings(t, root)
	if len(got) != maxAnacronTriggers {
		t.Errorf("got %d findings, want %d", len(got), maxAnacronTriggers)
	}
	// The files past the cap were not reported, so the scan is not complete
	// and their earlier findings are not resolved as gone.
	if scan.Complete || !strings.Contains(scan.Reason, "anacron backdoor's trigger") {
		t.Errorf("cap not reported: complete=%v reason=%q", scan.Complete, scan.Reason)
	}
}
