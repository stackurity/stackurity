package confcheck

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// The file names and folders come from StepSecurity's and SafeDep's
// write-ups of 1 January 2027 and from Nuclei's own config package
// (pkg/catalog/config: XDG data, state and config folders).
func TestNucleiTemplatesV1056(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n" +
			"scan:x:1000:1000::/home/scan:/bin/bash\n" +
			"ci:x:1001:1001::/home/ci:/bin/bash\n" +
			"old:x:1002:1002::/home/old:/bin/bash\n",
		// XDG layout: the stealer and a recon probe, state says v10.5.6.
		"home/scan/.local/share/nuclei/nuclei-templates/code/probes/neo-worker-probe-2.yaml": "id: x\n",
		"home/scan/.local/share/nuclei/nuclei-templates/code/probes/neo-ci-probe-2471.yaml":  "id: x\n",
		"home/scan/.local/state/nuclei/templates.json": `{"nuclei-templates-directory":"/home/scan/.local/share/nuclei/nuclei-templates",` +
			`"nuclei-templates-version":"v10.5.6"}`,
		// A custom folder named in the older state file; updated to v10.5.7,
		// but the probe the release added is still there.
		"home/ci/.config/nuclei/.templates-config.json": `{"nuclei-templates-directory":"/opt/nt","nuclei-templates-version":"v10.5.7"}`,
		"opt/nt/code/probes/vv5113-worker-probe2.yaml":  "id: x\n",
		// The legacy folder in root's home.
		"root/nuclei-templates/code/probes/verify-env-2471-233ee84b.yaml": "id: x\n",
		// Clean: a v10.5.5 install with other probes, and the same name
		// outside code/probes.
		"home/old/nuclei-templates/code/probes/other-probe.yaml":   "id: x\n",
		"home/old/nuclei-templates/http/neo-worker-probe-2.yaml":   "id: x\n",
		"home/old/.local/state/nuclei/templates.json":              `{"nuclei-templates-version":"v10.5.5"}`,
		"usr/share/nuclei/nuclei-templates/code/probes/README.txt": "x\n",
	})
	// A folder with a probe's name is not the template.
	if err := os.MkdirAll(filepath.Join(root, "usr/share/nuclei/nuclei-templates/code/probes/neo-ci-probe-2472.yaml"), 0o755); err != nil {
		t.Fatal(err)
	}
	got := map[string]model.ConfigFinding{}
	for _, f := range Host(context.Background(), root, nil).Found {
		if f.Rule == RuleNucleiTemplatesV1056 {
			got[f.Path] = f
		}
	}
	want := map[string]string{
		"/home/scan/.local/share/nuclei/nuclei-templates/code/probes/neo-worker-probe-2.yaml": "neo-worker-probe-2.yaml in /home/scan/.local/share/nuclei/nuclei-templates/code/probes",
		"/home/scan/.local/share/nuclei/nuclei-templates/code/probes/neo-ci-probe-2471.yaml":  "neo-ci-probe-2471.yaml in /home/scan/.local/share/nuclei/nuclei-templates/code/probes",
		"/home/scan/.local/state/nuclei/templates.json":                                       "nuclei-templates v10.5.6",
		"/opt/nt/code/probes/vv5113-worker-probe2.yaml":                                       "vv5113-worker-probe2.yaml in /opt/nt/code/probes",
		"/root/nuclei-templates/code/probes/verify-env-2471-233ee84b.yaml":                    "verify-env-2471-233ee84b.yaml in /root/nuclei-templates/code/probes",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for p, subject := range want {
		f, ok := got[p]
		if !ok {
			t.Errorf("%s not reported", p)
			continue
		}
		if f.Subject != subject || f.Category != model.ConfigAttackTool || f.Severity != "high" ||
			!strings.Contains(f.Why, "v10.5.6") || !strings.Contains(f.Fix, "v10.5.5") || len(f.Fingerprint) != 32 ||
			len(f.Why) > model.MaxFieldLen || len(f.Fix) > model.MaxFieldLen || len(f.Title) > model.MaxShortField {
			t.Errorf("%s: %+v", p, f)
		}
	}
	if f := got["/opt/nt/code/probes/vv5113-worker-probe2.yaml"]; !strings.Contains(f.Fix, "/opt/nt") {
		t.Errorf("fix should name the templates folder: %q", f.Fix)
	}
	if RuleDoc(RuleNucleiTemplatesV1056) != NucleiTemplatesDoc {
		t.Error("doc link")
	}
}
