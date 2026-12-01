package confcheck

import (
	"context"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

func TestKernelNFSD(t *testing.T) {
	cases := []struct {
		name    string
		files   map[string]string
		want    bool
		subject string
		why     string
	}{
		{name: "v4.1 and v4.2 serving", files: map[string]string{
			"proc/fs/nfsd/versions":     "-2 +3 +4 +4.1 +4.2\n",
			"proc/fs/nfsd/threads":      "8\n",
			"proc/sys/kernel/osrelease": kernelRel + "\n",
		}, want: true, subject: "nfsd serving NFSv4.1 and NFSv4.2 on kernel " + kernelRel, why: "8 server threads"},
		{name: "only 4.2, threads unknown, release unknown", files: map[string]string{
			"proc/fs/nfsd/versions": "+3 +4 -4.0 -4.1 +4.2",
		}, want: true, subject: "nfsd serving NFSv4.2"},
		{name: "server stopped", files: map[string]string{
			"proc/fs/nfsd/versions": "-2 +3 +4 +4.1 +4.2\n",
			"proc/fs/nfsd/threads":  "0\n",
		}},
		{name: "NFSv4 off", files: map[string]string{
			"proc/fs/nfsd/versions": "-2 +3 -4 +4.1 +4.2\n",
			"proc/fs/nfsd/threads":  "8\n",
		}},
		{name: "4.0 only", files: map[string]string{
			"proc/fs/nfsd/versions": "+3 +4 +4.0 -4.1 -4.2\n",
			"proc/fs/nfsd/threads":  "8\n",
		}},
		{name: "no nfsd", files: map[string]string{
			"proc/sys/kernel/osrelease": kernelRel + "\n",
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, c.files)
			got := (&hostFS{Root: root}).nfsdFindings()
			if !c.want {
				if len(got) != 0 {
					t.Fatalf("want no finding, got %+v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want one finding, got %+v", got)
			}
			f := got[0]
			if f.Rule != RuleKernelNFSD || f.Category != model.ConfigKernel || f.Severity != "medium" || f.Path != "/proc/fs/nfsd/versions" {
				t.Errorf("rule/category/severity/path: %+v", f)
			}
			if f.Subject != c.subject {
				t.Errorf("subject %q, want %q", f.Subject, c.subject)
			}
			if c.why != "" && !strings.Contains(f.Why, c.why) {
				t.Errorf("why %q lacks %q", f.Why, c.why)
			}
			if !strings.Contains(f.Why, "CVE-2026-99362") || !strings.Contains(f.Fix, "2049") || !strings.Contains(f.Fix, "vers4.1=n") {
				t.Errorf("why/fix: %q %q", f.Why, f.Fix)
			}
			if strings.Contains(strings.ToLower(f.Why+f.Fix), "secure") {
				t.Errorf("wording claims security: %q %q", f.Why, f.Fix)
			}
			if len(f.Fingerprint) != 32 || len(f.Why) > model.MaxFieldLen || len(f.Fix) > model.MaxFieldLen || len(f.Title) > model.MaxShortField {
				t.Errorf("field limits: %+v", f)
			}
		})
	}
}

// The nfsd check runs as part of Host and links the kernel how-to.
func TestHostRunsNFSDCheck(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":            "root:x:0:0:root:/root:/bin/bash\n",
		"proc/fs/nfsd/versions": "+3 +4 +4.1 +4.2\n",
		"proc/fs/nfsd/threads":  "8\n",
	})
	s := Host(context.Background(), root, nil)
	var n int
	for _, f := range s.Found {
		if f.Rule == RuleKernelNFSD {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("nfsd findings: %d in %+v", n, s.Found)
	}
	b := model.NewBatch(model.Collector{ID: "linux"}, model.AssetRef{Kind: model.AssetHost, Name: "h"})
	b.ConfigFindings = s
	if err := b.Validate(); err != nil && strings.Contains(err.Error(), "config_findings") {
		t.Errorf("batch validation: %v", err)
	}
	if RuleDoc(RuleKernelNFSD) != KernelModulesDoc {
		t.Error("doc link")
	}
}
