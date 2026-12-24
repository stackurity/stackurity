package confcheck

import (
	"context"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// wizardCGI is mt-wizard.cgi as Movable Type ships it (develop branch).
const wizardCGI = "#!/usr/bin/perl\n\n# Movable Type (r) (C) Six Apart Ltd. All Rights Reserved.\nuse strict;\nuse warnings;\n" +
	"use lib $ENV{MT_HOME} ? \"$ENV{MT_HOME}/lib\" : 'lib';\nuse MT::Bootstrap App => 'MT::App::Wizard';\n"

func TestMTWizard(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\nsite:x:1000:1000::/home/site:/bin/bash\n",
		// Under the default web root, two levels down.
		"var/www/example.jp/cgi-bin/mt/mt.cgi":         "#!/usr/bin/perl\n",
		"var/www/example.jp/cgi-bin/mt/mt-wizard.cgi":  wizardCGI,
		"var/www/example.jp/cgi-bin/mt/lib/MT.pm":      "package MT;\n",
		"var/www/example.jp/cgi-bin/mt/mt-config.cgi":  "CGIPath /cgi-bin/mt/\n",
		"var/www/example.jp/cgi-bin/mt/mt-upgrade.cgi": "#!/usr/bin/perl\n",
		// An application directory the agent reports; an older wizard
		// whose text differs, recognised by lib/MT.pm beside it.
		"opt/blog/mt-wizard.cgi": "#!/usr/bin/perl -w\nrequire 'lib/MT/Bootstrap.pm';\n",
		"opt/blog/lib/MT.pm":     "package MT;\n",
		// Shared hosting: the account's public_html.
		"home/site/public_html/mt/mt-wizard.cgi": wizardCGI,
		// Wizard already deleted: nothing to report.
		"srv/www/clean/mt/mt.cgi":       "#!/usr/bin/perl\n",
		"srv/www/clean/mt/lib/MT.pm":    "package MT;\n",
		"srv/www/clean/mt/mt-check.cgi": "#!/usr/bin/perl\n",
		// A file with the same name that is not Movable Type's.
		"var/www/other/mt-wizard.cgi": "#!/bin/sh\necho hello\n",
		// Too deep under the web root, and in a skipped folder.
		"var/www/a/b/c/d/mt-wizard.cgi":             wizardCGI,
		"var/www/site/node_modules/x/mt-wizard.cgi": wizardCGI,
	})
	s := Host(context.Background(), root, []string{"opt/blog"})
	got := map[string]model.ConfigFinding{}
	for _, f := range s.Found {
		if f.Rule == RuleMTWizard {
			got[f.Path] = f
		}
	}
	want := []string{
		"/var/www/example.jp/cgi-bin/mt/mt-wizard.cgi",
		"/opt/blog/mt-wizard.cgi",
		"/home/site/public_html/mt/mt-wizard.cgi",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for _, p := range want {
		f, ok := got[p]
		if !ok {
			t.Errorf("%s not reported", p)
			continue
		}
		if f.Category != model.ConfigCI || f.Severity != "high" || !strings.Contains(f.Subject, "mt-wizard.cgi") {
			t.Errorf("%s: %+v", p, f)
		}
		if !strings.Contains(f.Why, "CVE-2026-125615") || !strings.Contains(f.Fix, "Delete "+p) {
			t.Errorf("why/fix: %q %q", f.Why, f.Fix)
		}
		if len(f.Fingerprint) != 32 || len(f.Why) > model.MaxFieldLen || len(f.Fix) > model.MaxFieldLen || len(f.Title) > model.MaxShortField {
			t.Errorf("field limits: %+v", f)
		}
	}
	if RuleDoc(RuleMTWizard) != MTWizardDoc {
		t.Error("doc link")
	}
	b := model.NewBatch(model.Collector{ID: "linux"}, model.AssetRef{Kind: model.AssetHost, Name: "h"})
	b.ConfigFindings = s
	if err := b.Validate(); err != nil && strings.Contains(err.Error(), "config_findings") {
		t.Errorf("batch validation: %v", err)
	}
}

// A web root reached twice (a default root inside an application
// directory) is reported once.
func TestMTWizardOnce(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd":               "root:x:0:0:root:/root:/bin/bash\n",
		"var/www/mt/mt-wizard.cgi": wizardCGI,
	})
	n := 0
	for _, f := range Host(context.Background(), root, []string{"/var/www", "var/www/mt"}).Found {
		if f.Rule == RuleMTWizard {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("got %d findings, want 1", n)
	}
}
