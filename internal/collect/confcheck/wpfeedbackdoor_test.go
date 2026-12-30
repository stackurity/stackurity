package confcheck

import (
	"context"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

func TestWPFeedMuPluginName(t *testing.T) {
	for _, n := range []string{"class-wp-query-filter-a1b2c3.php", "wp-session-handler-0f9e8d.php", "class-wp-cache-ABCDEF.php",
		"wp-core-utils-123456.php"} {
		if !wpFeedMuPlugin.MatchString(n) {
			t.Errorf("%s not matched", n)
		}
	}
	for _, n := range []string{"class-wp-cache.php", "wp-core-utils-12345.php", "wp-core-utils-1234567.php", "class-wp-cache-zzzzzz.php",
		"object-cache.php", "x-class-wp-cache-a1b2c3.php", "class-wp-cache-a1b2c3.php.bak", "redis-cache-a1b2c3.php"} {
		if wpFeedMuPlugin.MatchString(n) {
			t.Errorf("%s matched", n)
		}
	}
}

func TestWPFeedBackdoor(t *testing.T) {
	root := t.TempDir()
	fake := "<?php\n/**\n * Plugin Name: WP Object Cache Extension\n * Version: 1.0\n */\n"
	writeTree(t, root, map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
		// An application directory the agent reports, WordPress in it.
		"srv/shop/wp-content/mu-plugins/class-wp-cache-4f2a9c.php": "<?php // hidden\n",
		"srv/shop/wp-content/mu-plugins/object-cache-helper.php":   "<?php\n",
		"srv/shop/wp-content/plugins/wp-object-cache-ext/main.php": fake,
		"srv/shop/wp-content/plugins/kubio/plugin.php":             "<?php\n/* Plugin Name: Kubio AI Page Builder\nVersion: 2.9.5 */\n",
		// WordPress one level under an application directory.
		"srv/blog/public_html/wp-content/mu-plugins/wp-core-utils-a1b2c3.php": "<?php\n",
		// The default web root, not reported as an application.
		"var/www/html/wp-content/mu-plugins/wp-session-handler-00ff00.php": "<?php\n",
		"var/www/html/wp-content/plugins/single-file.php":                  "<?php\n// Plugin Name: WP Object Cache Extension\r\n",
		// Clean site; a plugin mentioning the name in its text only.
		"var/www/clean/wp-content/mu-plugins/class-wp-cache.php": "<?php\n",
		"var/www/clean/wp-content/plugins/docs/readme.php":       "<?php\n// Unlike the Plugin Name: WP Object Cache Extension malware\n",
		// Not WordPress: no wp-content.
		"opt/other/mu-plugins/class-wp-cache-4f2a9c.php": "<?php\n",
	})
	s := Host(context.Background(), root, []string{"srv/shop", "/srv/blog"})
	got := map[string]model.ConfigFinding{}
	for _, f := range s.Found {
		if f.Rule == RuleWPFeedBackdoorMuPlugin || f.Rule == RuleWPFeedBackdoorFakePluginName {
			got[f.Path] = f
		}
	}
	want := map[string]string{
		"/srv/shop/wp-content/mu-plugins/class-wp-cache-4f2a9c.php":            RuleWPFeedBackdoorMuPlugin,
		"/srv/shop/wp-content/plugins/wp-object-cache-ext/main.php":            RuleWPFeedBackdoorFakePluginName,
		"/srv/blog/public_html/wp-content/mu-plugins/wp-core-utils-a1b2c3.php": RuleWPFeedBackdoorMuPlugin,
		"/var/www/html/wp-content/mu-plugins/wp-session-handler-00ff00.php":    RuleWPFeedBackdoorMuPlugin,
		"/var/www/html/wp-content/plugins/single-file.php":                     RuleWPFeedBackdoorFakePluginName,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for p, rule := range want {
		f, ok := got[p]
		if !ok || f.Rule != rule {
			t.Errorf("%s: got %+v, want rule %s", p, f, rule)
			continue
		}
		sev := "high"
		if rule == RuleWPFeedBackdoorFakePluginName {
			sev = "medium"
			if !strings.HasSuffix(rule, "-name") {
				t.Error("a name-only rule must end -name for the second check")
			}
		}
		if f.Category != model.ConfigAttackTool || f.Severity != sev || f.Subject == "" {
			t.Errorf("%s: %+v", p, f)
		}
		if !strings.Contains(f.Fix, "administrator") || !strings.Contains(f.Why, "ExtendThemes") {
			t.Errorf("why/fix: %q %q", f.Why, f.Fix)
		}
		if len(f.Fingerprint) != 32 || len(f.Why) > model.MaxFieldLen || len(f.Fix) > model.MaxFieldLen || len(f.Title) > model.MaxShortField {
			t.Errorf("field limits: %+v", f)
		}
		if RuleDoc(rule) != WPFeedBackdoorDoc {
			t.Errorf("doc link for %s", rule)
		}
	}
	b := model.NewBatch(model.Collector{ID: "linux"}, model.AssetRef{Kind: model.AssetHost, Name: "h"})
	b.ConfigFindings = s
	if err := b.Validate(); err != nil && strings.Contains(err.Error(), "config_findings") {
		t.Errorf("batch validation: %v", err)
	}
}

// A plugin file is read for its header whatever its size: a main file over
// 8 KB (most are) was skipped and left the scan incomplete.
func TestWPFeedBackdoorLargePluginFile(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
		"var/www/html/wp-content/plugins/cache-ext/cache-ext.php": "<?php\n/*\n * Plugin Name: WP Object Cache Extension\n */\n" +
			strings.Repeat("// padding\n", 2000),
		"var/www/html/wp-content/plugins/big/big.php": "<?php\n/* Plugin Name: Big */\n" + strings.Repeat("x", 64<<10),
	})
	s := Host(context.Background(), root, nil)
	found := false
	for _, f := range s.Found {
		if f.Rule == RuleWPFeedBackdoorFakePluginName && f.Path == "/var/www/html/wp-content/plugins/cache-ext/cache-ext.php" {
			found = true
		}
	}
	if !found {
		t.Errorf("fake plugin with a large main file not reported: %+v", s.Found)
	}
	if !s.Complete {
		t.Errorf("large plugin files must not make the scan incomplete: %s", s.Reason)
	}
}
