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

// rocketConfig is the start of a config WP Rocket writes
// (get_rocket_config_file in inc/functions/files.php).
const rocketConfig = "<?php\ndefined( 'ABSPATH' ) || exit;\n\n$rocket_cookie_hash = 'c0ffee';\n$rocket_logged_in_cookie = 'wordpress_logged_in_c0ffee';\n"

func plantedFindings(s *model.ConfigScan) map[string]model.ConfigFinding {
	got := map[string]model.ConfigFinding{}
	for _, f := range s.Found {
		if f.Rule == RuleWPUploadsPHP || f.Rule == RuleWPRocketPlantedPHP {
			got[f.Path] = f
		}
	}
	return got
}

func TestWPPlantedPHP(t *testing.T) {
	root := t.TempDir()
	site := "var/www/html/wp-content/"
	writeTree(t, root, map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
		// Media and the files WordPress and plugins keep there.
		site + "uploads/2026/12/photo.jpg":                 "\xff\xd8",
		site + "uploads/index.php":                         "<?php\n// Silence is golden.\n",
		site + "uploads/ai1wm-backups/index.php":           "",
		site + "uploads/sucuri/sucuri-auditqueue.php":      "<?php exit(0); ?>\n{\"x\":1}\n" + strings.Repeat("y", 8<<10),
		site + "uploads/wc-logs/index.php":                 "<?php /* nothing */ ?>\n",
		site + "uploads/plugin/readme.php":                 "<?php\n# A note\n?>\nplain text\n",
		site + "wp-rocket-config/example.com.php":          rocketConfig,
		site + "wp-rocket-config/example.com.blog.php":     rocketConfig,
		site + "wp-rocket-config/wp-media-example.com.php": rocketConfig, // a host that starts wp-media-, still WP Rocket's
		// Planted.
		site + "uploads/2026/11/wp-media-cache.php": "<?php @eval($_POST['x']);",
		site + "uploads/2026/12/x.phtml":            "<?php system($_GET['c']);",
		site + "uploads/2026/12/shell.PHP5":         "<?php echo 1;",
		site + "uploads/a/b/c/d/e/f/g/deep.php":     "<?php echo 1;", // 7 below uploads
		site + "uploads/attr.php":                   "<?php #[A] system($_GET['c']);",
		site + "uploads/die.php":                    "<?php die(`id`);",
		site + "uploads/big.php":                    "<?php // " + strings.Repeat("x", 8<<10) + "\n",
		site + "wp-media-loader.php":                "<?php include 'x';",
		site + "wp-rocket-config/wp-media-x.php":    "<?php eval($_POST[0]);",
		site + "wp-rocket-config/backdoor.php":      "<?php eval($_POST[0]);",
		// Not reported: too deep, not PHP, an ordinary wp-content file.
		site + "uploads/a/b/c/d/e/f/g/h/i/deeper.php": "<?php echo 1;",
		site + "uploads/2026/12/notes.txt":            "<?php echo 1;",
		site + "advanced-cache.php":                   "<?php echo 1;",
		// Another site found as an application directory.
		"srv/blog/wp-content/uploads/2025/01/up.php": "<?php echo 1;",
	})
	// A link out of uploads is not followed.
	if err := os.MkdirAll(filepath.Join(root, "opt/elsewhere"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, "opt/elsewhere/linked.php"), []byte("<?php echo 1;"), 0o644)
	os.Symlink(filepath.Join(root, "opt/elsewhere"), filepath.Join(root, site, "uploads/link"))

	s := Host(context.Background(), root, []string{"srv/blog"})
	got := plantedFindings(s)
	want := map[string]string{
		"/var/www/html/wp-content/uploads/2026/11/wp-media-cache.php": RuleWPUploadsPHP,
		"/var/www/html/wp-content/uploads/2026/12/x.phtml":            RuleWPUploadsPHP,
		"/var/www/html/wp-content/uploads/2026/12/shell.PHP5":         RuleWPUploadsPHP,
		"/var/www/html/wp-content/uploads/a/b/c/d/e/f/g/deep.php":     RuleWPUploadsPHP,
		"/var/www/html/wp-content/uploads/attr.php":                   RuleWPUploadsPHP,
		"/var/www/html/wp-content/uploads/die.php":                    RuleWPUploadsPHP,
		"/var/www/html/wp-content/uploads/big.php":                    RuleWPUploadsPHP,
		"/var/www/html/wp-content/wp-media-loader.php":                RuleWPRocketPlantedPHP,
		"/var/www/html/wp-content/wp-rocket-config/wp-media-x.php":    RuleWPRocketPlantedPHP,
		"/var/www/html/wp-content/wp-rocket-config/backdoor.php":      RuleWPRocketPlantedPHP,
		"/srv/blog/wp-content/uploads/2025/01/up.php":                 RuleWPUploadsPHP,
	}
	for p, rule := range want {
		f, ok := got[p]
		if !ok {
			t.Errorf("%s not reported", p)
			continue
		}
		if f.Rule != rule || f.Category != model.ConfigAttackTool || !strings.Contains(f.Fix, "delete "+p) {
			t.Errorf("%s: %+v", p, f)
		}
		if len(f.Fingerprint) != 32 || len(f.Why) > model.MaxFieldLen || len(f.Fix) > model.MaxFieldLen || len(f.Title) > model.MaxShortField {
			t.Errorf("field limits: %+v", f)
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("reported %s, which runs nothing or is not planted", p)
		}
	}
	if f := got["/var/www/html/wp-content/wp-rocket-config/backdoor.php"]; f.Severity != "medium" {
		t.Errorf("a non-config file in wp-rocket-config: severity %q, want medium", f.Severity)
	}
	for _, p := range []string{"/var/www/html/wp-content/wp-rocket-config/wp-media-x.php", "/var/www/html/wp-content/uploads/die.php"} {
		if got[p].Severity != "high" {
			t.Errorf("%s: severity %q, want high", p, got[p].Severity)
		}
	}
	if !strings.Contains(got["/var/www/html/wp-content/uploads/2026/11/wp-media-cache.php"].Why, "WP Rocket attack") {
		t.Error("a wp-media- file in uploads should name the WP Rocket attack")
	}
	if RuleDoc(RuleWPUploadsPHP) != WPPlantedPHPDoc || RuleDoc(RuleWPRocketPlantedPHP) != WPPlantedPHPDoc {
		t.Error("doc link")
	}
	if !s.Complete {
		t.Errorf("scan not complete: %s", s.Reason)
	}
	b := model.NewBatch(model.Collector{ID: "linux"}, model.AssetRef{Kind: model.AssetHost, Name: "h"})
	b.ConfigFindings = s
	if err := b.Validate(); err != nil && strings.Contains(err.Error(), "config_findings") {
		t.Errorf("batch validation: %v", err)
	}
}

func TestPHPRunsNothing(t *testing.T) {
	for _, c := range []struct {
		src   string
		whole bool
		want  bool
	}{
		{"", true, true},
		{"<?php\n// Silence is golden.\n", true, true},
		{"\xef\xbb\xbf<?php /* x */", true, true},
		{"<?php // x", false, false}, // more may follow
		{"<?php exit;", false, true},
		{"<?php die('no');", false, true},
		{"<?php\n# guard\nexit(0); ?>data", false, true},
		{"<?php die(`id`);", true, false},
		{"<?php exit(system('id'));", true, false},
		{"<?php die(\"$x\");", true, false},
		{"<?php #[A] system('id');", true, false},
		{"<?php #[A]\nexit;", true, false},
		{"<?php /* open", true, false},
		{"plain text", true, true},
		{"text <?= 1 ?>", true, false},
		{"<?php ?>text<?php echo 1;", true, false},
		{"<?php echo 1;", true, false},
	} {
		if got := phpRunsNothing([]byte(c.src), c.whole); got != c.want {
			t.Errorf("phpRunsNothing(%q, %v) = %v, want %v", c.src, c.whole, got, c.want)
		}
	}
}

// The findings per host are bounded, and a walk that stops says so.
func TestWPPlantedPHPLimit(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"}
	for i := 0; i < maxWPPlantedFound+5; i++ {
		files[fmt.Sprintf("var/www/html/wp-content/uploads/s%03d.php", i)] = "<?php echo 1;"
	}
	writeTree(t, root, files)
	s := Host(context.Background(), root, nil)
	if n := len(plantedFindings(s)); n != maxWPPlantedFound {
		t.Errorf("%d findings, want %d", n, maxWPPlantedFound)
	}
	if s.Complete || !strings.Contains(s.Reason, "planted PHP") {
		t.Errorf("a stopped walk must be incomplete: %v %q", s.Complete, s.Reason)
	}
}

// The bound covers every folder the check reads, not only uploads: files
// sprayed into wp-content or wp-rocket-config (the attack writes there too)
// must not fill the host's list and push out every other finding.
func TestWPPlantedPHPLimitOutsideUploads(t *testing.T) {
	for _, dir := range []string{"wp-content", "wp-content/wp-rocket-config"} {
		root := t.TempDir()
		files := map[string]string{"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"}
		for i := 0; i < maxWPPlantedFound+5; i++ {
			files[fmt.Sprintf("var/www/html/%s/wp-media-%03d.php", dir, i)] = "<?php echo 1;"
		}
		writeTree(t, root, files)
		s := Host(context.Background(), root, nil)
		if n := len(plantedFindings(s)); n != maxWPPlantedFound {
			t.Errorf("%s: %d findings, want %d", dir, n, maxWPPlantedFound)
		}
		if s.Complete || !strings.Contains(s.Reason, "planted PHP") {
			t.Errorf("%s: a stopped walk must be incomplete: %v %q", dir, s.Complete, s.Reason)
		}
	}
}

// A finding names the site's WP Rocket release and whether it has the
// CVE-2026-125812 fix; a release that cannot be read is said to be unknown,
// never fixed, and a site without WP Rocket gets no claim about it.
func TestWPPlantedPHPNamesWPRocketRelease(t *testing.T) {
	header := func(v string) string {
		return "<?php\n/**\n * Plugin Name: WP Rocket\n * Version: " + v + "\n */\ndefined( 'ABSPATH' ) || exit;\n" +
			"define( 'WP_ROCKET_VERSION', '" + v + "' );\n"
	}
	for _, c := range []struct {
		name, main, want, not string
	}{
		{"open", header("3.24.1"), "WP Rocket 3.24.1 is installed on this site, before 3.24.2", "has the fix"},
		{"old line", header("3.9"), "WP Rocket 3.9 is installed on this site, before 3.24.2", "has the fix"},
		{"fixed", header("3.24.2"), "WP Rocket 3.24.2 is installed on this site and has the fix", "before 3.24.2:"},
		{"later", header("3.25.0.1"), "WP Rocket 3.25.0.1 is installed on this site and has the fix", "before 3.24.2:"},
		{"header only", "<?php\n/*\nPlugin Name: WP Rocket\nVersion: 3.20.4\n*/\n", "WP Rocket 3.20.4 is installed", "has the fix"},
		{"unreadable", "<?php\n// no version here\n", "its release could not be read", "has the fix"},
		{"dev build", header("3.25-beta1"), "its release could not be read", "has the fix"},
		{"absent", "", "", "WP Rocket 3"},
	} {
		root := t.TempDir()
		files := map[string]string{
			"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
			"var/www/html/wp-content/uploads/2026/12/x.php":         "<?php system($_GET['c']);",
			"var/www/html/wp-content/wp-media-loader.php":           "<?php include 'x';",
			"var/www/html/wp-content/wp-rocket-config/backdoor.php": "<?php eval($_POST[0]);",
			"var/www/html/wp-content/plugins/akismet/akismet.php":   "<?php\n/* Version: 5.3 */\n",
		}
		if c.main != "" {
			files["var/www/html/wp-content/plugins/wp-rocket/wp-rocket.php"] = c.main
		}
		writeTree(t, root, files)
		got := plantedFindings(Host(context.Background(), root, nil))
		if len(got) != 3 {
			t.Fatalf("%s: %d findings, want 3: %+v", c.name, len(got), got)
		}
		for p, f := range got {
			if c.want != "" && !strings.Contains(f.Why, c.want) {
				t.Errorf("%s: %s: why %q does not say %q", c.name, p, f.Why, c.want)
			}
			if strings.Contains(f.Why, c.not) {
				t.Errorf("%s: %s: why %q says %q", c.name, p, f.Why, c.not)
			}
			if len(f.Why) > model.MaxFieldLen {
				t.Errorf("%s: why over the field limit", c.name)
			}
		}
	}
}

func TestDottedLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"3.24.1", "3.24.2", true}, {"3.24.2", "3.24.2", false}, {"3.24", "3.24.2", true},
		{"3.24.2.0", "3.24.2", false}, {"3.100", "3.24.2", false}, {"2.99.99", "3.24.2", true},
	} {
		if got := dottedLess(c.a, c.b); got != c.want {
			t.Errorf("dottedLess(%s, %s) = %v", c.a, c.b, got)
		}
	}
}
