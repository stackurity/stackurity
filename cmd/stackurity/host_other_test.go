//go:build !windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/collect/apps"
	"github.com/stackurity/stackurity/internal/model"
)

func TestReportableApp(t *testing.T) {
	libs := []model.Observation{{Purl: "pkg:npm/jquery@2.2.1"}}
	gap := []model.CoverageItem{{Scope: apps.PermissionScope + "/opt/tool", Status: "partial"}}
	for _, c := range []struct {
		name     string
		app      apps.App
		explicit bool
		by       string
		want     bool
	}{
		{"explicit, empty", apps.App{}, true, "", true},
		{"discovered with libraries", apps.App{Observations: libs}, false, "index.php", true},
		{"discovered, empty", apps.App{}, false, "package.json", false},
		// A vendor tool under /opt with one root-only directory.
		{"discovered, empty, some files unreadable", apps.App{Coverage: gap}, false, "package.json", false},
		{"discovered, directory unreadable", apps.App{Coverage: gap, Unreadable: true}, false, "nginx:/etc/nginx/conf.d/x.conf", true},
		{"discovered as unreadable", apps.App{}, false, "unreadable", true},
		// A Tomcat web application whose JARs no stack pack read: sent with
		// that gap, not left out as empty.
		{"Java web application, JARs not read", apps.App{Coverage: []model.CoverageItem{{Scope: apps.JavaLibrariesScope + "/var/lib/tomcat10/webapps/shop/WEB-INF/lib",
			Status: "unsupported"}}}, false, "WEB-INF", true},
		{"Java web application, nothing found", apps.App{}, false, "WEB-INF", false},
	} {
		if got := reportable(c.app, c.explicit, c.by); got != c.want {
			t.Errorf("%s: reportable = %v", c.name, got)
		}
	}
}

// The agent's application collection on a host whose only application is
// a compiled front-end build (a Flutter web app in /var/www/chat, a Vite
// build): its components are reported, and what cannot be identified is
// coverage rather than an application with no components.
func TestAgentReportsCompiledBundles(t *testing.T) {
	root := t.TempDir()
	write := func(p, data string) {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/os-release", "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n")
	write("var/lib/dpkg/status", "")
	write("var/www/chat/index.html", `<!DOCTYPE html><html><body><script src="flutter_bootstrap.js" async></script></body></html>`)
	write("var/www/chat/flutter_bootstrap.js", `_flutter.buildConfig = {"engineRevision":"18818009497c581ede5d8a3b8b833b81d00cebb7","builds":[{"compileTarget":"dart2js","renderer":"canvaskit","mainJsPath":"main.dart.js"}]};`)
	write("var/www/chat/main.dart.js", "(function dartProgram(){function copyProperties(a,b){}})()\n")
	write("var/www/chat/canvaskit/canvaskit.wasm", "\x00asm")
	write("srv/dash/index.html", `<!doctype html><script type="module" src="/assets/index-Dk53Pw_R.js"></script>`)
	write("srv/dash/assets/index-Dk53Pw_R.js", "e.useTransition=function(){return T.H.useTransition()},e.version=`19.1.0`;var q={bundleType:0,version:`19.1.0`,rendererPackageName:`react-dom`};")
	write("srv/own/assets/app-1a2b3c4d.js", `(()=>{var __webpack_modules__={1:()=>{const cfg={name:"React dashboard",version:"18.2.0"}}}})();`)

	collect, err := hostCollector(&hostOptions{root: root, appDirs: []string{"/var/www/chat", "/srv/dash", "/srv/own"}})
	if err != nil {
		t.Fatal(err)
	}
	batches, err := collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	apps := map[string]*model.ObservationBatch{}
	for _, b := range batches {
		if err := b.Validate(); err != nil {
			t.Fatalf("%s: %v", b.Asset.Name, err)
		}
		if d := b.Asset.Attributes["app_dir"]; d != "" {
			apps[d] = b
		}
	}
	has := func(dir, purl string) bool {
		for _, o := range apps[dir].Observations {
			if o.Purl == purl {
				return true
			}
		}
		return false
	}
	scope := func(dir, scope string) model.CoverageItem {
		for _, c := range apps[dir].Coverage {
			if c.Scope == scope {
				return c
			}
		}
		return model.CoverageItem{}
	}
	if len(apps) != 3 {
		t.Fatalf("applications = %v", apps)
	}
	if !has("/var/www/chat", "pkg:generic/flutter-engine@18818009497c581ede5d8a3b8b833b81d00cebb7") || scope("/var/www/chat", "flutter:/var/www/chat").Status != "partial" {
		t.Errorf("chat = %+v %+v", apps["/var/www/chat"].Observations, apps["/var/www/chat"].Coverage)
	}
	if !has("/srv/dash", "pkg:npm/react@19.1.0") || !has("/srv/dash", "pkg:npm/react-dom@19.1.0") {
		t.Errorf("dash = %+v", apps["/srv/dash"].Observations)
	}
	if len(apps["/srv/own"].Observations) != 0 || scope("/srv/own", "bundles:/srv/own").Status != "unsupported" {
		t.Errorf("own = %+v %+v", apps["/srv/own"].Observations, apps["/srv/own"].Coverage)
	}
}

// An application's own version (its package.json) is reported as an
// attribute, for "only a ghost 6.52.0 upgrade changes it".
func TestAppBatchVersion(t *testing.T) {
	host := model.AssetRef{Kind: model.AssetHost, Name: "blog", Identifiers: []model.Identifier{{Scheme: "machine-id", Value: "m"}}}
	b := appBatch(apps.App{Dir: "/var/www/ghost/versions/6.52.0", Name: "ghost", Version: "6.52.0"}, host, "linux-apps")
	if b.Asset.Attributes["app_version"] != "6.52.0" || b.Asset.Name != "ghost on blog" {
		t.Errorf("asset %+v", b.Asset)
	}
	if b = appBatch(apps.App{Dir: "/srv/site", Name: "site"}, host, "linux-apps"); b.Asset.Attributes["app_version"] != "" {
		t.Errorf("no version, no attribute: %+v", b.Asset.Attributes)
	}
	if _, ok := b.Asset.Attributes["app_version"]; ok {
		t.Error("an empty app_version is left out")
	}
}

// A release layout served as current/ and as releases/ (commmerce-ui's
// nginx aliases) is one application, keyed and named by its own directory,
// so a deploy (a new release) keeps the same asset and the old releases are
// not counted.
func TestAgentReleaseLayoutIsOneApplication(t *testing.T) {
	root := t.TempDir()
	write := func(p, data string) {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/os-release", "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n")
	write("var/lib/dpkg/status", "")
	for _, rel := range []string{"20261120184023-5e3735d", "20261121142525-31944f9"} {
		d := "var/www/ui/releases/" + rel + "/flutter/"
		write(d+"index.html", `<!DOCTYPE html><html><body><script src="flutter_bootstrap.js" async></script></body></html>`)
		write(d+"flutter_bootstrap.js", `_flutter.buildConfig = {"engineRevision":"18818009497c581ede5d8a3b8b833b81d00cebb7","builds":[{"compileTarget":"dart2js","renderer":"canvaskit","mainJsPath":"main.dart.js"}]};`)
		write(d+"main.dart.js", "(function dartProgram(){function copyProperties(a,b){}})()\n")
	}
	if err := os.Symlink("/var/www/ui/releases/20261121142525-31944f9", filepath.Join(root, "var/www/ui/current")); err != nil {
		t.Fatal(err)
	}
	collect, err := hostCollector(&hostOptions{root: root, appDirs: []string{"/var/www/ui/releases", "/var/www/ui/current"}})
	if err != nil {
		t.Fatal(err)
	}
	batches, err := collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var app []*model.ObservationBatch
	for _, b := range batches {
		if b.Asset.Kind == model.AssetApplication {
			app = append(app, b)
		}
	}
	if len(app) != 1 {
		t.Fatalf("applications = %d", len(app))
	}
	a := app[0].Asset
	if a.Identifiers[0].Value != "/var/www/ui" || a.Name != "ui on "+a.Attributes["host"] || a.Attributes["app_home"] != "/var/www/ui" ||
		a.Attributes["app_dir"] != "/var/www/ui/releases/20261121142525-31944f9" {
		t.Errorf("asset %+v", a)
	}
	engines := 0
	for _, o := range app[0].Observations {
		if strings.HasPrefix(o.Purl, "pkg:generic/flutter-engine@") {
			engines++
		}
	}
	if engines != 1 {
		t.Errorf("flutter engines = %d, want the current release's only", engines)
	}
}

// TestHostCollectorMCPServers: the MCP servers configured on a host are
// the host's components, on the software batch, with the coverage line.
func TestHostCollectorMCPServers(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/os-release", "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n")
	write("var/lib/dpkg/status", "")
	write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
	write("root/.claude.json", `{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2026.1.14", "/srv"]}}}`)

	collect, err := hostCollector(&hostOptions{root: root})
	if err != nil {
		t.Fatal(err)
	}
	batches, err := collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var found *model.Observation
	var cov model.CoverageItem
	for _, b := range batches {
		if err := b.Validate(); err != nil {
			t.Fatalf("%s: %v", b.Collector.ID, err)
		}
		for i, o := range b.Observations {
			if o.Purl == "pkg:npm/%40modelcontextprotocol/server-filesystem@2026.1.14" {
				found = &b.Observations[i]
				if b.Asset.Kind != model.AssetHost {
					t.Errorf("MCP server on a %s batch, want the host's", b.Asset.Kind)
				}
			}
		}
		for _, c := range b.Coverage {
			if c.Scope == "mcp:servers" {
				cov = c
			}
		}
	}
	if found == nil || found.Location != "/root/.claude.json" || found.Evidence["mcp_server"] != "fs" {
		t.Fatalf("MCP server not listed as a host component: %+v", found)
	}
	if cov.Status != "checked" {
		t.Errorf("coverage = %+v", cov)
	}
}
