package vendorbuilds

import (
	"regexp"
	"strings"
	"testing"
)

func TestDefaultParses(t *testing.T) {
	c := Default()
	if c.Version() == "" || len(c.Products()) < 10 {
		t.Fatalf("catalogue %q with %d products", c.Version(), len(c.Products()))
	}
}

func TestIdentify(t *testing.T) {
	c := Default()
	for _, tc := range []struct {
		typ, name, want string
		rank            int
	}{
		{"deb", "nginx", "nginx", 0},
		{"rpm", "nginx", "nginx", 1},
		{"apk", "nginx", "nginx", 2},
		{"deb", "nodejs", "nodejs", 0},
		{"deb", "postgresql-16", "postgresql", 0},
		{"deb", "postgresql-client-16", "postgresql", 2},
		{"rpm", "postgresql16-server", "postgresql", 1},
		{"deb", "php8.3-common", "php", 0},
		{"deb", "php8.3-fpm", "php", 1},
		{"deb", "php8.3-mysql", "php", 3},
		{"rpm", "php-common", "php", 4},
		{"rpm", "php83-php-common", "php", 6},
		{"deb", "redis-server", "redis", 0},
		{"rpm", "MariaDB-server", "mariadb", 1},
		{"deb", "mysql-community-server", "mysql", 0},
		{"deb", "vault", "vault", 0},
		{"deb", "docker-ce", "docker-engine", 0},
		{"rpm", "docker-ce", "docker-engine", 1},
		{"deb", "docker-ce-cli", "docker-engine", 2},
		{"deb", "docker-ce-rootless-extras", "docker-engine", 4},
		{"deb", "containerd.io", "containerd", 0},
		{"rpm", "containerd.io", "containerd", 1},
		{"deb", "puppet-agent", "puppet", 0},
		{"rpm", "puppet-agent", "puppet", 1},
		{"deb", "plexmediaserver", "plex-media-server", 0},
		{"rpm", "plexmediaserver", "plex-media-server", 1},
		{"deb", "onlyoffice-communityserver", "onlyoffice-workspace", 0},
		{"rpm", "onlyoffice-communityserver", "onlyoffice-workspace", 1},
		{"deb", "grafana", "grafana", 0},
		{"rpm", "grafana", "grafana", 1},
		{"deb", "grafana-enterprise", "grafana", 2},
		{"rpm", "grafana-enterprise", "grafana", 3},
		{"rpm", "acronis-backup-cpanel", "acronis-backup-cpanel", 0},
		{"deb", "acronis-backup-cpanel", "acronis-backup-cpanel", 1},
		// Not the product's own version, or not listed.
		{"deb", "php8.3-redis", "", 0},
		{"deb", "php8.3-xdebug", "", 0},
		{"deb", "libpq5", "", 0},
		{"deb", "nginx-module-njs", "", 0},
		{"deb", "docker.io", "", 0},
		{"deb", "containerd", "", 0},
		{"deb", "containerdXio", "", 0},
		{"deb", "docker-compose-plugin", "", 0},
		{"deb", "docker-buildx-plugin", "", 0},
		{"deb", "puppetserver", "", 0},
		{"deb", "openvox-agent", "", 0},
		{"rpm", "puppet", "", 0},
		{"deb", "plexmediaserver-beta", "", 0},
		{"deb", "plex-media-player", "", 0},
		{"deb", "onlyoffice-documentserver", "", 0},
		{"deb", "onlyoffice-xmppserver", "", 0},
		{"deb", "onlyoffice-controlpanel", "", 0},
		// Grafana Labs' other packages have releases of their own.
		{"deb", "grafana-agent", "", 0},
		{"deb", "grafana-agent-flow", "", 0},
		{"rpm", "grafana-image-renderer", "", 0},
	} {
		p, rank := c.Identify(tc.typ, tc.name)
		got := ""
		if p != nil {
			got = p.ID
		}
		if got != tc.want || (p != nil && rank != tc.rank) {
			t.Errorf("Identify(%s, %s) = %q rank %d, want %q rank %d", tc.typ, tc.name, got, rank, tc.want, tc.rank)
		}
	}
}

func TestUpstreamVersion(t *testing.T) {
	c := Default()
	for _, tc := range []struct{ product, installed, want string }{
		{"nginx", "1.26.2-1~jammy", "1.26.2"},
		{"nginx", "1.26.2-1.el9.ngx", "1.26.2"},
		{"nodejs", "20.18.0-1nodesource1", "20.18.0"},
		{"postgresql", "16.4-1.pgdg22.04+1", "16.4"},
		{"php", "8.3.13-1+ubuntu22.04.1+deb.sury.org+1", "8.3.13"},
		{"php", "8.3.13-1.el9.remi", "8.3.13"},
		{"redis", "6:7.4.1-1rl1~jammy1", "7.4.1"},
		{"mariadb", "1:11.4.3+maria~ubu2404", "11.4.3"},
		{"mariadb", "11.4.3-1.el9", "11.4.3"},
		{"mysql", "8.0.39-1ubuntu22.04", "8.0.39"},
		{"elasticsearch", "8.15.2", "8.15.2"},
		{"consul", "1.20.1-1", "1.20.1"},
		{"docker-engine", "5:29.9.3-1~ubuntu.24.04~noble", "29.9.3"},
		{"docker-engine", "29.9.3-1.el9", "29.9.3"},
		{"containerd", "2.4.2-3~ubuntu.24.04~noble", "2.4.2"},
		{"containerd", "2.4.2-4.el9", "2.4.2"},
		{"puppet", "8.10.0-1jammy", "8.10.0"},
		{"puppet", "8.10.0-1bookworm", "8.10.0"},
		{"puppet", "8.10.0-1.el9", "8.10.0"},
		{"plex-media-server", "1.43.6.11212-fa660d0cd", "1.43.6.11212"},
		{"plex-media-server", "1.43.3.10861-a2ba2a7a0", "1.43.3.10861"},
		{"onlyoffice-workspace", "12.8.0.1971", "12.8.0.1971"},
		{"onlyoffice-workspace", "12.8.0-701", "12.8.0"},
		{"grafana", "12.0.0", "12.0.0"},
		{"grafana", "12.3.10-1", "12.3.10"},
		{"grafana", "4.1.2-1486989747", "4.1.2"},
		// Grafana's security builds (12.0.0+security-01) fix CVEs NVD records
		// against 12.0.0 itself (CVE-2025-4123): never read as 12.0.0. Nor are
		// the distributions' own builds (RHEL AppStream's grafana).
		{"grafana", "12.0.0-01", ""},
		{"grafana", "11.6.14-04", ""},
		{"grafana", "12.0.0^security_01-1", ""},
		{"grafana", "10.2.6-7.el9_5", ""},
		{"grafana", "0.0.0~test", ""},
		// The Acronis cPanel plugin is matched by its build: one sequence
		// across release lines, so 1.9.4 build 1022 is older than 1.9.3
		// build 1039 (rpm version-release, deb four-part version).
		{"acronis-backup-cpanel", "1.9.3-1040.el7", "1040"},
		{"acronis-backup-cpanel", "1.9.3.1040", "1040"},
		{"acronis-backup-cpanel", "1.9.4-1022.el7", "1022"},
		{"acronis-backup-cpanel", "1.9.4.1022", "1022"},
		{"acronis-backup-cpanel", "1.9.3-1039.el8", "1039"},
		{"acronis-backup-cpanel", "1.9.3", ""},
		{"acronis-backup-cpanel", "1.9.3-1040.el7.test", ""},
		// Editions and pre-releases are not read.
		{"consul", "1.20.1+ent-1", ""},
		{"vault", "1.18.1+ent-1", ""},
		{"nodejs", "23.0.0~rc1-1nodesource1", ""},
		{"nginx", "", ""},
	} {
		got, err := c.Product(tc.product).UpstreamVersion(tc.installed)
		if got != tc.want || (tc.want == "") != (err != nil) {
			t.Errorf("%s %q: %q, %v; want %q", tc.product, tc.installed, got, err, tc.want)
		}
	}
}

// The database query's pattern selects every name Identify reads.
func TestNamePattern(t *testing.T) {
	c := Default()
	re := regexp.MustCompile("(?i)" + c.NamePattern())
	for _, n := range []string{"nginx", "nodejs", "postgresql-16", "postgresql16-server", "php8.3-common", "php83-php-fpm",
		"libapache2-mod-php8.1", "MariaDB-server", "mysql-community-server", "vault", "terraform",
		"docker-ce", "docker-ce-cli", "containerd.io", "puppet-agent", "plexmediaserver", "onlyoffice-communityserver",
		"grafana", "grafana-enterprise"} {
		if !re.MatchString(n) {
			t.Errorf("NamePattern does not select %s", n)
		}
	}
	if re.MatchString("php8.3-redis") || re.MatchString("nginx-extras") || re.MatchString("containerdXio") {
		t.Error("NamePattern selects packages Identify does not read")
	}
}

func TestOwnsCPE(t *testing.T) {
	c := Default()
	node, ngx, vault, dock := c.Product("nodejs"), c.Product("nginx"), c.Product("vault"), c.Product("docker-engine")
	oo := c.Product("onlyoffice-workspace")
	gf := c.Product("grafana")
	for _, tc := range []struct {
		p        *Product
		criteria string
		want     bool
	}{
		{node, "cpe:2.3:a:nodejs:node.js:*:*:*:*:-:*:*:*", true},
		{node, "cpe:2.3:a:nodejs:node.js:*:*:*:*:lts:*:*:*", true},
		{ngx, "cpe:2.3:a:f5:nginx:*:*:*:*:open_source:*:*:*", true},
		{ngx, "cpe:2.3:a:f5:nginx:*:*:*:*:plus:*:*:*", false},
		{vault, "cpe:2.3:a:hashicorp:vault:*:*:*:*:-:*:*:*", true},
		{vault, "cpe:2.3:a:hashicorp:vault:*:*:*:*:enterprise:*:*:*", false},
		{node, "cpe:2.3:a:nodejs:node.js:*:*:*:*:-:windows:*:*", false},
		{node, "cpe:2.3:a:nodejs:node.js:*:*:*:*:-:linux:*:*", true},
		{dock, "cpe:2.3:a:docker:engine:*:*:*:*:*:*:*:*", true},
		{dock, "cpe:2.3:a:mobyproject:moby:*:*:*:*:*:*:*:*", true},
		{dock, "cpe:2.3:a:docker:docker:*:*:*:*:community:*:*:*", true},
		{dock, "cpe:2.3:a:docker:docker:*:*:*:*:enterprise:*:*:*", false},
		{dock, "cpe:2.3:a:docker:docker:*:*:*:*:community:windows:*:*", false},
		{dock, "cpe:2.3:a:mobyproject:moby\\/v2:2.0.0:beta0:*:*:*:*:*:*", false},
		// CVE-2026-142119 (KEV 15 Dec 2026): Workspace is the community_server
		// edition; Document Server and Desktop Editors are not this package.
		{oo, "cpe:2.3:a:onlyoffice:onlyoffice:*:*:*:*:community_server:*:*:*", true},
		{oo, "cpe:2.3:a:onlyoffice:onlyoffice:*:*:*:*:document_server:*:*:*", false},
		{oo, "cpe:2.3:a:onlyoffice:onlyoffice:*:*:*:*:*:*:*:*", false},
		{oo, "cpe:2.3:a:onlyoffice:document_server:*:*:*:*:*:*:*:*", false},
		// CVE-2025-4123 (KEV 16 Dec 2026) names grafana:grafana with no
		// edition; Enterprise-only records and other Grafana Labs products
		// are not these packages' code.
		{gf, "cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*", true},
		{gf, "cpe:2.3:a:grafana:grafana:12.0.0:-:*:*:*:*:*:*", true},
		{gf, "cpe:2.3:a:grafana:grafana:*:*:*:*:-:*:*:*", true},
		{gf, "cpe:2.3:a:grafana:grafana:*:*:*:*:enterprise:*:*:*", false},
		{gf, "cpe:2.3:a:grafana:grafana-image-renderer:*:*:*:*:*:*:*:*", false},
		{gf, "cpe:2.3:a:grafana:agent:*:*:*:*:*:*:*:*", false},
	} {
		if got := tc.p.OwnsCPE(tc.criteria); got != tc.want {
			t.Errorf("%s OwnsCPE(%s) = %v", tc.p.ID, tc.criteria, got)
		}
	}
}

func TestPlatformAllows(t *testing.T) {
	p := Default().Product("php")
	for crit, want := range map[string]bool{
		"cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*":         true,
		"cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*": true,
		"cpe:2.3:o:debian:debian_linux:12.0:*:*:*:*:*:*:*":     true,
		"cpe:2.3:o:fedoraproject:fedora:40:*:*:*:*:*:*:*":      true,
		"cpe:2.3:o:*:*:*:*:*:*:*:*:*:*":                        true,
		"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*":          false,
		"cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*":                false,
		"cpe:2.3:a:sqlite:sqlite:*:*:*:*:*:*:*:*":              false,
	} {
		if got := p.PlatformAllows(crit); got != want {
			t.Errorf("PlatformAllows(%s) = %v", crit, got)
		}
	}
}

func TestParseRejects(t *testing.T) {
	base := `{"schema":1,"version":"t","products":[{"id":"x","label":"X","packages":[PKG],"cpes":["cpe:2.3:a:x:x"],"sources":["s"],"verified":"2026-11-11"VER}]}`
	for name, doc := range map[string]string{
		"unanchored": strings.NewReplacer("PKG", `"deb/x"`, "VER", "").Replace(base),
		"npm":        strings.NewReplacer("PKG", `"^npm/x$"`, "VER", "").Replace(base),
		"no group":   strings.NewReplacer("PKG", `"^deb/x$"`, "VER", `,"version":"^\\d+$"`).Replace(base),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	for _, pkg := range []string{`"^deb/x$"`, `"^apk/x$"`} {
		if _, err := Parse([]byte(strings.NewReplacer("PKG", pkg, "VER", "").Replace(base))); err != nil {
			t.Errorf("valid document with %s: %v", pkg, err)
		}
	}
}

func TestForRuntime(t *testing.T) {
	c := Default()
	p := c.ForRuntime("nginx")
	if p == nil || p.ID != "nginx" || p.RuntimeEdition != "open-source" || p.RuntimeUpdate == "" {
		t.Fatalf("nginx runtime: %+v", p)
	}
	// NVD names nginx Open Source's 2026 records under f5:nginx_open_source.
	if !p.OwnsCPE("cpe:2.3:a:f5:nginx_open_source:*:*:*:*:*:*:*:*") {
		t.Error("f5:nginx_open_source is not read for nginx")
	}
	if p.OwnsCPE("cpe:2.3:a:f5:nginx_plus:*:*:*:*:*:*:*:*") {
		t.Error("NGINX Plus records are read for nginx")
	}
	for _, name := range []string{"python", "haproxy", ""} {
		if c.ForRuntime(name) != nil {
			t.Errorf("%q is matched as a runtime", name)
		}
	}
}

// The Node.js the official node images install in /usr/local, nvm's and a
// tarball's are matched as nodejs.org's release, with no edition asked.
func TestForRuntimeNodejs(t *testing.T) {
	p := Default().ForRuntime("nodejs")
	if p == nil || p.ID != "nodejs" || p.RuntimeEdition != "" || p.RuntimeUpdate == "" {
		t.Fatalf("nodejs runtime: %+v", p)
	}
	if !p.OwnsCPE("cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*") || !p.OwnsCPE("cpe:2.3:a:nodejs:node.js:*:*:*:*:lts:*:*:*") {
		t.Error("nodejs:node.js is not read for Node.js")
	}
	// The release node --version and node_version.h give.
	if v, ok := p.SourceVersion("22.23.1"); !ok || v != "22.23.1" {
		t.Errorf("SourceVersion(22.23.1) = %q %v", v, ok)
	}
}

func TestParseRejectsRuntime(t *testing.T) {
	base := `{"schema":1,"version":"t","products":[` +
		`{"id":"x","label":"X","packages":["^deb/x$"],"cpes":["cpe:2.3:a:x:x"],"sources":["s"],"verified":"2026-11-11"@A@},` +
		`{"id":"y","label":"Y","packages":["^deb/y$"],"cpes":["cpe:2.3:a:y:y"],"sources":["s"],"verified":"2026-11-11"@B@}]}`
	full := `,"runtime":"x","runtime_edition":"open-source","runtime_update":"u"`
	for name, r := range map[string]*strings.Replacer{
		"no update":     strings.NewReplacer("@A@", `,"runtime":"x","runtime_edition":"open-source"`, "@B@", ""),
		"edition alone": strings.NewReplacer("@A@", `,"runtime_edition":"open-source"`, "@B@", ""),
		"bad name":      strings.NewReplacer("@A@", `,"runtime":"X Y","runtime_edition":"e","runtime_update":"u"`, "@B@", ""),
		"listed twice":  strings.NewReplacer("@A@", full, "@B@", full),
	} {
		if _, err := Parse([]byte(r.Replace(base))); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := Parse([]byte(strings.NewReplacer("@A@", full, "@B@", "").Replace(base))); err != nil {
		t.Errorf("valid document: %v", err)
	}
	// A product with no other editions needs no runtime_edition.
	if _, err := Parse([]byte(strings.NewReplacer("@A@", `,"runtime":"x","runtime_update":"u"`, "@B@", "").Replace(base))); err != nil {
		t.Errorf("runtime without an edition: %v", err)
	}
}

func TestForRuntimePHP(t *testing.T) {
	c := Default()
	p := c.ForRuntime("php")
	if p == nil || p.ID != "php" || p.RuntimeEdition != "" || p.RuntimeUpdate == "" {
		t.Fatalf("php runtime: %+v", p)
	}
	if !p.OwnsCPE("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*") {
		t.Error("php:php is not read for PHP")
	}
	// The release the official php images and php -v print.
	if v, ok := p.SourceVersion("8.3.35"); !ok || v != "8.3.35" {
		t.Errorf("SourceVersion(8.3.35) = %q %v", v, ok)
	}
	if line := p.Line("8.3.35"); line != "8.3" {
		t.Errorf("Line(8.3.35) = %q, want 8.3", line)
	}
}

// A product its vendor ships no packages of is listed for its runtime
// alone; with neither, it is refused.
func TestParseRuntimeOnly(t *testing.T) {
	doc := `{"schema":1,"version":"v","description":"d","products":[{"id":"x","label":"X","packages":[],"cpes":["cpe:2.3:a:x:x"],"sources":["s"],"verified":"2026-11-25"@A@}]}`
	if _, err := Parse([]byte(strings.Replace(doc, "@A@", `,"runtime":"x","runtime_edition":"apache","runtime_update":"u"`, 1))); err != nil {
		t.Errorf("runtime-only product: %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(doc, "@A@", "", 1))); err == nil || !strings.Contains(err.Error(), "packages or a runtime") {
		t.Errorf("product with neither packages nor a runtime: %v", err)
	}
}

func TestForRuntimeTomcat(t *testing.T) {
	c := Default()
	p := c.ForRuntime("tomcat")
	if p == nil || p.ID != "tomcat" || p.RuntimeEdition != "apache" || p.RuntimeUpdate == "" || len(p.Packages) != 0 {
		t.Fatalf("tomcat runtime: %+v", p)
	}
	if !p.OwnsCPE("cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*") {
		t.Error("apache:tomcat is not read for Tomcat")
	}
	// No package is identified as Tomcat: the distributions' tomcat
	// packages keep their own advisories.
	for _, name := range []string{"tomcat10", "tomcat9", "tomcat"} {
		for _, typ := range []string{"deb", "rpm"} {
			if q, _ := c.Identify(typ, name); q != nil {
				t.Errorf("%s/%s identified as %s", typ, name, q.ID)
			}
		}
	}
	if v, ok := p.SourceVersion("10.1.62"); !ok || v != "10.1.62" || p.Line(v) != "10.1" {
		t.Errorf("SourceVersion(10.1.62) = %q %v, line %q", v, ok, p.Line(v))
	}
	if _, ok := p.SourceVersion("11.0.0:milestone20"); ok {
		t.Error("a milestone CPE version must not be read")
	}
}

func TestForRuntimeApacheHTTPServer(t *testing.T) {
	c := Default()
	p := c.ForRuntime("apache-http-server")
	if p == nil || p.ID != "apache-http-server" || p.RuntimeEdition != "apache" || p.RuntimeUpdate == "" || len(p.Packages) != 0 {
		t.Fatalf("apache-http-server runtime: %+v", p)
	}
	if !p.OwnsCPE("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*") {
		t.Error("apache:http_server is not read for Apache httpd")
	}
	// No package is identified as Apache httpd: the distributions' apache2
	// and httpd packages keep their own advisories.
	for _, name := range []string{"apache2", "apache2-bin", "httpd", "httpd-core"} {
		for _, typ := range []string{"deb", "rpm", "apk"} {
			if q, _ := c.Identify(typ, name); q != nil {
				t.Errorf("%s/%s identified as %s", typ, name, q.ID)
			}
		}
	}
	if v, ok := p.SourceVersion("2.4.71"); !ok || v != "2.4.71" || p.Line(v) != "2.4" {
		t.Errorf("SourceVersion(2.4.71) = %q %v, line %q", v, ok, p.Line(v))
	}
}

// A curated_only product lists no CPEs (NVD's records are not read for
// it) and is read from packages; every other product needs CPEs.
func TestParseCuratedOnly(t *testing.T) {
	doc := func(extra string) string {
		return `{"schema":1,"version":"t","products":[{"id":"x","label":"X","packages":["^deb/x$"],"sources":["s"],"verified":"2026-12-20"` + extra + `}]}`
	}
	c, err := Parse([]byte(doc(`,"cpes":[],"curated_only":true,"vendor_only":"X's repository"`)))
	if err != nil {
		t.Fatalf("curated_only product: %v", err)
	}
	if p := c.Product("x"); !p.CuratedOnly || p.VendorOnly != "X's repository" || len(p.CPEList()) != 0 {
		t.Errorf("parsed %+v", p)
	}
	for name, extra := range map[string]string{
		"no CPEs":              `,"cpes":[]`,
		"curated_only + CPEs":  `,"cpes":["cpe:2.3:a:x:x"],"curated_only":true`,
		"curated_only runtime": `,"cpes":[],"curated_only":true,"runtime":"x","runtime_update":"u"`,
	} {
		if _, err := Parse([]byte(doc(extra))); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	p := Default().Product("acronis-backup-cpanel")
	if p == nil || !p.CuratedOnly || p.VendorOnly == "" {
		t.Fatalf("acronis-backup-cpanel: %+v", p)
	}
}

// mailcow builds SOGo and SOPE from source into its own sogo image, so no
// package names them: the image is identified by its repository and its
// release read from the tag, revision included.
func TestForImageMailcowSOGo(t *testing.T) {
	c := Default()
	for _, ref := range []string{
		"ghcr.io/mailcow/sogo:5.12.14-1",
		"GHCR.IO/mailcow/sogo:5.12.14-1",
		"mailcow/sogo:1.133",
		"docker.io/mailcow/sogo:1.133",
		"index.docker.io/mailcow/sogo:1.133",
		"ghcr.io/mailcow/sogo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"ghcr.io/mailcow/sogo",
	} {
		repo, _, _ := SplitImageRef(ref)
		if p := c.ForImage(repo); p == nil || p.ID != "mailcow-sogo" || !p.CuratedOnly || p.Update == "" || p.VendorOnly == "" {
			t.Errorf("ForImage(%q from %q) = %+v", repo, ref, p)
		}
	}
	// Other mailcow images, lookalike repositories and other registries.
	for _, ref := range []string{
		"ghcr.io/mailcow/dovecot:2.3.21.1-7",
		"ghcr.io/mailcow/nginx:1.03",
		"ghcr.io/mailcow/sogo-fake:5.12.14-1",
		"ghcr.io/evil/sogo:5.12.14-1",
		"mailcow/sogo-fake:5.12.14-1",
		"evil/mailcow/sogo:5.12.14-1",
		"registry.example.com/mailcow/sogo:5.12.14-1",
		"localhost:5000/mailcow/sogo:5.12.14-1",
		"ghcr.io/mailcow/sogo/extra:5.12.14-1",
		"sogo:5.12.14-1",
		"alinto/sogo:5.12.14",
		"",
	} {
		repo, _, _ := SplitImageRef(ref)
		if p := c.ForImage(repo); p != nil {
			t.Errorf("ForImage(%q from %q) = %s, want none", repo, ref, p.ID)
		}
	}
}

func TestSplitImageRef(t *testing.T) {
	for _, tc := range []struct{ ref, repo, tag, digest string }{
		{"ghcr.io/mailcow/sogo:5.12.14-1", "ghcr.io/mailcow/sogo", "5.12.14-1", ""},
		{"mailcow/sogo:latest", "mailcow/sogo", "latest", ""},
		{"docker.io/mailcow/sogo:1.133", "mailcow/sogo", "1.133", ""},
		{"localhost:5000/mailcow/sogo:5.12.14-1", "localhost:5000/mailcow/sogo", "5.12.14-1", ""},
		{"localhost:5000/mailcow/sogo", "localhost:5000/mailcow/sogo", "", ""},
		{"ghcr.io/mailcow/sogo@sha256:abc", "ghcr.io/mailcow/sogo", "", "sha256:abc"},
		{"ghcr.io/mailcow/sogo:5.12.14-2@sha256:abc", "ghcr.io/mailcow/sogo", "5.12.14-2", "sha256:abc"},
		{"<none>:<none>", "", "", ""},
		{"<none>@<none>", "", "", ""},
		{"", "", "", ""},
	} {
		repo, tag, digest := SplitImageRef(tc.ref)
		if repo != tc.repo || tag != tc.tag || digest != tc.digest {
			t.Errorf("SplitImageRef(%q) = %q %q %q, want %q %q %q", tc.ref, repo, tag, digest, tc.repo, tc.tag, tc.digest)
		}
	}
}

// The "-N" revision counts: 5.12.14-2 carries mailcow's patched SOPE and
// 5.12.14-1 does not, though both are SOGo 5.12.14. A tag that is not a
// release (latest, nightly, a branch) is refused, never read as one.
func TestImageVersion(t *testing.T) {
	p := Default().Product("mailcow-sogo")
	if p == nil {
		t.Fatal("mailcow-sogo is not catalogued")
	}
	for tag, want := range map[string]string{"5.12.14-1": "5.12.14-1", "5.12.14-2": "5.12.14-2", "5.12.15-1": "5.12.15-1", "5.12.9-3": "5.12.9-3"} {
		if got, err := p.ImageVersion(tag); err != nil || got != want {
			t.Errorf("ImageVersion(%q) = %q, %v; want %q", tag, got, err, want)
		}
	}
	for _, tag := range []string{"", "latest", "nightly", "master", "5.12.14", "5.12.14-1-rc1", "v5.12.14-1", "1.133", "5.12.14-1a"} {
		if got, err := p.ImageVersion(tag); err == nil {
			t.Errorf("ImageVersion(%q) = %q, want an error", tag, got)
		}
	}
	// An image product is matched by its image alone.
	if len(p.Packages) != 0 || p.Runtime != "" || len(p.CPEList()) != 0 {
		t.Errorf("mailcow-sogo lists packages, a runtime or CPEs: %+v", p)
	}
}

func TestParseImages(t *testing.T) {
	doc := func(extra string) string {
		return `{"schema":1,"version":"t","products":[{"id":"x","label":"X","packages":[],"sources":["s"],"verified":"2027-01-02","version":"^(\\d+\\.\\d+-\\d+)$"` + extra + `}]}`
	}
	if _, err := Parse([]byte(doc(`,"cpes":[],"curated_only":true,"images":["^ghcr\\.io/x/x$"],"vendor_only":"X's images"`))); err != nil {
		t.Errorf("image product: %v", err)
	}
	for name, extra := range map[string]string{
		"not anchored":     `,"cpes":[],"curated_only":true,"images":["ghcr\\.io/x/x"],"vendor_only":"X's images"`,
		"no namespace":     `,"cpes":[],"curated_only":true,"images":["^x$"],"vendor_only":"X's images"`,
		"no vendor":        `,"cpes":[],"curated_only":true,"images":["^ghcr\\.io/x/x$"]`,
		"bad pattern":      `,"cpes":[],"curated_only":true,"images":["^ghcr\\.io/x/(x$"],"vendor_only":"X's images"`,
		"with a runtime":   `,"cpes":[],"curated_only":true,"images":["^ghcr\\.io/x/x$"],"vendor_only":"X's images","runtime":"x","runtime_update":"u"`,
		"neither":          `,"cpes":[],"curated_only":true`,
		"not curated only": `,"cpes":["cpe:2.3:a:x:x"],"images":["^ghcr\\.io/x/x$"],"vendor_only":"X's images"`,
	} {
		if _, err := Parse([]byte(doc(extra))); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}
