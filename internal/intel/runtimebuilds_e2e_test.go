package intel

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stackurity/stackurity/internal/fixplan"
	"github.com/stackurity/stackurity/internal/fixplan/planner"
	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/osv"
	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/tenant"
)

// nginxRuntime is nginx as the agent reports a binary no package owns.
func nginxRuntime(version string, ev map[string]string) model.Observation {
	e := map[string]string{"kind": "runtime", "install": "unmanaged", "binary": "/usr/local/nginx/sbin/nginx", "detected_by": "version-output"}
	for k, v := range ev {
		e[k] = v
	}
	return model.Observation{Purl: "pkg:generic/nginx@" + version, Version: version, Location: e["binary"], Scope: "runtime",
		Confidence: model.ConfidenceConfirmed, Evidence: e}
}

// A Node.js found outside a package manager (the official node images
// install nodejs.org's release in /usr/local, nvm, a tarball under /opt) is
// matched by the release it reports against Node.js's NVD records, with no
// edition asked: Node.js has none. The record is CVE-2026-111497's as NVD
// publishes it (the Brotli decoder bug CISA added to KEV on 27 October 2026:
// Node.js below 22.23.4, 24.x below 24.22.1, 26.x below 26.12.1).
func TestRuntimeBuildsNodejs(t *testing.T) {
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	st, sy, ev, _, nvd := setupPrograms(t)

	node := func(version, binary, detectedBy string) model.Observation {
		return model.Observation{Purl: "pkg:generic/nodejs@" + version, Version: version, Location: binary, Scope: "runtime",
			Confidence: model.ConfidenceConfirmed, Evidence: map[string]string{"kind": "runtime", "install": "unmanaged", "binary": binary, "detected_by": detectedBy}}
	}
	hosts := map[string]int64{}
	for name, o := range map[string]model.Observation{
		"image-22.23.1": node("22.23.1", "/usr/local/bin/node", "header"),
		"image-22.23.4": node("22.23.4", "/usr/local/bin/node", "header"),
		"nvm-24.22.0":   node("24.22.0", "/home/app/.nvm/versions/node/v24.22.0/bin/node", "version-output"),
	} {
		hosts[name] = ingest(t, st, model.AssetHost, name, true, osRow("debian", "12"), o)
	}
	if err := EnsureFeeds(ctx, st); err != nil {
		t.Fatal(err)
	}
	if f, err := st.GetFeed(ctx, FeedVendorBuilds); err != nil || f.Kind != "vulnerability" {
		t.Fatalf("a Node.js runtime must create the %s feed: %+v %v", FeedVendorBuilds, f, err)
	}
	rng := func(start, end string) nvdCPEMatch {
		return nvdCPEMatch{Vulnerable: true, Criteria: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", VersionStartIncluding: start, VersionEndExcluding: end}
	}
	nvd.extra["cpe:2.3:a:nodejs:node.js"] = []nvdWrapped{nvdCVEWith("CVE-2026-111497", nvdConfig{Nodes: []nvdNode{{Operator: "OR",
		CPEMatch: []nvdCPEMatch{rng("", "22.23.4"), rng("23.0.0", "24.22.1"), rng("25.0.0", "26.12.1")}}}})}
	if res, err := sy.Sync(ctx, FeedVendorBuilds); err != nil || res.Warning != "" {
		t.Fatalf("sync: %+v %v", res, err)
	}
	if _, err := ev.Evaluate(ctx, nil, 0); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct{ finding, words string }{
		"image-22.23.1": {"CVE-2026-111497@22.23.4", "installed outside a package manager (/usr/local/bin/node): matched as Node.js 22.23.1"},
		"image-22.23.4": {"", "matched as Node.js 22.23.4"},
		"nvm-24.22.0":   {"CVE-2026-111497@24.22.1", "matched as Node.js 24.22.0"},
	} {
		var got []string
		for _, f := range allFindings(t, st, ctx, hosts[name]) {
			if f.Kind == "vulnerability" {
				got = append(got, f.Key+"@"+f.FixedVersion)
			}
		}
		if strings.Join(got, " ") != want.finding {
			t.Errorf("%s: findings %q, want %q", name, got, want.finding)
		}
		var row store.InventoryRow
		for purl, r := range rowCoverage(t, ctx, st, hosts[name]) {
			if strings.HasPrefix(purl, "pkg:generic/nodejs") {
				row = r
			}
		}
		if row.Coverage != store.CoverageEvaluated || !strings.Contains(row.CoverageReason, want.words) {
			t.Errorf("%s: coverage %s %q, want evaluated with %q", name, row.Coverage, row.CoverageReason, want.words)
		}
	}
	if _, err := planner.Rebuild(ctx, st, time.Now()); err != nil {
		t.Fatal(err)
	}
	raw, _, err := st.ListFixGroups(ctx, store.FixGroupFilter{AssetID: hosts["image-22.23.1"], Kind: fixplan.ProgramUpdate})
	if err != nil || len(raw) != 1 {
		t.Fatalf("fix groups %d %v", len(raw), err)
	}
	var g fixplan.Group
	_ = json.Unmarshal(raw[0], &g)
	if g.Title != "Update Node.js to 22.23.4" || !strings.Contains(g.Action, "not installed by a package manager") {
		t.Errorf("runtime Node.js group %+v", g)
	}
}

// Node.js CVEs NVD has not analysed yet (no configurations, so no affected
// versions) are matched by Stackurity's curated records, stored with the
// vendor build feed after NVD's: CVE-2026-143945 (JSON.parse memory
// corruption, critical, 26.x before 26.15.1, published 17 December 2026)
// and the high ones of the 9 December 2026 security releases (fixed in
// 22.24.0, 24.24.0 and 26.15.0), all "Awaiting Analysis" at NVD on 19
// December 2026.
func TestRuntimeBuildsNodejsCurated(t *testing.T) {
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	st, sy, ev, _, nvd := setupPrograms(t)
	curated, err := parseCurated(curatedJSON)
	if err != nil {
		t.Fatal(err)
	}
	sy.curated = func() []*osv.Vulnerability { return curated }

	node := func(version string) model.Observation {
		return model.Observation{Purl: "pkg:generic/nodejs@" + version, Version: version, Location: "/usr/local/bin/node", Scope: "runtime",
			Confidence: model.ConfidenceConfirmed, Evidence: map[string]string{"kind": "runtime", "install": "unmanaged", "binary": "/usr/local/bin/node", "detected_by": "header"}}
	}
	hosts := map[string]int64{}
	for _, v := range []string{"26.15.0", "26.15.1", "22.23.5", "22.24.0", "24.23.0"} {
		hosts[v] = ingest(t, st, model.AssetHost, "node-"+v, true, osRow("debian", "12"), node(v))
	}
	if err := EnsureFeeds(ctx, st); err != nil {
		t.Fatal(err)
	}
	// What NVD returns for a CVE it has not analysed: no configurations.
	nvd.extra["cpe:2.3:a:nodejs:node.js"] = []nvdWrapped{nvdCVEWith("CVE-2026-143945", nvdConfig{})}
	if res, err := sy.Sync(ctx, FeedVendorBuilds); err != nil || res.Warning != "" {
		t.Fatalf("sync: %+v %v", res, err)
	}
	if _, err := ev.Evaluate(ctx, nil, 0); err != nil {
		t.Fatal(err)
	}
	dec9 := func(fix string) string {
		return "CVE-2026-143941@" + fix + " CVE-2026-143942@" + fix + " CVE-2026-143943@" + fix + " CVE-2026-143948@" + fix
	}
	for v, want := range map[string]string{
		"26.15.0": "CVE-2026-143945@26.15.1",
		"26.15.1": "",
		"22.23.5": dec9("22.24.0"),
		"22.24.0": "",
		"24.23.0": dec9("24.24.0"),
	} {
		var got []string
		for _, f := range allFindings(t, st, ctx, hosts[v]) {
			if f.Kind == "vulnerability" {
				got = append(got, f.Key+"@"+f.FixedVersion)
			}
		}
		sort.Strings(got)
		if strings.Join(got, " ") != want {
			t.Errorf("Node.js %s: findings %q, want %q", v, got, want)
		}
	}
}

// An nginx found outside a package manager (a source build, the nginx an
// ingress controller's image compiles in, a Homebrew keg) is matched by the
// release it reports against nginx Open Source's NVD records, as nginx.org's
// packages are; NGINX Plus and builds the agent could not tell apart are not.
// The records are CVE-2026-123007's as NVD publishes them: nginx Open Source
// under f5:nginx_open_source, 1.9.5 up to 1.30.7 and 1.31.0 up to 1.31.9,
// next to NGINX Plus's builds.
func TestRuntimeBuilds(t *testing.T) {
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	st, sy, ev, _, nvd := setupPrograms(t)

	open := map[string]string{"edition": "open-source"}
	hosts := map[string]int64{}
	for name, o := range map[string]model.Observation{
		"stable-1.30.6":   nginxRuntime("1.30.6", open),
		"stable-1.30.7":   nginxRuntime("1.30.7", open),
		"mainline-1.31.8": nginxRuntime("1.31.8", open),
		"mainline-1.31.9": nginxRuntime("1.31.9", open),
		"image-1.31.8":    nginxRuntime("1.31.8", map[string]string{"edition": "open-source", "detected_by": "binary-strings"}),
		"plus-r35":        nginxRuntime("1.29.0", map[string]string{"edition": "nginx-plus"}),
		"tengine":         nginxRuntime("1.24.0", map[string]string{"edition": "tengine"}),
		"older-agent":     nginxRuntime("1.31.8", nil),
		"homebrew-1.31.8": {Purl: "pkg:generic/nginx@1.31.8", Version: "1.31.8", Confidence: model.ConfidenceConfirmed,
			Evidence: map[string]string{"kind": "runtime", "install": "homebrew"}},
	} {
		hosts[name] = ingest(t, st, model.AssetHost, name, true, osRow("ubuntu", "24.04"), o)
	}
	// Runtimes alone are enough to read nginx's records.
	if err := EnsureFeeds(ctx, st); err != nil {
		t.Fatal(err)
	}
	if f, err := st.GetFeed(ctx, FeedVendorBuilds); err != nil || f.Kind != "vulnerability" {
		t.Fatalf("an nginx runtime must create the %s feed: %+v %v", FeedVendorBuilds, f, err)
	}
	// Another runtime keeps lifecycle only, and nginx.org's own package is
	// matched against the same records.
	other := ingest(t, st, model.AssetHost, "other", true, osRow("ubuntu", "24.04"),
		confirmed("pkg:generic/haproxy@2.8.3", map[string]string{"kind": "runtime", "install": "unmanaged"}),
		confirmed("pkg:deb/ubuntu/nginx@1.30.6-1~noble?distro=ubuntu-24.04", nil))

	plus := func(start, end string) nvdCPEMatch {
		return nvdCPEMatch{Vulnerable: true, Criteria: "cpe:2.3:a:f5:nginx_plus:*:*:*:*:*:*:*:*", VersionStartIncluding: start, VersionEndExcluding: end}
	}
	oss := func(start, end string) nvdCPEMatch {
		return nvdCPEMatch{Vulnerable: true, Criteria: "cpe:2.3:a:f5:nginx_open_source:*:*:*:*:*:*:*:*", VersionStartIncluding: start, VersionEndExcluding: end}
	}
	nvd.extra["cpe:2.3:a:f5:nginx_open_source"] = []nvdWrapped{nvdCVEWith("CVE-2026-123007", nvdConfig{Nodes: []nvdNode{{Operator: "OR",
		CPEMatch: []nvdCPEMatch{plus("37.0.0", "37.0.8.1"), plus("37.1.0", "37.3.0.1"), oss("1.9.5", "1.30.7"), oss("1.31.0", "1.31.9")}}}})}

	var reevaluate []int64
	sy.Changed = func(ctx context.Context, feed string, res *SyncResult) error {
		ids, err := ComponentsToEvaluate(ctx, st, feed, res)
		reevaluate = append(reevaluate, ids...)
		return err
	}
	if res, err := sy.Sync(ctx, FeedVendorBuilds); err != nil || res.Warning != "" {
		t.Fatalf("sync: %+v %v", res, err)
	}
	nginxIDs, err := st.ComponentsWithPurlKey(ctx, "pkg:generic/nginx")
	if err != nil || len(nginxIDs) == 0 {
		t.Fatalf("nginx components %v %v", nginxIDs, err)
	}
	queued := map[int64]bool{}
	for _, id := range reevaluate {
		queued[id] = true
	}
	for _, id := range nginxIDs {
		if !queued[id] {
			t.Errorf("nginx runtime component %d was not queued for re-evaluation: %v", id, reevaluate)
		}
	}

	if _, err := ev.Evaluate(ctx, nil, 0); err != nil {
		t.Fatal(err)
	}
	findings := func(asset int64) []string {
		var out []string
		for _, f := range allFindings(t, st, ctx, asset) {
			if f.Kind == "vulnerability" {
				out = append(out, f.Key+"@"+f.FixedVersion)
			}
		}
		return out
	}
	for name, want := range map[string]struct{ finding, state, words string }{
		"stable-1.30.6":   {"CVE-2026-123007@1.30.7", store.CoverageEvaluated, "installed outside a package manager (/usr/local/nginx/sbin/nginx): matched as nginx 1.30.6"},
		"stable-1.30.7":   {"", store.CoverageEvaluated, "matched as nginx 1.30.7"},
		"mainline-1.31.8": {"CVE-2026-123007@1.31.9", store.CoverageEvaluated, "matched as nginx 1.31.8"},
		"mainline-1.31.9": {"", store.CoverageEvaluated, "matched as nginx 1.31.9"},
		"image-1.31.8":    {"CVE-2026-123007@1.31.9", store.CoverageEvaluated, "matched as nginx 1.31.8"},
		"homebrew-1.31.8": {"CVE-2026-123007@1.31.9", store.CoverageEvaluated, "installed by Homebrew"},
		"plus-r35":        {"", store.CoverageUnsupported, "runtime installed outside a package manager: nginx is NGINX Plus"},
		"tengine":         {"", store.CoverageUnsupported, "nginx is Tengine"},
		"older-agent":     {"", store.CoverageUnsupported, "upgrade the agent"},
	} {
		got := strings.Join(findings(hosts[name]), " ")
		if got != want.finding {
			t.Errorf("%s: findings %q, want %q", name, got, want.finding)
		}
		var row store.InventoryRow
		for purl, r := range rowCoverage(t, ctx, st, hosts[name]) {
			if strings.HasPrefix(purl, "pkg:generic/nginx") {
				row = r
			}
		}
		if row.Coverage != want.state || !strings.Contains(row.CoverageReason, want.words) {
			t.Errorf("%s: coverage %s %q, want %s with %q", name, row.Coverage, row.CoverageReason, want.state, want.words)
		}
	}
	if got := strings.Join(findings(other), " "); got != "CVE-2026-123007@1.30.7" {
		t.Errorf("nginx.org's nginx 1.30.6 findings %q, want CVE-2026-123007 fixed in 1.30.7", got)
	}
	if r := rowCoverage(t, ctx, st, other)["pkg:generic/haproxy@2.8.3"]; r.Coverage != store.CoverageUnsupported ||
		!strings.Contains(r.CoverageReason, "lifecycle is tracked, vulnerabilities are not matched") {
		t.Errorf("haproxy coverage %s %q", r.Coverage, r.CoverageReason)
	}

	// Evidence and the action plan say how a runtime is updated.
	for _, f := range allFindings(t, st, ctx, hosts["mainline-1.31.8"]) {
		var e map[string]any
		_ = json.Unmarshal(f.Evidence, &e)
		if e["program"] != "runtime:nginx" || e["runtime_install"] != "unmanaged" || e["vendor_repository"] != nil || e["program_version"] != "1.31.8" {
			t.Errorf("runtime nginx evidence %v", e)
		}
	}
	if _, err := planner.Rebuild(ctx, st, time.Now()); err != nil {
		t.Fatal(err)
	}
	raw, _, err := st.ListFixGroups(ctx, store.FixGroupFilter{AssetID: hosts["mainline-1.31.8"], Kind: fixplan.ProgramUpdate})
	if err != nil || len(raw) != 1 {
		t.Fatalf("fix groups %d %v", len(raw), err)
	}
	var g fixplan.Group
	_ = json.Unmarshal(raw[0], &g)
	if g.Title != "Update nginx to 1.31.9" || !strings.Contains(g.Action, "not installed by a package manager") ||
		!strings.Contains(g.Action, "a reload keeps the old binary running") {
		t.Errorf("runtime nginx group %+v", g)
	}
}

// A PHP found outside a package manager (the official php images build PHP
// from php.net's source into /usr/local, a source build, a Homebrew keg) is
// matched by the release it reports against PHP's NVD records, with no
// edition asked: PHP has none. The record is CVE-2026-109618's as NVD
// publishes it (fixed in 8.2.35, 8.3.36, 8.4.27 and 8.5.12).
func TestRuntimeBuildsPHP(t *testing.T) {
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	st, sy, ev, _, nvd := setupPrograms(t)

	php := func(version, binary, detectedBy, install string) model.Observation {
		return model.Observation{Purl: "pkg:generic/php@" + version, Version: version, Location: binary, Scope: "runtime",
			Confidence: model.ConfidenceConfirmed, Evidence: map[string]string{"kind": "runtime", "install": install, "binary": binary, "detected_by": detectedBy}}
	}
	hosts := map[string]int64{}
	for name, o := range map[string]model.Observation{
		"image-8.3.35":    php("8.3.35", "/usr/local/bin/php", "header", "unmanaged"),
		"image-8.3.36":    php("8.3.36", "/usr/local/bin/php", "header", "unmanaged"),
		"source-8.5.11":   php("8.5.11", "/opt/php/bin/php", "version-output", "unmanaged"),
		"homebrew-8.4.26": php("8.4.26", "", "", "homebrew"),
	} {
		hosts[name] = ingest(t, st, model.AssetHost, name, true, osRow("debian", "12"), o)
	}
	if err := EnsureFeeds(ctx, st); err != nil {
		t.Fatal(err)
	}
	if f, err := st.GetFeed(ctx, FeedVendorBuilds); err != nil || f.Kind != "vulnerability" {
		t.Fatalf("a PHP runtime must create the %s feed: %+v %v", FeedVendorBuilds, f, err)
	}
	rng := func(start, end string) nvdCPEMatch {
		return nvdCPEMatch{Vulnerable: true, Criteria: "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", VersionStartIncluding: start, VersionEndExcluding: end}
	}
	nvd.extra["cpe:2.3:a:php:php"] = []nvdWrapped{nvdCVEWith("CVE-2026-109618", nvdConfig{Nodes: []nvdNode{{Operator: "OR",
		CPEMatch: []nvdCPEMatch{rng("7.3.0", "8.2.35"), rng("8.3.0", "8.3.36"), rng("8.4.0", "8.4.27"), rng("8.5.0", "8.5.12")}}}})}
	if res, err := sy.Sync(ctx, FeedVendorBuilds); err != nil || res.Warning != "" {
		t.Fatalf("sync: %+v %v", res, err)
	}
	if _, err := ev.Evaluate(ctx, nil, 0); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct{ finding, words string }{
		"image-8.3.35":    {"CVE-2026-109618@8.3.36", "matched as PHP 8.3.35"},
		"image-8.3.36":    {"", "matched as PHP 8.3.36"},
		"source-8.5.11":   {"CVE-2026-109618@8.5.12", "matched as PHP 8.5.11"},
		"homebrew-8.4.26": {"CVE-2026-109618@8.4.27", "installed by Homebrew"},
	} {
		var got []string
		for _, f := range allFindings(t, st, ctx, hosts[name]) {
			if f.Kind == "vulnerability" {
				got = append(got, f.Key+"@"+f.FixedVersion)
			}
		}
		if strings.Join(got, " ") != want.finding {
			t.Errorf("%s: findings %q, want %q", name, got, want.finding)
		}
		var row store.InventoryRow
		for purl, r := range rowCoverage(t, ctx, st, hosts[name]) {
			if strings.HasPrefix(purl, "pkg:generic/php") {
				row = r
			}
		}
		if row.Coverage != store.CoverageEvaluated || !strings.Contains(row.CoverageReason, want.words) {
			t.Errorf("%s: coverage %s %q, want evaluated with %q", name, row.Coverage, row.CoverageReason, want.words)
		}
	}
	if _, err := planner.Rebuild(ctx, st, time.Now()); err != nil {
		t.Fatal(err)
	}
	raw, _, err := st.ListFixGroups(ctx, store.FixGroupFilter{AssetID: hosts["image-8.3.35"], Kind: fixplan.ProgramUpdate})
	if err != nil || len(raw) != 1 {
		t.Fatalf("fix groups %d %v", len(raw), err)
	}
	var g fixplan.Group
	_ = json.Unmarshal(raw[0], &g)
	if g.Title != "Update PHP 8.3 to 8.3.36" || !strings.Contains(g.Action, "not installed by a package manager") {
		t.Errorf("runtime PHP group %+v", g)
	}
}

// Apache Tomcat found outside a package manager (the official tomcat
// images unpack Apache's release into /usr/local/tomcat, tarballs in /opt)
// is matched by the release catalina.jar reports against Tomcat's NVD
// records; a vendor's build is not, and neither is a distribution's tomcat
// package, whose own advisories apply. The record is CVE-2026-66299's as
// NVD publishes it (9.0.89 up to 9.0.121, 10.1.24 up to 10.1.58, 11.0.1 up
// to 11.0.25, and 11.0.0 milestones listed one by one).
func TestRuntimeBuildsTomcat(t *testing.T) {
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	st, sy, ev, _, nvd := setupPrograms(t)

	tomcat := func(version, home, edition string) model.Observation {
		e := map[string]string{"kind": "runtime", "install": "unmanaged", "binary": home + "/lib/catalina.jar", "detected_by": "server-info"}
		if edition != "" {
			e["edition"] = edition
		}
		return model.Observation{Purl: "pkg:generic/tomcat@" + version, Version: version, Location: home, Scope: "runtime",
			Confidence: model.ConfidenceConfirmed, Evidence: e}
	}
	hosts := map[string]int64{}
	for name, o := range map[string]model.Observation{
		"image-10.1.57":   tomcat("10.1.57", "/usr/local/tomcat", "apache"),
		"image-10.1.62":   tomcat("10.1.62", "/usr/local/tomcat", "apache"),
		"tarball-9.0.120": tomcat("9.0.120", "/opt/apache-tomcat-9.0.120", "apache"),
		"tarball-11.0.0":  tomcat("11.0.0", "/opt/tomcat", "apache"),
		"jws-9.0.100":     tomcat("9.0.100", "/opt/tomcat", "vendor-build"),
	} {
		hosts[name] = ingest(t, st, model.AssetHost, name, true, osRow("debian", "12"), o)
	}
	distro := ingest(t, st, model.AssetHost, "distro", true, osRow("debian", "12"),
		confirmed("pkg:deb/debian/tomcat10@10.1.40-1?distro=debian-12", nil))
	if err := EnsureFeeds(ctx, st); err != nil {
		t.Fatal(err)
	}
	if f, err := st.GetFeed(ctx, FeedVendorBuilds); err != nil || f.Kind != "vulnerability" {
		t.Fatalf("a Tomcat runtime must create the %s feed: %+v %v", FeedVendorBuilds, f, err)
	}
	rng := func(start, end string) nvdCPEMatch {
		return nvdCPEMatch{Vulnerable: true, Criteria: "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*", VersionStartIncluding: start, VersionEndExcluding: end}
	}
	nvd.extra["cpe:2.3:a:apache:tomcat"] = []nvdWrapped{nvdCVEWith("CVE-2026-66299", nvdConfig{Nodes: []nvdNode{{Operator: "OR",
		CPEMatch: []nvdCPEMatch{rng("9.0.89", "9.0.121"), rng("10.1.24", "10.1.58"), rng("11.0.1", "11.0.25"),
			{Vulnerable: true, Criteria: "cpe:2.3:a:apache:tomcat:11.0.0:milestone20:*:*:*:*:*:*"}}}}})}
	if res, err := sy.Sync(ctx, FeedVendorBuilds); err != nil || res.Warning != "" {
		t.Fatalf("sync: %+v %v", res, err)
	}
	if _, err := ev.Evaluate(ctx, nil, 0); err != nil {
		t.Fatal(err)
	}
	findings := func(asset int64) string {
		var out []string
		for _, f := range allFindings(t, st, ctx, asset) {
			if f.Kind == "vulnerability" {
				out = append(out, f.Key+"@"+f.FixedVersion)
			}
		}
		return strings.Join(out, " ")
	}
	for name, want := range map[string]struct{ finding, state, words string }{
		"image-10.1.57":   {"CVE-2026-66299@10.1.58", store.CoverageEvaluated, "matched as Apache Tomcat 10.1.57"},
		"image-10.1.62":   {"", store.CoverageEvaluated, "matched as Apache Tomcat 10.1.62"},
		"tarball-9.0.120": {"CVE-2026-66299@9.0.121", store.CoverageEvaluated, "matched as Apache Tomcat 9.0.120"},
		// The release 11.0.0 is not the 11.0.0 milestones NVD lists.
		"tarball-11.0.0": {"", store.CoverageEvaluated, "matched as Apache Tomcat 11.0.0"},
		"jws-9.0.100":    {"", store.CoverageUnsupported, "Apache Tomcat is a vendor's build"},
	} {
		if got := findings(hosts[name]); got != want.finding {
			t.Errorf("%s: findings %q, want %q", name, got, want.finding)
		}
		var row store.InventoryRow
		for purl, r := range rowCoverage(t, ctx, st, hosts[name]) {
			if strings.HasPrefix(purl, "pkg:generic/tomcat") {
				row = r
			}
		}
		if row.Coverage != want.state || !strings.Contains(row.CoverageReason, want.words) {
			t.Errorf("%s: coverage %s %q, want %s with %q", name, row.Coverage, row.CoverageReason, want.state, want.words)
		}
	}
	if got := findings(distro); got != "" {
		t.Errorf("Debian's tomcat10 package matched against Apache's records: %q", got)
	}
	if _, err := planner.Rebuild(ctx, st, time.Now()); err != nil {
		t.Fatal(err)
	}
	raw, _, err := st.ListFixGroups(ctx, store.FixGroupFilter{AssetID: hosts["image-10.1.57"], Kind: fixplan.ProgramUpdate})
	if err != nil || len(raw) != 1 {
		t.Fatalf("fix groups %d %v", len(raw), err)
	}
	var g fixplan.Group
	_ = json.Unmarshal(raw[0], &g)
	if g.Title != "Update Apache Tomcat 10.1 to 10.1.58" || !strings.Contains(g.Action, "not installed by a package manager") {
		t.Errorf("runtime Tomcat group %+v", g)
	}
}

// Apache httpd found outside a package manager (the official httpd images
// build it into /usr/local/apache2, source builds) is matched by the release
// it reports against httpd's NVD records; a vendor's build is not, and
// neither is a distribution's apache2 package, whose own advisories apply.
// The record has the shape of CVE-2026-137827's (mod_http2, 2.4.17 up to
// 2.4.72, fixed in 2.4.72 on 9 December 2026).
func TestRuntimeBuildsApacheHTTPServer(t *testing.T) {
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	st, sy, ev, _, nvd := setupPrograms(t)

	httpd := func(version, bin, edition string) model.Observation {
		e := map[string]string{"kind": "runtime", "install": "unmanaged", "binary": bin, "detected_by": "binary-strings"}
		if edition != "" {
			e["edition"] = edition
		}
		return model.Observation{Purl: "pkg:generic/apache-http-server@" + version, Version: version, Location: bin, Scope: "runtime",
			Confidence: model.ConfidenceConfirmed, Evidence: e}
	}
	hosts := map[string]int64{}
	for name, o := range map[string]model.Observation{
		"image-2.4.71":  httpd("2.4.71", "/usr/local/apache2/bin/httpd", "apache"),
		"image-2.4.72":  httpd("2.4.72", "/usr/local/apache2/bin/httpd", "apache"),
		"source-2.4.16": httpd("2.4.16", "/opt/httpd/bin/httpd", "apache"),
		"jbcs-2.4.57":   httpd("2.4.57", "/opt/jbcs-httpd24-2.4/httpd/sbin/httpd", "vendor-build"),
		"old-agent":     httpd("2.4.60", "/usr/local/apache2/bin/httpd", ""),
	} {
		hosts[name] = ingest(t, st, model.AssetHost, name, true, osRow("debian", "12"), o)
	}
	distro := ingest(t, st, model.AssetHost, "distro", true, osRow("debian", "12"),
		confirmed("pkg:deb/debian/apache2@2.4.62-1~deb12u2?distro=debian-12", nil))
	if err := EnsureFeeds(ctx, st); err != nil {
		t.Fatal(err)
	}
	if f, err := st.GetFeed(ctx, FeedVendorBuilds); err != nil || f.Kind != "vulnerability" {
		t.Fatalf("an httpd runtime must create the %s feed: %+v %v", FeedVendorBuilds, f, err)
	}
	nvd.extra["cpe:2.3:a:apache:http_server"] = []nvdWrapped{nvdCVEWith("CVE-2026-137827", nvdConfig{Nodes: []nvdNode{{Operator: "OR",
		CPEMatch: []nvdCPEMatch{{Vulnerable: true, Criteria: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
			VersionStartIncluding: "2.4.17", VersionEndExcluding: "2.4.72"}}}}})}
	if res, err := sy.Sync(ctx, FeedVendorBuilds); err != nil || res.Warning != "" {
		t.Fatalf("sync: %+v %v", res, err)
	}
	if _, err := ev.Evaluate(ctx, nil, 0); err != nil {
		t.Fatal(err)
	}
	findings := func(asset int64) string {
		var out []string
		for _, f := range allFindings(t, st, ctx, asset) {
			if f.Kind == "vulnerability" {
				out = append(out, f.Key+"@"+f.FixedVersion)
			}
		}
		return strings.Join(out, " ")
	}
	for name, want := range map[string]struct{ finding, state, words string }{
		"image-2.4.71":  {"CVE-2026-137827@2.4.72", store.CoverageEvaluated, "matched as Apache HTTP Server 2.4.71"},
		"image-2.4.72":  {"", store.CoverageEvaluated, "matched as Apache HTTP Server 2.4.72"},
		"source-2.4.16": {"", store.CoverageEvaluated, "matched as Apache HTTP Server 2.4.16"},
		"jbcs-2.4.57":   {"", store.CoverageUnsupported, "Apache HTTP Server is a vendor's build"},
		"old-agent":     {"", store.CoverageUnsupported, "upgrade the agent"},
	} {
		if got := findings(hosts[name]); got != want.finding {
			t.Errorf("%s: findings %q, want %q", name, got, want.finding)
		}
		var row store.InventoryRow
		for purl, r := range rowCoverage(t, ctx, st, hosts[name]) {
			if strings.HasPrefix(purl, "pkg:generic/apache-http-server") {
				row = r
			}
		}
		if row.Coverage != want.state || !strings.Contains(row.CoverageReason, want.words) {
			t.Errorf("%s: coverage %s %q, want %s with %q", name, row.Coverage, row.CoverageReason, want.state, want.words)
		}
	}
	if got := findings(distro); got != "" {
		t.Errorf("Debian's apache2 package matched against Apache's records: %q", got)
	}
	if _, err := planner.Rebuild(ctx, st, time.Now()); err != nil {
		t.Fatal(err)
	}
	raw, _, err := st.ListFixGroups(ctx, store.FixGroupFilter{AssetID: hosts["image-2.4.71"], Kind: fixplan.ProgramUpdate})
	if err != nil || len(raw) != 1 {
		t.Fatalf("fix groups %d %v", len(raw), err)
	}
	var g fixplan.Group
	_ = json.Unmarshal(raw[0], &g)
	if g.Title != "Update Apache HTTP Server 2.4 to 2.4.72" || !strings.Contains(g.Action, "not installed by a package manager") {
		t.Errorf("runtime httpd group %+v", g)
	}
}
