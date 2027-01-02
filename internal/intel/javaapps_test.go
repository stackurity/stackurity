package intel

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stackurity/stackurity/internal/collect/apps"
	"github.com/stackurity/stackurity/internal/javaapps"
	"github.com/stackurity/stackurity/internal/osv"
	"github.com/stackurity/stackurity/internal/store"
)

// rollerAdvisories reads NVD's answer for cpe:2.3:a:apache:roller (15 CVEs
// on 22 November 2026, saved from the CVE API) as the feed stores it.
func rollerAdvisories(t *testing.T) (map[string]*osv.Vulnerability, []store.AdvisoryMatch) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "javaapps", "nvd-apache-roller.json"))
	if err != nil {
		t.Fatal(err)
	}
	var page nvdResponse
	if err := json.Unmarshal(b, &page); err != nil {
		t.Fatal(err)
	}
	p := javaapps.Default().Product("apache-roller")
	recs := map[string]*osv.Vulnerability{}
	var advs []store.AdvisoryMatch
	for _, w := range page.Vulnerabilities {
		v := nvdRecord(p, w.CVE, nvdAnomalies{})
		if v == nil {
			continue
		}
		recs[w.CVE.ID] = v
		advs = append(advs, store.AdvisoryMatch{ID: v.ID, GroupKey: w.CVE.ID, Aliases: v.Aliases, Summary: v.Summary,
			Feed: FeedJavaApps, Ecosystem: p.Ecosystem(), Affected: v.Affected[0]})
	}
	return recs, advs
}

// The agent's evidence kind for a Java web application is the one the
// matcher reads.
func TestJavaAppKind(t *testing.T) {
	if apps.KindJavaWebapp != javaapps.Kind {
		t.Fatalf("agent kind %q, catalogue kind %q", apps.KindJavaWebapp, javaapps.Kind)
	}
}

func TestRollerNVDRecords(t *testing.T) {
	recs, _ := rollerAdvisories(t)
	v := recs["CVE-2026-129448"]
	if v == nil {
		t.Fatalf("CVE-2026-129448 not read: %v", recs)
	}
	if v.ID != "NVD-java-apache-roller-CVE-2026-129448" || v.Affected[0].Package.Ecosystem != "Java web applications:apache-roller" {
		t.Errorf("record: %s %+v", v.ID, v.Affected[0].Package)
	}
	evs := v.Affected[0].Ranges[0].Events
	if len(evs) != 2 || evs[0].Introduced != "4.0" || evs[1].Fixed != "6.1.5" {
		t.Errorf("range: %+v", evs)
	}
}

// Apache Roller rows are matched by their release against NVD's records:
// 6.1.4 is affected by the exploited CVE-2026-129448 and the action plan
// gets one update; 3.1 is older than its range; a development build is not
// matched, and an unread feed is a gap, never clean.
func TestEvaluateRoller(t *testing.T) {
	_, advs := rollerAdvisories(t)
	now := time.Now()
	p := javaapps.Default().Product("apache-roller")
	synced := map[string]store.Feed{FeedJavaApps: {Name: FeedJavaApps, Enabled: true, LastSuccess: &now, Ecosystems: []string{p.Ecosystem()}}}
	row := func(v string) store.EvalRow {
		return store.EvalRow{InventoryID: 1, AssetID: 1, ComponentID: 1, Type: "generic", PurlKey: "pkg:generic/apache-roller",
			Purl: "pkg:generic/apache-roller@" + v, Version: v, Confidence: "confirmed", Evidence: map[string]string{"kind": javaapps.Kind}}
	}
	e := &Evaluator{}
	eval := func(v string, feeds map[string]store.Feed) (map[string]store.FindingInput, store.RowCoverage) {
		t.Helper()
		rc := store.RowCoverage{InventoryID: 1, State: store.CoverageEvaluated}
		found, err := e.evaluateJavaApp(context.Background(), row(v), feeds, map[string][]store.AdvisoryMatch{p.ID: advs}, map[string]int{}, &rc)
		if err != nil {
			t.Fatal(err)
		}
		byKey := map[string]store.FindingInput{}
		for _, f := range found {
			byKey[f.Key] = f
		}
		return byKey, rc
	}

	found, rc := eval("6.1.4", synced)
	f, ok := found["CVE-2026-129448"]
	if !ok || f.FixedVersion != "6.1.5" {
		t.Fatalf("6.1.4: %v", keysOf(found))
	}
	if f.Evidence["program"] != "java:apache-roller" || f.Evidence["program_version"] != "6.1.4" || f.Evidence["java_app"] != "apache-roller" {
		t.Errorf("evidence: %v", f.Evidence)
	}
	if rc.State != store.CoverageEvaluated || rc.Feed != FeedJavaApps || !strings.Contains(rc.Reason, "Apache Roller 6.1.4") ||
		!strings.Contains(rc.Reason, "CVE-2026-82384") {
		t.Errorf("6.1.4 coverage: %+v", rc)
	}
	if _, ok := found["CVE-2025-24859"]; !ok {
		t.Errorf("6.1.4 is also before CVE-2025-24859's fix: %v", keysOf(found))
	}

	// NVD's range for CVE-2026-129448 starts at 4.0.
	if found, _ := eval("3.1", synced); found["CVE-2026-129448"].Key != "" {
		t.Errorf("3.1 matched CVE-2026-129448")
	}
	// 6.1.5 is outside NVD's ranges; its coverage says what NVD does not record.
	found, rc = eval("6.1.5", synced)
	if len(found) != 0 || rc.State != store.CoverageEvaluated || !strings.Contains(rc.Reason, "6.1.6") {
		t.Errorf("6.1.5: %v %+v", keysOf(found), rc)
	}
	// A development build is not a release.
	if found, rc := eval("6.1.6-SNAPSHOT", synced); len(found) != 0 || rc.State != store.CoverageUnsupported ||
		!strings.HasPrefix(rc.Reason, javaAppUnsupported+": ") {
		t.Errorf("snapshot: %v %+v", keysOf(found), rc)
	}
	// No feed yet, or one that never read the product: not evaluated.
	if found, rc := eval("6.1.4", map[string]store.Feed{}); len(found) != 0 || rc.State != store.CoverageNotEvaluated {
		t.Errorf("no feed: %+v", rc)
	}
	other := map[string]store.Feed{FeedJavaApps: {Name: FeedJavaApps, Enabled: true, LastSuccess: &now, Ecosystems: []string{"Java web applications:other"}}}
	if found, rc := eval("6.1.4", other); len(found) != 0 || rc.State != store.CoverageNotEvaluated {
		t.Errorf("not read: %+v", rc)
	}
	// A product the catalogue does not list.
	r := row("1.0")
	r.PurlKey, r.Purl = "pkg:generic/other-webapp", "pkg:generic/other-webapp@1.0"
	rc = store.RowCoverage{State: store.CoverageEvaluated}
	if found, err := e.evaluateJavaApp(context.Background(), r, synced, map[string][]store.AdvisoryMatch{}, nil, &rc); err != nil || len(found) != 0 ||
		rc.State != store.CoverageUnsupported {
		t.Errorf("uncatalogued: %v %+v", err, rc)
	}
}

func TestJavaAppFeedNames(t *testing.T) {
	if VulnFeed(javaapps.Ecosystem) != FeedJavaApps {
		t.Errorf("VulnFeed = %s", VulnFeed(javaapps.Ecosystem))
	}
	if base, ok := feedEcosystem(FeedJavaApps); !ok || base != javaapps.Ecosystem {
		t.Errorf("feedEcosystem = %s %v", base, ok)
	}
	cfg := DefaultConfig()
	if src := cfg.Sources(FeedJavaApps); len(src) != 1 || src[0] != cfg.NVDURL {
		t.Errorf("sources: %v", src)
	}
}

// GeoServer rows are matched by their release against NVD's records for
// geoserver:geoserver (three CVEs saved from the CVE API on 28 November
// 2026, among them the exploited CVE-2024-36401 and CVE-2025-58360).
func TestEvaluateGeoServer(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "javaapps", "nvd-geoserver.json"))
	if err != nil {
		t.Fatal(err)
	}
	var page nvdResponse
	if err := json.Unmarshal(b, &page); err != nil {
		t.Fatal(err)
	}
	p := javaapps.Default().Product("geoserver")
	if p == nil || p.Label != "GeoServer" || p.PurlKey() != "pkg:generic/geoserver" {
		t.Fatalf("catalogue: %+v", p)
	}
	var advs []store.AdvisoryMatch
	for _, w := range page.Vulnerabilities {
		v := nvdRecord(p, w.CVE, nvdAnomalies{})
		if v == nil {
			t.Fatalf("%s not read", w.CVE.ID)
		}
		advs = append(advs, store.AdvisoryMatch{ID: v.ID, GroupKey: w.CVE.ID, Aliases: v.Aliases, Summary: v.Summary,
			Feed: FeedJavaApps, Ecosystem: p.Ecosystem(), Affected: v.Affected[0]})
	}
	now := time.Now()
	synced := map[string]store.Feed{FeedJavaApps: {Name: FeedJavaApps, Enabled: true, LastSuccess: &now, Ecosystems: []string{p.Ecosystem()}}}
	e := &Evaluator{}
	eval := func(v string) (map[string]store.FindingInput, store.RowCoverage) {
		t.Helper()
		r := store.EvalRow{InventoryID: 1, AssetID: 1, ComponentID: 1, Type: "generic", PurlKey: "pkg:generic/geoserver",
			Purl: "pkg:generic/geoserver@" + v, Version: v, Confidence: "confirmed", Evidence: map[string]string{"kind": javaapps.Kind}}
		rc := store.RowCoverage{InventoryID: 1, State: store.CoverageEvaluated}
		found, err := e.evaluateJavaApp(context.Background(), r, synced, map[string][]store.AdvisoryMatch{p.ID: advs}, map[string]int{}, &rc)
		if err != nil {
			t.Fatal(err)
		}
		byKey := map[string]store.FindingInput{}
		for _, f := range found {
			byKey[f.Key] = f
		}
		return byKey, rc
	}
	found, rc := eval("2.25.1")
	if f, ok := found["CVE-2024-36401"]; !ok || f.FixedVersion != "2.25.2" || f.Evidence["java_app"] != "geoserver" {
		t.Errorf("2.25.1: %v %+v", keysOf(found), found["CVE-2024-36401"])
	}
	if _, ok := found["CVE-2025-58360"]; !ok || rc.State != store.CoverageEvaluated || !strings.Contains(rc.Reason, "GeoServer 2.25.1") {
		t.Errorf("2.25.1: %v %+v", keysOf(found), rc)
	}
	// 2.28.5 is past these ranges; its coverage says NVD does not yet
	// record the November 2026 flaws.
	found, rc = eval("2.28.5")
	if len(found) != 0 || rc.State != store.CoverageEvaluated || !strings.Contains(rc.Reason, "CVE-2026-120705") {
		t.Errorf("2.28.5: %v %+v", keysOf(found), rc)
	}
}

// PingIDM rows are matched by their release against NVD's records for
// pingidentity:pingidm (both CVEs saved from the CVE API on 5 December
// 2026, both added to KEV on 4 December). NVD's ranges end at the last
// affected release of each line (versionEndIncluding), and the 7.3 and 7.4
// lines have no fix; every row says an upgraded installation also needs
// Ping's configuration update.
func TestEvaluatePingIDM(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "javaapps", "nvd-pingidm.json"))
	if err != nil {
		t.Fatal(err)
	}
	var page nvdResponse
	if err := json.Unmarshal(b, &page); err != nil {
		t.Fatal(err)
	}
	p := javaapps.Default().Product("pingidm")
	if p == nil || p.Label != "PingIDM" || p.PurlKey() != "pkg:generic/pingidm" {
		t.Fatalf("catalogue: %+v", p)
	}
	var advs []store.AdvisoryMatch
	for _, w := range page.Vulnerabilities {
		v := nvdRecord(p, w.CVE, nvdAnomalies{})
		if v == nil {
			t.Fatalf("%s not read", w.CVE.ID)
		}
		advs = append(advs, store.AdvisoryMatch{ID: v.ID, GroupKey: w.CVE.ID, Aliases: v.Aliases, Summary: v.Summary,
			Feed: FeedJavaApps, Ecosystem: p.Ecosystem(), Affected: v.Affected[0]})
	}
	if len(advs) != 2 {
		t.Fatalf("%d records", len(advs))
	}
	now := time.Now()
	synced := map[string]store.Feed{FeedJavaApps: {Name: FeedJavaApps, Enabled: true, LastSuccess: &now, Ecosystems: []string{p.Ecosystem()}}}
	e := &Evaluator{}
	eval := func(v string) (map[string]store.FindingInput, store.RowCoverage) {
		t.Helper()
		r := store.EvalRow{InventoryID: 1, AssetID: 1, ComponentID: 1, Type: "generic", PurlKey: "pkg:generic/pingidm",
			Purl: "pkg:generic/pingidm@" + v, Version: v, Confidence: "confirmed", Evidence: map[string]string{"kind": javaapps.Kind}}
		rc := store.RowCoverage{InventoryID: 1, State: store.CoverageEvaluated}
		found, err := e.evaluateJavaApp(context.Background(), r, synced, map[string][]store.AdvisoryMatch{p.ID: advs}, map[string]int{}, &rc)
		if err != nil {
			t.Fatal(err)
		}
		byKey := map[string]store.FindingInput{}
		for _, f := range found {
			byKey[f.Key] = f
		}
		return byKey, rc
	}
	for _, c := range []struct {
		version string
		want    []string
	}{
		{"8.0.2", []string{"CVE-2026-80325", "CVE-2026-80326"}},
		{"8.1.1", []string{"CVE-2026-80325", "CVE-2026-80326"}},
		{"7.4.3", []string{"CVE-2026-80325", "CVE-2026-80326"}},
		{"7.2.2", []string{"CVE-2026-80326"}},
		{"8.0.3", nil},
		{"8.1.2", nil},
		{"7.5.4", nil},
	} {
		found, rc := eval(c.version)
		got := keysOf(found)
		if !slices.Equal(got, c.want) || rc.State != store.CoverageEvaluated || !strings.Contains(rc.Reason, "configuration update") {
			t.Errorf("%s: %v (want %v) %+v", c.version, got, c.want, rc)
		}
		if f, ok := found["CVE-2026-80325"]; ok && f.Evidence["java_app"] != "pingidm" {
			t.Errorf("%s: %+v", c.version, f)
		}
	}
}

// Metabase rows are matched by their release against NVD's records for
// metabase:metabase (CVE-2026-72898 saved from the CVE API on 7 December
// 2026, in KEV since 11 August). NVD gives the open-source ranges (0.x)
// with sw_edition "-" and the Enterprise ones (1.x) with sw_edition
// "enterprise": the catalogue's second CPE reads the latter, so both
// editions match, each only in its own numbering, and a fixed release of
// either does not.
func TestEvaluateMetabase(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "javaapps", "nvd-metabase.json"))
	if err != nil {
		t.Fatal(err)
	}
	var page nvdResponse
	if err := json.Unmarshal(b, &page); err != nil {
		t.Fatal(err)
	}
	p := javaapps.Default().Product("metabase")
	if p == nil || p.Label != "Metabase" || p.PurlKey() != "pkg:generic/metabase" {
		t.Fatalf("catalogue: %+v", p)
	}
	var advs []store.AdvisoryMatch
	for _, w := range page.Vulnerabilities {
		v := nvdRecord(p, w.CVE, nvdAnomalies{})
		if v == nil {
			t.Fatalf("%s not read", w.CVE.ID)
		}
		if n := len(v.Affected[0].Ranges); n != 12 {
			t.Errorf("%s: %d ranges, want 6 open-source and 6 Enterprise", w.CVE.ID, n)
		}
		advs = append(advs, store.AdvisoryMatch{ID: v.ID, GroupKey: w.CVE.ID, Aliases: v.Aliases, Summary: v.Summary,
			Feed: FeedJavaApps, Ecosystem: p.Ecosystem(), Affected: v.Affected[0]})
	}
	if len(advs) != 1 {
		t.Fatalf("%d records", len(advs))
	}
	now := time.Now()
	synced := map[string]store.Feed{FeedJavaApps: {Name: FeedJavaApps, Enabled: true, LastSuccess: &now, Ecosystems: []string{p.Ecosystem()}}}
	e := &Evaluator{}
	eval := func(v string) (map[string]store.FindingInput, store.RowCoverage) {
		t.Helper()
		r := store.EvalRow{InventoryID: 1, AssetID: 1, ComponentID: 1, Type: "generic", PurlKey: "pkg:generic/metabase",
			Purl: "pkg:generic/metabase@" + v, Version: v, Confidence: "confirmed", Evidence: map[string]string{"kind": javaapps.Kind}}
		rc := store.RowCoverage{InventoryID: 1, State: store.CoverageEvaluated}
		found, err := e.evaluateJavaApp(context.Background(), r, synced, map[string][]store.AdvisoryMatch{p.ID: advs}, map[string]int{}, &rc)
		if err != nil {
			t.Fatal(err)
		}
		byKey := map[string]store.FindingInput{}
		for _, f := range found {
			byKey[f.Key] = f
		}
		return byKey, rc
	}
	hit := []string{"CVE-2026-72898"}
	for _, c := range []struct {
		version string
		want    []string
	}{
		{"0.58.0", hit}, {"0.58.23", hit}, {"0.59.20", hit}, {"0.60.16", hit}, {"0.61.10", hit}, {"0.62.8", hit}, {"0.63.4", hit},
		{"1.58.0", hit}, {"1.59.20", hit}, {"1.60.16", hit}, {"1.61.10", hit}, {"1.62.8", hit}, {"1.63.4", hit},
		{"0.58.24", nil}, {"0.59.21", nil}, {"0.60.17", nil}, {"0.61.11", nil}, {"0.62.9", nil}, {"0.63.5", nil},
		{"1.58.24", nil}, {"1.59.21", nil}, {"1.60.17", nil}, {"1.61.11", nil}, {"1.62.9", nil}, {"1.63.5", nil},
		{"0.57.12", nil}, {"1.57.12", nil}, {"0.64.0", nil}, {"1.64.0", nil},
	} {
		found, rc := eval(c.version)
		got := keysOf(found)
		if !slices.Equal(got, c.want) || rc.State != store.CoverageEvaluated || !strings.Contains(rc.Reason, "reset_password") {
			t.Errorf("%s: %v (want %v) %+v", c.version, got, c.want, rc)
		}
		if f, ok := found["CVE-2026-72898"]; ok && f.Evidence["java_app"] != "metabase" {
			t.Errorf("%s: %+v", c.version, f)
		}
	}
}

// The curated record for Apache Roller CVE-2026-134176 (critical, published
// 2 December 2026 before NVD had any record) is stored with the Java web
// application feed for a deployed Roller only, never with an OSV feed, and
// matches 6.1.6 and 6.1.7 with 6.1.8 as the fix.
func TestCuratedRoller(t *testing.T) {
	all, err := parseCurated(curatedJSON)
	if err != nil {
		t.Fatal(err)
	}
	roller, geo := javaapps.Default().Product("apache-roller"), javaapps.Default().Product("geoserver")
	var rec *osv.Vulnerability
	for _, v := range curatedJavaApps(all, []*javaapps.Product{roller}) {
		if v.ID == "STACKURITY-CVE-2026-134176" {
			rec = v
		}
		if v.Affected[0].Package.Ecosystem != roller.Ecosystem() {
			t.Errorf("%s stored for Roller: %+v", v.ID, v.Affected[0].Package)
		}
	}
	if rec == nil {
		t.Fatal("STACKURITY-CVE-2026-134176 not selected for a deployed Roller")
	}
	for _, v := range curatedJavaApps(all, []*javaapps.Product{geo}) {
		if v.ID == rec.ID {
			t.Errorf("Roller's record selected for GeoServer")
		}
	}
	if len(curatedJavaApps(all, nil)) != 0 {
		t.Errorf("records selected with no product deployed")
	}
	for _, eco := range []string{"Maven", "npm", "PyPI", "Packagist"} {
		if curatedIn(rec, eco) {
			t.Errorf("Roller's record would be stored with the %s OSV feed", eco)
		}
	}

	now := time.Now()
	synced := map[string]store.Feed{FeedJavaApps: {Name: FeedJavaApps, Enabled: true, LastSuccess: &now, Ecosystems: []string{roller.Ecosystem()}}}
	advs := []store.AdvisoryMatch{{ID: rec.ID, GroupKey: "CVE-2026-134176", Aliases: rec.Aliases, Summary: rec.Summary,
		Feed: FeedJavaApps, Ecosystem: roller.Ecosystem(), Affected: rec.Affected[0]}}
	e := &Evaluator{}
	for _, c := range []struct {
		version string
		want    bool
	}{{"6.1.5", false}, {"6.1.6", true}, {"6.1.7", true}, {"6.1.8", false}, {"6.2.0", false}} {
		r := store.EvalRow{InventoryID: 1, AssetID: 1, ComponentID: 1, Type: "generic", PurlKey: roller.PurlKey(),
			Purl: roller.PurlKey() + "@" + c.version, Version: c.version, Confidence: "confirmed", Evidence: map[string]string{"kind": javaapps.Kind}}
		rc := store.RowCoverage{InventoryID: 1, State: store.CoverageEvaluated}
		found, err := e.evaluateJavaApp(context.Background(), r, synced, map[string][]store.AdvisoryMatch{roller.ID: advs}, map[string]int{}, &rc)
		if err != nil {
			t.Fatal(err)
		}
		got := len(found) == 1 && found[0].Key == "CVE-2026-134176" && found[0].FixedVersion == "6.1.8"
		if got != c.want || (!c.want && len(found) != 0) {
			t.Errorf("Roller %s: findings %+v, want affected %v", c.version, found, c.want)
		}
	}
}

// TeamCity rows are matched by their release against NVD's records for
// jetbrains:teamcity (CVE-2026-136858 saved from the CVE API on 11
// December 2026, in KEV since 10 December): every release before 2026.1.7,
// and 2026.2 up to 2026.2.3. Releases numbered with a leading zero
// (2023.05.4) compare by number. Every row says that the security patch
// plugin is not seen.
func TestEvaluateTeamCity(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "javaapps", "nvd-teamcity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var page nvdResponse
	if err := json.Unmarshal(b, &page); err != nil {
		t.Fatal(err)
	}
	p := javaapps.Default().Product("teamcity")
	if p == nil || p.Label != "TeamCity" || p.PurlKey() != "pkg:generic/teamcity" {
		t.Fatalf("catalogue: %+v", p)
	}
	var advs []store.AdvisoryMatch
	for _, w := range page.Vulnerabilities {
		v := nvdRecord(p, w.CVE, nvdAnomalies{})
		if v == nil {
			t.Fatalf("%s not read", w.CVE.ID)
		}
		advs = append(advs, store.AdvisoryMatch{ID: v.ID, GroupKey: w.CVE.ID, Aliases: v.Aliases, Summary: v.Summary,
			Feed: FeedJavaApps, Ecosystem: p.Ecosystem(), Affected: v.Affected[0]})
	}
	if len(advs) != 1 {
		t.Fatalf("%d records", len(advs))
	}
	now := time.Now()
	synced := map[string]store.Feed{FeedJavaApps: {Name: FeedJavaApps, Enabled: true, LastSuccess: &now, Ecosystems: []string{p.Ecosystem()}}}
	e := &Evaluator{}
	hit := []string{"CVE-2026-136858"}
	for _, c := range []struct {
		version string
		want    []string
	}{
		{"2026.1.6", hit}, {"2026.1", hit}, {"2025.11.8", hit}, {"2023.05.4", hit}, {"10.0.5", hit},
		{"2026.2", hit}, {"2026.2.2", hit},
		{"2026.1.7", nil}, {"2026.2.3", nil}, {"2026.3", nil},
	} {
		r := store.EvalRow{InventoryID: 1, AssetID: 1, ComponentID: 1, Type: "generic", PurlKey: "pkg:generic/teamcity",
			Purl: "pkg:generic/teamcity@" + c.version, Version: c.version, Confidence: "confirmed", Evidence: map[string]string{"kind": javaapps.Kind}}
		rc := store.RowCoverage{InventoryID: 1, State: store.CoverageEvaluated}
		found, err := e.evaluateJavaApp(context.Background(), r, synced, map[string][]store.AdvisoryMatch{p.ID: advs}, map[string]int{}, &rc)
		if err != nil {
			t.Fatal(err)
		}
		byKey := map[string]store.FindingInput{}
		for _, f := range found {
			byKey[f.Key] = f
		}
		if got := keysOf(byKey); !slices.Equal(got, c.want) || rc.State != store.CoverageEvaluated || !strings.Contains(rc.Reason, "security patch plugin") {
			t.Errorf("%s: %v (want %v) %+v", c.version, got, c.want, rc)
		}
		if f, ok := byKey["CVE-2026-136858"]; ok && f.Evidence["java_app"] != "teamcity" {
			t.Errorf("%s: %+v", c.version, f)
		}
	}
}

// Movable Type, a Perl CGI application the agent reads from lib/MT.pm, is
// matched by the same catalogue under its own evidence kind: CVE-2026-139968
// (KEV 28 Dec 2026), CVE-2026-125615 (KEV 23 Dec) and CVE-2026-144980 by
// release, in the core and Advanced editions; Premium's own 2.x ranges are
// not applied to a core release.
func TestEvaluateMovableType(t *testing.T) {
	if apps.KindWebrootApp != javaapps.KindWebroot {
		t.Fatalf("agent kind %q, catalogue kind %q", apps.KindWebrootApp, javaapps.KindWebroot)
	}
	b, err := os.ReadFile(filepath.Join("testdata", "javaapps", "nvd-movabletype.json"))
	if err != nil {
		t.Fatal(err)
	}
	var page nvdResponse
	if err := json.Unmarshal(b, &page); err != nil {
		t.Fatal(err)
	}
	p := javaapps.Default().Product("movabletype")
	if p == nil || p.Label != "Movable Type" || p.PurlKey() != "pkg:generic/movabletype" {
		t.Fatalf("catalogue: %+v", p)
	}
	if p.OwnsCPE("cpe:2.3:a:sixapart:movable_type:*:*:*:*:premium:*:*:*") || !p.OwnsCPE("cpe:2.3:a:sixapart:movable_type:*:*:*:*:advanced:*:*:*") ||
		!p.OwnsCPE("cpe:2.3:a:sixapart:movable_type:*:*:*:*:-:*:*:*") {
		t.Error("editions")
	}
	var advs []store.AdvisoryMatch
	for _, w := range page.Vulnerabilities {
		v := nvdRecord(p, w.CVE, nvdAnomalies{})
		if v == nil {
			t.Fatalf("%s not read", w.CVE.ID)
		}
		advs = append(advs, store.AdvisoryMatch{ID: v.ID, GroupKey: w.CVE.ID, Aliases: v.Aliases, Summary: v.Summary,
			Feed: FeedJavaApps, Ecosystem: p.Ecosystem(), Affected: v.Affected[0]})
	}
	if len(advs) != 3 {
		t.Fatalf("%d records", len(advs))
	}
	now := time.Now()
	synced := map[string]store.Feed{FeedJavaApps: {Name: FeedJavaApps, Enabled: true, LastSuccess: &now, Ecosystems: []string{p.Ecosystem()}}}
	e := &Evaluator{}
	eval := func(v string) (map[string]store.FindingInput, store.RowCoverage) {
		t.Helper()
		r := store.EvalRow{InventoryID: 1, AssetID: 1, ComponentID: 1, Type: "generic", PurlKey: "pkg:generic/movabletype",
			Purl: "pkg:generic/movabletype@" + v, Version: v, Confidence: "confirmed", Evidence: map[string]string{"kind": javaapps.KindWebroot}}
		if !isJavaApp(r) {
			t.Fatal("a webroot-app row is not routed to the catalogue")
		}
		rc := store.RowCoverage{InventoryID: 1, State: store.CoverageEvaluated}
		found, err := e.evaluateJavaApp(context.Background(), r, synced, map[string][]store.AdvisoryMatch{p.ID: advs}, map[string]int{}, &rc)
		if err != nil {
			t.Fatal(err)
		}
		byKey := map[string]store.FindingInput{}
		for _, f := range found {
			byKey[f.Key] = f
		}
		return byKey, rc
	}
	all := []string{"CVE-2026-125615", "CVE-2026-139968", "CVE-2026-144980"}
	notWizard := []string{"CVE-2026-139968", "CVE-2026-144980"}
	for _, c := range []struct {
		version string
		want    []string
	}{
		{"6.8.1", all}, {"7.8.0", all}, {"8.8.7", all}, {"8.8.8", notWizard}, {"8.8.9", nil},
		{"9.0.0", all}, {"9.0.11", all}, {"9.0.12", notWizard}, {"9.0.13", nil},
		{"9.3.1", all}, {"9.3.2", notWizard}, {"9.3.3", nil}, {"9.4.0", nil},
	} {
		found, rc := eval(c.version)
		got := keysOf(found)
		if !slices.Equal(got, c.want) || rc.State != store.CoverageEvaluated || !strings.Contains(rc.Reason, "matched as Movable Type "+c.version) {
			t.Errorf("%s: %v (want %v) %+v", c.version, got, c.want, rc)
		}
		if f, ok := found["CVE-2026-139968"]; ok && (f.Evidence["java_app"] != "movabletype" || f.Evidence["program_label"] != "Movable Type") {
			t.Errorf("%s: %+v", c.version, f.Evidence)
		}
	}
}

// glpiAdvisories reads a saved NVD answer for one of the GLPI products as
// the feed stores it.
func glpiAdvisories(t *testing.T, id, file string) (*javaapps.Product, []store.AdvisoryMatch) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "javaapps", file))
	if err != nil {
		t.Fatal(err)
	}
	var page nvdResponse
	if err := json.Unmarshal(b, &page); err != nil {
		t.Fatal(err)
	}
	p := javaapps.Default().Product(id)
	if p == nil || p.PurlKey() != "pkg:generic/"+id {
		t.Fatalf("catalogue: %+v", p)
	}
	var advs []store.AdvisoryMatch
	for _, w := range page.Vulnerabilities {
		v := nvdRecord(p, w.CVE, nvdAnomalies{})
		if v == nil {
			t.Fatalf("%s not read for %s", w.CVE.ID, id)
		}
		advs = append(advs, store.AdvisoryMatch{ID: v.ID, GroupKey: w.CVE.ID, Aliases: v.Aliases, Summary: v.Summary,
			Feed: FeedJavaApps, Ecosystem: p.Ecosystem(), Affected: v.Affected[0]})
	}
	return p, advs
}

// GLPI and its GenericObject plugin, which the agent reads from their own
// files, are matched by release against NVD: CVE-2020-15175 (KEV 29 Dec
// 2026) below 9.5.2, and CVE-2026-52728 (KEV the same day) in GenericObject
// 2.12.0 up to 2.14.15, whose NVD configuration names target software glpi.
func TestEvaluateGLPI(t *testing.T) {
	glpi, glpiAdvs := glpiAdvisories(t, "glpi", "nvd-glpi.json")
	gobj, goAdvs := glpiAdvisories(t, "glpi-genericobject", "nvd-glpi-genericobject.json")
	if len(glpiAdvs) != 3 || len(goAdvs) != 1 {
		t.Fatalf("%d GLPI records, %d GenericObject records", len(glpiAdvs), len(goAdvs))
	}
	if !gobj.OwnsCPE("cpe:2.3:a:glpi-project:genericobject:*:*:*:*:*:glpi:*:*") || gobj.OwnsCPE("cpe:2.3:a:glpi-project:genericobject:*:*:*:*:*:wordpress:*:*") ||
		glpi.OwnsCPE("cpe:2.3:a:glpi-project:glpi:*:*:*:*:*:glpi:*:*") {
		t.Error("target software")
	}
	now := time.Now()
	e := &Evaluator{}
	eval := func(p *javaapps.Product, advs []store.AdvisoryMatch, v string) []string {
		t.Helper()
		synced := map[string]store.Feed{FeedJavaApps: {Name: FeedJavaApps, Enabled: true, LastSuccess: &now, Ecosystems: []string{p.Ecosystem()}}}
		r := store.EvalRow{InventoryID: 1, AssetID: 1, ComponentID: 1, Type: "generic", PurlKey: p.PurlKey(),
			Purl: p.PurlKey() + "@" + v, Version: v, Confidence: "confirmed", Evidence: map[string]string{"kind": javaapps.KindWebroot}}
		rc := store.RowCoverage{InventoryID: 1, State: store.CoverageEvaluated}
		found, err := e.evaluateJavaApp(context.Background(), r, synced, map[string][]store.AdvisoryMatch{p.ID: advs}, map[string]int{}, &rc)
		if err != nil {
			t.Fatal(err)
		}
		if rc.State != store.CoverageEvaluated || !strings.Contains(rc.Reason, "matched as "+p.Label+" "+v) {
			t.Errorf("%s %s: %+v", p.ID, v, rc)
		}
		byKey := map[string]store.FindingInput{}
		for _, f := range found {
			byKey[f.Key] = f
		}
		return keysOf(byKey)
	}
	for _, c := range []struct {
		version string
		want    []string
	}{
		{"9.5.1", []string{"CVE-2020-15175"}},
		{"9.5.2", nil},
		{"10.0.23", []string{"CVE-2026-29047"}},
		{"10.0.24", nil},
		{"11.0.4", []string{"CVE-2026-22247", "CVE-2026-29047"}},
		{"11.0.14", nil},
	} {
		if got := eval(glpi, glpiAdvs, c.version); !slices.Equal(got, c.want) {
			t.Errorf("GLPI %s: %v (want %v)", c.version, got, c.want)
		}
	}
	for v, want := range map[string][]string{"2.11.0": nil, "2.12.0": {"CVE-2026-52728"}, "2.14.14": {"CVE-2026-52728"}, "2.14.15": nil, "3.0.3": nil} {
		if got := eval(gobj, goAdvs, v); !slices.Equal(got, want) {
			t.Errorf("GenericObject %s: %v (want %v)", v, got, want)
		}
	}
}

// PaperCut NG, which the agent reads from server/version.txt of a Linux
// installation, is matched by release against NVD: CVE-2026-160616,
// CVE-2026-160618 and CVE-2026-160619 (KEV 30 Dec 2026) below 25.0.15 and in
// 26.0.2 up to 26.0.8, CVE-2026-94182 (KEV the same day) below 25.0.14 and
// in 26.0.2 up to 26.0.7. A record whose configuration runs only on Windows
// (CVE-2024-3037) is not read for it, as the product's platforms are Linux;
// one that also runs on Linux (CVE-2024-1221) is.
func TestEvaluatePaperCut(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "javaapps", "nvd-papercut-ng.json"))
	if err != nil {
		t.Fatal(err)
	}
	var page nvdResponse
	if err := json.Unmarshal(b, &page); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"papercut-ng", "papercut-mf"} {
		if p := javaapps.Default().Product(id); p == nil || p.PurlKey() != "pkg:generic/"+id ||
			!p.PlatformAllows("cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*") || p.PlatformAllows("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*") {
			t.Fatalf("catalogue: %+v", p)
		}
	}
	p := javaapps.Default().Product("papercut-ng")
	var advs []store.AdvisoryMatch
	anomalies := nvdAnomalies{}
	for _, w := range page.Vulnerabilities {
		v := nvdRecord(p, w.CVE, anomalies)
		if v == nil {
			if w.CVE.ID != "CVE-2024-3037" {
				t.Errorf("%s not read", w.CVE.ID)
			}
			continue
		}
		if w.CVE.ID == "CVE-2024-3037" {
			t.Errorf("Windows-only %s read", w.CVE.ID)
		}
		advs = append(advs, store.AdvisoryMatch{ID: v.ID, GroupKey: w.CVE.ID, Aliases: v.Aliases, Summary: v.Summary,
			Feed: FeedJavaApps, Ecosystem: p.Ecosystem(), Affected: v.Affected[0]})
	}
	if len(advs) != 5 || anomalies[nvdOtherOS] == 0 {
		t.Fatalf("%d records, anomalies %v", len(advs), anomalies)
	}
	now := time.Now()
	e := &Evaluator{}
	synced := map[string]store.Feed{FeedJavaApps: {Name: FeedJavaApps, Enabled: true, LastSuccess: &now, Ecosystems: []string{p.Ecosystem()}}}
	kev := []string{"CVE-2026-160616", "CVE-2026-160618", "CVE-2026-160619"}
	for _, c := range []struct {
		version string
		want    []string
	}{
		{"22.1.4", []string{"CVE-2024-1221", "CVE-2026-160616", "CVE-2026-160618", "CVE-2026-160619", "CVE-2026-94182"}},
		{"25.0.11", []string{"CVE-2026-160616", "CVE-2026-160618", "CVE-2026-160619", "CVE-2026-94182"}},
		{"25.0.14", kev},
		{"25.0.15", nil},
		{"26.0.7", kev},
		{"26.0.8", nil},
	} {
		r := store.EvalRow{InventoryID: 1, AssetID: 1, ComponentID: 1, Type: "generic", PurlKey: p.PurlKey(),
			Purl: p.PurlKey() + "@" + c.version, Version: c.version, Confidence: "confirmed", Evidence: map[string]string{"kind": javaapps.Kind}}
		rc := store.RowCoverage{InventoryID: 1, State: store.CoverageEvaluated}
		found, err := e.evaluateJavaApp(context.Background(), r, synced, map[string][]store.AdvisoryMatch{p.ID: advs}, map[string]int{}, &rc)
		if err != nil {
			t.Fatal(err)
		}
		if rc.State != store.CoverageEvaluated || !strings.Contains(rc.Reason, "matched as PaperCut NG "+c.version) {
			t.Errorf("%s: %+v", c.version, rc)
		}
		byKey := map[string]store.FindingInput{}
		for _, f := range found {
			byKey[f.Key] = f
		}
		want := slices.Clone(c.want)
		slices.Sort(want)
		if got := keysOf(byKey); !slices.Equal(got, want) {
			t.Errorf("PaperCut NG %s: %v (want %v)", c.version, got, want)
		}
	}
}

// Dolibarr, which the agent reads from its htdocs directory, is matched by
// release against NVD's records for dolibarr:dolibarr_erp\/crm and
// dolibarr:dolibarr (four real records saved from the CVE API on 2 January
// 2027, from both products, in one page), and against Stackurity's curated
// record for CVE-2026-162901 (Google login bypass, 18.0.0 up to 24.0.4),
// which NVD has deferred with no configuration and so never reads. The
// escaped slash of the CPE reaches NVD's query as NVD wants it.
func TestEvaluateDolibarr(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "javaapps", "nvd-dolibarr.json"))
	if err != nil {
		t.Fatal(err)
	}
	var page nvdResponse
	if err := json.Unmarshal(b, &page); err != nil {
		t.Fatal(err)
	}
	p := javaapps.Default().Product("dolibarr")
	if p == nil || p.PurlKey() != "pkg:generic/dolibarr" {
		t.Fatalf("catalogue: %+v", p)
	}
	var advs []store.AdvisoryMatch
	for _, w := range page.Vulnerabilities {
		v := nvdRecord(p, w.CVE, nvdAnomalies{})
		if (v == nil) != (w.CVE.ID == "CVE-2026-162901") {
			t.Fatalf("%s: read %v", w.CVE.ID, v != nil)
		}
		if v != nil {
			advs = append(advs, store.AdvisoryMatch{ID: v.ID, GroupKey: w.CVE.ID, Aliases: v.Aliases, Summary: v.Summary,
				Feed: FeedJavaApps, Ecosystem: p.Ecosystem(), Affected: v.Affected[0]})
		}
	}
	if len(advs) != 4 {
		t.Fatalf("%d Dolibarr records", len(advs))
	}
	if q := (url.Values{"virtualMatchString": {p.CPEList()[0]}}).Encode(); q != "virtualMatchString=cpe%3A2.3%3Aa%3Adolibarr%3Adolibarr_erp%5C%2Fcrm" {
		t.Errorf("query %s", q)
	}
	all, err := parseCurated(curatedJSON)
	if err != nil {
		t.Fatal(err)
	}
	var rec *osv.Vulnerability
	for _, v := range curatedJavaApps(all, []*javaapps.Product{p}) {
		if v.Affected[0].Package.Ecosystem != p.Ecosystem() {
			t.Errorf("%s stored for Dolibarr: %+v", v.ID, v.Affected[0].Package)
		}
		if v.ID == "STACKURITY-CVE-2026-162901" {
			rec = v
		}
	}
	if rec == nil || !slices.Equal(rec.Aliases, []string{"CVE-2026-162901", "GHSA-cg89-42h7-9c3p"}) {
		t.Fatalf("STACKURITY-CVE-2026-162901 not selected for a deployed Dolibarr: %+v", rec)
	}
	for _, eco := range []string{"Packagist", "npm", "Maven"} {
		if curatedIn(rec, eco) {
			t.Errorf("Dolibarr's record would be stored with the %s OSV feed", eco)
		}
	}
	advs = append(advs, store.AdvisoryMatch{ID: rec.ID, GroupKey: "CVE-2026-162901", Aliases: rec.Aliases, Summary: rec.Summary,
		Feed: FeedJavaApps, Ecosystem: p.Ecosystem(), Affected: rec.Affected[0]})

	now := time.Now()
	e := &Evaluator{}
	synced := map[string]store.Feed{FeedJavaApps: {Name: FeedJavaApps, Enabled: true, LastSuccess: &now, Ecosystems: []string{p.Ecosystem()}}}
	for _, c := range []struct {
		version string
		want    []string
	}{
		{"13.0.0", []string{"CVE-2021-42220", "CVE-2025-67486", "CVE-2026-81729"}},
		{"17.0.4", []string{"CVE-2025-67486", "CVE-2026-81729"}},
		{"18.0.0", []string{"CVE-2025-67486", "CVE-2026-162901", "CVE-2026-81729"}},
		{"22.0.4", []string{"CVE-2026-162901", "CVE-2026-77923", "CVE-2026-81729"}},
		{"23.0.4", []string{"CVE-2026-162901", "CVE-2026-77923"}},
		{"24.0.4", []string{"CVE-2026-162901"}},
		{"24.0.5", nil},
		{"25.0.0", nil},
	} {
		r := store.EvalRow{InventoryID: 1, AssetID: 1, ComponentID: 1, Type: "generic", PurlKey: p.PurlKey(),
			Purl: p.PurlKey() + "@" + c.version, Version: c.version, Confidence: "confirmed", Evidence: map[string]string{"kind": javaapps.KindWebroot}}
		rc := store.RowCoverage{InventoryID: 1, State: store.CoverageEvaluated}
		found, err := e.evaluateJavaApp(context.Background(), r, synced, map[string][]store.AdvisoryMatch{p.ID: advs}, map[string]int{}, &rc)
		if err != nil {
			t.Fatal(err)
		}
		if rc.State != store.CoverageEvaluated || !strings.Contains(rc.Reason, "matched as Dolibarr ERP/CRM "+c.version) {
			t.Errorf("%s: %+v", c.version, rc)
		}
		byKey := map[string]store.FindingInput{}
		for _, f := range found {
			byKey[f.Key] = f
		}
		if got := keysOf(byKey); !slices.Equal(got, c.want) {
			t.Errorf("Dolibarr %s: %v (want %v)", c.version, got, c.want)
		}
		if f, ok := byKey["CVE-2026-162901"]; ok && f.FixedVersion != "24.0.5" {
			t.Errorf("Dolibarr %s: CVE-2026-162901 fixed in %q", c.version, f.FixedVersion)
		}
	}
}
