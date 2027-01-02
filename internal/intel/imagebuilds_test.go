package intel

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stackurity/stackurity/internal/fixplan"
	"github.com/stackurity/stackurity/internal/fixplan/planner"
	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/osv"
	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/tenant"
	"github.com/stackurity/stackurity/internal/vendorbuilds"
)

// mailcowSOGo is mailcow's sogo image as the agent reports it from the
// image's reference; version "" when its tag is not a release.
func mailcowSOGo(version, tags string) model.Observation {
	ev := map[string]string{"kind": vendorbuilds.KindImage, "product": "mailcow-sogo", "image": "ghcr.io/mailcow/sogo"}
	o := model.Observation{Purl: "pkg:generic/mailcow-sogo", Evidence: ev, Confidence: model.ConfidenceUnknown}
	if version != "" {
		o.Purl += "@" + version
		o.Version, o.Location, o.Confidence = version, "ghcr.io/mailcow/sogo:"+version, model.ConfidenceInferred
	} else {
		ev["tags"] = tags
	}
	return o
}

func TestImagePlan(t *testing.T) {
	cat := vendorbuilds.Default()
	row := func(purl, version string, ev map[string]string) store.EvalRow {
		return store.EvalRow{Type: "generic", Purl: purl, Version: version, Evidence: ev}
	}
	img := map[string]string{"kind": vendorbuilds.KindImage, "image": "ghcr.io/mailcow/sogo"}
	vp := imagePlan(cat, row("pkg:generic/mailcow-sogo@5.12.14-1", "5.12.14-1", img))
	if vp == nil || vp.product.ID != "mailcow-sogo" || vp.version != "5.12.14-1" || vp.verr != nil || !vp.rep ||
		vp.install != installImage || vp.image != "ghcr.io/mailcow/sogo" || vp.repo == "" {
		t.Fatalf("release tag: %+v", vp)
	}
	for _, v := range []string{"", "latest", "nightly", "1.133"} {
		vp := imagePlan(cat, row("pkg:generic/mailcow-sogo", v, img))
		if vp == nil || vp.verr == nil || vp.version != "" {
			t.Errorf("tag %q: %+v", v, vp)
		}
	}
	// Not an image reference, or not a catalogued image product.
	for _, r := range []store.EvalRow{
		row("pkg:generic/mailcow-sogo@5.12.14-1", "5.12.14-1", map[string]string{"kind": "runtime"}),
		row("pkg:generic/nginx@1.27.0", "1.27.0", img),
		row("pkg:generic/dovecot@2.3.21", "2.3.21", img),
		{Type: "deb", Purl: "pkg:deb/debian/sope@5.12.1-2", Version: "5.12.1-2", Evidence: img},
	} {
		if vp := imagePlan(cat, r); vp != nil {
			t.Errorf("%s: %+v", r.Purl, vp)
		}
	}
	if keys := genericPurlKeys(cat.Product("mailcow-sogo")); !slices.Equal(keys, []string{"pkg:generic/mailcow-sogo"}) {
		t.Errorf("mailcow-sogo keys %v", keys)
	}
	if keys := genericPurlKeys(cat.Product("nginx")); !slices.Equal(keys, []string{"pkg:generic/nginx"}) {
		t.Errorf("nginx keys %v", keys)
	}
}

// mailcow's sogo image is matched by its tag against Stackurity's record
// for CVE-2026-160795 (5.12.14-1 affected, 5.12.14-2 and 5.12.15-1 fixed);
// a tag that is not a release is unsupported with the reason, never clean.
func TestImageBuildsMailcowSOGo(t *testing.T) {
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	st, sy, ev, _, _ := setupPrograms(t)
	// The embedded curated records, which setup leaves out.
	vs, err := parseCurated(curatedJSON)
	if err != nil {
		t.Fatal(err)
	}
	sy.curated = func() []*osv.Vulnerability { return vs }

	hosts := map[string]int64{}
	for name, o := range map[string]model.Observation{
		"mail-12a": mailcowSOGo("5.12.14-1", ""),
		"mail-12b": mailcowSOGo("5.12.14-2", ""),
		"mail-12c": mailcowSOGo("5.12.15-1", ""),
		"mail-tip": mailcowSOGo("", "latest"),
		"mail-dig": mailcowSOGo("", ""),
	} {
		hosts[name] = ingest(t, st, model.AssetHost, name, true, osRow("debian", "12"), o)
	}
	if err := EnsureFeeds(ctx, st); err != nil {
		t.Fatal(err)
	}
	if res, err := sy.Sync(ctx, FeedVendorBuilds); err != nil || res.Warning != "" {
		t.Fatalf("sync: %+v %v", res, err)
	}
	if _, err := ev.Evaluate(ctx, nil, 0); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct {
		finding, words string
		state          string
	}{
		"mail-12a": {"CVE-2026-160795@5.12.14-2", "identified from the image reference ghcr.io/mailcow/sogo:5.12.14-1 and matched as mailcow SOGo image 5.12.14-1", store.CoverageEvaluated},
		"mail-12b": {"", "matched as mailcow SOGo image 5.12.14-2", store.CoverageEvaluated},
		"mail-12c": {"", "matched as mailcow SOGo image 5.12.15-1", store.CoverageEvaluated},
		"mail-tip": {"", "built by mailcow's sogo image (SOGo and SOPE built from source), not by the distribution: the image's tags (latest) name no release of mailcow SOGo image", store.CoverageUnsupported},
		"mail-dig": {"", "the image has no tag (pulled by digest), so its mailcow SOGo image release was not read", store.CoverageUnsupported},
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
			if strings.HasPrefix(purl, "pkg:generic/mailcow-sogo") {
				row = r
			}
		}
		if row.Coverage != want.state || !strings.Contains(row.CoverageReason, want.words) {
			t.Errorf("%s: coverage %s %q, want %s with %q", name, row.Coverage, row.CoverageReason, want.state, want.words)
		}
	}
	if _, err := planner.Rebuild(ctx, st, time.Now()); err != nil {
		t.Fatal(err)
	}
	raw, _, err := st.ListFixGroups(ctx, store.FixGroupFilter{AssetID: hosts["mail-12a"], Kind: fixplan.ProgramUpdate})
	if err != nil || len(raw) != 1 {
		t.Fatalf("fix groups %d %v", len(raw), err)
	}
	var g fixplan.Group
	_ = json.Unmarshal(raw[0], &g)
	if g.Title != "Update mailcow SOGo image to 5.12.14-2" || !strings.Contains(g.Action, "./update.sh") || !strings.Contains(g.Action, "DOVECOT_MASTER_PASS") {
		t.Errorf("mailcow group %+v", g)
	}
}
