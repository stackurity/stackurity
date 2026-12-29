package intel

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/stackurity/stackurity/internal/javaapps"
	"github.com/stackurity/stackurity/internal/osv"
	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/tenant"
	"github.com/stackurity/stackurity/internal/version"
)

// FeedJavaApps holds advisories for Java web applications deployed in a
// servlet container (Apache Roller, GeoServer): the product's NVD records, for the
// products of the curated catalogue (internal/javaapps) deployed on some
// host. The libraries in their WEB-INF/lib are Maven packages and are
// matched against OSV like any other.
const FeedJavaApps = "nvd:java-apps"

// isJavaApp reports whether a row is a Java web application (or another
// web application unpacked into a web root, such as Movable Type) the agent
// identified by its own files.
func isJavaApp(r store.EvalRow) bool {
	return r.Type == "generic" && (r.Evidence["kind"] == javaapps.Kind || r.Evidence["kind"] == javaapps.KindWebroot)
}

// javaAppUnsupported starts the reason on a Java web application row that is
// not matched; the store groups it by that start (unsupportedCategorySQL).
const javaAppUnsupported = "Java web application"

func (e *Evaluator) javaCatalogue() *javaapps.Catalogue {
	if e.JavaApps != nil {
		return e.JavaApps
	}
	return javaapps.Default()
}

// evaluateJavaApp matches one Java web application row against its
// product's NVD records. It sets rc's state and reason and returns the
// findings.
func (e *Evaluator) evaluateJavaApp(ctx context.Context, r store.EvalRow, feeds map[string]store.Feed,
	cache map[string][]store.AdvisoryMatch, unfixed map[string]int, rc *store.RowCoverage) ([]store.FindingInput, error) {
	notEvaluated := func(reason string) { rc.State, rc.Reason = store.CoverageNotEvaluated, reason }
	p := e.javaCatalogue().Identify(r.PurlKey)
	if p == nil {
		rc.State, rc.Reason = store.CoverageUnsupported, javaAppUnsupported+": not in the curated catalogue, so no vulnerability source is matched"
		return nil, nil
	}
	release, verr := p.Release(r.Version)
	feed, configured := feeds[FeedJavaApps]
	switch {
	case verr != nil:
		rc.State, rc.Reason = store.CoverageUnsupported, javaAppUnsupported+": "+verr.Error()
		return nil, nil
	case feedGapReason(FeedJavaApps, feed, configured) != "":
		notEvaluated(feedGapReason(FeedJavaApps, feed, configured))
		return nil, nil
	case feed.Ecosystems != nil && !coversRelease(feed.Ecosystems, p.Ecosystem()):
		notEvaluated(programNotReadReason(p.Label, "NVD", feed.Name))
		return nil, nil
	}
	advs, ok := cache[p.ID]
	if !ok {
		var err error
		if advs, err = e.Store.AdvisoriesFor(ctx, javaapps.Ecosystem, p.ID, p.Ecosystem()); err != nil {
			return nil, err
		}
		cache[p.ID] = advs
	}
	t := osv.Target{Ecosystem: p.Ecosystem(), Name: p.ID, Version: release, Compare: version.Generic}
	found, perr := matchAdvisories(r, t, advs, feed)
	if perr != "" {
		notEvaluated(perr)
		return nil, nil
	}
	rc.Feed = feed.Name
	rc.FeedCursor, rc.FeedLastSuccess, rc.FeedRead = feed.Cursor, feed.LastSuccess, true
	notes := []string{fmt.Sprintf("matched as %s %s against NVD's records for %s", p.Label, release, p.Label)}
	if n := unfixed[p.ID]; n > 0 {
		cves := fmt.Sprintf("%d CVEs", n)
		if n == 1 {
			cves = "1 CVE"
		}
		notes = append(notes, fmt.Sprintf("NVD also names %s in %s with no fixed version or no version bound, which are not matched", p.Label, cves))
	}
	if p.CoverageNote != "" {
		notes = append(notes, p.CoverageNote)
	}
	rc.Reason = strings.Join(notes, "; ")
	for i := range found {
		ev := found[i].Evidence
		// The action plan groups these as one update per host
		// (fixplan ProgramUpdate); "java:" keeps the ids apart from the
		// other catalogues'.
		ev["program"] = JavaAppProgramKey(p.ID)
		ev["program_label"] = p.Label
		ev["program_version"] = release
		ev["java_app"] = p.ID
		ev["java_app_catalogue_version"] = e.javaCatalogue().Version()
	}
	return found, nil
}

// JavaAppProgramKey is the "program" evidence of a Java web application's
// findings.
func JavaAppProgramKey(id string) string { return "java:" + id }

// installedJavaApps returns the catalogued products deployed on any host of
// the installation (system scope, so one workspace's refresh does not
// narrow what is read for the others).
func installedJavaApps(ctx context.Context, st *store.Store) ([]*javaapps.Product, error) {
	var out []*javaapps.Product
	for _, p := range javaapps.Default().Products() {
		ids, err := st.ComponentsWithPurlKey(ctx, p.PurlKey())
		if err != nil {
			return nil, err
		}
		if len(ids) > 0 {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// syncJavaApps reads, for each catalogued product deployed somewhere, every
// CVE NVD names its CPE products in (full, weekly or after a catalogue
// change), or those modified since the last read.
func (s *Syncer) syncJavaApps(ctx context.Context, feed, cursor string) (*SyncResult, string, error) {
	prods, err := installedJavaApps(tenant.System(ctx), s.Store)
	if err != nil {
		return nil, "", err
	}
	items := make([]nvdCatalogueProduct, len(prods))
	for i, p := range prods {
		items[i] = nvdCatalogueProduct{ID: p.ID, Label: p.Label, Product: p}
	}
	res, next, err := s.syncNVDCatalogue(ctx, feed, cursor, nvdCatalogueKind{
		Ecosystem: javaapps.Ecosystem, Catalogue: javaapps.Default().Version(),
		LogMsg: "Java web application advisories not read", One: "Java web application", Many: "Java web applications",
	}, items)
	if err != nil {
		return res, next, err
	}
	// Stackurity's own records for a critical or exploited flaw NVD has
	// not recorded yet (see curated.go), after NVD's.
	if err := s.addCuratedJavaApps(ctx, feed, prods, res); err != nil {
		return nil, "", err
	}
	return res, next, nil
}

// curatedJavaApps returns the curated advisories that name one of prods (by
// its ecosystem, "Java web applications:<id>").
func curatedJavaApps(all []*osv.Vulnerability, prods []*javaapps.Product) []*osv.Vulnerability {
	deployed := map[string]bool{}
	for _, p := range prods {
		deployed[p.Ecosystem()] = true
	}
	var out []*osv.Vulnerability
	for _, v := range all {
		for _, a := range v.Affected {
			if deployed[a.Package.Ecosystem] {
				out = append(out, v)
				break
			}
		}
	}
	return out
}

// addCuratedJavaApps stores the curated advisories of the deployed products
// with the feed and queues those products for re-evaluation when one
// changed. It does not mark a product's ecosystem as read: that still takes
// a complete read of its NVD records, so a product NVD was never read for
// stays "not evaluated" rather than looking clean.
func (s *Syncer) addCuratedJavaApps(ctx context.Context, feed string, prods []*javaapps.Product, res *SyncResult) error {
	all, err := s.curatedAdvisories()
	if err != nil {
		return err
	}
	vs := curatedJavaApps(all, prods)
	if len(vs) == 0 {
		return nil
	}
	n, err := s.Store.UpsertAdvisories(ctx, feed, vs)
	if err != nil {
		return err
	}
	res.Changed += n
	if n > 0 {
		if res.Packages == nil {
			res.Packages = map[store.PackageRef]bool{}
		}
		for _, v := range vs {
			for _, a := range v.Affected {
				res.Packages[store.PackageRef{BaseEcosystem: javaapps.Ecosystem, Name: a.Package.Name}] = true
			}
		}
	}
	return nil
}

// javaAppComponents is what a Java web application sync re-evaluates: every
// catalogued product's components when the feed's coverage changed,
// otherwise those of the products whose advisories changed.
func javaAppComponents(ctx context.Context, st *store.Store, res *SyncResult) ([]int64, error) {
	var out []int64
	for _, p := range javaapps.Default().Products() {
		if !res.All && !res.Packages[store.PackageRef{BaseEcosystem: javaapps.Ecosystem, Name: p.ID}] {
			continue
		}
		ids, err := st.ComponentsWithPurlKey(ctx, p.PurlKey())
		if err != nil {
			return nil, err
		}
		out = append(out, ids...)
	}
	return out, nil
}
