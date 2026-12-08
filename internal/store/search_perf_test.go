package store_test

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/tenant"
	"github.com/stackurity/stackurity/internal/testdb"
)

// TestSearchPerformance seeds a large workspace (STACKURITY_PERF_FINDINGS
// findings, a third of them open, on 200 assets, with an evidence record of
// about 1 kB each so the table is as wide as a real one) and times global
// searches that match finding keys and titles by substring, which once read
// every finding and ran out of time (1 Dec 2026: 280,000 findings).
//
//	STACKURITY_PERF_FINDINGS=300000 go test ./internal/store -run TestSearchPerformance -v
func TestSearchPerformance(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("STACKURITY_PERF_FINDINGS"))
	if n <= 0 {
		t.Skip("set STACKURITY_PERF_FINDINGS (e.g. 300000) to run")
	}
	pool := testdb.New(t)
	st := store.New(pool)
	ctx := context.Background()
	ws := tenant.WithWorkspace(ctx, tenant.DefaultWorkspace)
	const assets, keys = 200, 5000
	start := time.Now()
	err := pgx.BeginFunc(tenant.System(ctx), pool, func(tx pgx.Tx) error {
		for _, q := range []string{
			`INSERT INTO assets (workspace_id, kind, name, environment, criticality)
			 SELECT 1, 'host', 'perf-host-' || g, 'production', 'medium' FROM generate_series(1, ` + strconv.Itoa(assets) + `) g`,
			`INSERT INTO components (purl_key, type, name) SELECT 'pkg:npm/perf-lib-' || g, 'npm', 'perf-lib-' || g FROM generate_series(0, ` + strconv.Itoa(keys-1) + `) g`,
			`INSERT INTO collections (workspace_id, asset_id, collector_id, method, observed_at, complete, observation_count)
			 SELECT 1, id, 'agent', 'agent', now(), true, 1 FROM assets`,
			// Each asset has perComponent packages; each package three findings.
			`INSERT INTO inventory (workspace_id, asset_id, component_id, purl, version, collector_id, confidence, first_seen, last_seen, last_collection_id)
			 SELECT 1, a.id, c0.base + ((a.id * 7919 + k) % ` + strconv.Itoa(keys) + `), 'pkg:npm/perf-lib-' || ((a.id * 7919 + k) % ` + strconv.Itoa(keys) + `) || '@1.0.0',
			   '1.0.0', 'agent', 'confirmed', now(), now(), col.id
			 FROM assets a JOIN collections col ON col.asset_id = a.id
			 CROSS JOIN generate_series(1, ` + strconv.Itoa((n/3+assets-1)/assets) + `) k
			 CROSS JOIN (SELECT min(id) AS base FROM components) c0`,
			`INSERT INTO findings (workspace_id, kind, key, inventory_id, asset_id, component_id, status, verification, severity, score,
			   title, fixed_version, sources, priority, priority_score, state, first_seen, evidence)
			 SELECT 1, 'vulnerability', 'CVE-2099-' || ((i.id * 7 + j) % ` + strconv.Itoa(keys) + `), i.id, i.asset_id, i.component_id,
			   CASE WHEN j = 0 THEN 'open' ELSE 'resolved' END, 'confirmed', (ARRAY['critical','high','medium','low'])[1 + (i.id + j) % 4], 7.5,
			   'Perf issue ' || ((i.id * 7 + j) % ` + strconv.Itoa(keys) + `) || ' in perf-lib-' || (i.component_id - c0.base), '9.9.9', ARRAY['osv'],
			   (ARRAY['P1','P2','P3','P4'])[1 + i.id % 4], 10, 'new', now(),
			   jsonb_build_object('known_exploited', i.id % 50 = 0, 'pad',
			     (SELECT string_agg(md5((i.id * 31 + j * 7 + k)::text), '') FROM generate_series(1, 30) k))
			 FROM inventory i CROSS JOIN generate_series(0, 2) j CROSS JOIN (SELECT min(id) AS base FROM components) c0
			 ORDER BY i.id, j LIMIT ` + strconv.Itoa(n),
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return fmt.Errorf("%.80s: %w", q, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, os.Getenv("STACKURITY_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	var schema string
	if err := pool.QueryRow(ws, `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, `SET search_path = `+schema); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"assets", "components", "inventory", "findings"} {
		if _, err := owner.Exec(ctx, `VACUUM ANALYZE `+tbl); err != nil {
			t.Fatal(err)
		}
	}
	var size string
	_ = owner.QueryRow(ctx, `SELECT pg_size_pretty(pg_total_relation_size('findings'))`).Scan(&size)
	t.Logf("seeded %d findings (%s) in %s", n, size, time.Since(start).Round(time.Millisecond))

	// The matching steps are index-only scans of the search indexes: under
	// row-level security ILIKE is never an index condition, and without
	// them every finding is read.
	for _, c := range []struct{ sql, index string }{
		{`SELECT f.key, f.title, count(*), count(DISTINCT f.asset_id) FROM findings f JOIN assets a ON a.id = f.asset_id AND a.merged_into IS NULL
		  WHERE f.status = 'open' AND f.title ILIKE '%perf issue 4242%' AND NOT (f.key = ANY('{}')) GROUP BY 1, 2`, "findings_search_open"},
		{`SELECT f.key, count(*) FILTER (WHERE f.status = 'open'), count(DISTINCT f.asset_id) FILTER (WHERE f.status = 'open') FROM findings f
		  JOIN assets a ON a.id = f.asset_id AND a.merged_into IS NULL
		  WHERE f.key = ANY('{CVE-2099-42}') OR f.key ILIKE '%2099-4%' GROUP BY 1`, "findings_search_keys"},
	} {
		if plan := explainSearch(t, ws, st, c.sql); !strings.Contains(plan, "Index Only Scan using "+c.index) {
			t.Errorf("not an index-only scan of %s:\n%s", c.index, plan)
		}
	}

	timeAll := func(label string) {
		t.Helper()
		for _, q := range []string{"perf issue 4242", "perf-lib-12", "CVE-2099-42", "2099-4", "nothing-matches-this"} {
			timeSearch(t, ws, st, label, q)
		}
	}
	timeAll("")
	// For comparison: the same searches without the search indexes.
	for _, ix := range []string{"findings_search_open", "findings_search_keys"} {
		if _, err := owner.Exec(ctx, `DROP INDEX `+ix); err != nil {
			t.Fatal(err)
		}
	}
	defer store.SetSearchTiming(time.Minute, time.Hour, nil)()
	timeAll("without the search indexes: ")
}

// timeSearch logs the median of five runs of a search; with no label it
// also checks that every group answered within two seconds.
func timeSearch(t *testing.T, ws context.Context, st *store.Store, label, q string) {
	t.Helper()
	{
		var ds []time.Duration
		var res *store.SearchResults
		for i := 0; i < 5; i++ {
			s := time.Now()
			var err error
			if res, err = st.SearchWith(ws, q, store.SearchOptions{Limit: 10, Summary: true}); err != nil {
				t.Fatalf("%q: %v", q, err)
			}
			ds = append(ds, time.Since(s))
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		t.Logf("%s%-22q median %-8s vulnerabilities %d, findings %d, incomplete %v", label, q, ds[2].Round(time.Millisecond),
			len(res.Vulnerabilities), len(res.Findings), res.Incomplete)
		if label != "" {
			return
		}
		if len(res.Incomplete) > 0 {
			t.Errorf("%q ran out of time: %v", q, res.Incomplete)
		}
		if ds[2] > 2*time.Second {
			t.Errorf("%q took %s", q, ds[2])
		}
	}
}
