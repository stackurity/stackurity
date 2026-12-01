package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/tenant"
)

// TestPlanLimitsWaitForApplyPlan: a change of plan limits waits for an
// applyPlan in flight (it holds the workspace row FOR SHARE), then applies
// itself in its own transaction, so a stale applyPlan cannot undo the
// newer plan.
func TestPlanLimitsWaitForApplyPlan(t *testing.T) {
	ctx, s := loopStore(t)
	web := ingestHost(t, s, ctx, "web-1", "pkg:npm/lib@1.0.0")
	sys := tenant.System(ctx)

	// An older applyPlan: it read the limits (none) under the row lock and
	// is about to write that nothing is set aside.
	stale, err := s.Pool.Begin(sys)
	if err != nil {
		t.Fatal(err)
	}
	defer stale.Rollback(context.Background())
	if _, err := stale.Exec(sys, `SELECT set_config('stackurity.scope', 'system', true)`); err != nil {
		t.Fatal(err)
	}
	if _, err := stale.Exec(sys, `SELECT 1 FROM workspaces WHERE id = $1 FOR SHARE`, tenant.DefaultWorkspace); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.SetPlanLimits(ctx, tenant.DefaultWorkspace, ossLimits) }()
	select {
	case err := <-done:
		t.Fatalf("SetPlanLimits did not wait for the applyPlan in flight: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if _, err := stale.Exec(sys, `UPDATE assets SET plan_excluded = false WHERE id = $1`, web); err != nil {
		t.Fatal(err)
	}
	if err := stale.Commit(sys); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var excluded bool
	if err := s.Pool.QueryRow(sys, `SELECT plan_excluded FROM assets WHERE id = $1`, web).Scan(&excluded); err != nil || !excluded {
		t.Errorf("the newer plan was undone: excluded=%v %v", excluded, err)
	}
}

// TestHealPlanAndUpdateWorkspace: HealPlan repairs rows left set aside by
// limits that no longer exclude them (an apply lost before 0.20.44, or a
// failed reconcile), and is a no-op otherwise; PATCH
// /admin/workspaces/{id}'s UpdateWorkspace applies new plan limits in its
// own transaction; summaries leave out what the plan sets aside.
func TestHealPlanAndUpdateWorkspace(t *testing.T) {
	ctx, s := loopStore(t)
	sys := tenant.System(ctx)
	web := ingestHost(t, s, ctx, "web-1", "pkg:npm/lib@1.0.0")
	excluded := func() bool {
		t.Helper()
		var ex bool
		if err := s.Pool.QueryRow(sys, `SELECT plan_excluded FROM assets WHERE id = $1`, web).Scan(&ex); err != nil {
			t.Fatal(err)
		}
		return ex
	}
	if err := s.HealPlan(ctx, tenant.DefaultWorkspace); err != nil || excluded() {
		t.Fatalf("heal without limits: %v", err)
	}
	if _, err := s.Pool.Exec(sys, `UPDATE assets SET plan_excluded = true WHERE id = $1`, web); err != nil {
		t.Fatal(err)
	}
	if err := s.HealPlan(ctx, tenant.DefaultWorkspace); err != nil || excluded() {
		t.Errorf("HealPlan left an asset set aside without limits: %v", err)
	}

	l := ossLimits
	if err := s.UpdateWorkspace(sys, tenant.DefaultWorkspace, store.WorkspaceUpdate{PlanLimits: &l}); err != nil {
		t.Fatal(err)
	}
	if !excluded() {
		t.Error("UpdateWorkspace saved plan limits without applying them")
	}
	if err := s.HealPlan(ctx, tenant.DefaultWorkspace); err != nil || !excluded() {
		t.Errorf("HealPlan undid the plan: %v", err)
	}

	// Summaries: a new issue on an asset the plan sets aside is not
	// counted, and its fixes are not listed.
	if _, err := s.Pool.Exec(sys, `UPDATE assets SET plan_excluded = false, announced_at = now() - interval '2 hours' WHERE id = $1`, web); err != nil {
		t.Fatal(err)
	}
	from := time.Now().Add(-time.Minute)
	syncOpen(t, s, ctx, web, map[string]string{"CVE-P": "lib"})
	to := time.Now().Add(time.Minute)
	count := func() int {
		t.Helper()
		cs, err := s.CountIssues(ctx, store.IssuesNew, from, to)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, c := range cs {
			n += c.Count
		}
		return n
	}
	if count() != 1 {
		t.Fatalf("new issues before setting aside: %d", count())
	}
	if _, err := s.Pool.Exec(sys, `UPDATE assets SET plan_excluded = true WHERE id = $1`, web); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Errorf("CountIssues counts an asset the plan sets aside: %d", n)
	}
	if fixes, err := s.OpenFixes(ctx, nil); err != nil || len(fixes) != 0 {
		t.Errorf("OpenFixes lists an asset the plan sets aside: %d %v", len(fixes), err)
	}
	var incidents []int64
	rows, err := s.Pool.Query(sys, `SELECT DISTINCT incident_id FROM findings WHERE asset_id = $1 AND incident_id IS NOT NULL`, web)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id int64
		_ = rows.Scan(&id)
		incidents = append(incidents, id)
	}
	rows.Close()
	if len(incidents) > 0 {
		out, err := s.IncidentsOutOfPlan(ctx, incidents)
		if err != nil || !out[incidents[0]] {
			t.Errorf("IncidentsOutOfPlan: %v %v", out, err)
		}
		announce, err := s.IncidentsToAnnounce(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range announce {
			if in.ID == incidents[0] {
				t.Error("an incident only on an asset the plan sets aside is announced")
			}
		}
	}
}
