package store_test

import (
	"context"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/tenant"
	"github.com/stackurity/stackurity/internal/testdb"
)

func historyLeak(c, path, severity string) model.Leak {
	l := leak(c, path, severity)
	l.Exposure = model.ExposureGitHistory
	return l
}

// A leak found only in the Git history is resolved as gone only by a scan
// that read the whole history; one that did not (turned off, a limit)
// keeps it open, while the files' leaks follow the scan as before. Marking
// it rotated dismisses it with a note, and later scans, which still see
// the old key in the history, leave it dismissed.
func TestLeakGitHistory(t *testing.T) {
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	s := store.New(testdb.New(t))
	user, err := s.CreateUser(ctx, "ravi@example.com", "Ravi", "engineer", "Correct horse battery 1!")
	if err != nil {
		t.Fatal(err)
	}
	ingest := func(historyChecked bool, found ...model.Leak) int64 {
		t.Helper()
		b := leakBatch("web-1", mid, true, found...)
		b.Leaks.HistoryChecked = historyChecked
		if !historyChecked {
			b.Leaks.HistoryReason = "Git history not checked: the 6-minute limit"
		}
		if err := b.Validate(); err != nil {
			t.Fatal(err)
		}
		r, err := s.Ingest(ctx, b, 0)
		if err != nil {
			t.Fatal(err)
		}
		return r.AssetID
	}
	want := func(assetID int64, w map[string]string) {
		t.Helper()
		got := leakState(t, s, ctx, assetID)
		for k, v := range w {
			if got[k] != v {
				t.Errorf("%s: %q, want %q (all: %v)", k, got[k], v, got)
			}
		}
	}

	id := ingest(true, leak("a", "src/app.js", "critical"), historyLeak("b", "deploy.sh", "high"))
	want(id, map[string]string{"src/app.js": "open/", "deploy.sh": "open/"})

	// The history was not read: the file's leak, gone from the files, is
	// resolved; the history's leak is kept.
	ingest(false)
	want(id, map[string]string{"src/app.js": "resolved/gone", "deploy.sh": "open/"})
	scans, err := s.LeakScans(ctx, id)
	if err != nil || len(scans) != 1 || scans[0].HistoryChecked || scans[0].HistoryReason == "" {
		t.Fatalf("scans %+v %v", scans, err)
	}

	// The whole history read, and the key no longer in it: gone.
	ingest(true, historyLeak("b", "deploy.sh", "high"), historyLeak("c", "old/.env", "medium"))
	want(id, map[string]string{"deploy.sh": "open/", "old/.env": "open/"})
	ingest(true, historyLeak("c", "old/.env", "medium"))
	want(id, map[string]string{"deploy.sh": "resolved/gone", "old/.env": "open/"})

	// Marked rotated: dismissed at once, with a note, and kept dismissed
	// by the scans that still see it.
	ls, _, err := s.ListLeaks(ctx, store.LeakFilter{AssetID: id, Status: "open"})
	if err != nil || len(ls) != 1 {
		t.Fatalf("open %+v %v", ls, err)
	}
	l, err := s.MarkLeakRotated(ctx, ls[0].ID, &user.ID, "revoked at the provider")
	if err != nil {
		t.Fatal(err)
	}
	if l.Status != "resolved" || l.Resolution != "dismissed" || l.ResolutionNote == "" || l.State != store.LeakDismissed {
		t.Errorf("rotated history leak: %+v", l)
	}
	ingest(true, historyLeak("c", "old/.env", "medium"))
	want(id, map[string]string{"old/.env": "resolved/dismissed"})

	// A file's leak marked rotated, then deleted from the file and found in
	// the history: dismissed, not still found.
	ingest(true, leak("d", "config.yml", "high"))
	ls, _, err = s.ListLeaks(ctx, store.LeakFilter{AssetID: id, Status: "open"})
	if err != nil || len(ls) != 1 || ls[0].Path != "config.yml" {
		t.Fatalf("open %+v %v", ls, err)
	}
	if l, err := s.MarkLeakRotated(ctx, ls[0].ID, &user.ID, ""); err != nil || l.Status != "open" || l.State != store.LeakWaitingCheck {
		t.Fatalf("rotated file leak %+v %v", l, err)
	}
	ingest(true, historyLeak("d", "config.yml", "medium"))
	want(id, map[string]string{"config.yml": "resolved/dismissed"})

	// The why line says what the history means.
	all, _, err := s.ListLeaks(ctx, store.LeakFilter{AssetID: id, Status: "all"})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range all {
		if l.Exposure == model.ExposureGitHistory && l.Why != store.LeakWhy("host", model.ExposureGitHistory, "high", false) {
			t.Errorf("%s why %q", l.Path, l.Why)
		}
	}
}
