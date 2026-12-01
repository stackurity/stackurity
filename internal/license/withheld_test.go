package license

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stackurity/stackurity/internal/tenant"
)

// TestGateWithheld: a feature the workspace's plan withholds is off
// whatever the licence and edition; an error withholds (fail closed); system
// scope and other workspaces are not affected.
func TestGateWithheld(t *testing.T) {
	h := &Holder{}
	h.Set(&License{Version: 1, Customer: "t", Edition: Enterprise, ExpiresAt: time.Now().AddDate(1, 0, 0)})
	calls := 0
	g := &Gate{Licence: h, Withheld: CachedWithheld(func(ctx context.Context) ([]Feature, error) {
		calls++
		switch ws, _ := tenant.Workspace(ctx); ws {
		case 1:
			return EvidenceFeatures, nil
		case 3:
			return nil, errors.New("database down")
		}
		return nil, nil
	}, time.Minute)}
	in := func(ws int64) context.Context { return tenant.WithWorkspace(context.Background(), ws) }
	if g.Has(in(1), EvidenceReport) || g.Has(in(1), ComplianceAddon) {
		t.Error("withheld evidence features are on")
	}
	if !g.Has(in(1), SSO) || !g.Has(in(2), EvidenceReport) || !g.Has(context.Background(), EvidenceReport) {
		t.Error("withholding leaked to other features or workspaces")
	}
	if g.Has(in(3), EvidenceReport) {
		t.Error("an error does not withhold")
	}
	n := calls
	g.Has(in(1), EvidenceReport)
	if calls != n {
		t.Error("not cached")
	}
}
