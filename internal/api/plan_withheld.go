package api

import (
	"context"
	"net/http"
	"slices"

	"github.com/stackurity/stackurity/internal/license"
	"github.com/stackurity/stackurity/internal/tenant"
)

// withheld reports whether workspace ws's plan leaves out paid feature f
// whatever its edition: a plan without the evidence pack (plan limit
// no_evidence_pack, Stackurity Cloud's Open Source plan) withholds
// license.EvidenceFeatures. Every feature check of the API asks it (has,
// hasFeatureIn, requireFeature, /auth/me), so the evidence report and
// pack, the Compliance add-on's evidence and the compliance connectors
// are refused with plan_required. It fails closed: an error withholds.
func (s *Server) withheld(ctx context.Context, ws int64, f license.Feature) bool {
	if ws <= 0 || s.Store == nil || !slices.Contains(license.EvidenceFeatures, f) {
		return false
	}
	no, err := s.Store.NoEvidencePack(ctx, ws)
	return err != nil || no
}

// withheldHere is withheld for the request's workspace.
func (s *Server) withheldHere(r *http.Request, f license.Feature) bool {
	ws, ok := tenant.Workspace(r.Context())
	if !ok {
		if p := principal(r); p != nil {
			ws = p.Workspace
		}
	}
	return s.withheld(r.Context(), ws, f)
}
