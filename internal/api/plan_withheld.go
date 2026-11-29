package api

import (
	"context"
	"errors"
	"fmt"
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
// are refused with plan_required. It fails closed: an error withholds
// (withheldErr says it was an error, which requireFeature answers 503).
func (s *Server) withheld(ctx context.Context, ws int64, f license.Feature) bool {
	w, err := s.withheldErr(ctx, ws, f)
	return err != nil || w
}

// errPlanUnavailable: the plan could not be read, so a feature it may
// withhold is refused for now; s.fail answers 503 with Retry-After.
var errPlanUnavailable = errors.New("the server cannot check this organisation's plan right now; try again shortly")

func (s *Server) withheldErr(ctx context.Context, ws int64, f license.Feature) (bool, error) {
	if ws <= 0 || s.Store == nil || !slices.Contains(license.EvidenceFeatures, f) {
		return false, nil
	}
	no, err := s.Store.NoEvidencePack(ctx, ws)
	if err != nil {
		return true, fmt.Errorf("%w (%v)", errPlanUnavailable, err)
	}
	return no, nil
}

// requestWorkspace is the request's workspace (0: none).
func requestWorkspace(r *http.Request) int64 {
	ws, ok := tenant.Workspace(r.Context())
	if !ok {
		if p := principal(r); p != nil {
			ws = p.Workspace
		}
	}
	return ws
}

// withheldHere is withheld for the request's workspace.
func (s *Server) withheldHere(r *http.Request, f license.Feature) bool {
	return s.withheld(r.Context(), requestWorkspace(r), f)
}

// planUnavailable answers a request whose plan could not be read: still a
// refusal, but one to try again, not an offer to upgrade.
func planUnavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	writeError(w, http.StatusServiceUnavailable, "unavailable", errPlanUnavailable.Error())
}
