package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/stackurity/stackurity/internal/auth"
	"github.com/stackurity/stackurity/internal/store"
)

// search is the global search: vulnerabilities, finding titles, components,
// assets, teams and members of the current workspace matching q, grouped by
// type. Members are included for engineers and above, who can already list
// them in the user directory, and never for Ask Stackurity.
func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	q, err := store.NormalizeSearch(r.URL.Query().Get("q"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	p := principal(r)
	a := p.Actor(r)
	subject := a.Type + ":" + strconv.FormatInt(a.ID, 10)
	if s.limited(w, r, "too many searches; wait a minute",
		limitHit{"search", subject, limitSearch}, limitHit{"search-org", strconv.FormatInt(p.Workspace, 10), limitSearchOrg}) {
		return
	}
	// Ask Stackurity's model never gets colleagues' names and addresses.
	members := p.Role.AtLeast(auth.RoleEngineer) && !p.Ask
	res, err := s.Store.SearchWith(r.Context(), q, store.SearchOptions{Limit: limit, Members: members, ProjectOnly: p.boundToProject(),
		Summary: r.URL.Query().Get("summary") == "1"})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(res.Incomplete) > 0 {
		s.Log.Warn("search: groups ran out of time", "workspace", p.Workspace, "groups", res.Incomplete, "query_length", len(q))
	}
	writeJSON(w, 200, res)
}

// Search reads much of the workspace in one request: limitSearch is far
// above a person typing in the search box (the dropdown waits for a pause)
// or an assistant looking things up, and limitSearchOrg caps every caller
// of one organisation together.
var (
	limitSearch    = rateLimit{120, time.Minute}
	limitSearchOrg = rateLimit{600, time.Minute}
)
