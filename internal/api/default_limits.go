package api

import (
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
)

// Default limits on every signed-in request (owner rule, 27 Nov 2026: no
// scripting or brute force anywhere in the platform, not just at sign-in).
// The plan's hourly API requests (plan_requests.go) only apply where a plan
// sets a cap, which leaves self-hosted and uncapped cloud organisations with
// nothing; these apply to everyone, so a new route is limited by default.
//
// They are bursts sized well above what a person or a well-behaved script
// does, counted by each replica in memory (localLimiter): no database write
// per request, and N replicas allow at most N times as much, which is still
// far below what would hurt the service. Uploads from agents and CI have
// their own, separate allowance so a fleet's reports never starve people's
// requests or the other way round.
var (
	limitAPICaller  = rateLimit{600, time.Minute}  // one person, token or assistant
	limitAPIHeavy   = rateLimit{60, time.Minute}   // searches, exports, reports, trend and verify queries
	limitAPIOrg     = rateLimit{3000, time.Minute} // the whole organisation together
	limitUploadCall = rateLimit{120, time.Minute}  // one collector or CI token's uploads
	limitUploadOrg  = rateLimit{3000, time.Minute} // a whole fleet's uploads
)

// Actions that start work shared by every organisation, or that reach
// outside services, counted in the database (shared by replicas).
var (
	limitFeedRefreshEach = rateLimit{1, 15 * time.Minute} // one feed, from anyone: the feed is shared
	limitFeedRefreshOrg  = rateLimit{10, time.Hour}
	limitEvaluateOrg     = rateLimit{6, time.Hour}
	limitEvaluateAll     = rateLimit{20, time.Hour} // a full evaluation covers every organisation's inventory
	limitIntegrationEach = rateLimit{6, time.Hour}
	limitIntegrationOrg  = rateLimit{30, time.Hour}
	limitChannelTestEach = rateLimit{5, 10 * time.Minute} // each test posts to a real webhook, Slack or email
	limitChannelTestOrg  = rateLimit{20, time.Hour}
	limitDeliveryRetry   = rateLimit{60, time.Hour}
)

// heavyPrefixes are reads that cost a lot of database time per call.
var heavyPrefixes = []string{"/api/v1/search", "/api/v1/findings/verify", "/api/v1/dashboard/trend", "/api/v1/vex/export",
	"/api/v1/reports/", "/api/v1/export"}

func heavyPath(path string) bool {
	if strings.HasPrefix(path, "/api/v1/assets/") && strings.HasSuffix(path, "/sbom") {
		return true
	}
	for _, p := range heavyPrefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// uploadPrefixes are where agents and CI send (POST) (a subset of uncountedPrefixes).
var uploadPrefixes = []string{"/api/v1/ingest", "/api/v1/kubernetes/report", "/api/v1/collections", "/api/v1/sbom/import", "/api/v1/code-findings/import", "/api/v1/ci/"}

func uploadPath(path string) bool {
	for _, p := range uploadPrefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// callerKey names who is asking: a token, an assistant connection or a person.
func callerKey(p *Principal) string {
	switch {
	case p.Token != nil:
		return "t" + itoa(p.Token.ID)
	case p.Assistant != nil:
		return "a" + itoa(p.Assistant.ID)
	case p.User != nil:
		return "u" + itoa(p.User.ID)
	}
	return ""
}

// callerLimitsOff turns the default limits off; only tests that send far
// more requests than a person could (the isolation sweeps) set it.
var callerLimitsOff atomic.Bool

// callerLimits applies the default limits; it runs after authentication.
func (s *Server) callerLimits(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := principal(r)
		who := ""
		if p != nil {
			who = callerKey(p)
		}
		if who == "" || callerLimitsOff.Load() {
			next.ServeHTTP(w, r)
			return
		}
		org := "w" + itoa(p.Workspace)
		var hits []limitHit
		// Uploads are counted on their own; reading a collection's result back
		// (the CI gate polls it) is an ordinary request.
		if r.Method != http.MethodGet && uploadPath(r.URL.Path) {
			hits = []limitHit{{"upload-caller", who, limitUploadCall}, {"upload-org", org, limitUploadOrg}}
		} else {
			hits = []limitHit{{"api-caller", who, limitAPICaller}, {"api-org", org, limitAPIOrg}}
			if heavyPath(r.URL.Path) {
				hits = append(hits, limitHit{"api-heavy", who, limitAPIHeavy})
			}
		}
		if s.limitedLocal(w, r, "too many requests; slow down and try again shortly", hits...) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// limitedLocal is limited without the shared count: this replica's own
// window only. It answers 429 with Retry-After and logs the block.
func (s *Server) limitedLocal(w http.ResponseWriter, r *http.Request, msg string, hits ...limitHit) bool {
	var wait rateLimit
	over := ""
	for _, h := range hits {
		if !s.limiter.local.allow(h.bucket+"\x00"+h.subject, h.lim) {
			if h.lim.window > wait.window {
				wait = h.lim
			}
			if over == "" {
				over = h.bucket + " " + h.subject
			}
		}
	}
	if over == "" {
		return false
	}
	s.noteBlock(r, over)
	setRetryAfter(w, wait)
	writeError(w, http.StatusTooManyRequests, "rate_limited", msg)
	return true
}

// blockLog keeps one log line per limit and subject a minute, so a flood of
// refused requests cannot flood the log.
var blockLog = struct {
	sync.Mutex
	last map[string]time.Time
}{last: map[string]time.Time{}}

func (s *Server) noteBlock(r *http.Request, what string) {
	now := time.Now()
	blockLog.Lock()
	if t, ok := blockLog.last[what]; ok && now.Sub(t) < time.Minute {
		blockLog.Unlock()
		return
	}
	if len(blockLog.last) > 10_000 {
		for k, t := range blockLog.last {
			if now.Sub(t) >= time.Minute {
				delete(blockLog.last, k)
			}
		}
	}
	blockLog.last[what] = now
	blockLog.Unlock()
	if s.Log != nil {
		s.Log.Warn("rate limit: request refused", "limit", what, "path", r.URL.Path, "address", addressKey(r))
	}
}

// limitAction wraps a route that starts shared or outside work: per org,
// per target (the {id} or {name} in the path, when each is set) and across
// the platform (when all is set). Counted in the database.
func (s *Server) limitAction(bucket string, each, org, all rateLimit) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := principal(r)
			ws := int64(0)
			if p != nil {
				ws = p.Workspace
			}
			var hits []limitHit
			if org.n > 0 {
				hits = append(hits, limitHit{bucket + "-org", itoa(ws), org})
			}
			if each.n > 0 {
				target := chi.URLParam(r, "id")
				if target == "" {
					target = feedName(r)
				}
				if target != "" {
					// A feed is shared by every organisation, so its cooldown is too;
					// anything else (an integration, a channel) belongs to one.
					if bucket != "feed-refresh" {
						target = itoa(ws) + ":" + target
					}
					hits = append(hits, limitHit{bucket + "-each", target, each})
				}
			}
			if all.n > 0 {
				hits = append(hits, limitHit{bucket + "-all", "all", all})
			}
			if s.limited(w, r, "this was run recently; wait a while before running it again", hits...) {
				s.noteBlock(r, bucket+" w"+itoa(ws))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
