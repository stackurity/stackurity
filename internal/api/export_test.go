package api

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/stackurity/stackurity/internal/sitecheck"
	"github.com/stackurity/stackurity/internal/store"
)

// SetAccountFailureWindow shortens the per-account sign-in failure window
// for a test and returns a function that restores it. Tests in this package
// do not run in parallel, so the change is not raced.
func SetAccountFailureWindow(d time.Duration) (restore func()) {
	old := limitAccountFailures
	limitAccountFailures.window = d
	return func() { limitAccountFailures = old }
}

// SetMCPBadTokenLimit lowers the per-address limit on /mcp requests with a
// token that does not work, and returns a function that restores it. The
// window stays fixed and aligned, so a test sending 2n+1 requests is sure
// to be limited even across a window boundary.
func SetMCPBadTokenLimit(n int) (restore func()) {
	old := limitMCPBadToken
	limitMCPBadToken.n = n
	return func() { limitMCPBadToken = old }
}

// SetCIKeysRefresh changes how soon an unknown key id fetches an issuer's
// keys again, and returns a function that restores it.
func SetCIKeysRefresh(d time.Duration) (restore func()) {
	old := ciKeysRefresh
	ciKeysRefresh = d
	return func() { ciKeysRefresh = old }
}

// SetCITokenLimit lowers the per-address limit on POST /ci/token and
// returns a function that restores it.
func SetCITokenLimit(n int) (restore func()) {
	old := limitCIToken
	limitCIToken.n = n
	return func() { limitCIToken = old }
}

// SetCallerLimitsOff turns the default per-caller limits off (for sweeps
// that send thousands of requests a minute) and returns a function that
// turns them back on.
func SetCallerLimitsOff() (restore func()) {
	callerLimitsOff.Store(true)
	return func() { callerLimitsOff.Store(false) }
}

// RefuseSessionsIn makes workspace ws refuse browser sessions, as an
// organisation that requires its own single sign-on does in an edition
// (editionSessionAccess): such a session then works in no workspace. It
// returns a function that restores the hook.
func RefuseSessionsIn(ws int64) (restore func()) {
	prev := editionSessionAccess
	editionSessionAccess = func(_ *Server, _ *http.Request, _ *store.User, in, _ int64) *SSORequired {
		if in == ws {
			return &SSORequired{WorkspaceID: ws, WorkspaceName: "refused", LoginURL: "/sso/refused/login"}
		}
		return nil
	}
	return func() { editionSessionAccess = prev }
}

// SetGitLabWebhookLimit lowers the per-address limit on GitLab webhook
// deliveries and returns a function that restores it. Call it before the
// server is built: the route reads the limit then. The window stays a
// fixed minute, so a test sending 2n+1 deliveries within a minute is sure to
// be limited even across a window boundary.
func SetGitLabWebhookLimit(n int) (restore func()) {
	old := limitGitLabWebhook
	limitGitLabWebhook.n = n
	return func() { limitGitLabWebhook = old }
}

// SetTrustBadgePlan replaces the plan hook the licensed Cloud build sets,
// and returns a function that restores it.
func SetTrustBadgePlan(p *TrustBadgePlan) (restore func()) {
	old := trustBadgePlan
	if p == nil {
		trustBadgePlan = nil
	} else {
		trustBadgePlan = func(*Server, context.Context) TrustBadgePlan { return *p }
	}
	return func() { trustBadgePlan = old }
}

// TrustBadgeImage draws the badge image as the public endpoint does.
var TrustBadgeImage = trustBadgeImage

// TrustBadgePlanOf is the trust badge plan of the workspace in ctx.
func TrustBadgePlanOf(s *Server, ctx context.Context) TrustBadgePlan { return s.trustPlan(ctx) }

// TeaserFeature reports whether a locked-notice feature key is counted.
func TeaserFeature(k string) bool { return teaserFeatures[k] }

// SetGateEnforce makes enforce-mode policy gates fail checks (as the
// licensed build does with the gate_enforce feature) or not, and returns a
// function that restores the default.
func SetGateEnforce(on bool) (restore func()) {
	old := gateEnforceAllowed
	gateEnforceAllowed = func(*Server, *http.Request, int64) bool { return on }
	return func() { gateEnforceAllowed = old }
}

// SetGateDeploy makes deploy checks able to fail (as the licensed build
// does with the gate_deploy feature) or not, and returns a function that
// restores the default.
func SetGateDeploy(on bool) (restore func()) {
	old := gateDeployAllowed
	gateDeployAllowed = func(*Server, *http.Request, int64) bool { return on }
	return func() { gateDeployAllowed = old }
}

// SetSiteCheckClient makes website checks use c (an httptest server's
// client routed to it) instead of the guarded one, which refuses loopback,
// and skips the TLS 1.0/1.1 probe and the SPF/DMARC lookups, which would
// reach the real network.
func (s *Server) SetSiteCheckClient(c *http.Client) {
	s.siteCheckTest = func(ch *sitecheck.Checker) {
		ch.Client = c
		ch.DNS = noDNS{}
		ch.OldTLS = func(context.Context, *url.URL) bool { return false }
	}
}

// noDNS answers every lookup with no records.
type noDNS struct{}

func (noDNS) LookupTXT(context.Context, string) ([]string, error) { return nil, nil }
func (noDNS) LookupMX(context.Context, string) ([]*net.MX, error) { return nil, nil }
