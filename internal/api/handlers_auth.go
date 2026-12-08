package api

import (
	"crypto/subtle"
	"errors"
	"github.com/stackurity/stackurity/internal/license"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stackurity/stackurity/internal/auth"
	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/tenant"
)

func (s *Server) meta(w http.ResponseWriter, r *http.Request) {
	n, err := s.Store.CountUsers(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// features lets clients check what an older server would silently
	// ignore: "upload_project" means POST /ingest and POST /sbom/import
	// honour project_id (the CLI's --project); "app_list" means a host
	// batch may list its application directories (apps.dirs);
	// "kubernetes_report" means POST /kubernetes/report exists;
	// "gate_policies" means POST /gate-policies/check exists.
	features := []string{FeatureUploadProject, FeatureAppList, FeatureHostImages, FeatureKubernetesReport, FeatureLeaks, FeatureReachability, FeatureConfigFindings, FeatureConfigAttackTools, FeatureConfigKernel, FeatureLeakValueChecks, FeatureCodeFindings, FeatureGatePolicies}
	// "device_login": a command-line tool can sign in from the browser
	// (POST /device/code and /device/token, device_login.go).
	if s.BaseURL != "" {
		features = append(features, FeatureDeviceLogin)
	}
	meta := map[string]any{"name": "stackurity", "version": s.Version, "api": "v1", "setup_required": n == 0,
		"features": features, "password_reset": s.passwordResetMode()}
	if sso := s.ssoMeta(r); sso != nil {
		meta["sso"] = sso
	}
	if s.EmailPreferences {
		meta["email_preferences"] = true
	}
	// The dashboard reports the errors people hit (client_errors.go).
	if s.ClientErrors {
		meta["client_errors"] = true
	}
	// "Sign in with a passkey" on the sign-in page.
	if wa, _ := s.relyingPartyFor(); wa != nil {
		meta["passkeys"] = true
	}
	// The aud a CI job requests its ID token with (POST /ci/token).
	if aud := s.ciAudience(); aud != "" {
		meta["ci_audience"] = aud
	}
	// Settings, Trust badge (Stackurity Cloud with the badge on).
	if s.TrustBadge {
		meta["trust_badge"] = true
	}
	if editionMeta != nil {
		editionMeta(s, r, meta)
	}
	writeJSON(w, 200, meta)
}

type setupRequest struct {
	SetupToken string `json:"setup_token"`
	Email      string `json:"email"`
	Name       string `json:"name"`
	Password   string `json:"password"`
}

// setup creates the first admin. It requires the one-time setup token from
// the server log so whoever reaches a fresh install first cannot claim it.
func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, "too many attempts", limitHit{"setup", addressKey(r), limitPerAddress},
		limitHit{"setup-total", "", limitSetupTotal}) {
		return
	}
	var req setupRequest
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if s.SetupToken == "" || subtle.ConstantTimeCompare([]byte(req.SetupToken), []byte(s.SetupToken)) != 1 {
		writeError(w, 403, "forbidden", "invalid setup token")
		return
	}
	if !strings.Contains(req.Email, "@") {
		s.fail(w, r, badRequest("a valid email is required"))
		return
	}
	if err := s.checkNewPassword(r.Context(), req.Password); err != nil {
		s.fail(w, r, err)
		return
	}
	u, err := s.Store.CreateFirstAdmin(r.Context(), req.Email, req.Name, req.Password)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.Store.Audit(r.Context(), store.Actor{Type: "system", Name: "setup", RemoteAddr: clientIP(r)}, "setup.admin_created", "user", itoa(u.ID), nil)
	s.completePasswordLogin(w, r, u)
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if s.limited(w, r, "too many login attempts; wait a minute", limitHit{"login", addressKey(r), limitPerAddress}) {
		return
	}
	var req loginRequest
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	// Failed sign-ins back off per account and address (ratelimit.go);
	// the same for accounts that do not exist.
	account := strings.ToLower(strings.TrimSpace(req.Email))
	subject := loginSubject(account, r)
	wait, err := s.loginWait(r.Context(), account, subject)
	if err != nil {
		s.Log.Error("rate limit unavailable; refusing the request", "bucket", "login-fail", "err", err)
		writeError(w, http.StatusServiceUnavailable, "unavailable", "the server cannot check rate limits right now; try again shortly")
		return
	}
	if wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many login attempts; wait a few minutes and try again")
		return
	}
	u, err := s.Store.Authenticate(r.Context(), req.Email, req.Password)
	if err != nil {
		if err == store.ErrNotFound {
			// People type their password into the email field; record what
			// was typed only when it names an existing account.
			name := "(no such account)"
			if ok, _ := s.Store.UserExists(r.Context(), account); ok {
				name = account
			}
			actor := store.Actor{Type: "anonymous", Name: name, RemoteAddr: clientIP(r)}
			_ = s.Store.Audit(r.Context(), actor, "auth.login_failed", "user", "", nil)
			s.loginFailed(r, actor, account, subject)
			writeError(w, 401, "unauthorized", "invalid email or password")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.completePasswordLogin(w, r, u)
}

// loginSucceeded forgets the account's failed sign-ins from this address
// and remembers the address as one it signs in from. It runs only once the
// sign-in is complete (after the second factor, if the account has one), so
// knowing the password alone neither clears the back-off nor makes an
// address known.
func (s *Server) loginSucceeded(r *http.Request, u *store.User) {
	subject := loginSubject(strings.ToLower(strings.TrimSpace(u.Email)), r)
	if err := s.Store.ClearFailures(r.Context(), "login-fail", subject); err != nil {
		s.Log.Error("clearing sign-in failures", "err", err)
	}
	s.rememberAddress(r, subject)
}

// startSession signs u in, working in their first workspace, without a
// password check of its own (single sign-on). Password sign-ins go
// through completePasswordLogin (mfa.go).
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *store.User) {
	s.startSessionWith(w, r, u, store.SessionOpts{}, nil)
}

// startSessionWith signs u in as opts says; detail is added to the
// auth.login event.
func (s *Server) startSessionWith(w http.ResponseWriter, r *http.Request, u *store.User, opts store.SessionOpts, detail map[string]any) {
	ms, err := s.Store.Memberships(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var ws int64
	if len(ms) > 0 {
		ws = ms[0].WorkspaceID
	}
	secret, err := s.Store.CreateSessionWith(r.Context(), u.ID, ws, opts)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// A new session ID at every sign-in: a session the browser already
	// had (someone else's, or one planted in it) ends here.
	if old := sessionSecret(r); old != "" {
		if err := s.Store.DeleteSession(r.Context(), old); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if u, err = s.Store.GetUser(tenant.WithWorkspace(r.Context(), ws), u.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.setSessionCookie(w, secret)
	var d any
	if detail != nil {
		d = detail
	}
	_ = s.Store.Audit(tenant.WithWorkspace(r.Context(), ws), store.Actor{Type: "user", ID: u.ID, Name: u.Email, RemoteAddr: clientIP(r)}, "auth.login", "user", itoa(u.ID), d)
	writeJSON(w, 200, u)
}

func (s *Server) setSessionCookie(w http.ResponseWriter, secret string) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: secret, Path: "/", HttpOnly: true, Secure: s.CookieSecure,
		SameSite: http.SameSiteStrictMode, Expires: time.Now().Add(store.SessionTTL),
	})
}

// sessionSecret is the request's session cookie ("" without one).
func sessionSecret(r *http.Request) string {
	if c, err := r.Cookie(sessionCookie); err == nil {
		return c.Value
	}
	return ""
}

// rotateSession replaces the caller's session with a new one (a new
// session ID) in the same workspace, signed in as opts says. It is used
// when what the session may do changes: a second factor added, removed or
// confirmed, a new password.
func (s *Server) rotateSession(w http.ResponseWriter, r *http.Request, opts store.SessionOpts) error {
	p := principal(r)
	// The new session replaces this one: it keeps its single sign-on pin and
	// its end, so rotating never frees a pinned session or extends one.
	opts.Pinned, opts.Expires = p.SSOWorkspace, p.SessionExpires
	// The same row takes the new ID, in one transaction (the old ID stops
	// working), keeping its public ID and when and where it was signed in. A
	// session signed out while this request was in flight stays signed out:
	// store.ErrSessionEnded, which fail answers 401, and no cookie is set.
	opts.Replaces = sessionSecret(r)
	secret, err := s.Store.CreateSessionWith(r.Context(), p.User.ID, p.Workspace, opts)
	if err != nil {
		return err
	}
	s.setSessionCookie(w, secret)
	return nil
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if uid, ws, email, err := s.Store.EndSession(r.Context(), c.Value); err == nil && uid > 0 {
			ctx := r.Context()
			if ws > 0 {
				ctx = tenant.WithWorkspace(ctx, ws)
			}
			_ = s.Store.Audit(ctx, store.Actor{Type: "user", ID: uid, Name: email, RemoteAddr: clientIP(r)}, "auth.logout", "user", itoa(uid), nil)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: s.CookieSecure,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
	w.WriteHeader(204)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	ed := s.Gate.Edition(r.Context())
	features := []license.Feature{}
	for _, f := range ed.Features() {
		// A plan without the evidence pack (withheld) leaves it out.
		if p.Workspace <= 0 || !s.withheld(r.Context(), p.Workspace, f) {
			features = append(features, f)
		}
	}
	// Add-ons count on Community too: Stackurity Cloud sells the Compliance
	// add-on on Starter (a Community plan). A self-hosted Community server
	// never has one (license.Gate.Has).
	if p.Workspace > 0 {
		for _, a := range license.Addons() {
			if ed.Includes(a) {
				continue
			}
			if on, err := s.hasFeatureIn(r, p.Workspace, a); err == nil && on {
				features = append(features, a)
				for _, f := range license.Brings(a) {
					if !slices.Contains(features, f) && !s.withheld(r.Context(), p.Workspace, f) {
						features = append(features, f)
					}
				}
			}
		}
	}
	out := map[string]any{"user": p.User, "role": p.Role, "token": p.Token, "workspace": nil, "workspaces": []store.Membership{},
		"edition": ed, "features": features, "feedback_enabled": s.FeedbackURL != "" && p.User != nil,
		"access": "organisation", "project_role": p.ProjectRole, "projects": []store.Project{}, "default_project_id": 0,
		"mfa_enrolment_required": p.MFANeed == mfaEnrol, "mfa_step_up_required": p.MFANeed == mfaStepUp, "mfa_accepted": p.MFAAccepted, "mfa_recovery_accepted": p.MFARecoveryHelps,
		"password_change_required": p.PasswordChangeRequired,
		// invite_only: people join by invitation (POST /users is refused),
		// so the dashboard offers Invite instead of Add user.
		"invite_only": s.InviteOnly}
	if p.Restricted {
		out["access"] = "projects"
	}
	// Admin → Feedback, on the server that runs the feedback queue.
	if s.FeedbackQueue != nil && p.User != nil && p.User.InstanceAdmin {
		out["feedback_queue"] = true
	}
	if p.SSORequired != nil {
		out["sso_required"] = p.SSORequired
	}
	// Just signed in with a password and no passkey yet: the dashboard
	// offers to add one (passkey_offer.go).
	if s.passkeyOffer(r) {
		out["passkey_offer"] = true
	}
	// Whether this self-hosted server has its key (absent on Stackurity
	// Cloud): the dashboard asks for it, or shows administrators the days
	// left of an upgrade's grace period.
	if s.KeyRequirement != nil {
		out["license_key"] = s.KeyRequirement.Status()
	}
	if p.Workspace > 0 {
		ws, err := s.Store.GetWorkspace(r.Context(), p.Workspace)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		// Every member sees why the organisation is read-only, and report
		// pages say when reports are shortened (docs/asset-limits.md).
		var readOnly *store.ReadOnlyState
		if ws.ReadOnlyAt != nil {
			readOnly = &store.ReadOnlyState{Since: *ws.ReadOnlyAt, Reason: ws.ReadOnlyReason}
		}
		out["workspace"] = map[string]any{"id": ws.ID, "name": ws.Name, "slug": ws.Slug, "read_only": readOnly, "report_mode": ws.ReportMode}
		// The projects for the switcher, and the one chosen last.
		ps, err := s.Store.ListProjects(r.Context(), false)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if ps = boundProjects(p, ps); ps != nil {
			out["projects"] = ps
		}
		if p.User != nil {
			def, err := s.Store.DefaultProject(r.Context(), p.User.ID)
			if err != nil {
				s.fail(w, r, err)
				return
			}
			out["default_project_id"] = def
		}
	}
	if p.User != nil && p.Session {
		ms, err := s.Store.Memberships(r.Context(), p.User.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if ms != nil {
			out["workspaces"] = ms
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	var uid int64
	if !p.Role.AtLeast(auth.RoleAdmin) {
		if p.User == nil {
			writeError(w, 403, "forbidden", "not a user token")
			return
		}
		uid = p.User.ID
	}
	ts, err := s.Store.ListTokens(r.Context(), uid)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, all(ts))
}

type tokenRequest struct {
	Name     string    `json:"name"`
	Role     auth.Role `json:"role"`
	TTLHours int       `json:"ttl_hours"`
	// ProjectID: assets a collector token creates are added to this
	// project (a repository connected in the first-run flow).
	ProjectID int64 `json:"project_id"`
}

// createToken issues a personal token (role at most the caller's), or,
// for admins, a collector token not tied to a user.
func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	// Collector tokens cannot mint tokens, and user tokens only can when
	// they carry admin rights.
	if p.User == nil || (p.Token != nil && !p.Role.AtLeast(auth.RoleAdmin)) {
		writeError(w, 403, "forbidden", "sign in to create tokens")
		return
	}
	// Where single sign-on is required, a token kept from before cannot
	// make more tokens without it.
	if refuse, err := s.tokenUnderRequiredSSO(r, p); err != nil {
		s.fail(w, r, err)
		return
	} else if refuse {
		ssoRequiredForToken(w, "create API tokens")
		return
	}
	var req tokenRequest
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 100 {
		s.fail(w, r, badRequest("name is required (max 100 characters)"))
		return
	}
	if req.TTLHours < 0 || req.TTLHours > 24*366 {
		s.fail(w, r, badRequest("ttl_hours must be between 0 (no expiry) and 8784"))
		return
	}
	if req.ProjectID != 0 {
		if req.Role != auth.RoleCollector || req.ProjectID < 0 {
			s.fail(w, r, badRequest("project_id is for collector tokens"))
			return
		}
		if ok, err := s.Store.ActiveProject(r.Context(), req.ProjectID); err != nil {
			s.fail(w, r, err)
			return
		} else if !ok {
			s.fail(w, r, badRequest("no such project"))
			return
		}
	}
	var userID *int64
	switch {
	case req.Role == auth.RoleCollector:
		if !p.Role.AtLeast(auth.RoleAdmin) {
			writeError(w, 403, "forbidden", "only admins can create collector tokens")
			return
		}
	case req.Role.ValidUser():
		// A token never acts above its user; one of a member with project
		// access only is narrowed like their sessions.
		if !auth.Higher(p.Role, p.ProjectRole).AtLeast(req.Role) {
			writeError(w, 403, "forbidden", "cannot create a token above your own role")
			return
		}
		// An instance administrator's token carries the powers of the role
		// (server-wide routes with the admin role, the server's secrets,
		// accounts of other workspaces), and tokens are not asked for a
		// second factor: the request making one must meet every workspace's
		// two-factor policy, as using those powers does.
		if p.User.InstanceAdmin {
			if _, refusal, err := instanceAdminPowers(p); err != nil {
				s.fail(w, r, err)
				return
			} else if refusal != nil {
				refusal.write(w)
				return
			}
		}
		// A single sign-on session has no instance-admin powers (the store
		// drops the flag from it), but a token of the account would carry
		// them, so such a session makes none for an instance administrator.
		if p.Session && p.ssoSession() {
			if acct, err := s.Store.GetUser(r.Context(), p.User.ID); err != nil {
				s.fail(w, r, err)
				return
			} else if acct.InstanceAdmin {
				writeError(w, 403, "forbidden", "instance administrators sign in with their password and second factor to create API tokens, not single sign-on")
				return
			}
		}
		userID = &p.User.ID
	default:
		s.fail(w, r, badRequest("role must be one of viewer, engineer, security, admin, collector"))
		return
	}
	t, secret, err := s.Store.CreateToken(r.Context(), req.Name, req.Role, userID, p.User.ID, time.Duration(req.TTLHours)*time.Hour)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if req.ProjectID > 0 {
		if err := s.Store.SetTokenProject(r.Context(), t.ID, req.ProjectID); err != nil {
			_ = s.Store.RevokeToken(r.Context(), t.ID)
			s.fail(w, r, err)
			return
		}
		t.ProjectID = &req.ProjectID
	}
	_ = s.Store.Audit(r.Context(), p.Actor(r), "token.create", "token", itoa(t.ID), map[string]any{"name": t.Name, "role": t.Role, "project_id": t.ProjectID})
	writeJSON(w, 201, map[string]any{"token": t, "secret": secret})
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p := principal(r)
	t, err := s.Store.GetToken(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	own := p.User != nil && t.UserID != nil && *t.UserID == p.User.ID
	if !own && !p.Role.AtLeast(auth.RoleAdmin) {
		writeError(w, 404, "not_found", "not found")
		return
	}
	if err := s.Store.RevokeToken(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.Store.Audit(r.Context(), p.Actor(r), "token.revoke", "token", itoa(id), nil)
	w.WriteHeader(204)
}

func itoa(i int64) string { return strconv.FormatInt(i, 10) }

// changePassword lets a signed-in user change their own password. Their
// other sessions end, and this one gets a new session ID. Connected AI
// assistants are disconnected unless revoke_assistants is false; API tokens
// are kept unless revoke_tokens is true, and the answer says how many were
// kept so the page can list them.
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.User == nil || !p.Session {
		writeError(w, 403, "forbidden", "sign in with a session to change your password")
		return
	}
	if s.limited(w, r, "too many attempts", limitHit{"password", addressKey(r), limitPerAddress},
		limitHit{"password-user", itoa(p.User.ID), limitPerAccount}) {
		return
	}
	var req struct {
		Current          string `json:"current_password"`
		New              string `json:"new_password"`
		RevokeTokens     bool   `json:"revoke_tokens"`
		RevokeAssistants *bool  `json:"revoke_assistants"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	wrong := func() {
		_ = s.Store.Audit(r.Context(), p.Actor(r), "auth.password_change_failed", "user", itoa(p.User.ID), nil)
		writeError(w, 400, "bad_request", "current password is incorrect")
	}
	if ok, err := s.Store.CheckOwnPassword(r.Context(), p.User.ID, req.Current); err != nil {
		s.fail(w, r, err)
		return
	} else if !ok {
		wrong()
		return
	}
	if err := s.checkNewPassword(r.Context(), req.New); err != nil {
		s.fail(w, r, err)
		return
	}
	rv := store.Revoke{Tokens: req.RevokeTokens, Assistants: req.RevokeAssistants == nil || *req.RevokeAssistants}
	out, err := s.Store.ChangePassword(r.Context(), p.User.ID, req.Current, req.New, sessionSecret(r), rv)
	if errors.Is(err, store.ErrNotFound) {
		wrong()
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.Store.Audit(r.Context(), p.Actor(r), "auth.password_changed", "user", itoa(p.User.ID), out)
	// What the session may do changed (a temporary password is gone): a
	// new session ID, signed in as before.
	if err := s.rotateSession(w, r, store.SessionOpts{Login: p.Login, MFA: p.MFAMethod, MFACredential: p.MFACredential}); err != nil {
		s.fail(w, r, err)
		return
	}
	tokens, _, err := s.Store.CountCredentials(r.Context(), p.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"revoked": out, "tokens_kept": tokens})
}
