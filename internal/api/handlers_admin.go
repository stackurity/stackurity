package api

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/stackurity/stackurity/internal/cloudconnect"
	"github.com/stackurity/stackurity/internal/license"
	"github.com/stackurity/stackurity/internal/netguard"
	"github.com/stackurity/stackurity/internal/secrets"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stackurity/stackurity/internal/auth"
	"github.com/stackurity/stackurity/internal/collect/gitrepo"
	"github.com/stackurity/stackurity/internal/collect/image"
	"github.com/stackurity/stackurity/internal/collect/registry"
	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/plugins"
	"github.com/stackurity/stackurity/internal/store"
)

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	us, err := s.Store.ListUsers(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, all(us))
}

type userRequest struct {
	Email    string    `json:"email"`
	Name     string    `json:"name"`
	Phone    string    `json:"phone"`
	Role     auth.Role `json:"role"`
	Password string    `json:"password"`
	// Teams to add them to, in the same transaction (membership gives
	// the team's access; with role none it may stand in for grants).
	Teams []int64 `json:"teams"`
	// Grants: what someone without an organisation-wide role (role
	// "none", or no role) may see. One of the two is required.
	Grants []store.ScopeGrant `json:"grants"`
}

// createUser adds someone with what they may see: an organisation-wide
// role, or grants on chosen projects and assets, written in one
// transaction. Neither is refused: there is no default access.
func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	if s.InviteOnly {
		writeError(w, 403, "invite_only", "people join this service by invitation: invite them (People → Users, or a project's Invite) and they set up their own account")
		return
	}
	var req userRequest
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if !strings.Contains(req.Email, "@") {
		s.fail(w, r, badRequest("a valid email is required"))
		return
	}
	if req.Password != "" {
		if err := s.checkNewPassword(r.Context(), req.Password); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	p := principal(r)
	u, grantIDs, err := s.Store.CreateMember(r.Context(), store.NewMember{Email: req.Email, Name: req.Name, Phone: req.Phone,
		Password: req.Password, Role: req.Role, Grants: req.Grants, Teams: req.Teams}, actorUserID(p))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	role := any(u.Role)
	if u.Role == "" {
		role = "none"
	}
	_ = s.Store.Audit(r.Context(), p.Actor(r), "user.create", "user", itoa(u.ID),
		map[string]any{"email": u.Email, "role": role, "phone_set": u.Phone != "", "grants": len(grantIDs), "teams": req.Teams})
	for _, id := range grantIDs {
		if g, err := s.Store.GetGrant(r.Context(), id); err == nil {
			_ = s.Store.Audit(r.Context(), p.Actor(r), "access.grant", "access_grant", itoa(g.ID), g)
		}
	}
	writeJSON(w, 201, u)
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var u store.UserUpdate
	if err := decode(r, &u); err != nil {
		s.fail(w, r, err)
		return
	}
	if u.Password != nil {
		if err := s.checkNewPassword(r.Context(), *u.Password); err != nil {
			s.fail(w, r, err)
			return
		}
		// A password an admin sets for someone else is temporary: they
		// choose their own at their next sign-in.
		u.Temporary = id != principal(r).User.ID
	}
	// An instance administrator may change accounts that belong to other
	// workspaces too, once the request meets every one's two-factor policy;
	// until then it acts as this workspace's admin, and is told why when
	// that is not enough.
	power, refusal, err := instanceAdminPowers(principal(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.Store.UpdateUser(r.Context(), id, u, power); err != nil {
		if refusal != nil && errors.Is(err, store.ErrConflict) {
			err = refusal
		}
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{"role": u.Role, "disabled": u.Disabled, "password_changed": u.Password != nil, "temporary_password": u.Temporary, "name": u.Name, "phone_changed": u.Phone != nil}
	_ = s.Store.Audit(r.Context(), principal(r).Actor(r), "user.update", "user", itoa(id), detail)
	us, err := s.Store.GetUser(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, us)
}

func (s *Server) listTeams(w http.ResponseWriter, r *http.Request) {
	ts, err := s.Store.ListTeams(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, all(ts))
}

type teamRequest struct {
	Name    *string  `json:"name"`
	Email   *string  `json:"email"`
	Members *[]int64 `json:"members"`
	// Access: the team's grants, replaced as a whole ("Can see"); its
	// members get them. Projects and assets only: a team has no
	// organisation-wide role.
	Access *[]store.ScopeGrant `json:"access"`
	// Owns: the assets whose owner team this is, replaced as a whole.
	// Ownership routes alerts and gives no access.
	Owns *[]int64 `json:"owns"`
}

func (s *Server) createTeam(w http.ResponseWriter, r *http.Request) {
	var req teamRequest
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	// Community has one team; more need Pro.
	if !s.has(r, license.Teams) {
		ts, err := s.Store.ListTeams(r.Context())
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if len(ts) >= 1 {
			s.planRequired(w, r, license.Teams)
			return
		}
	}
	if req.Name == nil || strings.TrimSpace(*req.Name) == "" {
		s.fail(w, r, badRequest("name is required"))
		return
	}
	email := ""
	if req.Email != nil {
		email = *req.Email
	}
	t, err := s.Store.CreateTeam(r.Context(), *req.Name, email)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if req.Members != nil {
		if err := s.Store.UpdateTeam(r.Context(), t.ID, nil, nil, req.Members); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	_ = s.Store.Audit(r.Context(), principal(r).Actor(r), "team.create", "team", itoa(t.ID), req)
	if t, err = s.Store.GetTeam(r.Context(), t.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, t)
}

func (s *Server) updateTeam(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req teamRequest
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	p := principal(r)
	ch, err := s.Store.UpdateTeamAccess(r.Context(), id, store.TeamUpdate{Name: req.Name, Email: req.Email, Members: req.Members,
		Access: req.Access, Owns: req.Owns}, actorUserID(p))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.Store.Audit(r.Context(), p.Actor(r), "team.update", "team", itoa(id), map[string]any{"name": req.Name, "email": req.Email,
		"members": req.Members, "owns_added": ch.OwnsAdded, "owns_removed": ch.OwnsRemoved})
	for _, gid := range append(append([]int64{}, ch.Granted...), ch.Changed...) {
		if g, err := s.Store.GetGrant(r.Context(), gid); err == nil {
			action := "access.grant"
			if slices.Contains(ch.Changed, gid) {
				action = "access.change"
			}
			_ = s.Store.Audit(r.Context(), p.Actor(r), action, "access_grant", itoa(g.ID), g)
		}
	}
	for _, g := range ch.Revoked {
		_ = s.Store.Audit(r.Context(), p.Actor(r), "access.revoke", "access_grant", itoa(g.ID), g)
	}
	w.WriteHeader(204)
}

func (s *Server) deleteTeam(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.Store.DeleteTeam(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.Store.Audit(r.Context(), principal(r).Actor(r), "team.delete", "team", itoa(id), nil)
	w.WriteHeader(204)
}

func (s *Server) listConflicts(w http.ResponseWriter, r *http.Request) {
	cs, err := s.Store.ListConflicts(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, all(cs))
}

func (s *Server) resolveConflict(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req struct {
		TargetAssetID int64 `json:"target_asset_id"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	p := principal(r)
	var uid int64
	if p.User != nil {
		uid = p.User.ID
	}
	// Merging moves access: the kept asset joins the merged assets'
	// projects and takes their asset grants. Say so, and audit it.
	access, err := s.Store.MergeAccessPreview(r.Context(), id, req.TargetAssetID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.Store.ResolveConflict(r.Context(), id, req.TargetAssetID, uid); err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.Store.Audit(r.Context(), p.Actor(r), "conflict.resolve", "identity_conflict", itoa(id), req)
	out := map[string]any{"projects_joined": access.ProjectsJoined, "grants_moved": access.GrantsMoved}
	if len(access.ProjectsJoined) > 0 || access.GrantsMoved > 0 {
		var names []string
		for _, pr := range access.ProjectsJoined {
			names = append(names, pr.Name)
		}
		notice := "The kept asset"
		if len(names) > 0 {
			notice += " joined " + strings.Join(names, ", ")
		}
		if access.GrantsMoved > 0 {
			if len(names) > 0 {
				notice += ", and"
			}
			notice += " " + strconv.FormatInt(access.GrantsMoved, 10) + " access grant(s) on the merged assets now apply to it"
		}
		notice += ". People with access to those projects now see it."
		out["notice"] = notice
		// Its own object type: the details name projects, which members of
		// a project who see the asset must not learn (audit RLS shows asset
		// events to them).
		_ = s.Store.Audit(r.Context(), p.Actor(r), "asset.merge_access", "asset_merge", itoa(req.TargetAssetID),
			map[string]any{"conflict_id": id, "projects_joined": access.ProjectsJoined, "grants_moved": access.GrantsMoved})
	}
	writeJSON(w, 200, out)
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	items, total, err := s.Store.ListAudit(r.Context(), q.Get("object_type"), q.Get("object_id"), page(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, paged(items, total, page(r)))
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request) {
	js, err := s.Store.ListJobs(r.Context(), r.URL.Query().Get("state"), 200)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, all(js))
}

// Integration kinds the server knows how to run.
const (
	KindGitRepository  = "git_repository"
	KindContainerImage = "container_image"
	KindPlugin         = "plugin"
)

// PluginConfig is the integration config for an external plugin.
type PluginConfig struct {
	Plugin string          `json:"plugin"`
	Config json.RawMessage `json:"config"`
	// ImageScans bounds how many images the plugin reports (as image assets
	// with an image-ref and no packages, like running Kubernetes images) are
	// queued for the image scanner per run. Nil means the default; 0 turns
	// scanning off.
	ImageScans *int `json:"image_scans,omitempty"`
}

const (
	DefaultImageScans = 25
	MaxImageScans     = 500
)

// ImageScanLimit is the number of image scans one run may queue.
func (c PluginConfig) ImageScanLimit() int {
	if c.ImageScans == nil {
		return DefaultImageScans
	}
	return *c.ImageScans
}

type integrationRequest struct {
	Kind            string          `json:"kind"`
	Name            *string         `json:"name"`
	Config          json.RawMessage `json:"config"`
	SecretRef       *string         `json:"secret_ref"`
	ScheduleMinutes *int            `json:"schedule_minutes"`
	Enabled         *bool           `json:"enabled"`
}

// checkSecretRef keeps the server's own secrets (env: and file:) to instance
// administrators whose request meets every workspace's two-factor policy
// (instanceAdminPowers): on a shared installation they belong to the operator, and
// whoever can point an integration somewhere could send them there.
func checkSecretRef(r *http.Request, ref string) error {
	if !secrets.ServerSecret(ref) {
		return nil
	}
	power, refusal, err := instanceAdminPowers(principal(r))
	if err != nil {
		return err
	}
	if refusal != nil {
		return refusal
	}
	if !power {
		return forbidden("env: and file: secrets belong to the server; only an instance administrator can use them or change what uses them. " +
			"Store the credential in this workspace (Integrations > Stored credentials) and reference it as secret:NAME")
	}
	return nil
}

const kindsMessage = "kind must be " + KindGitRepository + ", " + KindContainerImage + ", " + KindContainerRegistry + " or " + KindPlugin

// awsLinked is true for the integration of an AWS connection
// (handlers_aws.go): the server assumes the connection's role and gives the
// plugin the session, so it needs no secret of its own.
func (s *Server) validateIntegration(ctx context.Context, kind string, cfg, current json.RawMessage, secretRef *string, minutes *int, awsLinked bool) error {
	if len(cfg) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(cfg)))
		dec.DisallowUnknownFields()
		var err error
		switch kind {
		case KindGitRepository:
			var c gitrepo.Config
			if err = dec.Decode(&c); err == nil {
				err = c.Validate()
			}
		case KindContainerImage:
			var c image.Config
			if err = dec.Decode(&c); err == nil {
				err = c.Validate()
			}
		case KindContainerRegistry:
			var c registry.Config
			if err = dec.Decode(&c); err == nil {
				err = c.Validate()
			}
		case KindPlugin:
			var c PluginConfig
			if err = dec.Decode(&c); err == nil {
				// Plugin problems come back as a list in error.details.
				if verr := s.validatePluginConfig(c); verr != nil {
					var ve *model.ValidationError
					if errors.As(verr, &ve) {
						return ve
					}
					err = verr
				}
			}
		case store.KindGitLab:
			return badRequest("GitLab projects are added by connecting their group: use Connect GitLab")
		case store.KindGitHubApp:
			return badRequest("repositories are added to the GitHub App on GitHub: use Install on GitHub")
		default:
			return badRequest(kindsMessage)
		}
		if err != nil {
			return badRequest("invalid config: " + err.Error())
		}
	} else if kind == store.KindGitHubApp {
		return badRequest("repositories are added to the GitHub App on GitHub: use Install on GitHub")
	} else if kind == store.KindGitLab {
		return badRequest("GitLab projects are added by connecting their group: use Connect GitLab")
	} else if kind != KindGitRepository && kind != KindContainerImage && kind != KindContainerRegistry && kind != KindPlugin {
		return badRequest(kindsMessage)
	}
	if secretRef != nil {
		if err := s.Secrets.Validate(*secretRef); err != nil {
			return badRequest(err.Error())
		}
	}
	// Without credentials a plugin falls back to the server's own (for AWS,
	// the instance role), which only the operator's workspace may use.
	// Plugins that use the server's workload identity (which names the
	// workspace) never fall back to the server's own credentials.
	if kind == KindPlugin && (secretRef == nil || *secretRef == "") && !awsLinked && !netguard.AllowsPrivate(ctx) && !s.usesPlatform(ctx, cfg, current) {
		return badRequest("plugins in this workspace need credentials: set secret_ref to a stored secret")
	}
	if minutes != nil && (*minutes < 15 || *minutes > 7*24*60) {
		return badRequest("schedule_minutes must be between 15 and 10080")
	}
	return nil
}

// usesPlatform reports whether the plugin integration's plugin is given the
// server's platform credentials (cloudconnect.UsesPlatform).
func (s *Server) usesPlatform(ctx context.Context, cfg, current json.RawMessage) bool {
	if len(cfg) == 0 {
		cfg = current
	}
	var c PluginConfig
	if s.Plugins == nil || json.Unmarshal(cfg, &c) != nil || !cloudconnect.PlatformPlugins[c.Plugin] {
		return false
	}
	m, err := s.Plugins.Metadata(ctx, c.Plugin)
	return err == nil && cloudconnect.UsesPlatform(c.Plugin, m.Credentials)
}

func (s *Server) listIntegrations(w http.ResponseWriter, r *http.Request) {
	is, err := s.Store.ListIntegrations(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, all(is))
}

func (s *Server) createIntegration(w http.ResponseWriter, r *http.Request) {
	var req integrationRequest
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if len(req.Config) == 0 {
		s.fail(w, r, badRequest("config is required"))
		return
	}
	if err := s.validateIntegration(r.Context(), req.Kind, req.Config, nil, req.SecretRef, req.ScheduleMinutes, false); err != nil {
		s.fail(w, r, err)
		return
	}
	// Not when the plan leaves out what it collects (the Open Source plan:
	// the GitHub App only), and at the limit it could add none.
	if err := s.Store.IntegrationAllowed(r.Context(), req.Kind); err != nil {
		s.fail(w, r, err)
		return
	}
	// An integration exists to add assets; at the limit it could add none.
	if err := s.Store.AssetLimitReached(r.Context()); err != nil {
		s.fail(w, r, err)
		return
	}
	if req.SecretRef != nil {
		if err := checkSecretRef(r, *req.SecretRef); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if req.Kind == KindContainerRegistry {
		var c registry.Config
		_ = json.Unmarshal(req.Config, &c)
		ref := ""
		if req.SecretRef != nil {
			ref = *req.SecretRef
		}
		if err := s.checkRegistryConfig(r, c, ref); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	name := ""
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if name == "" {
		switch req.Kind {
		case KindGitRepository:
			var c gitrepo.Config
			_ = json.Unmarshal(req.Config, &c)
			name = gitrepo.RepoName(c.URL)
		case KindContainerImage:
			var c image.Config
			_ = json.Unmarshal(req.Config, &c)
			name = c.Image
		case KindContainerRegistry:
			var c registry.Config
			_ = json.Unmarshal(req.Config, &c)
			name = c.DisplayName()
		case KindPlugin:
			var c PluginConfig
			_ = json.Unmarshal(req.Config, &c)
			name = c.Plugin
		}
	}
	sched := 6 * time.Hour
	if req.ScheduleMinutes != nil {
		sched = time.Duration(*req.ScheduleMinutes) * time.Minute
	}
	ref := ""
	if req.SecretRef != nil {
		ref = *req.SecretRef
	}
	in, err := s.Store.CreateIntegration(r.Context(), req.Kind, name, req.Config, ref, sched)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.Store.Audit(r.Context(), principal(r).Actor(r), "integration.create", "integration", itoa(in.ID), map[string]any{"kind": in.Kind, "name": in.Name})
	writeJSON(w, 201, in)
}

func (s *Server) updateIntegration(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cur, err := s.Store.GetIntegration(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req integrationRequest
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	ref := cur.SecretRef
	if req.SecretRef != nil {
		ref = *req.SecretRef
	}
	// Switching on (or changing) one the plan leaves out: refused. Off is
	// always allowed.
	if req.Enabled == nil || *req.Enabled {
		if err := s.Store.IntegrationInPlan(r.Context(), cur); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if cur.Kind == store.KindGitHubApp {
		// Made and named by the GitHub App, from what is granted on GitHub;
		// it reads no secret. Only its switch and schedule are people's.
		if req.Name != nil || len(req.Config) > 0 || req.SecretRef != nil {
			s.fail(w, r, badRequest("a repository scanned through the GitHub App can only be switched on or off and rescheduled; which repositories are scanned is chosen on GitHub"))
			return
		}
		if m := req.ScheduleMinutes; m != nil && (*m < 15 || *m > 7*24*60) {
			s.fail(w, r, badRequest("schedule_minutes must be between 15 and 10080"))
			return
		}
	} else {
		awsLinked, err := s.checkAWSLinkedUpdate(r.Context(), id, req.Config, ref)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if cur.Kind == store.KindGitLab {
			// Made and named by Connect GitLab, from the group's projects; it
			// reads no secret. Only its switch and schedule are people's.
			if req.Name != nil || len(req.Config) > 0 || req.SecretRef != nil {
				s.fail(w, r, badRequest("a project scanned through Connect GitLab can only be switched on or off and rescheduled; which projects are scanned is the connected group's"))
				return
			}
			if m := req.ScheduleMinutes; m != nil && (*m < 15 || *m > 7*24*60) {
				s.fail(w, r, badRequest("schedule_minutes must be between 15 and 10080"))
				return
			}
		} else {
			if err := s.validateIntegration(r.Context(), cur.Kind, req.Config, cur.Config, &ref, req.ScheduleMinutes, awsLinked); err != nil {
				s.fail(w, r, err)
				return
			}
			// Changing anything about an integration that reads a server secret
			// could redirect that secret, so it needs an instance administrator.
			if err := checkSecretRef(r, ref); err != nil {
				s.fail(w, r, err)
				return
			}
		}
	}
	if cur.Kind == KindContainerRegistry {
		cfg := cur.Config
		if len(req.Config) > 0 {
			cfg = req.Config
		}
		var c registry.Config
		_ = json.Unmarshal(cfg, &c)
		if err := s.checkRegistryConfig(r, c, ref); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	u := store.IntegrationUpdate{Name: req.Name, Config: req.Config, SecretRef: req.SecretRef, Enabled: req.Enabled}
	if req.ScheduleMinutes != nil {
		d := time.Duration(*req.ScheduleMinutes) * time.Minute
		u.Schedule = &d
	}
	if err := s.Store.UpdateIntegration(r.Context(), id, u); err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.Store.Audit(r.Context(), principal(r).Actor(r), "integration.update", "integration", itoa(id), req)
	in, _ := s.Store.GetIntegration(r.Context(), id)
	writeJSON(w, 200, in)
}

func (s *Server) deleteIntegration(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.Store.DeleteIntegration(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.Store.Audit(r.Context(), principal(r).Actor(r), "integration.delete", "integration", itoa(id), nil)
	w.WriteHeader(204)
}

// runIntegration queues an immediate run (manual refresh, FR-03).
func (s *Server) runIntegration(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	in, err := s.Store.GetIntegration(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.Store.IntegrationInPlan(r.Context(), in); err != nil {
		s.fail(w, r, err)
		return
	}
	jobID, err := s.Store.Enqueue(r.Context(), "integration.run", map[string]int64{"integration_id": id}, "integration:"+itoa(id), time.Time{})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.Store.Audit(r.Context(), principal(r).Actor(r), "integration.run", "integration", itoa(id), nil)
	writeJSON(w, 202, map[string]any{"job_id": jobID, "queued": jobID != 0})
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r, "id")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	j, err := s.Store.GetJob(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, j)
}

func (s *Server) facets(w http.ResponseWriter, r *http.Request) {
	f, err := s.Store.Facets(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, f)
}

func (s *Server) validatePluginConfig(c PluginConfig) error {
	if c.ImageScans != nil && (*c.ImageScans < 0 || *c.ImageScans > MaxImageScans) {
		return errors.New("image_scans must be between 0 and " + strconv.Itoa(MaxImageScans))
	}
	if s.Plugins == nil {
		return errors.New("plugins are not enabled on this server (set STACKURITY_PLUGIN_DIR)")
	}
	if len(c.Config) == 0 {
		c.Config = json.RawMessage("{}")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	v, err := s.Plugins.Validate(ctx, c.Plugin, c.Config)
	if err != nil {
		return err
	}
	if !v.OK {
		return &model.ValidationError{Problems: v.Problems}
	}
	return nil
}

// listPlugins shows installed plugins and their declared permissions,
// credentials and network access for review before use.
func (s *Server) listPlugins(w http.ResponseWriter, r *http.Request) {
	if s.Plugins == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "total": 0, "enabled": false})
		return
	}
	list, err := s.Plugins.List(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if list == nil {
		list = []plugins.Installed{}
	}
	for i := range list {
		list[i].Path = "" // do not expose server paths
	}
	writeJSON(w, 200, map[string]any{"items": list, "total": len(list), "enabled": true})
}

// adminHealth reports whether the platform itself is working: feeds, periodic
// tasks, jobs, integrations, notifications, collectors and production
// coverage across all workspaces. Instance admins only. Problems that span
// workspaces count every workspace but name objects (and show their errors)
// only in the caller's active workspace.
func (s *Server) adminHealth(w http.ResponseWriter, r *http.Request) {
	if s.Health == nil {
		writeError(w, 404, "not_found", "health checks are not enabled on this server")
		return
	}
	rep, err := s.Health.CheckFor(r.Context(), principal(r).Workspace)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, rep)
}

// adminCoverageGaps reports what Stackurity cannot check across every
// workspace: files no reader or pack reads, components with no vulnerability
// source, and products with no lifecycle data. Instance admins only. It
// returns counts of assets and workspaces with type names, never workspace or
// asset names, paths or package lists.
func (s *Server) adminCoverageGaps(w http.ResponseWriter, r *http.Request) {
	if s.CoverageGaps == nil {
		writeError(w, 404, "not_found", "the coverage-gap report is not enabled on this server")
		return
	}
	rep, err := s.CoverageGaps(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, rep)
}
