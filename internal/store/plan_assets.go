package store

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/stackurity/stackurity/internal/collect/gitremote"
	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/tenant"
)

// Plans that include some kinds of asset, or some GitHub repositories,
// only (docs/asset-limits.md, "Plan limits"): PlanLimits.AllowedAssetKinds
// and AllowedRepositories. Stackurity Cloud's Open Source plan sets both:
// public repositories it was granted for, nothing else.
//
// Every upload is checked, for assets already monitored too: once the
// plan no longer includes an asset (a server after a move to the Open
// Source plan, a repository dropped from it), nothing new is collected for
// it and what was collected is kept. A refusal is an *AssetLimitError with
// NotInPlan set, so every path that handles the asset limit (skip the
// batch, remember it on the Usage page) handles it too.
//
// A repository is identified by its GitHub numeric id, never by its name
// alone: the asset's "owner/name" (from its git-url, its git_url attribute
// or its name) must be a repository the organisation's Stackurity GitHub
// App installation lists (github_app_repositories), public at its last
// sync or repository event, and with an id the plan lists. A repository
// deleted and made again under the same name, or one renamed into the name
// of another, has a new id and is not included. It is collected only in a
// way that names that id: the GitHub App's scan (AsGitHubAppCollection), or
// a GitHub Actions job's token whose OIDC claims gave the repository id and
// "public" visibility. Any other upload could claim any name.

// Why a plan refused an asset (AssetLimitError.NotInPlan).
const (
	NotInPlanKind       = "kind"
	NotInPlanRepository = "repository"
)

// allowedRepoRE is an AllowedRepositories entry: "owner/name#<id>",
// lower-case, with GitHub's numeric repository id.
var allowedRepoRE = regexp.MustCompile(`^[a-z0-9_.-]{1,100}/[a-z0-9_.-]{1,100}#[1-9][0-9]{0,18}$`)

// MaxAllowedRepositories bounds PlanLimits.AllowedRepositories.
const MaxAllowedRepositories = 1000

// ParseAllowedRepository splits an AllowedRepositories entry into its
// lower-case "owner/name" and GitHub repository id.
func ParseAllowedRepository(e string) (name string, id int64, ok bool) {
	if !allowedRepoRE.MatchString(e) {
		return "", 0, false
	}
	name, ids, _ := strings.Cut(e, "#")
	id, err := strconv.ParseInt(ids, 10, 64)
	if err != nil || id <= 0 {
		return "", 0, false
	}
	return name, id, true
}

// AllowedRepository is the AllowedRepositories entry for a repository.
func AllowedRepository(fullName string, id int64) string {
	return strings.ToLower(fullName) + "#" + strconv.FormatInt(id, 10)
}

func validateAllowedAssets(l PlanLimits) error {
	if len(l.AllowedAssetKinds) > 20 {
		return fmt.Errorf("allowed_asset_kinds lists at most 20 kinds: %w", ErrInvalid)
	}
	for _, k := range l.AllowedAssetKinds {
		if !model.AssetKind(k).Valid() {
			return fmt.Errorf("allowed_asset_kinds: unknown kind %q: %w", k, ErrInvalid)
		}
	}
	if len(l.AllowedRepositories) > MaxAllowedRepositories {
		return fmt.Errorf("allowed_repositories lists at most %d repositories: %w", MaxAllowedRepositories, ErrInvalid)
	}
	for _, r := range l.AllowedRepositories {
		if _, _, ok := ParseAllowedRepository(r); !ok {
			return fmt.Errorf("allowed_repositories: %q is not \"owner/name#<GitHub repository id>\" in lower case: %w", clip(r, 250), ErrInvalid)
		}
	}
	if l.AllowedRepositories != nil && l.AllowedAssetKinds != nil && !slices.Contains(l.AllowedAssetKinds, string(model.AssetRepository)) {
		return fmt.Errorf("allowed_repositories needs allowed_asset_kinds to include repository: %w", ErrInvalid)
	}
	return nil
}

// GitHubFullName returns the lower-case "owner/name" of the GitHub
// repository an asset is, or "" when it does not name one. A git-url
// identifier decides when the asset has one (a git-url of another host is
// not a GitHub repository); then the git_url attribute (a directory inside
// a checkout, one project of a monorepo); then the name ("owner/name", as
// the GitHub App names its assets, or "github.com/owner/name").
func GitHubFullName(a model.AssetRef) string {
	var urls []string
	for _, id := range a.Identifiers {
		if id.Scheme == "git-url" {
			urls = append(urls, id.Value)
		}
	}
	if len(urls) > 0 {
		for _, u := range urls {
			if n := githubPath(u); n != "" {
				return n
			}
		}
		return ""
	}
	if u := a.Attributes["git_url"]; u != "" {
		return githubPath(u)
	}
	name := strings.TrimSpace(a.Name)
	name = strings.TrimPrefix(strings.TrimPrefix(name, "https://"), "github.com/")
	if repoNameRE.MatchString(name) {
		return strings.ToLower(name)
	}
	return ""
}

var repoNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)

// githubPath: "owner/name" of a github.com remote, lower-case; "" for
// anything else.
func githubPath(raw string) string {
	n := gitremote.Normalize(raw)
	if n == "" {
		return ""
	}
	u, err := url.Parse(n)
	if err != nil || u.Host != "github.com" {
		return ""
	}
	p := strings.Trim(u.Path, "/")
	if !repoNameRE.MatchString(p) || p == "." || strings.HasPrefix(p, "./") {
		return ""
	}
	return strings.ToLower(p)
}

// checkPlanAsset, in Ingest's transaction, returns an *AssetLimitError
// with NotInPlan set when the workspace's plan does not include the batch's
// asset. tokenID is the submitting API token (0: none).
func checkPlanAsset(ctx context.Context, tx pgx.Tx, b *model.ObservationBatch, tokenID int64) error {
	ws, ok := tenant.Workspace(ctx)
	if !ok {
		return nil // system work (demo data)
	}
	var refusal *AssetLimitError
	err := asSystem(ctx, tx, func() error {
		l, err := planLimits(ctx, tx, ws)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil || (l.AllowedAssetKinds == nil && l.AllowedRepositories == nil) {
			return err
		}
		refusal, err = planAssetRefusal(ctx, tx, ws, l, b, tokenID)
		return err
	})
	if err != nil {
		return err
	}
	if refusal != nil {
		return refusal
	}
	return nil
}

func planAssetRefusal(ctx context.Context, tx pgx.Tx, ws int64, l PlanLimits, b *model.ObservationBatch, tokenID int64) (*AssetLimitError, error) {
	kind := string(b.Asset.Kind)
	le := &AssetLimitError{Kind: kind, Name: b.Asset.Name, Plan: l.Plan, NextPlan: l.NextPlan, AllowedKinds: l.AllowedAssetKinds,
		PublicOnly: l.AllowedRepositories != nil}
	if l.AllowedAssetKinds != nil && !slices.Contains(l.AllowedAssetKinds, kind) {
		le.NotInPlan = NotInPlanKind
		return le, nil
	}
	if l.AllowedRepositories == nil || b.Asset.Kind != model.AssetRepository {
		return nil, nil
	}
	le.NotInPlan = NotInPlanRepository
	le.Repository = GitHubFullName(b.Asset)
	granted := grantedRepoIDs(l)
	// The GitHub App's own scan: the exact repository it cloned, by id.
	if id, ok := ctx.Value(githubAppRepoKey{}).(int64); ok {
		why, err := repoIDRefusal(ctx, tx, ws, granted, id)
		if err != nil || why == "" {
			return nil, err
		}
		le.Why = why
		return le, nil
	}
	// A GitHub Actions job's token: the repository its OIDC token named,
	// by id, public at the time of the job.
	if tokenID > 0 {
		var repoURL, visibility string
		var id *int64
		err := tx.QueryRow(ctx, `SELECT repository_url, ci_repository_id, ci_repository_visibility FROM api_tokens WHERE id = $1 AND workspace_id = $2`,
			tokenID, ws).Scan(&repoURL, &id, &visibility)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if id != nil {
			switch {
			case visibility != "public":
				le.Why = "the CI job's token says the repository is not public"
			case githubPath(repoURL) == "" || githubPath(repoURL) != le.Repository:
				le.Why = "the CI job's token is for another repository"
			default:
				why, err := repoIDRefusal(ctx, tx, ws, granted, *id)
				if err != nil || why == "" {
					return nil, err
				}
				le.Why = why
			}
			return le, nil
		}
	}
	le.Why = "on this plan a repository is collected only by the Stackurity GitHub App, or by a GitHub Actions job of that repository " +
		"(stackurity scan exchanges the job's token); uploads with other tokens, and other Git integrations, are not included"
	return le, nil
}

// grantedRepoIDs: the GitHub repository ids of a plan's AllowedRepositories.
func grantedRepoIDs(l PlanLimits) map[int64]bool {
	out := map[int64]bool{}
	for _, e := range l.AllowedRepositories {
		if _, id, ok := ParseAllowedRepository(e); ok {
			out[id] = true
		}
	}
	return out
}

// repoIDRefusal says why GitHub repository id is not included ("" when it
// is): it must be granted, listed by an active installation of the
// organisation's GitHub App, and public at the last sync or repository
// event (unknown visibility is not public).
func repoIDRefusal(ctx context.Context, tx pgx.Tx, ws int64, granted map[int64]bool, id int64) (string, error) {
	if !granted[id] {
		return "it is not one of the repositories the plan was granted for", nil
	}
	var private *bool
	err := tx.QueryRow(ctx, `SELECT r.private FROM github_app_repositories r
		JOIN github_installations i ON i.installation_id = r.installation_id AND i.workspace_id = r.workspace_id
		WHERE r.workspace_id = $1 AND r.repository_id = $2 AND r.removed_at IS NULL AND i.status = 'active'
		ORDER BY r.private DESC NULLS FIRST LIMIT 1`, ws, id).Scan(&private)
	if errors.Is(err, pgx.ErrNoRows) {
		return "it is not one of the repositories this organisation connected with the Stackurity GitHub App", nil
	}
	if err != nil {
		return "", err
	}
	if private == nil || *private {
		return "GitHub lists it as private (or its visibility is not known yet), and the plan includes public repositories only", nil
	}
	return "", nil
}

type githubAppRepoKey struct{}

// AsGitHubAppCollection marks ctx as the GitHub App's scan of repository
// id (GitHub's numeric id): a plan that includes some repositories only
// checks that id, never the name the batch carries.
func AsGitHubAppCollection(ctx context.Context, repoID int64) context.Context {
	return context.WithValue(ctx, githubAppRepoKey{}, repoID)
}

// ErrNotInPlan matches every refusal of something the plan does not
// include before it could collect anything (*HostsNotInPlanError,
// *IntegrationNotInPlanError): the API answers 403 plan_required.
var ErrNotInPlan = errors.New("not included in the plan")

// ErrHostsNotInPlan matches a *HostsNotInPlanError with errors.Is.
var ErrHostsNotInPlan = errors.New("the plan does not include servers")

// HostsNotInPlanError means an enrollment code was refused, or could not
// be made, because the organisation's plan does not include hosts
// (PlanLimits.AllowedAssetKinds without "host").
type HostsNotInPlanError struct {
	Plan, NextPlan string
}

func (e *HostsNotInPlanError) Error() string {
	upgrade := "Upgrade your plan to monitor servers."
	if e.NextPlan != "" {
		upgrade = "Upgrade to " + e.NextPlan + " to monitor servers."
	}
	return planName(e.Plan) + " does not include servers, so agents cannot be enrolled. " + upgrade
}

func (e *HostsNotInPlanError) Is(target error) bool {
	return target == ErrHostsNotInPlan || target == ErrNotInPlan
}

// IntegrationNotInPlanError means an integration was refused (made,
// switched on or run) because the plan does not include what it collects.
type IntegrationNotInPlanError struct {
	Kind, Plan, NextPlan string
	// Why says what the plan leaves out.
	Why string
}

func (e *IntegrationNotInPlanError) Error() string {
	upgrade := "Upgrade your plan to use it."
	if e.NextPlan != "" {
		upgrade = "Upgrade to " + e.NextPlan + " to use it."
	}
	return planName(e.Plan) + " does not include this integration: " + e.Why + ". Nothing is collected through it while the plan applies. " + upgrade
}

func (e *IntegrationNotInPlanError) Is(target error) bool { return target == ErrNotInPlan }

// integrationRefusal says why a plan does not include integrations of
// kind ("" when it does): what each kind collects against
// AllowedAssetKinds, and, with AllowedRepositories, only the GitHub App
// (checked per repository by githubIntegrationRefusal). A plugin may report
// any kind, so it needs a plan without AllowedAssetKinds.
func integrationRefusal(l PlanLimits, kind string) string {
	if l.AllowedAssetKinds == nil && l.AllowedRepositories == nil {
		return ""
	}
	has := func(k model.AssetKind) bool {
		return l.AllowedAssetKinds == nil || slices.Contains(l.AllowedAssetKinds, string(k))
	}
	switch kind {
	case KindGitHubApp:
		if !has(model.AssetRepository) {
			return "it monitors no repositories"
		}
		return ""
	case "git_repository", KindGitLab:
		if !has(model.AssetRepository) {
			return "it monitors no repositories"
		}
		if l.AllowedRepositories != nil {
			return "its repositories are collected by the Stackurity GitHub App (or a GitHub Actions job) only"
		}
		return ""
	case "container_image", "container_registry":
		if !has(model.AssetImage) {
			return "it monitors no container images"
		}
		return ""
	}
	if l.AllowedAssetKinds != nil {
		return "a plugin or cloud connection can report servers, images and cloud services, which the plan does not include"
	}
	return ""
}

// IntegrationAllowed returns an *IntegrationNotInPlanError when the
// current workspace's plan does not include integrations of kind (the
// AWS connection is a plugin), else nil.
func (s *Store) IntegrationAllowed(ctx context.Context, kind string) error {
	ws, ok := tenant.Workspace(ctx)
	if !ok {
		return nil
	}
	l, err := planLimits(tenant.System(ctx), s.Pool, ws)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if why := integrationRefusal(l, kind); why != "" {
		return &IntegrationNotInPlanError{Kind: kind, Plan: l.Plan, NextPlan: l.NextPlan, Why: why}
	}
	return nil
}

// IntegrationInPlan returns an *IntegrationNotInPlanError when the current
// workspace's plan does not include integration in now: its kind, or for
// the GitHub App, its repository (granted by id, connected, public). The
// worker asks it before every run, so nothing is cloned or scanned for it.
func (s *Store) IntegrationInPlan(ctx context.Context, in *Integration) error {
	ws, ok := tenant.Workspace(ctx)
	if !ok {
		return nil
	}
	sys := tenant.System(ctx)
	l, err := planLimits(sys, s.Pool, ws)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if why := integrationRefusal(l, in.Kind); why != "" {
		return &IntegrationNotInPlanError{Kind: in.Kind, Plan: l.Plan, NextPlan: l.NextPlan, Why: why}
	}
	if in.Kind != KindGitHubApp || l.AllowedRepositories == nil {
		return nil
	}
	var why string
	err = pgx.BeginFunc(sys, s.Pool, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(sys, `SELECT repository_id FROM github_app_repositories WHERE integration_id = $1 AND workspace_id = $2`, in.ID, ws).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			why = "its repository is no longer connected"
			return nil
		}
		if err != nil {
			return err
		}
		why, err = repoIDRefusal(sys, tx, ws, grantedRepoIDs(l), id)
		return err
	})
	if err != nil {
		return err
	}
	if why != "" {
		return &IntegrationNotInPlanError{Kind: in.Kind, Plan: l.Plan, NextPlan: l.NextPlan, Why: "its repository: " + why}
	}
	return nil
}

// ApplyPlan brings workspace ws's assets and integrations in line with its
// plan's AllowedAssetKinds and AllowedRepositories: what the plan does not
// include is set aside (assets.plan_excluded: not collected, evaluated,
// alerted on, marked stale or counted; integrations.plan_paused: not run,
// no room taken), and what it includes again resumes (its assets are
// evaluated again). Data is never deleted. SetPlanLimits, the GitHub App's
// sync and its repository events call it.
func (s *Store) ApplyPlan(ctx context.Context, ws int64) error {
	sys := tenant.System(ctx)
	return pgx.BeginFunc(sys, s.Pool, func(tx pgx.Tx) error { return applyPlan(sys, tx, ws) })
}

// HealPlan is ApplyPlan for a periodic reconcile: idempotent, and cheap
// for a workspace without plan limits and nothing set aside (two partial
// index probes, migration 0130). Call it whenever; it repairs assets and
// integrations left set aside by limits that no longer exclude them.
func (s *Store) HealPlan(ctx context.Context, ws int64) error { return s.ApplyPlan(ctx, ws) }

// lockPlan takes workspace ws's row FOR SHARE in tx, before anything that
// applyPlan will also touch (integrations, the GitHub App's repositories):
// a change of plan limits (FOR UPDATE) waits for tx, or tx for it, so a
// stale applyPlan cannot undo a newer plan, and the two never deadlock.
func lockPlan(ctx context.Context, tx pgx.Tx, ws int64) error {
	_, err := tx.Exec(tenant.System(ctx), `SELECT 1 FROM workspaces WHERE id = $1 FOR SHARE`, ws)
	return err
}

func applyPlan(ctx context.Context, tx pgx.Tx, ws int64) error {
	return asSystem(ctx, tx, func() error { return applyPlanSys(tenant.System(ctx), tx, ws) })
}

func applyPlanSys(ctx context.Context, tx pgx.Tx, ws int64) error {
	// The limits are read under the row lock (FOR SHARE; SetPlanLimits and
	// UpdateWorkspace hold FOR UPDATE through their own applyPlan), so what
	// is applied is the newest plan: a change made meanwhile waits for
	// this transaction and then applies itself.
	var l PlanLimits
	err := tx.QueryRow(ctx, `SELECT plan_limits FROM workspaces WHERE id = $1 FOR SHARE`, ws).Scan(&l)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	limited := l.AllowedAssetKinds != nil || l.AllowedRepositories != nil
	if !limited {
		// Nothing to set aside; nothing to resume unless something is.
		var setAside bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM assets WHERE workspace_id = $1 AND plan_excluded)
			OR EXISTS (SELECT 1 FROM integrations WHERE workspace_id = $1 AND plan_paused)`, ws).Scan(&setAside); err != nil || !setAside {
			return err
		}
	}
	granted := grantedRepoIDs(l)

	// Repositories of the organisation's GitHub App: by lower-case name,
	// whether one of that name is granted and public.
	publicGranted := map[string]bool{}
	repoOK := map[int64]bool{} // by integration id
	if limited {
		rows, err := tx.Query(ctx, `SELECT lower(r.full_name), r.repository_id, r.private, r.integration_id FROM github_app_repositories r
			JOIN github_installations i ON i.installation_id = r.installation_id AND i.workspace_id = r.workspace_id
			WHERE r.workspace_id = $1 AND r.removed_at IS NULL AND i.status = 'active'`, ws)
		if err != nil {
			return err
		}
		for rows.Next() {
			var name string
			var id int64
			var private *bool
			var integ *int64
			if err := rows.Scan(&name, &id, &private, &integ); err != nil {
				rows.Close()
				return err
			}
			ok := l.AllowedRepositories == nil || granted[id] && private != nil && !*private
			if ok {
				publicGranted[name] = true
			}
			if integ != nil && ok {
				repoOK[*integ] = true
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}

	// Integrations.
	var paused []int64
	if limited {
		rows, err := tx.Query(ctx, `SELECT id, kind FROM integrations WHERE workspace_id = $1`, ws)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id int64
			var kind string
			if err := rows.Scan(&id, &kind); err != nil {
				rows.Close()
				return err
			}
			if integrationRefusal(l, kind) != "" || kind == KindGitHubApp && l.AllowedRepositories != nil && !repoOK[id] {
				paused = append(paused, id)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	if paused == nil {
		paused = []int64{}
	}
	if _, err := tx.Exec(ctx, `UPDATE integrations SET plan_paused = (id = ANY($2))
		WHERE workspace_id = $1 AND plan_paused <> (id = ANY($2))`, ws, paused); err != nil {
		return err
	}

	// Assets.
	excluded := []int64{}
	if limited {
		rows, err := tx.Query(ctx, `SELECT a.id, a.kind, a.name, COALESCE(a.attributes->>'git_url', ''),
			COALESCE((SELECT array_agg(i.value) FROM asset_identifiers i WHERE i.asset_id = a.id AND i.scheme = 'git-url'), '{}')
			FROM assets a WHERE a.workspace_id = $1 AND a.merged_into IS NULL`, ws)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id int64
			var kind, name, gitURL string
			var urls []string
			if err := rows.Scan(&id, &kind, &name, &gitURL, &urls); err != nil {
				rows.Close()
				return err
			}
			if l.AllowedAssetKinds != nil && !slices.Contains(l.AllowedAssetKinds, kind) {
				excluded = append(excluded, id)
				continue
			}
			if l.AllowedRepositories == nil || kind != string(model.AssetRepository) {
				continue
			}
			ref := model.AssetRef{Kind: model.AssetRepository, Name: name, Attributes: map[string]string{"git_url": gitURL}}
			for _, u := range urls {
				ref.Identifiers = append(ref.Identifiers, model.Identifier{Scheme: "git-url", Value: u})
			}
			if full := GitHubFullName(ref); full == "" || !publicGranted[full] {
				excluded = append(excluded, id)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	rows, err := tx.Query(ctx, `UPDATE assets SET plan_excluded = (id = ANY($2))
		WHERE workspace_id = $1 AND merged_into IS NULL AND plan_excluded <> (id = ANY($2))
		RETURNING id, plan_excluded`, ws, excluded)
	if err != nil {
		return err
	}
	var resumed []int64
	for rows.Next() {
		var id int64
		var ex bool
		if err := rows.Scan(&id, &ex); err != nil {
			rows.Close()
			return err
		}
		if !ex {
			resumed = append(resumed, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// Resumed assets are evaluated against current intelligence again.
	if len(resumed) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO jobs (workspace_id, kind, payload, dedupe_key, run_at)
			SELECT a.workspace_id, 'evaluate', jsonb_build_object('asset_id', a.id), 'evaluate:asset:' || a.id, now() + interval '5 seconds'
			FROM assets a WHERE a.id = ANY($1)
			ON CONFLICT (COALESCE(workspace_id, 0), dedupe_key) WHERE dedupe_key IS NOT NULL AND done_at IS NULL AND failed_at IS NULL
			DO NOTHING`, resumed); err != nil {
			return err
		}
	}
	return nil
}

// planName: "The Open Source plan", or "Your plan" without a name.
func planName(p string) string {
	if p == "" {
		return "Your plan"
	}
	return "The " + p + " plan"
}

// hostsAllowed returns a *HostsNotInPlanError when workspace ws's plan
// limits new assets to kinds without "host".
func hostsAllowed(ctx context.Context, db q, ws int64) error {
	l, err := planLimits(ctx, db, ws)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if l.AllowedAssetKinds != nil && !slices.Contains(l.AllowedAssetKinds, string(model.AssetHost)) {
		return &HostsNotInPlanError{Plan: l.Plan, NextPlan: l.NextPlan}
	}
	return nil
}

// HostsAllowed returns a *HostsNotInPlanError when the current workspace's
// plan does not include servers, else nil (and nil without a workspace).
func (s *Store) HostsAllowed(ctx context.Context) error {
	ws, ok := tenant.Workspace(ctx)
	if !ok {
		return nil
	}
	return hostsAllowed(tenant.System(ctx), s.Pool, ws)
}

// NoEvidencePack reports whether workspace ws's plan leaves out the
// evidence report and pack, and the Compliance add-on with its evidence
// connectors (PlanLimits.NoEvidencePack; Stackurity Cloud's Open Source
// plan). The server's feature checks use it (license.Gate.Withheld and
// the API's withheld); an edition's own compliance work should ask it too.
func (s *Store) NoEvidencePack(ctx context.Context, ws int64) (bool, error) {
	var no bool
	err := s.Pool.QueryRow(tenant.System(ctx), `SELECT COALESCE((plan_limits->>'no_evidence_pack')::boolean, false) FROM workspaces WHERE id = $1`,
		ws).Scan(&no)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return no, err
}
