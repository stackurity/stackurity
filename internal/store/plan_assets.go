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
// sync, and with an id the plan lists. A repository deleted and made again
// under the same name, or one renamed into the name of another, has a new
// id and is not included. And it must be collected in a way that proves
// what it is: by the server (the GitHub App, or a Git integration, cloning
// it), or with a CI token exchanged for that repository; an upload with any
// other token could claim any name.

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
	full := GitHubFullName(b.Asset)
	le.Repository = full
	if full == "" {
		le.Why = "it is not identified as a GitHub repository (scan it with --git-url https://github.com/<owner>/<name>, or connect it with the Stackurity GitHub App)"
		return le, nil
	}
	granted := map[int64]bool{}
	for _, e := range l.AllowedRepositories {
		if _, id, ok := ParseAllowedRepository(e); ok {
			granted[id] = true
		}
	}
	rows, err := tx.Query(ctx, `SELECT r.repository_id, r.private FROM github_app_repositories r
		JOIN github_installations i ON i.installation_id = r.installation_id AND i.workspace_id = r.workspace_id
		WHERE r.workspace_id = $1 AND lower(r.full_name) = $2 AND r.removed_at IS NULL AND i.status = 'active'
		ORDER BY r.id LIMIT 20`, ws, full)
	if err != nil {
		return nil, err
	}
	type known struct {
		id      int64
		private *bool
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (known, error) {
		var k known
		return k, r.Scan(&k.id, &k.private)
	})
	if err != nil {
		return nil, err
	}
	match := false
	for _, k := range list {
		if !granted[k.id] {
			continue
		}
		if k.private == nil || *k.private {
			le.Why = "GitHub lists it as private (or its visibility is not known yet), and the plan includes public repositories only"
			return le, nil
		}
		match = true
	}
	switch {
	case len(list) == 0:
		le.Why = "it is not one of the repositories this organisation connected with the Stackurity GitHub App"
		return le, nil
	case !match:
		le.Why = "it is not one of the repositories the plan was granted for"
		return le, nil
	}
	// Collected by the server (it cloned the repository), or by a CI job's
	// token exchanged for exactly this repository.
	if ctx.Value(serverCollectionKey{}) != nil {
		return nil, nil
	}
	if tokenID > 0 {
		var repoURL string
		err := tx.QueryRow(ctx, `SELECT repository_url FROM api_tokens WHERE id = $1 AND workspace_id = $2`, tokenID, ws).Scan(&repoURL)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if repoURL != "" && githubPath(repoURL) == full {
			return nil, nil
		}
	}
	le.Why = "on this plan a repository is collected by the Stackurity GitHub App, or by a CI job of that repository " +
		"(stackurity scan in GitHub Actions exchanges its token for it); uploads with other tokens are not included"
	return le, nil
}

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

func (e *HostsNotInPlanError) Is(target error) bool { return target == ErrHostsNotInPlan }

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
