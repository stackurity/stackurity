package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stackurity/stackurity/internal/auth"
	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/tenant"
	"github.com/stackurity/stackurity/internal/testdb"
)

func repoBatch(name, gitURL string) *model.ObservationBatch {
	b := model.NewBatch(model.Collector{ID: "lockfile", Method: "repository"},
		model.AssetRef{Kind: model.AssetRepository, Name: name, Identifiers: []model.Identifier{{Scheme: "git-url", Value: gitURL}}})
	b.Observations = []model.Observation{{Purl: "pkg:npm/left-pad@1.0.0", Confidence: model.ConfidenceConfirmed}}
	b.Complete = true
	return b
}

type planFixture struct {
	t   *testing.T
	s   *store.Store
	ctx context.Context
}

func (f planFixture) ingest(c context.Context, b *model.ObservationBatch, token int64) error {
	f.t.Helper()
	if err := b.Validate(); err != nil {
		f.t.Fatal(err)
	}
	_, err := f.s.Ingest(c, b, token)
	return err
}

func (f planFixture) notInPlan(err error, want string) {
	f.t.Helper()
	var le *store.AssetLimitError
	if !errors.As(err, &le) || le.NotInPlan == "" || !errors.Is(err, store.ErrAssetLimit) {
		f.t.Fatalf("want a refusal by the plan (%q), got %v", want, err)
	}
	if !strings.Contains(err.Error(), want) {
		f.t.Errorf("refusal %q does not say %q", err, want)
	}
}

func ghRepo(id int64, name string, private bool) store.GitHubRepo {
	cfg, _ := json.Marshal(map[string]any{"installation_id": 77, "repository_id": id, "full_name": name})
	return store.GitHubRepo{ID: id, FullName: name, Private: private, GitURL: "https://github.com/" + name, Config: cfg}
}

// sync lists repos as the GitHub App's installation 77.
func (f planFixture) sync(repos ...store.GitHubRepo) *store.GitHubSyncResult {
	f.t.Helper()
	res, err := f.s.SyncGitHubRepositories(f.ctx, 77, repos, time.Hour, "removed")
	if err != nil {
		f.t.Fatal(err)
	}
	return res
}

func (f planFixture) integrationOf(repoID int64) *store.Integration {
	f.t.Helper()
	var id int64
	if err := f.s.Pool.QueryRow(tenant.System(f.ctx), `SELECT integration_id FROM github_app_repositories WHERE repository_id = $1`, repoID).Scan(&id); err != nil {
		f.t.Fatal(err)
	}
	in, err := f.s.GetIntegration(f.ctx, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return in
}

func (f planFixture) excluded(name string) bool {
	f.t.Helper()
	var ex bool
	if err := f.s.Pool.QueryRow(tenant.System(f.ctx), `SELECT plan_excluded FROM assets WHERE name = $1 AND merged_into IS NULL ORDER BY id LIMIT 1`, name).Scan(&ex); err != nil {
		f.t.Fatal(err)
	}
	return ex
}

var ossLimits = store.PlanLimits{Plan: "Open Source", NextPlan: "Team", AllowedAssetKinds: []string{"repository"},
	AllowedRepositories: []string{"acme/lib#101", "acme/secret#102"}, NoEvidencePack: true}

// TestPlanAssetsStore: a plan that includes public repositories it was
// granted for only (the Open Source plan) refuses every other kind, for
// assets monitored before too; a repository is accepted only from the
// GitHub App's scan of a granted, public repository id, or from a CI token
// whose OIDC claims gave that id and "public"; everything else is refused
// with its reason on the Usage page. No limits: anything goes.
func TestPlanAssetsStore(t *testing.T) {
	s := store.New(testdb.New(t))
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	f := planFixture{t, s, ctx}
	server := store.AsServerCollection(ctx)
	app := func(id int64) context.Context { return store.AsGitHubAppCollection(server, id) }

	// Unset: every kind, any repository, any way.
	if err := f.ingest(ctx, quotaBatch(model.AssetHost, "web-1", "machine-id"), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.ingest(ctx, repoBatch("x/laptop", "https://github.com/x/laptop"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BindGitHubInstallation(ctx, store.GitHubInstallation{InstallationID: 77, AccountLogin: "acme"}, 0); err != nil {
		t.Fatal(err)
	}
	f.sync(ghRepo(101, "acme/lib", false), ghRepo(102, "acme/secret", true), ghRepo(103, "acme/new", false))

	// Invalid entries are refused when set.
	for _, bad := range [][]string{{"acme/lib"}, {"Acme/Lib#101"}, {"acme/lib#0"}, {"acme/lib#x"}} {
		if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, store.PlanLimits{AllowedAssetKinds: []string{"repository"},
			AllowedRepositories: bad}); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("allowed_repositories %v: %v", bad, err)
		}
	}
	if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, ossLimits); err != nil {
		t.Fatal(err)
	}

	// Other kinds: new ones, and the server monitored before.
	f.notInPlan(f.ingest(ctx, quotaBatch(model.AssetHost, "web-1", "machine-id"), 0), "monitors public repositories only")
	f.notInPlan(f.ingest(ctx, quotaBatch(model.AssetImage, "docker.io/library/nginx:1", "image-ref"), 0), "Upgrade to Team")

	// The App's scan, by id.
	f.notInPlan(f.ingest(app(102), repoBatch("acme/secret", "https://github.com/acme/secret"), 0), "private")
	f.notInPlan(f.ingest(app(103), repoBatch("acme/new", "https://github.com/acme/new"), 0), "not one of the repositories the plan was granted for")
	f.notInPlan(f.ingest(app(999), repoBatch("acme/lib", "https://github.com/acme/lib"), 0), "granted for")
	if err := f.ingest(app(101), repoBatch("acme/lib", "https://github.com/acme/lib"), 0); err != nil {
		t.Fatalf("granted repository refused: %v", err)
	}
	// The name decides nothing: a granted name scanned as another id, or
	// any other server collection (a Git integration), is refused.
	f.notInPlan(f.ingest(app(103), repoBatch("acme/lib", "https://github.com/acme/lib"), 0), "granted for")
	f.notInPlan(f.ingest(server, repoBatch("acme/lib", "https://github.com/acme/lib"), 0), "collected only by the Stackurity GitHub App")

	// Uploads with a plain API token: refused.
	tok, _, err := s.CreateToken(ctx, "laptop", auth.RoleCollector, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.notInPlan(f.ingest(ctx, repoBatch("acme/lib", "https://github.com/acme/lib"), tok.ID), "uploads with other tokens")

	// CI tokens: the OIDC claims' repository id and visibility decide.
	trust, err := s.CreateCITrust(ctx, store.CITrust{Name: "ci", Provider: "github", Issuer: "https://token.actions.githubusercontent.com", Repository: "acme/lib"})
	if err != nil {
		t.Fatal(err)
	}
	ci := func(url string, id int64, vis string) int64 {
		t.Helper()
		tk, _, err := s.IssueCIToken(context.Background(), *trust, store.CIToken{Name: "job", RepositoryURL: url, RepositoryID: id, Visibility: vis, TTL: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		return tk.ID
	}
	lib := repoBatch("acme/lib", "https://github.com/acme/lib")
	if err := f.ingest(ctx, lib, ci("https://github.com/acme/lib", 101, "public")); err != nil {
		t.Fatalf("CI job of the granted public repository refused: %v", err)
	}
	f.notInPlan(f.ingest(ctx, repoBatch("acme/lib", "https://github.com/acme/lib"), ci("https://github.com/acme/lib", 101, "private")), "not public")
	f.notInPlan(f.ingest(ctx, repoBatch("acme/lib", "https://github.com/acme/lib"), ci("https://github.com/acme/lib", 103, "public")), "granted for")
	f.notInPlan(f.ingest(ctx, repoBatch("acme/lib", "https://github.com/acme/lib"), ci("https://github.com/acme/other", 101, "public")), "another repository")
	f.notInPlan(f.ingest(ctx, repoBatch("acme/lib", "https://github.com/acme/lib"), ci("https://github.com/acme/lib", 0, "")), "uploads with other tokens")

	// Refused with reasons on the Usage page; what the plan leaves out is
	// set aside, not counted.
	u, err := s.AssetUsage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, r := range u.Refused {
		reasons[r.Kind+":"+r.Name] = r.Reason
	}
	if !strings.Contains(reasons["host:web-1"], "public repositories only") || !strings.Contains(reasons["repository:acme/new"], "granted for") {
		t.Errorf("refused reasons: %v", reasons)
	}
	if u.Plan == nil || len(u.Plan.AllowedAssetKinds) != 1 || len(u.Plan.AllowedRepositories) != 2 || u.Plan.EvidencePack {
		t.Errorf("usage plan: %+v", u.Plan)
	}
	if u.PlanExcluded != 2 || u.PlanExcludedByKind["host"] != 1 || u.PlanExcludedByKind["repository"] != 1 || u.ByKind["host"] != 0 || u.ByKind["repository"] != 1 {
		t.Errorf("usage: excluded %d %v, monitored %v", u.PlanExcluded, u.PlanExcludedByKind, u.ByKind)
	}
	if !f.excluded("web-1") || !f.excluded("x/laptop") || f.excluded("acme/lib") {
		t.Error("plan_excluded is not set on what the plan leaves out")
	}
	if no, err := s.NoEvidencePack(ctx, tenant.DefaultWorkspace); err != nil || !no {
		t.Errorf("NoEvidencePack: %v %v", no, err)
	}

	// Made private on GitHub (a repository event): refused at once, and
	// set aside; a sync with a listing fetched before it does not undo it.
	if known, err := s.SetGitHubRepoState(ctx, 77, 101, "acme/lib", true); err != nil || !known {
		t.Fatal(known, err)
	}
	f.notInPlan(f.ingest(app(101), repoBatch("acme/lib", "https://github.com/acme/lib"), 0), "private")
	stale := ghRepo(101, "acme/lib", false)
	stale.FetchedAt = time.Now().Add(-time.Minute)
	f.sync(stale, ghRepo(102, "acme/secret", true), ghRepo(103, "acme/new", false))
	f.notInPlan(f.ingest(app(101), repoBatch("acme/lib", "https://github.com/acme/lib"), 0), "private")
	if !f.excluded("acme/lib") {
		t.Error("a repository made private is not set aside")
	}
	// A listing fetched after it is believed.
	f.sync(ghRepo(101, "acme/lib", false), ghRepo(102, "acme/secret", true), ghRepo(103, "acme/new", false))
	if err := f.ingest(app(101), repoBatch("acme/lib", "https://github.com/acme/lib"), 0); err != nil || f.excluded("acme/lib") {
		t.Fatalf("public again: %v", err)
	}
	// Deleted and made again, public, under the same name: a new id.
	f.sync(ghRepo(201, "acme/lib", false))
	f.notInPlan(f.ingest(app(201), repoBatch("acme/lib", "https://github.com/acme/lib"), 0), "granted for")

	// Servers cannot be enrolled: no code is made, and a code made before
	// is not used up.
	if err := s.HostsAllowed(ctx); !errors.Is(err, store.ErrHostsNotInPlan) || !errors.Is(err, store.ErrNotInPlan) {
		t.Errorf("HostsAllowed: %v", err)
	}
	if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, store.PlanLimits{}); err != nil {
		t.Fatal(err)
	}
	e, code, err := s.CreateEnrollment(ctx, store.Enrollment{Label: "x", UsesLeft: 1}, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, ossLimits); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Redeem(context.Background(), store.Redemption{Code: code, Hostname: "web-9"}); !errors.Is(err, store.ErrHostsNotInPlan) {
		t.Errorf("redeem on a plan without servers: %v", err)
	}

	// Unset again: everything resumes, nothing is lost.
	if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, store.PlanLimits{}); err != nil {
		t.Fatal(err)
	}
	if f.excluded("web-1") || f.excluded("x/laptop") {
		t.Error("assets stay set aside without limits")
	}
	if got, _, err := s.Redeem(context.Background(), store.Redemption{Code: code, Hostname: "web-9"}); err != nil || got.ID != e.ID {
		t.Errorf("the refused redemption used the code up: %v", err)
	}
	if err := f.ingest(ctx, quotaBatch(model.AssetHost, "web-1", "machine-id"), 0); err != nil {
		t.Errorf("no limits: %v", err)
	}
	if err := f.ingest(server, repoBatch("acme/lib", "https://github.com/acme/lib"), 0); err != nil {
		t.Errorf("no limits, server collection: %v", err)
	}
}

// TestPlanIntegrations: on the Open Source plan, integrations of kinds it
// leaves out, and GitHub App repositories not granted or not public, are
// paused (not due, not run, no room under the asset limit) and refused;
// the GitHub App's sync makes none runnable for them; all resume when the
// plan changes back.
func TestPlanIntegrations(t *testing.T) {
	s := store.New(testdb.New(t))
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	f := planFixture{t, s, ctx}
	git, err := s.CreateIntegration(ctx, "git_repository", "gh", map[string]string{"url": "https://github.com/acme/lib"}, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	img, err := s.CreateIntegration(ctx, "container_image", "img", map[string]string{"image": "nginx:1"}, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.BindGitHubInstallation(ctx, store.GitHubInstallation{InstallationID: 77, AccountLogin: "acme"}, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAssetLimit(ctx, tenant.DefaultWorkspace, limit(2)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, ossLimits); err != nil {
		t.Fatal(err)
	}
	// Five repositories, one granted and public: only it is scanned, and
	// the others take no room (the limit of 2 is not used up by them).
	res := f.sync(ghRepo(101, "acme/lib", false), ghRepo(102, "acme/secret", true), ghRepo(103, "acme/a", false),
		ghRepo(104, "acme/b", false), ghRepo(105, "acme/c", false))
	if len(res.Scan) != 1 || res.Waiting != 0 {
		t.Errorf("sync on the plan: scan %v, waiting %d", res.Scan, res.Waiting)
	}
	if f.integrationOf(101).PlanPaused || !f.integrationOf(102).PlanPaused || !f.integrationOf(103).PlanPaused {
		t.Error("plan_paused does not follow the grant")
	}
	for _, in := range []*store.Integration{f.integrationOf(102), f.integrationOf(103)} {
		if err := s.IntegrationInPlan(ctx, in); !errors.Is(err, store.ErrNotInPlan) {
			t.Errorf("integration %s: %v", in.Name, err)
		}
	}
	if err := s.IntegrationInPlan(ctx, f.integrationOf(101)); err != nil {
		t.Errorf("granted repository: %v", err)
	}
	for _, in := range []*store.Integration{git, img} {
		got, _ := s.GetIntegration(ctx, in.ID)
		if !got.PlanPaused {
			t.Errorf("%s not paused by the plan", in.Kind)
		}
		if err := s.IntegrationInPlan(ctx, got); !errors.Is(err, store.ErrNotInPlan) {
			t.Errorf("%s in plan: %v", in.Kind, err)
		}
	}
	for _, kind := range []string{"git_repository", "gitlab", "container_image", "container_registry", "plugin"} {
		if err := s.IntegrationAllowed(ctx, kind); !errors.Is(err, store.ErrNotInPlan) {
			t.Errorf("new %s integration: %v", kind, err)
		}
	}
	if err := s.IntegrationAllowed(ctx, store.KindGitHubApp); err != nil {
		t.Errorf("GitHub App: %v", err)
	}
	due, err := s.DueIntegrations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range due {
		if in.PlanPaused || in.ID == git.ID || in.ID == img.ID {
			t.Errorf("a paused integration is due: %s", in.Name)
		}
	}

	// Back to no limits: all resume.
	if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, store.PlanLimits{}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{git.ID, img.ID, f.integrationOf(103).ID} {
		got, _ := s.GetIntegration(ctx, id)
		if got.PlanPaused {
			t.Errorf("%s still paused without limits", got.Name)
		}
	}
}

// TestPlanExcludedNotAlerted: findings on an asset the plan leaves out are
// kept but not evaluated again, and its incidents are not announced.
func TestPlanExcludedNotAlerted(t *testing.T) {
	s := store.New(testdb.New(t))
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	f := planFixture{t, s, ctx}
	if err := f.ingest(ctx, quotaBatch(model.AssetHost, "web-1", "machine-id"), 0); err != nil {
		t.Fatal(err)
	}
	rows, err := s.EvalRows(ctx, nil, 0)
	if err != nil || len(rows) == 0 {
		t.Fatalf("eval rows before: %d %v", len(rows), err)
	}
	if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, ossLimits); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.EvalRows(ctx, nil, 0); err != nil || len(rows) != 0 {
		t.Errorf("an asset the plan leaves out is evaluated: %d rows, %v", len(rows), err)
	}
	if n, err := s.MarkStaleAssets(ctx, time.Nanosecond); err != nil || n != 0 {
		t.Errorf("an asset the plan leaves out was marked stale: %d %v", n, err)
	}
	if _, err := s.Pool.Exec(tenant.System(ctx), `DELETE FROM jobs WHERE kind = 'evaluate'`); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, store.PlanLimits{}); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.EvalRows(ctx, nil, 0); err != nil || len(rows) == 0 {
		t.Errorf("not evaluated again after the plan: %v", err)
	}
	var queued int
	if err := s.Pool.QueryRow(tenant.System(ctx), `SELECT count(*) FROM jobs WHERE kind = 'evaluate' AND done_at IS NULL`).Scan(&queued); err != nil || queued == 0 {
		t.Errorf("no evaluation queued on resume: %d %v", queued, err)
	}
	if out, err := s.IncidentsOutOfPlan(ctx, nil); err != nil || len(out) != 0 {
		t.Errorf("IncidentsOutOfPlan(nil): %v %v", out, err)
	}
}
