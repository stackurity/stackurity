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

// TestPlanAssetsStore: a plan that includes public repositories it was
// granted for only (the Open Source plan) refuses every other kind, for
// assets monitored before too; refuses a repository unknown to the GitHub
// App, private, or with another id (deleted and made again under the same
// name); accepts a granted public repository collected by the server or by
// a CI token for it, and refuses it from any other token. Refusals are on
// the Usage page with their reason. No limits: anything goes.
func TestPlanAssetsStore(t *testing.T) {
	s := store.New(testdb.New(t))
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	server := store.AsServerCollection(ctx)
	ingest := func(c context.Context, b *model.ObservationBatch, token int64) error {
		t.Helper()
		if err := b.Validate(); err != nil {
			t.Fatal(err)
		}
		_, err := s.Ingest(c, b, token)
		return err
	}
	notInPlan := func(err error, want string) {
		t.Helper()
		var le *store.AssetLimitError
		if !errors.As(err, &le) || le.NotInPlan == "" || !errors.Is(err, store.ErrAssetLimit) {
			t.Fatalf("want a refusal by the plan, got %v", err)
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not say %q", err, want)
		}
	}

	// Unset: every kind, any repository.
	if err := ingest(ctx, quotaBatch(model.AssetHost, "web-1", "machine-id"), 0); err != nil {
		t.Fatal(err)
	}
	if err := ingest(ctx, repoBatch("x/laptop", "https://github.com/x/laptop"), 0); err != nil {
		t.Fatal(err)
	}

	// The GitHub App lists acme/lib (public, id 101), acme/secret (private,
	// 102) and acme/new (public, 103, not granted).
	if _, err := s.BindGitHubInstallation(ctx, store.GitHubInstallation{InstallationID: 77, AccountLogin: "acme"}, 0); err != nil {
		t.Fatal(err)
	}
	gh := func(id int64, name string, private bool) store.GitHubRepo {
		cfg, _ := json.Marshal(map[string]any{"installation_id": 77, "repository_id": id, "full_name": name})
		return store.GitHubRepo{ID: id, FullName: name, Private: private, GitURL: "https://github.com/" + name, Config: cfg}
	}
	if _, err := s.SyncGitHubRepositories(ctx, 77, []store.GitHubRepo{gh(101, "acme/lib", false), gh(102, "acme/secret", true),
		gh(103, "acme/new", false)}, time.Hour, "removed"); err != nil {
		t.Fatal(err)
	}

	// Invalid entries are refused when set.
	for _, bad := range [][]string{{"acme/lib"}, {"Acme/Lib#101"}, {"acme/lib#0"}, {"acme/lib#x"}} {
		if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, store.PlanLimits{AllowedAssetKinds: []string{"repository"},
			AllowedRepositories: bad}); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("allowed_repositories %v: %v", bad, err)
		}
	}
	if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, store.PlanLimits{AllowedAssetKinds: []string{"nope"}}); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("unknown kind: %v", err)
	}
	oss := store.PlanLimits{Plan: "Open Source", NextPlan: "Team", AllowedAssetKinds: []string{"repository"},
		AllowedRepositories: []string{"acme/lib#101", "acme/secret#102"}, NoEvidencePack: true}
	if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, oss); err != nil {
		t.Fatal(err)
	}

	// Other kinds: new ones, and the server monitored before.
	notInPlan(ingest(ctx, quotaBatch(model.AssetHost, "web-1", "machine-id"), 0), "monitors public repositories only")
	notInPlan(ingest(ctx, quotaBatch(model.AssetImage, "docker.io/library/nginx:1", "image-ref"), 0), "Upgrade to Team")
	notInPlan(ingest(ctx, quotaBatch(model.AssetSBOM, "bom", "name:sbom"), 0), "public repositories only")

	// Repositories that are not included.
	for _, c := range []struct {
		name, url, why string
	}{
		{"x/laptop", "https://github.com/x/laptop", "not one of the repositories this organisation connected"},
		{"acme/secret", "https://github.com/acme/secret", "private"},
		{"acme/new", "https://github.com/acme/new", "not one of the repositories the plan was granted for"},
		{"gitlab", "https://gitlab.com/acme/lib", "not identified as a GitHub repository"},
	} {
		notInPlan(ingest(server, repoBatch(c.name, c.url), 0), c.why)
	}

	// The granted public repository: by the server, whatever the URL's case.
	if err := ingest(server, repoBatch("acme/lib", "https://github.com/ACME/lib.git"), 0); err != nil {
		t.Fatalf("granted repository refused: %v", err)
	}
	// A directory of it (one project of a monorepo, git_url attribute only).
	sub := quotaBatch(model.AssetRepository, "api", "name:repository")
	sub.Asset.Attributes = map[string]string{"git_url": "https://github.com/acme/lib"}
	sub.Collector.Method = "repository"
	if err := ingest(server, sub, 0); err != nil {
		t.Fatalf("directory of a granted repository refused: %v", err)
	}
	// From an ordinary API token: refused (it could claim any name).
	tok, _, err := s.CreateToken(ctx, "laptop", auth.RoleCollector, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	notInPlan(ingest(ctx, repoBatch("acme/lib", "https://github.com/acme/lib"), tok.ID), "uploads with other tokens are not included")
	// From a CI job's token for that repository: accepted; for another: not.
	trust, err := s.CreateCITrust(ctx, store.CITrust{Name: "ci", Provider: "github", Issuer: "https://token.actions.githubusercontent.com",
		Repository: "acme/lib"})
	if err != nil {
		t.Fatal(err)
	}
	ci, _, err := s.IssueCIToken(context.Background(), *trust, store.CIToken{Name: "job", RepositoryURL: "https://github.com/acme/lib", TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := ingest(ctx, repoBatch("acme/lib", "https://github.com/acme/lib"), ci.ID); err != nil {
		t.Fatalf("CI token of the granted repository refused: %v", err)
	}
	ciOther, _, err := s.IssueCIToken(context.Background(), *trust, store.CIToken{Name: "job2", RepositoryURL: "https://github.com/acme/other", TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	notInPlan(ingest(ctx, repoBatch("acme/lib", "https://github.com/acme/lib"), ciOther.ID), "uploads with other tokens")

	// Made private on GitHub (a repository event): refused at once.
	if known, err := s.SetGitHubRepoState(ctx, 77, 101, "acme/lib", true); err != nil || !known {
		t.Fatal(known, err)
	}
	notInPlan(ingest(server, repoBatch("acme/lib", "https://github.com/acme/lib"), 0), "private")
	// Deleted and made again, public, under the same name: a new id.
	if _, err := s.SyncGitHubRepositories(ctx, 77, []store.GitHubRepo{gh(201, "acme/lib", false)}, time.Hour, "removed"); err != nil {
		t.Fatal(err)
	}
	notInPlan(ingest(server, repoBatch("acme/lib", "https://github.com/acme/lib"), 0), "not one of the repositories the plan was granted for")

	// Remembered for the Usage page, with the reason.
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

	// Servers cannot be enrolled: no code is made, and a code made before
	// is not used up.
	if err := s.HostsAllowed(ctx); !errors.Is(err, store.ErrHostsNotInPlan) {
		t.Errorf("HostsAllowed: %v", err)
	}
	if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, store.PlanLimits{}); err != nil {
		t.Fatal(err)
	}
	e, code, err := s.CreateEnrollment(ctx, store.Enrollment{Label: "x", UsesLeft: 1}, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, oss); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Redeem(context.Background(), store.Redemption{Code: code, Hostname: "web-9"}); !errors.Is(err, store.ErrHostsNotInPlan) {
		t.Errorf("redeem on a plan without servers: %v", err)
	}
	if err := s.SetPlanLimits(ctx, tenant.DefaultWorkspace, store.PlanLimits{}); err != nil {
		t.Fatal(err)
	}
	if err := s.HostsAllowed(ctx); err != nil {
		t.Errorf("HostsAllowed without limits: %v", err)
	}
	if got, _, err := s.Redeem(context.Background(), store.Redemption{Code: code, Hostname: "web-9"}); err != nil || got.ID != e.ID {
		t.Errorf("the refused redemption used the code up: %v", err)
	}
	// And unset again: anything goes.
	if err := ingest(ctx, quotaBatch(model.AssetHost, "web-1", "machine-id"), 0); err != nil {
		t.Errorf("no limits: %v", err)
	}
}
