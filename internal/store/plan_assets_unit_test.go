package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

func TestGitHubFullName(t *testing.T) {
	ref := func(name string, attrs map[string]string, ids ...model.Identifier) model.AssetRef {
		return model.AssetRef{Kind: model.AssetRepository, Name: name, Identifiers: ids, Attributes: attrs}
	}
	git := func(u string) model.Identifier { return model.Identifier{Scheme: "git-url", Value: u} }
	for _, c := range []struct {
		a    model.AssetRef
		want string
	}{
		{ref("x", nil, git("https://github.com/Acme/Lib")), "acme/lib"},
		{ref("x", nil, git("git@github.com:acme/lib.git")), "acme/lib"},
		{ref("x", nil, git("https://user:tok@GitHub.com/acme/lib.git/")), "acme/lib"},
		// A git-url decides: another host is not GitHub, whatever the name.
		{ref("acme/lib", nil, git("https://gitlab.com/acme/lib")), ""},
		{ref("x", nil, git("https://github.com/acme/lib/tree/main")), ""},
		{ref("x", nil, git("https://github.example.com/acme/lib")), ""},
		// A directory of a checkout: the attribute.
		{ref("api", map[string]string{"git_url": "https://github.com/acme/lib"}, model.Identifier{Scheme: "name:repository", Value: "api"}), "acme/lib"},
		// The name, as the GitHub App names its assets.
		{ref("Acme/Lib", nil, model.Identifier{Scheme: "name:repository", Value: "Acme/Lib"}), "acme/lib"},
		{ref("github.com/acme/lib", nil), "acme/lib"},
		{ref("shop", nil), ""},
		{ref("a/b/c", nil), ""},
	} {
		if got := GitHubFullName(c.a); got != c.want {
			t.Errorf("GitHubFullName(%+v) = %q, want %q", c.a, got, c.want)
		}
	}
}

func TestAllowedRepositoryEntries(t *testing.T) {
	if n, id, ok := ParseAllowedRepository("acme/lib#101"); !ok || n != "acme/lib" || id != 101 {
		t.Errorf("parse: %q %d %v", n, id, ok)
	}
	for _, bad := range []string{"acme/lib", "Acme/lib#1", "acme/lib#0", "acme/lib#01", "acme/lib#-1", "acme#1", "acme/lib#12345678901234567890", ""} {
		if _, _, ok := ParseAllowedRepository(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if got := AllowedRepository("Acme/Lib", 7); got != "acme/lib#7" {
		t.Errorf("AllowedRepository = %q", got)
	}
	ok := PlanLimits{AllowedAssetKinds: []string{"repository"}, AllowedRepositories: []string{"acme/lib#1"}}
	if err := ok.validate(); err != nil {
		t.Error(err)
	}
	for _, l := range []PlanLimits{
		{AllowedAssetKinds: []string{"server"}},
		{AllowedAssetKinds: []string{"host"}, AllowedRepositories: []string{"acme/lib#1"}},
		{AllowedRepositories: []string{"acme/lib"}},
		{AllowedRepositories: make([]string, MaxAllowedRepositories+1)},
	} {
		if err := l.validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", l, err)
		}
	}
	// Set means set: an empty list includes nothing, is not Empty, and
	// stays empty (not nil, no limit) through JSON, as in the database.
	if (PlanLimits{AllowedAssetKinds: []string{}}).Empty() {
		t.Error("an empty allowed_asset_kinds counts as no limit")
	}
	raw, _ := json.Marshal(PlanLimits{AllowedAssetKinds: []string{"repository"}, AllowedRepositories: []string{}})
	var back PlanLimits
	if err := json.Unmarshal(raw, &back); err != nil || back.AllowedRepositories == nil || len(back.AllowedRepositories) != 0 {
		t.Errorf("an empty allowed_repositories came back as %#v from %s", back.AllowedRepositories, raw)
	}
	raw, _ = json.Marshal(PlanLimits{})
	if err := json.Unmarshal(raw, &back); err != nil || back.AllowedAssetKinds != nil || back.AllowedRepositories != nil || !back.Empty() {
		t.Errorf("no limits came back as %#v from %s", back, raw)
	}
}

func TestPlanRefusalMessages(t *testing.T) {
	kind := &AssetLimitError{NotInPlan: NotInPlanKind, Kind: "host", Name: "web-1", Plan: "Open Source", NextPlan: "Team",
		AllowedKinds: []string{"repository"}, PublicOnly: true}
	if got := kind.Error(); got != `The Open Source plan monitors public repositories only, so nothing is collected for the host "web-1". `+
		`What was collected before is kept. Upgrade to Team to monitor it.` {
		t.Errorf("kind refusal: %q", got)
	}
	if !errors.Is(kind, ErrAssetLimit) {
		t.Error("a plan refusal is not handled as the asset limit")
	}
	repo := &AssetLimitError{NotInPlan: NotInPlanRepository, Kind: "repository", Name: "acme/new", Why: "it is not one of the repositories the plan was granted for"}
	if got := repo.Error(); !strings.HasPrefix(got, "Your plan includes only the repositories it was granted for") || !strings.Contains(got, "upgrade your plan") {
		t.Errorf("repository refusal: %q", got)
	}
	h := &HostsNotInPlanError{Plan: "Open Source", NextPlan: "Team"}
	if !errors.Is(h, ErrHostsNotInPlan) || h.Error() != "The Open Source plan does not include servers, so agents cannot be enrolled. Upgrade to Team to monitor servers." {
		t.Errorf("hosts refusal: %q", h)
	}
}

func TestIntegrationRefusal(t *testing.T) {
	oss := PlanLimits{AllowedAssetKinds: []string{"repository"}, AllowedRepositories: []string{"acme/lib#1"}}
	for kind, refused := range map[string]bool{
		KindGitHubApp: false, "git_repository": true, KindGitLab: true, "container_image": true, "container_registry": true, "plugin": true,
	} {
		if got := integrationRefusal(oss, kind) != ""; got != refused {
			t.Errorf("Open Source plan, %s: refused %v", kind, got)
		}
	}
	for _, kind := range []string{KindGitHubApp, "git_repository", "plugin", "container_image"} {
		if why := integrationRefusal(PlanLimits{}, kind); why != "" {
			t.Errorf("no limits, %s: %s", kind, why)
		}
	}
	images := PlanLimits{AllowedAssetKinds: []string{"image", "repository"}}
	if integrationRefusal(images, "container_registry") != "" || integrationRefusal(images, "git_repository") != "" || integrationRefusal(images, "plugin") == "" {
		t.Error("kinds-only plan")
	}
	e := &IntegrationNotInPlanError{Kind: "plugin", Plan: "Open Source", NextPlan: "Team", Why: "x"}
	if !errors.Is(e, ErrNotInPlan) || errors.Is(e, ErrHostsNotInPlan) || !strings.Contains(e.Error(), "Upgrade to Team") {
		t.Errorf("integration refusal: %v", e)
	}
}
