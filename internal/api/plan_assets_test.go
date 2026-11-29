package api_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/auth"
	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/tenant"
)

// TestPlanWithoutServers: on a plan that monitors repositories only (the
// Open Source plan), no enrollment code is made and a code made before is
// not redeemed (403 plan_required, the code is not used up); a server's
// upload is refused like the asset limit, with the plan's reason, and is
// on the Usage page; /usage shows what the plan includes. Without the
// limits, all of it works again.
func TestPlanWithoutServers(t *testing.T) {
	e := newEnv(t)
	e.user("admin@x.io", auth.RoleAdmin)
	admin := e.login("admin@x.io")
	var created struct {
		Code string `json:"code"`
	}
	if code := admin.do("POST", "/api/v1/enrollments", map[string]any{"label": "before"}, &created); code != 201 {
		t.Fatalf("create: %d", code)
	}
	setPlanLimits(t, e, store.PlanLimits{Plan: "Open Source", NextPlan: "Team", AllowedAssetKinds: []string{"repository"},
		AllowedRepositories: []string{"acme/lib#101"}, NoEvidencePack: true})

	code, body := admin.raw("POST", "/api/v1/enrollments", []byte(`{"label":"web"}`))
	if code != 403 || !strings.Contains(body, `"plan_required"`) || !strings.Contains(body, "does not include servers") ||
		!strings.Contains(body, "Upgrade to Team") {
		t.Errorf("enrollment on a plan without servers: %d %s", code, body)
	}
	var out map[string]any
	if c := e.anon().do("POST", "/api/v1/enroll", map[string]string{"code": created.Code, "hostname": "web-9"}, &out); c != 403 {
		t.Errorf("redeem on a plan without servers: %d %v", c, out)
	}

	// A server's upload, with a collector token.
	_, tok, err := e.st.CreateToken(tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace), "c", auth.RoleCollector, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	c, resp := bearerBody(e, tok, "POST", "/api/v1/ingest", hostBatch(model.AssetHost, "web-1", "machine-id"))
	if c != 402 || !strings.Contains(resp, `"asset_limit"`) || !strings.Contains(resp, "monitors public repositories only") {
		t.Errorf("host upload: %d %s", c, resp)
	}
	var u struct {
		Refused []store.RefusedAsset `json:"refused"`
		Plan    *store.PlanUsage     `json:"plan"`
	}
	if c := admin.do("GET", "/api/v1/usage", nil, &u); c != 200 || len(u.Refused) != 1 || !strings.Contains(u.Refused[0].Reason, "public repositories only") {
		t.Errorf("usage refused: %d %+v", c, u.Refused)
	}
	if u.Plan == nil || strings.Join(u.Plan.AllowedAssetKinds, ",") != "repository" || len(u.Plan.AllowedRepositories) != 1 || u.Plan.EvidencePack {
		t.Errorf("usage plan: %+v", u.Plan)
	}

	setPlanLimits(t, e, store.PlanLimits{})
	if c := e.anon().do("POST", "/api/v1/enroll", map[string]string{"code": created.Code, "hostname": "web-9"}, nil); c != 200 {
		t.Errorf("the refused redemption used the code up: %d", c)
	}
	if c := admin.do("POST", "/api/v1/enrollments", map[string]any{"label": "after"}, nil); c != 201 {
		t.Errorf("enrollment without limits: %d", c)
	}
}
