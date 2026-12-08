package api_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stackurity/stackurity/internal/auth"
	"github.com/stackurity/stackurity/internal/tenant"
)

// getRetry sends a GET as s and returns the status and Retry-After.
func getRetry(s *session, path string) (int, string) {
	resp := s.req("GET", path, nil, nil)
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Retry-After")
}

// Every signed-in caller has a default burst limit, whatever the plan says
// (self-hosted organisations have no plan cap); another person is not held up.
func TestDefaultCallerLimit(t *testing.T) {
	e := newEnv(t)
	e.user("a@x.io", auth.RoleViewer)
	e.user("b@x.io", auth.RoleViewer)
	a, b := e.login("a@x.io"), e.login("b@x.io")
	freshWindow(time.Minute)
	for i := range 600 {
		if code, _ := getRetry(a, "/api/v1/assets"); code != 200 {
			t.Fatalf("request %d: %d", i+1, code)
		}
	}
	code, retry := getRetry(a, "/api/v1/assets")
	if code != 429 || retry == "" {
		t.Fatalf("601st request: %d, Retry-After %q; want 429 with Retry-After", code, retry)
	}
	if code, _ := getRetry(b, "/api/v1/assets"); code != 200 {
		t.Errorf("another person: %d", code)
	}
}

// Expensive reads have a tighter limit; ordinary pages still answer.
func TestHeavyReadLimit(t *testing.T) {
	e := newEnv(t)
	e.user("a@x.io", auth.RoleViewer)
	a := e.login("a@x.io")
	freshWindow(time.Minute)
	for i := range 60 {
		if code, _ := getRetry(a, "/api/v1/search?q=x"); code == 429 {
			t.Fatalf("search %d refused", i+1)
		}
	}
	if code, retry := getRetry(a, "/api/v1/search?q=x"); code != 429 || retry == "" {
		t.Fatalf("61st search: %d, Retry-After %q", code, retry)
	}
	if code, _ := getRetry(a, "/api/v1/assets"); code != 200 {
		t.Errorf("an ordinary page after the search limit: %d", code)
	}
}

// A collector token's uploads have their own allowance per token; reading a
// collection's result back is an ordinary request and is not counted there.
func TestUploadLimitPerToken(t *testing.T) {
	e := newEnv(t)
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	_, one, err := e.st.CreateToken(ctx, "c1", auth.RoleCollector, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, two, err := e.st.CreateToken(ctx, "c2", auth.RoleCollector, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	freshWindow(time.Minute)
	for i := range 120 {
		// An empty body is refused by the handler, after the limit has counted it.
		if code := bearer(e, one, "POST", "/api/v1/ingest", nil, nil); code == 429 {
			t.Fatalf("upload %d refused", i+1)
		}
	}
	if code := bearer(e, one, "POST", "/api/v1/ingest", sampleBatch(), nil); code != 429 {
		t.Fatalf("121st upload from the same token: %d; want 429", code)
	}
	if code := bearer(e, one, "GET", "/api/v1/collections/999999/result", nil, nil); code == 429 {
		t.Errorf("reading a result after the upload limit was refused")
	}
	if code := bearer(e, two, "POST", "/api/v1/ingest", sampleBatch(), nil); code == 429 {
		t.Errorf("another token's upload was refused")
	}
}

// Feeds are shared by every organisation: one refresh per feed per cooldown,
// whoever asks. Other feeds are separate.
func TestFeedRefreshCooldown(t *testing.T) {
	e := newEnv(t)
	e.user("eng@x.io", auth.RoleEngineer)
	e.user("eng2@x.io", auth.RoleEngineer)
	eng, eng2 := e.login("eng@x.io"), e.login("eng2@x.io")
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	for _, f := range []string{"osv:npm", "osv:pypi"} {
		if err := e.st.EnsureFeed(ctx, f, "vulnerability", time.Hour, 6*time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if code := eng.do("POST", "/api/v1/feeds/osv:npm/refresh", nil, nil); code != 202 {
		t.Fatalf("first refresh: %d", code)
	}
	resp := eng2.req("POST", "/api/v1/feeds/osv:npm/refresh", nil, map[string]string{"X-Stackurity-CSRF": "1"})
	resp.Body.Close()
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("second refresh of the same feed by someone else: %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if code := eng.do("POST", "/api/v1/feeds/osv:pypi/refresh", nil, nil); code == 429 {
		t.Errorf("another feed was refused")
	}
}

// A full evaluation is limited per organisation per hour.
func TestEvaluateLimit(t *testing.T) {
	e := newEnv(t)
	e.user("eng@x.io", auth.RoleEngineer)
	eng := e.login("eng@x.io")
	freshWindow(time.Hour)
	for i := range 6 {
		if code := eng.do("POST", "/api/v1/evaluate", nil, nil); code != 202 {
			t.Fatalf("evaluate %d: %d", i+1, code)
		}
	}
	if code := eng.do("POST", "/api/v1/evaluate", nil, nil); code != 429 {
		t.Fatalf("7th evaluate: %d; want 429", code)
	}
}

// Per-address limits count an IPv6 /64 as one address, so a host cannot
// step around them by changing the last 64 bits.
func TestAddressLimitsCountIPv6By64(t *testing.T) {
	srv, _ := replicaServers(t, 1)
	freshWindow(time.Minute)
	for i := range 10 {
		addr := fmt.Sprintf("2001:db8:5:6::%x", i+1)
		if code := post(t, srv[0], "/api/v1/auth/login", addr, map[string]string{"email": fmt.Sprintf("n%d@x.io", i), "password": "nope"}); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, code)
		}
	}
	if code := post(t, srv[0], "/api/v1/auth/login", "2001:db8:5:6:ffff:1:2:3", map[string]string{"email": "z@x.io", "password": "nope"}); code != 429 {
		t.Fatalf("11th attempt from the same /64: %d; want 429", code)
	}
	if code := post(t, srv[0], "/api/v1/auth/login", "2001:db8:5:7::1", map[string]string{"email": "z@x.io", "password": "nope"}); code != http.StatusUnauthorized {
		t.Errorf("another /64: %d", code)
	}
}
