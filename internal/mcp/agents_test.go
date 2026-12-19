package mcp

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/client"
)

type agentsAPI struct {
	paths []string
	err   error
}

func (f *agentsAPI) Do(_ context.Context, method, path string, _ io.Reader, _ map[string]string, out any) error {
	f.paths = append(f.paths, method+" "+path)
	if f.err != nil {
		return f.err
	}
	return json.Unmarshal([]byte(`{"server_version":"0.20.64","comparable":true,"outdated":1,"truncated":false,
		"agents":[{"asset_id":3,"asset_name":"web-1","collector_id":"linux-agent","version":"0.20.58","outdated":true}]}`), out)
}

func TestAgentVersionsTool(t *testing.T) {
	f := &agentsAPI{}
	s := &Server{API: f, Version: "t"}
	out := callTool(t, s, "agent_versions", map[string]any{"outdated_only": true, "limit": 20})
	if out["outdated"] != float64(1) || len(out["agents"].([]any)) != 1 {
		t.Errorf("out = %v", out)
	}
	if len(f.paths) != 1 || f.paths[0] != "GET /api/v1/reports/agent-versions?limit=20&outdated=true" {
		t.Errorf("paths = %v", f.paths)
	}
	// The default asks for 100, never the API's 10,000.
	callTool(t, s, "agent_versions", nil)
	if f.paths[1] != "GET /api/v1/reports/agent-versions?limit=100" {
		t.Errorf("default: %v", f.paths)
	}
	// The next page: after is passed on.
	callTool(t, s, "agent_versions", map[string]any{"after": "eyJuIjoid2ViLTEiLCJpIjozfQ", "limit": 1})
	if f.paths[2] != "GET /api/v1/reports/agent-versions?after=eyJuIjoid2ViLTEiLCJpIjozfQ&limit=1" {
		t.Errorf("after: %v", f.paths)
	}
	// Refused: an after that is not a string or too long, before any request.
	for _, a := range []any{3, strings.Repeat("A", 2049)} {
		if got := errText(t, callTool(t, s, "agent_versions", map[string]any{"after": a})); !strings.Contains(got, "after") {
			t.Errorf("after %v: %s", a, got)
		}
	}
	// Refused: a limit above the cap or not a number, before any request.
	for _, l := range []any{501, 0, "many"} {
		if got := errText(t, callTool(t, s, "agent_versions", map[string]any{"limit": l})); !strings.Contains(got, "limit") {
			t.Errorf("limit %v: %s", l, got)
		}
	}
	if len(f.paths) != 3 {
		t.Errorf("refused limits reached the API: %v", f.paths)
	}
	// Community: the server's 402 is the tool's error.
	c := &Server{API: &agentsAPI{err: &client.APIError{Status: 402, Code: "plan_required", Message: "Automatic fixing is not included"}}, Version: "t"}
	if got := errText(t, callTool(t, c, "agent_versions", nil)); !strings.Contains(got, "not included") {
		t.Errorf("402: %s", got)
	}
}
