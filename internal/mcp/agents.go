package mcp

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
)

// agentVersionsMax caps the rows the agent_versions tool asks for, so an
// answer stays small enough for an assistant to read.
const agentVersionsMax = 500

// agentVersionsCursorMax is the longest after value the API accepts.
const agentVersionsCursorMax = 2048

func init() {
	tools["agent_versions"] = tool{
		description: "The Stackurity agent's version on every server (from its latest report) and which servers run an agent " +
			"older than the Stackurity server: the servers to update after an upgrade. Returns server_version, outdated (how many " +
			"are behind, among the servers this page looked at), truncated, next (pass it as after for the following page) and agents (asset_id, asset_name, collection_status, collector_id, version, reported_at, " +
			"outdated). Development builds are listed but never counted as outdated. A paid feature (with automatic fixing). Read-only.",
		schema: obj(map[string]any{
			"outdated_only": map[string]any{"type": "boolean", "description": "Only list servers whose agent is older than the server"},
			"limit":         num(fmt.Sprintf("At most this many servers (default 100, max %d)", agentVersionsMax)),
			"after":         map[string]any{"type": "string", "description": "The next value of an earlier answer, to list the servers after it"},
		}),
		run: agentVersionsTool,
	}
	readTitles["agent_versions"] = "Agent versions"
}

func agentVersionsTool(ctx context.Context, api API, a map[string]any) (any, error) {
	limit := 100
	if v, ok := a["limit"]; ok && v != nil {
		n, ok := intArg(v)
		if !ok || n < 1 || n > agentVersionsMax {
			return nil, fmt.Errorf("limit must be a number from 1 to %d", agentVersionsMax)
		}
		limit = n
	}
	q := url.Values{"limit": {strconv.Itoa(limit)}}
	if b, _ := a["outdated_only"].(bool); b {
		q.Set("outdated", "true")
	}
	if v, ok := a["after"]; ok && v != nil {
		after, ok := v.(string)
		if !ok || len(after) > agentVersionsCursorMax {
			return nil, fmt.Errorf("after must be the next value of an earlier answer")
		}
		if after != "" {
			q.Set("after", after)
		}
	}
	var res any
	if err := api.Do(ctx, "GET", "/api/v1/reports/agent-versions?"+q.Encode(), nil, nil, &res); err != nil {
		return nil, err
	}
	return res, nil
}
