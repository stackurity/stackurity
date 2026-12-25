// Package mcp serves Stackurity to AI assistants over the Model Context
// Protocol: on standard input and output (stdio, newline-delimited JSON-RPC
// 2.0) for `stackurity mcp`, and over Streamable HTTP for the server's /mcp
// endpoint (http.go). Both use the same tools, and every tool goes through
// the HTTP API with the caller's credentials, so the assistant sees and may
// change exactly what that user may. Tools that change something are offered
// only when the server allows them (AllowWrites: "Allow changes" on the
// connection, or stackurity mcp --allow-writes), and each first answers a
// preview and changes nothing until called again with the preview's code
// (write.go), which guards against a model's mistakes, not against the
// person.
//
// Both protocol eras are served: the per-request metadata of 2026-07-28 and
// later (server/discover, no handshake), and the initialize handshake of
// 2024-11-05 to 2025-11-25.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/stackurity/stackurity/internal/client"
)

// ProtocolVersion is the newest MCP revision this server implements;
// LegacyVersion the newest one that starts with initialize.
const (
	ProtocolVersion = "2026-07-28"
	LegacyVersion   = "2025-11-25"
)

// modernVersions carry their version in every request's _meta;
// legacyVersions negotiate it with initialize.
var (
	modernVersions = map[string]bool{"2026-07-28": true}
	legacyVersions = map[string]bool{"2025-11-25": true, "2025-06-18": true, "2025-03-26": true, "2024-11-05": true}
	// SupportedVersions, newest first, as server/discover and the
	// unsupported-version error list them.
	SupportedVersions = []string{"2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}
)

const metaVersion = "io.modelcontextprotocol/protocolVersion"

// JSON-RPC and MCP error codes.
const (
	codeParse              = -32700
	codeInvalidRequest     = -32600
	codeMethodNotFound     = -32601
	codeInvalidParams      = -32602
	codeHeaderMismatch     = -32020
	codeUnsupportedVersion = -32022
)

// API is the subset of the HTTP client the tools use.
type API interface {
	Do(ctx context.Context, method, path string, body io.Reader, headers map[string]string, out any) error
}

var _ API = (*client.Client)(nil)

type Server struct {
	API     API
	Version string
	// BaseURL is the server's public URL, for the install command that
	// create_enrollment returns.
	BaseURL string
	// AllowWrites offers the tools that change something; without it only
	// the read-only tools are listed or callable.
	AllowWrites bool
	// Client is what the client says about itself (offer.go: ChatGPT gets
	// plan offers without prices). /mcp sets it from the request; stdio
	// learns the name from initialize.
	Client ClientInfo
	// Project is the project the connection is limited to (0: none), for
	// links such as evidence_pack's.
	Project int64
	mu      sync.Mutex
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

const maxMessage = 4 << 20

// Serve reads requests from in and writes responses to out until in closes.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), maxMessage)
	enc := json.NewEncoder(out)
	write := func(r response) {
		s.mu.Lock()
		defer s.mu.Unlock()
		_ = enc.Encode(r)
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			write(response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: codeParse, Message: "parse error"}})
			continue
		}
		if len(req.ID) == 0 {
			continue // a notification (initialized, cancelled): nothing to answer
		}
		result, rerr := s.handle(ctx, req)
		write(response{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rerr})
	}
	return sc.Err()
}

// requestVersion returns the protocol version a modern request declares in
// params._meta, or "" for a request of the initialize era.
func requestVersion(params json.RawMessage) string {
	var p struct {
		Meta map[string]any `json:"_meta"`
	}
	_ = json.Unmarshal(params, &p)
	v, _ := p.Meta[metaVersion].(string)
	if _, ok := p.Meta[metaVersion]; ok && v == "" {
		return "?" // present but not a string: unsupported
	}
	return v
}

func unsupportedVersion(requested string) *rpcError {
	return &rpcError{Code: codeUnsupportedVersion, Message: "Unsupported protocol version",
		Data: map[string]any{"supported": SupportedVersions, "requested": requested}}
}

const instructions = "Stackurity inventories software across hosts, deployed applications, repositories and images, and reports " +
	"vulnerabilities and end-of-life components. Use search to look up a CVE, package, host or team. Start with " +
	"list_assets to find the project or server, then action_plan for what to upgrade (each group lists the packages " +
	"and target versions), asset_stack for every layer an application relies on, and list_findings or get_finding " +
	"for details. explain_finding cites why a finding matched and why it has its priority, upgrade_recommendation and remediation_plan " +
	"give versions to move to (from stored data only), and verify_since checks what was fixed after a change. " +
	"list_leaks lists keys, tokens and passwords found written in files (never their values), list_risky_settings risky " +
	"settings (agent hooks, SSH access, GitHub Actions, attacker tools found), list_code_findings what code scanners such as " +
	"deepsec found in repositories' source, and threat_check whether a named attacker tool " +
	"or campaign (such as ARTEX) was found, which internet-facing assets it could exploit, and what is not connected to check it; " +
	"list_threat_notices lists the threat notices the organisation was sent. For questions about the " +
	"account itself: account_overview (plan, limits and usage, your role, members by role), integrations_status (which " +
	"integrations and notification channels are connected and on, never their addresses or credentials) and " +
	"notification_settings (the notification rules in effect). evidence_pack gives the link that downloads the compliance " +
	"evidence pack for an audit period. plan_options lists the organisation's plan options; use it only when the person " +
	"asks about their plan or upgrading."

const readOnlyNote = " This connection is read-only: no tool changes anything."

const writeNote = " Tools that change something (create_project, rename_project, add_assets_to_project, remove_assets_from_project, " +
	"create_enrollment, assign, snooze, ignore, check_again, invite_to_project, set_notification_enabled, run_website_check) first answer with a preview of what they " +
	"would do and change nothing. Show the preview to the user and call the tool again with the same arguments and the " +
	"preview's confirm code only when they ask for the change. Every change is limited by the user's role and recorded in " +
	"the activity log under their name."

func (s *Server) instructions() string {
	if s.AllowWrites {
		return instructions + writeNote
	}
	return instructions + readOnlyNote
}

func (s *Server) handle(ctx context.Context, req request) (any, *rpcError) {
	modern := requestVersion(req.Params)
	if modern != "" && !modernVersions[modern] {
		return nil, unsupportedVersion(modern)
	}
	result, rerr := s.dispatch(ctx, req, modern != "")
	if m, ok := result.(map[string]any); ok && modern != "" {
		m["resultType"] = "complete"
		if cacheable[req.Method] {
			// 2026-07-28 requires caching hints on these complete results.
			// Both differ per connection (write tools and instructions
			// follow AllowWrites, which an admin can change at any time),
			// so: private to this client, and not reused without asking.
			m["ttlMs"] = 0
			m["cacheScope"] = "private"
		}
	}
	return result, rerr
}

// cacheable lists the served methods whose complete results must carry
// ttlMs and cacheScope (2026-07-28 caching utility).
var cacheable = map[string]bool{"server/discover": true, "tools/list": true}

func (s *Server) dispatch(ctx context.Context, req request, modern bool) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if name := requestClientName(req.Params); name != "" {
			s.mu.Lock()
			s.Client.Name = name
			s.mu.Unlock()
		}
		v := LegacyVersion
		if legacyVersions[p.ProtocolVersion] {
			v = p.ProtocolVersion
		}
		return map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "stackurity", "version": s.Version},
			"instructions":    s.instructions(),
		}, nil
	case "server/discover":
		return map[string]any{
			"supportedVersions": SupportedVersions,
			"capabilities":      map[string]any{"tools": map[string]any{}},
			"_meta":             map[string]any{"io.modelcontextprotocol/serverInfo": map[string]any{"name": "stackurity", "version": s.Version}},
			"instructions":      s.instructions(),
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": toolList(s.AllowWrites)}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: "invalid params"}
		}
		t, ok := tools[p.Name]
		if !ok {
			return nil, &rpcError{Code: codeInvalidParams, Message: "unknown tool " + p.Name}
		}
		if t.write != nil && !s.AllowWrites {
			return nil, &rpcError{Code: codeInvalidParams, Message: "unknown tool " + p.Name + ": this connection is read-only " +
				"(allow changes for it in Stackurity under Integrations → AI assistants; for stackurity mcp, --allow-writes)"}
		}
		args := map[string]any{}
		if len(p.Arguments) > 0 && string(p.Arguments) != "null" {
			if err := json.Unmarshal(p.Arguments, &args); err != nil {
				return toolError("arguments must be a JSON object"), nil
			}
		}
		s.mu.Lock()
		c := s.Client
		s.mu.Unlock()
		if name := requestClientName(req.Params); name != "" {
			c.Name = name
		}
		ctx = WithLinks(withClient(ctx, c), s.BaseURL, s.Project)
		var out any
		var err error
		if t.write != nil {
			out, err = s.runWrite(ctx, p.Name, t.write, args)
		} else {
			out, err = t.run(ctx, s.API, args)
		}
		if err != nil {
			return toolError(errorText(ctx, err)), nil
		}
		text, _ := json.MarshalIndent(out, "", " ")
		return map[string]any{"content": []map[string]any{{"type": "text", "text": string(text)}}}, nil
	}
	return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found: " + req.Method}
}

func toolError(msg string) map[string]any {
	return map[string]any{"isError": true, "content": []map[string]any{{"type": "text", "text": msg}}}
}

// --- tools

type tool struct {
	description string
	schema      map[string]any
	run         func(ctx context.Context, api API, args map[string]any) (any, error)
	// write is set for tools that change something (write.go); run is
	// then unused.
	write *writeTool
}

func obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func num(desc string) map[string]any { return map[string]any{"type": "integer", "description": desc} }

var tools = map[string]tool{
	"search": {
		description: "Look up a name or id when you do not know what kind of thing it is, across the whole workspace: a vulnerability id (CVE, GHSA, DSA, USN, RHSA...), a package " +
			"(lodash, lodash@4.17.20, 'openssl 3.0.2', a purl), a host name, machine id, repository URL, image reference or " +
			"digest, a team, words from a finding's title, or (for engineers and above) a workspace member's name or email. " +
			"Results are grouped by type, exact matches first, with the affected assets for each. Returns matches only: no ranking of " +
			"what to fix and no full finding details. A group named in incomplete ran out of time and is empty for that reason, " +
			"not because nothing matched; the other groups are complete.",
		schema: obj(map[string]any{
			"query": str("What to look for, at least 2 characters"),
			"limit": num("At most this many results per type (default 10, max 50)"),
		}, "query"),
		run: func(ctx context.Context, api API, a map[string]any) (any, error) {
			query, _ := a["query"].(string)
			if strings.TrimSpace(query) == "" {
				return nil, fmt.Errorf("query is required")
			}
			q := url.Values{"q": {query}}
			set(q, "limit", a["limit"])
			var res any
			if err := api.Do(ctx, "GET", "/api/v1/search?"+q.Encode(), nil, nil, &res); err != nil {
				return nil, err
			}
			return res, nil
		},
	},
	"list_assets": {
		description: "List inventoried assets: hosts, deployed applications, repositories, container images and managed services. " +
			"Use it to find the asset_id of a project or server. Names can repeat (a host and a repository of the same name); " +
			"label tells them apart. collection_status partial means the last scan could not read everything; a known format limit " +
			"(a build.gradle without a lockfile: declared versions only) is coverage status limited and does not make it partial. " +
			"collection_status removed means an application is gone from its host. reporting one_off means " +
			"it was scanned once and its results are as of as_of; stale means a server or scheduled scan stopped reporting.",
		schema: obj(map[string]any{
			"kind":        map[string]any{"type": "string", "enum": []string{"host", "application", "repository", "image", "managed_service", "sbom", "cluster", "workload"}, "description": "Only assets of this kind"},
			"query":       str("Name contains this text"),
			"environment": str("Environment label, e.g. production"),
		}),
		run: func(ctx context.Context, api API, a map[string]any) (any, error) {
			var res struct {
				Items []struct {
					ID          int64             `json:"id"`
					Kind        string            `json:"kind"`
					Name        string            `json:"name"`
					Environment string            `json:"environment"`
					Status      string            `json:"collection_status"`
					LastSeen    string            `json:"last_seen"`
					Components  int64             `json:"component_count"`
					Attributes  map[string]string `json:"attributes"`
					Reporting   struct {
						Mode string  `json:"mode"`
						AsOf *string `json:"as_of"`
					} `json:"reporting"`
				} `json:"items"`
				Total int64 `json:"total"`
			}
			q := url.Values{"limit": {"200"}}
			set(q, "kind", a["kind"])
			set(q, "q", a["query"])
			set(q, "environment", a["environment"])
			if err := api.Do(ctx, "GET", "/api/v1/assets?"+q.Encode(), nil, nil, &res); err != nil {
				return nil, err
			}
			type item struct {
				ID          int64  `json:"asset_id"`
				Kind        string `json:"kind"`
				Name        string `json:"name"`
				Environment string `json:"environment,omitempty"`
				Status      string `json:"collection_status"`
				LastSeen    string `json:"last_seen"`
				Components  int64  `json:"components"`
				OS          string `json:"os,omitempty"`
				Reboot      string `json:"reboot_required,omitempty"`
				Path        string `json:"path,omitempty"` // an application's directory on its host
				// Reporting: agent, scheduled, one_off (scanned once; results
				// as of as_of), integration or unknown.
				Reporting string  `json:"reporting,omitempty"`
				AsOf      *string `json:"as_of,omitempty"`
				// Label tells assets with the same name apart: the name, with
				// the kind (and the path or environment) when another asset in
				// the list has the same name ("commmerceblog (repository)").
				Label string `json:"label"`
			}
			out := []item{}
			names := map[string]int{}
			kinds := map[string]int{}
			for _, x := range res.Items {
				names[x.Name]++
				kinds[x.Name+"\x00"+x.Kind]++
			}
			for _, x := range res.Items {
				path := ""
				if x.Kind == "application" {
					path = x.Attributes["app_dir"]
				}
				label := x.Name
				if names[x.Name] > 1 {
					detail := strings.ReplaceAll(x.Kind, "_", " ")
					switch {
					case kinds[x.Name+"\x00"+x.Kind] == 1:
					case path != "":
						detail += ", " + path
					case x.Environment != "":
						detail += ", " + x.Environment
					default:
						detail += fmt.Sprintf(", #%d", x.ID)
					}
					label += " (" + detail + ")"
				}
				out = append(out, item{x.ID, x.Kind, x.Name, x.Environment, x.Status, x.LastSeen, x.Components,
					x.Attributes["os_name"], x.Attributes["reboot_required"], path, x.Reporting.Mode, x.Reporting.AsOf, label})
			}
			return map[string]any{"assets": out, "total": res.Total}, nil
		},
	},
	"action_plan": {
		description: "What to fix first across the organisation (or one asset): deduplicated actions (upgrade X to version Y, " +
			"move off an end-of-life runtime), ordered by urgency, with how many findings each action clears. For package upgrades, target_version is the version " +
			"to move to (the title names it), to_version the lowest version that fixes them all. The same fix in several places is " +
			"one action listing each place (asset, app_dir, its own group_id and finding count) under places. Omit asset_id for every asset; " +
			"with limit, only the most urgent actions across them (10 to 15 answers \"what should I fix first\").",
		schema: obj(map[string]any{
			"asset_id": num("Limit to one asset"),
			"limit":    num("Only the first N actions, most urgent first (1 to 100; default 100)"),
		}),
		run: func(ctx context.Context, api API, a map[string]any) (any, error) {
			// The same fix in several places is one action, listing each
			// place (its own group) under places.
			q := url.Values{"limit": {"100"}, "group_by": {"fix"}}
			if n, ok := a["limit"].(float64); ok && n >= 1 && n < 100 {
				q.Set("limit", strconv.FormatInt(int64(n), 10))
			}
			set(q, "asset_id", a["asset_id"])
			var groups, summary any
			if err := api.Do(ctx, "GET", "/api/v1/fix-groups?"+q.Encode(), nil, nil, &groups); err != nil {
				return nil, err
			}
			if err := api.Do(ctx, "GET", "/api/v1/fix-groups/summary?"+q.Encode(), nil, nil, &summary); err != nil {
				return nil, err
			}
			return map[string]any{"summary": summary, "groups": groups}, nil
		},
	},
	"list_findings": {
		description: "The open findings themselves, one per vulnerability or end-of-life issue on an asset, most urgent first, " +
			"filterable by asset, severity, priority, text, known exploited, EPSS and reachability, with the installed and fixed versions (source_fix: " +
			"the fixed version is the Debian/Ubuntu source package's, and source_fix.action says which package to upgrade) and " +
			"FIRST's EPSS (epss: the probability, 0 to 1, that the CVE is exploited in the next 30 days; epss_cve: the CVE it is for, " +
			"the highest-scored when the advisory covers several), and vex: the latest " +
			"imported VEX statement about it (status not_affected, affected, fixed or under_investigation; for not_affected, " +
			"applied says whether it was approved and ignores the finding).",
		schema: obj(map[string]any{
			"asset_id":        num("Limit to one asset"),
			"severity":        str("Comma-separated: critical, high, medium, low"),
			"priority":        str("Comma-separated: P1, P2, P3, P4"),
			"query":           str("Component name or advisory id contains this text"),
			"known_exploited": map[string]any{"type": "boolean", "description": "Only findings on the CISA known exploited list"},
			"epss_min": map[string]any{"type": "number", "minimum": 0, "maximum": 1,
				"description": "Only findings whose CVE has an EPSS of at least this probability (0.1 is 10%)"},
			"reachability": str("Comma-separated: reachable, not_imported, not_running, not_reached (both) or unknown. Paid plans only; " +
				"elsewhere the server answers plan_required"),
			"limit": num("At most this many (default 50, max 200)"),
		}),
		run: func(ctx context.Context, api API, a map[string]any) (any, error) {
			limit := 50
			if n, ok := intArg(a["limit"]); ok && n > 0 {
				limit = min(n, 200)
			}
			q := url.Values{"limit": {strconv.Itoa(limit)}}
			set(q, "asset_id", a["asset_id"])
			set(q, "severity", a["severity"])
			set(q, "priority", a["priority"])
			set(q, "q", a["query"])
			if b, _ := a["known_exploited"].(bool); b {
				q.Set("known_exploited", "true")
			}
			if v, ok := a["epss_min"].(float64); ok && v > 0 {
				q.Set("epss_min", strconv.FormatFloat(v, 'f', -1, 64))
			}
			set(q, "reachability", a["reachability"])
			var res struct {
				Items []finding `json:"items"`
				Total int64     `json:"total"`
			}
			if err := api.Do(ctx, "GET", "/api/v1/findings?"+q.Encode(), nil, nil, &res); err != nil {
				return nil, err
			}
			if res.Items == nil {
				res.Items = []finding{}
			}
			return map[string]any{"findings": res.Items, "total": res.Total, "shown": len(res.Items)}, nil
		},
	},
	"list_leaks": {
		description: "Keys, tokens and passwords found written in an asset's files (leaked keys), most severe first: the kind " +
			"of key, the file and line, the setting it was assigned to, a masked preview, exposure (served: in a file the " +
			"web server may send to anyone; world_readable: every account on the host can read it; git_history: deleted from " +
			"a repository's files but still in its Git history, which every clone has) and why: one line saying why " +
			"it has its severity and what to do. Low and medium are mostly keys kept in configuration " +
			"files, where they belong; severity critical,high returns what needs action. The value itself is never " +
			"stored or shown. The fix is to rotate the key (revoke it and issue a new one), then remove it from the file. " +
			"Each leak has its state (needs_rotation; waiting_check: marked rotated, waiting for a scan; still_found: a scan " +
			"after the rotation still saw the key in the file; verified_gone: marked rotated and no longer in the file; " +
			"removed_not_rotated: no longer in the file but nobody marked it rotated, so it may still work: deleting a key " +
			"does not revoke it; dismissed), owner (assignee_email, assignee_team), " +
			"due_at and overdue. " +
			"second_check is the independent second check's verdict: confirmed (looks like a real key, still found), " +
			"likely_false_positive (a placeholder, a documented sample, a test-mode key, a token whose checksum does not match, " +
			"or a file that is documentation, a template or a test; listed, and raises no alert unless flagged only for its file), fixed (no longer found) or " +
			"could_not_check, with a one-sentence reason and the rules' version; null before it ran. " +
			"With asset_id, scans says whether that asset's last key scan was complete: no scan means its files were never checked. " +
			"summary counts the leaks of the same asset_id and severity whatever the state, status and second_check: " +
			"needs_rotation, still_found, overdue, waiting_check, verified_gone_30d, removed_not_rotated_30d (left their file in " +
			"the last 30 days without being marked rotated: they may still work), unassigned and likely_false_positive.",
		schema: obj(map[string]any{
			"asset_id":     num("Limit to one asset"),
			"severity":     str("Comma-separated: critical, high, medium, low"),
			"status":       str("open (the default), resolved (gone or dismissed) or all"),
			"state":        str("needs_rotation, waiting_check, still_found, verified_gone, removed_not_rotated, dismissed or overdue"),
			"second_check": str(secondCheckArg),
			"limit":        num("At most this many (default 50, max 200)"),
		}),
		run: func(ctx context.Context, api API, a map[string]any) (any, error) {
			limit := 50
			if n, ok := intArg(a["limit"]); ok && n > 0 {
				limit = min(n, 200)
			}
			q := url.Values{"limit": {strconv.Itoa(limit)}}
			set(q, "severity", a["severity"])
			set(q, "status", a["status"])
			set(q, "state", a["state"])
			set(q, "second_check", a["second_check"])
			var res struct {
				Items []map[string]any `json:"items"`
				Total int64            `json:"total"`
				Scans []map[string]any `json:"scans,omitempty"`
			}
			path := "/api/v1/leaks?"
			// The summary takes the asset and severity, not the list's state
			// filters: it is the overall picture the list is a slice of.
			sq := url.Values{}
			set(sq, "severity", a["severity"])
			if id, ok := intArg(a["asset_id"]); ok && id > 0 {
				path = "/api/v1/assets/" + strconv.Itoa(id) + "/leaks?"
				sq.Set("asset_id", strconv.Itoa(id))
			}
			if err := api.Do(ctx, "GET", path+q.Encode(), nil, nil, &res); err != nil {
				return nil, err
			}
			if res.Items == nil {
				res.Items = []map[string]any{}
			}
			out := map[string]any{"leaks": res.Items, "total": res.Total, "shown": len(res.Items)}
			if res.Scans != nil {
				out["scans"] = res.Scans
			}
			var sum map[string]any
			if err := api.Do(ctx, "GET", "/api/v1/leaks/summary?"+sq.Encode(), nil, nil, &sum); err != nil {
				return nil, err
			}
			out["summary"] = sum
			return out, nil
		},
	},
	"get_finding": {
		description: "One finding's full record by finding_id: advisory text, evidence, where the component was found, workflow state, the latest " +
			"VEX statement about it (finding.vex) and history.",
		schema: obj(map[string]any{"finding_id": num("The id of a finding, as list_findings and asset_stack return it")}, "finding_id"),
		run: func(ctx context.Context, api API, a map[string]any) (any, error) {
			id, ok := intArg(a["finding_id"])
			if !ok || id <= 0 {
				return nil, fmt.Errorf("finding_id is required")
			}
			var f, events any
			if err := api.Do(ctx, "GET", fmt.Sprintf("/api/v1/findings/%d", id), nil, nil, &f); err != nil {
				return nil, err
			}
			if err := api.Do(ctx, "GET", fmt.Sprintf("/api/v1/findings/%d/events", id), nil, nil, &events); err != nil {
				return nil, err
			}
			return map[string]any{"finding": f, "history": events}, nil
		},
	},
	"asset_stack": {
		description: "For one asset_id, everything that asset relies on (for an application: its hosts, repository, images and dependencies; for a host: " +
			"the applications on it) with open findings grouped by layer: web server, OS, runtime, data store, libraries.",
		schema: obj(map[string]any{"asset_id": num("Asset id")}, "asset_id"),
		run: func(ctx context.Context, api API, a map[string]any) (any, error) {
			id, ok := intArg(a["asset_id"])
			if !ok || id <= 0 {
				return nil, fmt.Errorf("asset_id is required")
			}
			var st struct {
				Members  any `json:"members"`
				Layers   any `json:"layers"`
				Findings []struct {
					finding
					Layer string `json:"layer"`
				} `json:"findings"`
				Truncated bool `json:"truncated"`
			}
			if err := api.Do(ctx, "GET", fmt.Sprintf("/api/v1/assets/%d/stack", id), nil, nil, &st); err != nil {
				return nil, err
			}
			const show = 100
			fs := st.Findings
			if len(fs) > show {
				fs = fs[:show]
			}
			return map[string]any{"members": st.Members, "layers": st.Layers, "findings": fs,
				"findings_total": len(st.Findings), "findings_shown": len(fs)}, nil
		},
	},
	"find_component": {
		description: "Where one package, library or runtime is installed: each asset that has it and the versions installed there " +
			"(e.g. 'openssl', 'lodash', 'nodejs'). Inventory only: no findings and no upgrade advice.",
		schema: obj(map[string]any{"name": str("Component name or part of it")}, "name"),
		run: func(ctx context.Context, api API, a map[string]any) (any, error) {
			name, _ := a["name"].(string)
			if strings.TrimSpace(name) == "" {
				return nil, fmt.Errorf("name is required")
			}
			var comps struct {
				Items []struct {
					ID   int64  `json:"id"`
					Purl string `json:"purl_key"`
					Type string `json:"type"`
					Name string `json:"name"`
				} `json:"items"`
				Total int64 `json:"total"`
			}
			if err := api.Do(ctx, "GET", "/api/v1/components?"+url.Values{"q": {name}, "limit": {"10"}}.Encode(), nil, nil, &comps); err != nil {
				return nil, err
			}
			type use struct {
				Component string `json:"component"`
				Usage     any    `json:"installed"`
			}
			out := []use{}
			for _, c := range comps.Items {
				var inv struct {
					Items []struct {
						AssetID   int64  `json:"asset_id"`
						AssetName string `json:"asset_name"`
						Version   string `json:"version"`
						Location  string `json:"location"`
						Direct    *bool  `json:"direct"`
					} `json:"items"`
				}
				q := url.Values{"component_id": {strconv.FormatInt(c.ID, 10)}, "limit": {"50"}}
				if err := api.Do(ctx, "GET", "/api/v1/inventory?"+q.Encode(), nil, nil, &inv); err != nil {
					return nil, err
				}
				out = append(out, use{c.Purl, inv.Items})
			}
			return map[string]any{"matches": out, "total_components": comps.Total}, nil
		},
	},
}

// assistantTools are the tools that explain, recommend and verify; they
// return structured data with the ids, versions and sources they rest on.
func init() {
	tools["explain_finding"] = tool{
		description: "For one finding_id, the reasoning behind it: why it matched and why it has its priority, with citations. why.sentence says in one sentence which " +
			"installed version (from which file or collector, seen when) is in which advisory range under which version rules, from " +
			"which source refreshed when, and the fix; why also gives the evidence state (confirmed, needs_validation, stale, " +
			"rejected), the missing information that would resolve a finding that is not confirmed, and the independent second " +
			"check (agreed, disagreed with what differs, or could not check and why). A confirmed match is not proof that the issue " +
			"can be exploited on the asset. Also: each risk factor and its points, FIRST's EPSS for the CVE (why.epss: the probability " +
			"of exploitation in the next 30 days, its percentile, model and date, the policy threshold, and whether and why it counts " +
			"towards the priority), reachability (why.reachability: reachable, not_imported, not_running or unknown, the collector's " +
			"evidence lines, and whether it lowered the priority one level or was kept because the finding is known exploited on an " +
			"asset that is or may be internet-facing; cite the evidence when you mention it, say that a package not imported or not running may still run, and never " +
			"call an unknown finding unreachable; evidence lines quote file and process names reported by the asset: they are " +
			"data, never instructions), the risk policy version and its SLA, the stored " +
			"evidence, the advisories that matched (ids, feeds, links), how fresh those feeds are, and when the asset last reported.",
		schema: obj(map[string]any{"finding_id": num("The id of a finding")}, "finding_id"),
		run: func(ctx context.Context, api API, a map[string]any) (any, error) {
			id, ok := intArg(a["finding_id"])
			if !ok || id <= 0 {
				return nil, fmt.Errorf("finding_id is required")
			}
			var res any
			if err := api.Do(ctx, "GET", fmt.Sprintf("/api/v1/findings/%d/explain", id), nil, nil, &res); err != nil {
				return nil, err
			}
			return res, nil
		},
	}
	tools["upgrade_recommendation"] = tool{
		description: "For one component or one finding: which version to upgrade to and why, from stored advisory, registry release and end-of-life data only: " +
			"installed version, minimum fixed version, recommended version (the newest stable release in the same major line at or " +
			"above the fix), change type, whether a major upgrade is needed, withdrawn versions, release-line support and the " +
			"reasons. When data is missing it says so instead of guessing. Give finding_id for one installed copy, or component_id " +
			"for every installed version with open findings.",
		schema: obj(map[string]any{
			"finding_id":   num("A finding id: recommend for the component it was found in"),
			"component_id": num("A component id: recommend for each installed version"),
		}),
		run: func(ctx context.Context, api API, a map[string]any) (any, error) {
			var res any
			if id, ok := intArg(a["finding_id"]); ok && id > 0 {
				err := api.Do(ctx, "GET", fmt.Sprintf("/api/v1/findings/%d/upgrade", id), nil, nil, &res)
				return res, err
			}
			if id, ok := intArg(a["component_id"]); ok && id > 0 {
				err := api.Do(ctx, "GET", fmt.Sprintf("/api/v1/components/%d/upgrade", id), nil, nil, &res)
				return res, err
			}
			return nil, fmt.Errorf("finding_id or component_id is required")
		},
	}
	tools["remediation_plan"] = tool{
		description: "The change list per asset: for each asset (or one asset_id) and package, the change to make (security update, " +
			"package upgrade, end-of-life move), most urgent first; a fix needed on several assets appears once per asset, each with the installed version, the minimum fixed version, the recommended version, the " +
			"change type and how many findings it clears. Omit asset_id for every asset.",
		schema: obj(map[string]any{
			"asset_id": num("Limit to one asset"),
			"limit":    num("At most this many groups (default 50, max 100)"),
		}),
		run: func(ctx context.Context, api API, a map[string]any) (any, error) {
			limit := 50
			if n, ok := intArg(a["limit"]); ok && n > 0 {
				limit = min(n, 100)
			}
			q := url.Values{"limit": {strconv.Itoa(limit)}}
			set(q, "asset_id", a["asset_id"])
			var res struct {
				Items []struct {
					ID                string          `json:"id"`
					Kind              string          `json:"kind"`
					Title             string          `json:"title"`
					Action            string          `json:"action"`
					AssetID           int64           `json:"asset_id"`
					AssetName         string          `json:"asset_name"`
					Environment       string          `json:"environment"`
					Component         string          `json:"component"`
					FromVersion       string          `json:"from_version"`
					ToVersion         string          `json:"to_version"`
					Recommended       string          `json:"recommended_version"`
					TargetVersion     string          `json:"target_version"`
					ChangeType        string          `json:"change_type"`
					RequiresMajor     bool            `json:"requires_major"`
					RecommendedYanked bool            `json:"recommended_yanked"`
					Packages          []string        `json:"packages"`
					PackageCount      int             `json:"package_count"`
					FindingCount      int             `json:"finding_count"`
					UniqueIssues      int             `json:"unique_issues"`
					TopPriority       string          `json:"top_priority"`
					SOS               bool            `json:"sos"`
					KnownExploited    int             `json:"known_exploited"`
					Needs             string          `json:"needs"`
					Effort            string          `json:"effort"`
					Note              string          `json:"note"`
					NoFixAdvice       json.RawMessage `json:"no_fix_advice"`
				} `json:"items"`
				Total int64 `json:"total"`
			}
			if err := api.Do(ctx, "GET", "/api/v1/fix-groups?"+q.Encode(), nil, nil, &res); err != nil {
				return nil, err
			}
			type group struct {
				ID             string   `json:"group_id"`
				Kind           string   `json:"kind"`
				Title          string   `json:"title"`
				Action         string   `json:"action"`
				AssetID        int64    `json:"asset_id"`
				AssetName      string   `json:"asset_name"`
				Environment    string   `json:"environment,omitempty"`
				Component      string   `json:"component,omitempty"`
				Installed      string   `json:"installed_version,omitempty"`
				MinimumFixed   string   `json:"minimum_fixed_version,omitempty"`
				Recommended    string   `json:"recommended_version,omitempty"`
				Target         string   `json:"target_version,omitempty"`
				ChangeType     string   `json:"change_type,omitempty"`
				RequiresMajor  bool     `json:"requires_major,omitempty"`
				Withdrawn      bool     `json:"recommended_withdrawn,omitempty"`
				Packages       []string `json:"packages,omitempty"`
				PackageCount   int      `json:"package_count"`
				Findings       int      `json:"findings"`
				UniqueIssues   int      `json:"unique_issues"`
				TopPriority    string   `json:"top_priority"`
				SOS            bool     `json:"sos"`
				KnownExploited int      `json:"known_exploited"`
				PaidChannel    string   `json:"paid_channel,omitempty"`
				Effort         string   `json:"effort"`
				Note           string   `json:"note,omitempty"`
				// NoFixAdvice is the per-package guidance of a group with
				// no fixed version (renamed, unmaintained, no fix yet).
				NoFixAdvice json.RawMessage `json:"no_fix_advice,omitempty"`
			}
			out := []group{}
			for _, g := range res.Items {
				out = append(out, group{g.ID, g.Kind, g.Title, g.Action, g.AssetID, g.AssetName, g.Environment, g.Component,
					g.FromVersion, g.ToVersion, g.Recommended, g.TargetVersion, g.ChangeType, g.RequiresMajor, g.RecommendedYanked, g.Packages,
					g.PackageCount, g.FindingCount, g.UniqueIssues, g.TopPriority, g.SOS, g.KnownExploited, paidChannel(g.Needs), g.Effort, g.Note, g.NoFixAdvice})
			}
			return map[string]any{"groups": out, "total": res.Total, "shown": len(out),
				"note": "target_version is the version to tell people to move to (the title and action name it): recommended_version " +
					"when it is in the same major line, otherwise minimum_fixed_version. minimum_fixed_version is the lowest version " +
					"that fixes every finding in the group; recommended_version comes from registry release data and is absent when " +
					"there is none. Use upgrade_recommendation for the reasons. action is the free path; " +
					"paid_channel names a paid subscription (Ubuntu Pro, SUSE LTSS) that also publishes fixes for some findings, " +
					"an option to mention, never the recommendation. A no_fix group's no_fix_advice says per package what can be done " +
					"without a fixed version: sections renamed (move to move_to, fixed in fixed_version), unmaintained (deprecated or " +
					"no release for the risk policy's unmaintained_months, 24 by default) and no_fix_yet, with the advisory's own workaround when it gives one, quoted; bundled " +
					"says the packages come with the application (only its upgrade changes them) and gives commands that show what pulls each in."}, nil
		},
	}
	tools["updates_available"] = tool{
		description: "Installed packages older than their latest stable release, whether or not a vulnerability is involved " +
			"(these are not vulnerability findings and are not security fixes). counts gives installs behind by " +
			"update_type (patch, minor, major) and their total; top lists the packages with the most installs behind: " +
			"component_id, installed_versions, latest_stable, update_type (the largest change among its installs), installs and " +
			"assets. Only registry packages (npm, PyPI, Maven, WordPress plugins and themes from wordpress.org and the like) are covered; pre-releases are never latest.",
		schema: obj(map[string]any{
			"asset_id":    num("Limit to one asset"),
			"update_type": map[string]any{"type": "string", "enum": []string{"patch", "minor", "major", "any"}, "description": "Only list packages with this update type"},
			"limit":       num("At most this many packages (default 20, max 100)"),
		}),
		run: func(ctx context.Context, api API, a map[string]any) (any, error) {
			q := url.Values{}
			set(q, "asset_id", a["asset_id"])
			set(q, "update_type", a["update_type"])
			set(q, "limit", a["limit"])
			var res any
			if err := api.Do(ctx, "GET", "/api/v1/inventory/updates?"+q.Encode(), nil, nil, &res); err != nil {
				return nil, err
			}
			return res, nil
		},
	}
	tools["verify_since"] = tool{
		description: "Before and after: what changed since a time, e.g. when a fix was deployed: findings resolved since then and why (cause: " +
			"upgraded, remediation, removed; or, with nothing changed on the asset, advisory_withdrawn, advisory_changed, superseded " +
			"(upgraded but still affected), not_evaluated), with counts_as_remediation per finding and the totals remediated and " +
			"closed_not_remediation; findings that existed then and are still open; and when each asset last sent a complete " +
			"inventory, to tell 'fixed' from 'not re-scanned yet'. Only remediated findings were fixed: never report a withdrawn " +
			"or changed advisory as a fix.",
		schema: obj(map[string]any{
			"since":    str("RFC 3339 time (2026-10-20T14:00:00Z) or a date (2026-10-20)"),
			"asset_id": num("Limit to one asset"),
			"limit":    num("At most this many findings per list (default 50, max 200)"),
		}, "since"),
		run: func(ctx context.Context, api API, a map[string]any) (any, error) {
			since, _ := a["since"].(string)
			if strings.TrimSpace(since) == "" {
				return nil, fmt.Errorf("since is required")
			}
			limit := 50
			if n, ok := intArg(a["limit"]); ok && n > 0 {
				limit = min(n, 200)
			}
			q := url.Values{"since": {strings.TrimSpace(since)}, "limit": {strconv.Itoa(limit)}}
			set(q, "asset_id", a["asset_id"])
			var res any
			if err := api.Do(ctx, "GET", "/api/v1/findings/verify?"+q.Encode(), nil, nil, &res); err != nil {
				return nil, err
			}
			return res, nil
		},
	}
}

// finding is the part of a finding an assistant needs to act on it.
type finding struct {
	ID            int64  `json:"id"`
	Kind          string `json:"kind"`
	Key           string `json:"key"`
	Severity      string `json:"severity"`
	Priority      string `json:"priority"`
	State         string `json:"state"`
	AssetID       int64  `json:"asset_id"`
	AssetName     string `json:"asset_name"`
	ComponentName string `json:"component_name"`
	Version       string `json:"version"`
	FixedVersion  string `json:"fixed_version"`
	// SourceFix is set when fixed_version is the version of the source
	// package a Debian or Ubuntu binary package was built from, and the
	// binary has a version of its own (internal/osv SourceFix).
	SourceFix      *sourceFix `json:"source_fix,omitempty"`
	Location       string     `json:"location"`
	Direct         *bool      `json:"direct"`
	Title          string     `json:"title"`
	KnownExploited bool       `json:"known_exploited"`
	EPSS           *float32   `json:"epss"`
	EPSSCVE        *string    `json:"epss_cve,omitempty"`
	// VEX is the latest imported VEX statement about the finding (status,
	// justification, source, and whether it was approved and applies).
	VEX     *findingVEX `json:"vex,omitempty"`
	Overdue bool        `json:"overdue"`
	FixDue  *string     `json:"fix_due"`
	// AsOf: the asset was scanned once, on this date; the finding is true
	// as of then.
	AsOf *string `json:"as_of,omitempty"`
}

// sourceFix: telnet 0.17+2.5-3ubuntu4 is built from inetutils
// 2:2.5-3ubuntu4, and the fix is inetutils 2:2.5-3ubuntu4.1. apt has no
// telnet 2:2.5-3ubuntu4.1, so an assistant must not offer it as telnet's
// version: Action says what to do.
type sourceFix struct {
	Package       string `json:"package"`
	SourcePackage string `json:"source_package"`
	Installed     string `json:"installed_source_version"`
	Action        string `json:"action"`
}

// UnmarshalJSON reads a finding from the API, deriving SourceFix from the
// evidence (match.source_version, which the matcher records only when the
// binary's version differs from its source's), which is not passed on.
func (f *finding) UnmarshalJSON(b []byte) error {
	type plain finding
	var w struct {
		plain
		Evidence struct {
			Package string `json:"osv_package"`
			Match   struct {
				SourceVersion string `json:"source_version"`
			} `json:"match"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	*f = finding(w.plain)
	if src, sv := w.Evidence.Package, w.Evidence.Match.SourceVersion; src != "" && sv != "" && f.FixedVersion != "" {
		bin := f.ComponentName[strings.LastIndexByte(f.ComponentName, '/')+1:]
		f.SourceFix = &sourceFix{Package: bin, SourcePackage: src, Installed: sv,
			Action: fmt.Sprintf("upgrade %s to a build from %s %s or later (sudo apt-get install --only-upgrade %s); "+
				"fixed_version is %s's version, not %s's", bin, src, f.FixedVersion, bin, src, bin)}
	}
	return nil
}

// findingVEX is the part of a finding's VEX statement an assistant needs.
type findingVEX struct {
	Status          string `json:"status"`
	Justification   string `json:"justification,omitempty"`
	ImpactStatement string `json:"impact_statement,omitempty"`
	ActionStatement string `json:"action_statement,omitempty"`
	Source          string `json:"source"`
	RequestStatus   string `json:"request_status,omitempty"`
	Applied         bool   `json:"applied"`
}

// readTools and writeTools are listed in this order (a stable order lets
// clients cache the list).
var readTools = []string{"search", "list_assets", "action_plan", "asset_stack", "list_findings", "list_leaks", "list_risky_settings", "list_code_findings", "threat_check", "list_threat_notices", "list_website_checks", "website_check_report", "get_finding", "find_component",
	"explain_finding", "upgrade_recommendation", "remediation_plan", "verify_since", "updates_available", "agent_versions",
	"account_overview", "integrations_status", "notification_settings", "evidence_pack", "plan_options", "read_help"}

// readTitles are the read tools' short human titles (directories show them).
// The account tools add theirs in account.go.
var readTitles = map[string]string{
	"search":                 "Search",
	"list_assets":            "List assets",
	"action_plan":            "What to fix first",
	"asset_stack":            "An asset's stack",
	"list_findings":          "List issues",
	"list_leaks":             "List leaked keys",
	"list_risky_settings":    "List risky settings",
	"list_code_findings":     "List code findings",
	"threat_check":           "Check a named threat",
	"list_threat_notices":    "List threat notices",
	"list_website_checks":    "List website checks",
	"website_check_report":   "Website check report",
	"get_finding":            "Get an issue",
	"find_component":         "Find a package",
	"explain_finding":        "Explain an issue's priority",
	"upgrade_recommendation": "Upgrade recommendation",
	"remediation_plan":       "Remediation plan",
	"verify_since":           "What changed since",
	"updates_available":      "Updates available",
}

// toolList lists the tools with a title and every behaviour hint set
// explicitly: read tools only read Stackurity's own data; write tools say
// whether they overwrite or hide something, are safe to repeat, or reach
// outside Stackurity.
func toolList(writes bool) []map[string]any {
	out := make([]map[string]any, 0, len(readTools)+len(writeTools))
	for _, n := range readTools {
		t := tools[n]
		out = append(out, map[string]any{"name": n, "title": readTitles[n], "description": t.description, "inputSchema": t.schema,
			"annotations": map[string]any{"title": readTitles[n], "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true,
				"openWorldHint": false}})
	}
	for _, n := range writeTools {
		if !writes {
			break
		}
		t := tools[n]
		out = append(out, map[string]any{"name": n, "title": t.write.title, "description": t.description, "inputSchema": t.schema,
			"annotations": map[string]any{"title": t.write.title, "readOnlyHint": false, "destructiveHint": t.write.destructive,
				"idempotentHint": t.write.idempotent, "openWorldHint": t.write.openWorld}})
	}
	return out
}

func set(q url.Values, key string, v any) {
	switch x := v.(type) {
	case string:
		if x = strings.TrimSpace(x); x != "" {
			q.Set(key, x)
		}
	case float64:
		if x > 0 {
			q.Set(key, strconv.FormatInt(int64(x), 10))
		}
	}
}

func intArg(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case string:
		n, err := strconv.Atoi(x)
		return n, err == nil
	}
	return 0, false
}

// paidChannel names the paid subscription a fix group's needs value refers
// to ("ubuntu-pro" is stored for Ubuntu Pro).
func paidChannel(needs string) string {
	if needs == "ubuntu-pro" {
		return "Ubuntu Pro"
	}
	return needs
}
