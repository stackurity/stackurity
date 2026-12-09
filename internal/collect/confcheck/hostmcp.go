package confcheck

import (
	"context"
	"path"
	"sort"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// HostMCPPackages lists the registry packages that the MCP servers
// configured on a host start, as components of the host, so the hourly
// checks match them against advisories and malicious-package records as
// they do for a repository's (RepoMCPPackages). It reads the same files
// the agent hook check reads: each account's own client configurations
// (~/.claude.json, Cursor, Gemini CLI, Windsurf), the projects directly
// under its home, and the given application directories. A server whose
// command pins no version is listed with no version (confidence
// unknown), never as checked clean. Coverage says which files could not
// be read.
func HostMCPPackages(ctx context.Context, root string, appDirs []string) ([]model.Observation, model.CoverageItem) {
	cov := model.CoverageItem{Scope: "mcp:servers", Status: "checked"}
	h := &hostFS{Root: root}
	var files []string
	for _, a := range h.accounts() {
		files = append(files, userMCPFiles(a.Home)...)
		files = append(files, projectMCPFiles(a.Home)...)
		n := 0
		for _, e := range h.readDir(a.Home) {
			if n >= maxProjectDirs {
				break // the hook check reports the cut
			}
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			n++
			files = append(files, projectMCPFiles(path.Join(a.Home, e.Name()))...)
		}
	}
	for _, d := range appDirs {
		files = append(files, projectMCPFiles(path.Clean("/"+d))...)
	}

	var obs []model.Observation
	seen := map[string]bool{}
	var unread []string
	for _, p := range files {
		if ctx.Err() != nil {
			return obs, model.CoverageItem{Scope: cov.Scope, Status: "partial", Reason: "stopped before every MCP configuration was read"}
		}
		if seen["file:"+p] {
			continue // a home that is also an application directory
		}
		seen["file:"+p] = true
		limit := int64(MaxHookFile)
		if path.Base(p) == ".claude.json" {
			limit = maxClaudeJSON
		}
		data, err := h.read(p, limit)
		if err != nil {
			unread = append(unread, p)
			continue
		}
		if data == nil {
			continue // absent, not a regular file, or a link out of the root
		}
		servers, err := MCPStartCommands(data)
		if err != nil {
			unread = append(unread, p)
			continue
		}
		for _, sv := range servers {
			pkg, ok := MCPStartPackage(sv.Command)
			if !ok {
				continue
			}
			key := p + "\x00" + pkg.Purl()
			if seen[key] {
				continue
			}
			seen[key] = true
			o := model.Observation{
				Purl: pkg.Purl(), Version: pkg.Version, Location: p, Scope: "runtime",
				Confidence: model.ConfidenceInferred,
				Evidence:   map[string]string{"source": "mcp-config", "mcp_server": clip(sv.Name, model.MaxShortField)},
			}
			if pkg.Version == "" {
				o.Confidence = model.ConfidenceUnknown
				o.Evidence["version"] = "not pinned: runs the version the registry serves when the client starts"
			}
			obs = append(obs, o)
		}
	}
	if len(unread) > 0 {
		sort.Strings(unread)
		cov.Status, cov.Reason = "partial", clip("could not read "+strings.Join(unread, ", "), model.MaxFieldLen)
	}
	return obs, cov
}
