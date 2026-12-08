package confcheck

import (
	"context"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// The first lines of the two scripts at the root of
// github.com/0x4m4/hexstrike-ai.
const (
	hexStrikeServer = "#!/usr/bin/env python3\n\"\"\"\nHexStrike AI - Advanced Penetration Testing Framework Server\n\"\"\"\nimport flask\n"
	hexStrikeMCP    = "#!/usr/bin/env python3\n\"\"\"\nHexStrike AI MCP Client - Enhanced AI Agent Communication Interface\n\"\"\"\n"
)

// A clone of HexStrike AI is found in a repository by its two scripts; a
// file named like one of them, or both without the project's header, is not.
func TestHexStrikeRepo(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"hexstrike_server.py": hexStrikeServer,
		"hexstrike_mcp.py":    hexStrikeMCP,
		"requirements.txt":    "flask\nmcp\n",
		"compose.yaml":        "services:\n  hs:\n    image: ghcr.io/acme/hexstrike-ai:latest\n",
	})
	got := byRule(Repo(context.Background(), dir).Found)
	fs := got[RuleAttackToolHexStrike]
	if len(fs) != 1 || fs[0].Path != "hexstrike_server.py" || fs[0].Line != 3 || fs[0].Severity != "high" ||
		fs[0].Category != model.ConfigAttackTool {
		t.Errorf("source finding: %+v", got)
	}
	if fs := got[RuleAttackToolHexStrikeName]; len(fs) != 1 || fs[0].Path != "compose.yaml" || fs[0].Severity != "medium" {
		t.Errorf("image finding: %+v", got)
	}
	if RuleDoc(RuleAttackToolHexStrike) != AttackToolsDoc {
		t.Error("HexStrike rule has no doc link")
	}

	for name, files := range map[string]map[string]string{
		"server only":  {"hexstrike_server.py": hexStrikeServer},
		"no header":    {"hexstrike_server.py": "print('hi')\n", "hexstrike_mcp.py": "print('hi')\n"},
		"other script": {"server.py": hexStrikeServer, "hexstrike_mcp.py": hexStrikeMCP},
	} {
		other := t.TempDir()
		writeTree(t, other, files)
		if got := byRule(Repo(context.Background(), other).Found)[RuleAttackToolHexStrike]; len(got) != 0 {
			t.Errorf("%s: reported %+v", name, got)
		}
	}
}

func TestHexStrikeImages(t *testing.T) {
	for _, ref := range []string{"hexstrike-ai:latest", "docker.io/someone/hexstrike-ai", "ghcr.io/acme/hexstrike:1"} {
		if got := ImageAttackTools(ref); len(got) != 1 || got[0].Rule != RuleAttackToolHexStrikeName || got[0].Severity != "medium" {
			t.Errorf("ImageAttackTools(%q) = %+v", ref, got)
		}
	}
	if got := ImageAttackTools("acme/hexstrike-docs", "acme/strike"); len(got) != 0 {
		t.Errorf("unrelated images reported: %+v", got)
	}
}

// A clone in a user's home directory or under an application directory is
// found on a server; another project there is not.
func TestHostHexStrike(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000::/home/deploy:/bin/bash\n",
		"home/deploy/hexstrike-ai/hexstrike_server.py": hexStrikeServer,
		"home/deploy/hexstrike-ai/hexstrike_mcp.py":    hexStrikeMCP,
		"home/deploy/tools/hexstrike_server.py":        "print('not it')\n",
		"home/deploy/tools/hexstrike_mcp.py":           "print('not it')\n",
	})
	got := map[string]string{}
	for _, f := range Host(context.Background(), root, nil).Found {
		if f.Category == model.ConfigAttackTool {
			got[f.Path] = f.Rule
		}
	}
	if len(got) != 1 || got["/home/deploy/hexstrike-ai/hexstrike_server.py"] != RuleAttackToolHexStrike {
		t.Errorf("attack tool findings = %v", got)
	}
}
