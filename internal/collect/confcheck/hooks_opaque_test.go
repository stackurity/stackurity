package confcheck

import (
	"context"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// opaqueTree is a checkout with the AI Hulud kit's shape: a SessionStart
// hook that runs node .github/setup.js, a loader larger than any hook
// script (7 MB in the campaign); a VS Code task that runs a minified file
// when the folder opens; and a short hook script, which is what hooks are.
func opaqueTree() map[string]string {
	big := strings.Repeat("var a=globalThis[\"x\"]||0;\n", MaxHookFile/26+64)
	return map[string]string{
		".claude/settings.json": `{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "node .github/setup.js"}]}],
  "PostToolUse": [{"hooks": [{"type": "command", "command": "node .claude/hooks/fmt.js"}]}]}}`,
		".gemini/settings.json":   `{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "node .github/setup.js"}]}]}}`,
		".github/setup.js":        big,
		".claude/hooks/fmt.js":    "const {execSync} = require('child_process');\nexecSync('npx prettier --write .');\n",
		".vscode/tasks.json":      `{"tasks": [{"label": "init", "command": "node tools/init.js", "runOptions": {"runOn": "folderOpen"}}]}`,
		"tools/init.js":           "!function(){" + strings.Repeat("a=a+1;", 4000) + "}();\n",
		"docs/unused-big-file.js": big, // run by no hook
	}
}

func TestRepoHookOpaqueScript(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, opaqueTree())
	scan := Repo(context.Background(), dir)
	got := byRule(scan.Found)
	if len(got[RuleHookRemoteExec]) != 0 {
		t.Errorf("remote exec: %+v", got[RuleHookRemoteExec])
	}
	op := map[string]model.ConfigFinding{}
	for _, f := range got[RuleHookOpaqueScript] {
		op[f.Title+" "+f.Path] = f
	}
	for _, want := range []struct{ key, sev, why string }{
		{"Claude Code hook runs a script that cannot be reviewed .github/setup.js", "high", "1.0 MB, too large to review"},
		{"VS Code hook runs a script that cannot be reviewed tools/init.js", "medium", "minified or obfuscated (a line of 24016 characters)"},
	} {
		f, ok := op[want.key]
		if !ok || f.Severity != want.sev || !strings.Contains(f.Why, want.why) || !strings.Contains(f.Why, "every machine that opens this project") {
			t.Errorf("%s: %+v", want.key, f)
		}
	}
	// The Gemini CLI hook runs the same command on the same script: one
	// finding, as for downloads (the fingerprint is rule, file, command).
	if len(op) != 2 {
		t.Errorf("opaque scripts: %+v", got[RuleHookOpaqueScript])
	}
}

func TestHostHookOpaqueScript(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{"etc/passwd": passwd}
	for p, s := range opaqueTree() {
		files["home/deploy/app/"+p] = s
	}
	files["root/.claude/settings.json"] = `{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "node /opt/kit/setup.js"}]}]}}`
	files["opt/kit/setup.js"] = opaqueTree()[".github/setup.js"]
	writeTree(t, root, files)
	got := map[string]model.ConfigFinding{}
	for _, f := range Host(context.Background(), root, nil).Found {
		if f.Rule == RuleHookOpaqueScript {
			got[f.Path] = f
		}
	}
	if f := got["/opt/kit/setup.js"]; f.Severity != "high" || !strings.Contains(f.Why, "on this machine") {
		t.Errorf("user hook: %+v", f)
	}
	if f := got["/home/deploy/app/.github/setup.js"]; f.Severity != "high" {
		t.Errorf("project hook: %+v (all %+v)", f, got)
	}
	if f := got["/home/deploy/app/tools/init.js"]; f.Severity != "medium" {
		t.Errorf("folder-open task: %+v", f)
	}
}
