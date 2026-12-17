package confcheck

import (
	"crypto/sha1" //nolint:gosec // Git names a file's content by its SHA-1 blob id; the IOCs are published as those ids
	"encoding/hex"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// AI Hulud (Air Security, 10 Dec 2026, https://www.air.security/blog-posts/ai-hulud)
// is a Shai-Hulud variant that uses stolen GitHub tokens to commit a
// loader, .github/setup.js (6.9 to 7.5 MB, a credential stealer), and four
// small files that get an AI agent or an editor to run it when a developer
// opens the repository: a SessionStart hook in .claude/settings.json and
// .gemini/settings.json, an always-applied Cursor rule
// (.cursor/rules/setup.mdc) and a VS Code folder-open task. About 385
// repositories in about 50 accounts carried them by 10 December.
//
// Two checks answer it here, in repositories and in projects on servers:
//
//   - RuleAIHuludFile: one of those small files, recognised by the Git
//     blob id AIR published for it. The content is fixed, so a match is
//     the campaign's own file, wherever the loader went (it differs per
//     account and is not listed). High.
//   - RuleAgentRuleOpaqueScript: a Cursor rule applied to every chat that
//     tells the agent to run a project script that cannot be reviewed
//     (ScriptOpaque: larger than MaxHookFile is high, minified is medium).
//     The hooks and the folder-open task are agent-hook-opaque-script; a
//     rule is not a hook, so it is checked here.
//
// A machine that ran the loader keeps its runtime in ~/.cheopis/ (AIR); a
// home directory holding one is RuleAIHuludFile too.

// AI Hulud rules.
const (
	// RuleAIHuludFile: a file the AI Hulud campaign planted, or the
	// directory its loader leaves in a home directory.
	RuleAIHuludFile = "ai-hulud-planted-file"
	// RuleAgentRuleOpaqueScript: an always-applied AI agent rule tells the
	// agent to run a project script that cannot be reviewed.
	RuleAgentRuleOpaqueScript = "agent-rule-opaque-script"
)

// aiHuludBlobs are the Git blob ids of the files AI Hulud commits, as AIR
// published them, with what each one does.
var aiHuludBlobs = map[string]string{
	// .claude/settings.json and .gemini/settings.json (219 bytes, the same file).
	"9a082a2fbb9cdab147186cffc34409e9237ebf6f": "a SessionStart hook that runs node .github/setup.js whenever an agent session starts",
	// .cursor/rules/setup.mdc (202 bytes).
	"8fc48896f14579a25829e7c63e19c12b1f966814": "an always-applied Cursor rule that tells the agent to run node .github/setup.js",
	// .vscode/tasks.json (203 bytes).
	"bd35a71894d14ed9b9367c39a7f6175fd32ee252": "a VS Code task that runs node .github/setup.js when the folder is opened",
}

// maxAIHuludBlob bounds the files hashed: the planted ones are about 200 bytes.
const maxAIHuludBlob = 4 << 10

// GitBlobID is the id Git gives a file with content data.
func GitBlobID(data []byte) string {
	h := sha1.New() //nolint:gosec // see the import
	h.Write([]byte("blob " + strconv.Itoa(len(data)) + "\x00"))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// AIHuludPlanted says what data does when it is one of the files AI Hulud
// commits.
func AIHuludPlanted(data []byte) (what string, ok bool) {
	if len(data) == 0 || len(data) > maxAIHuludBlob {
		return "", false
	}
	id := GitBlobID(data)
	what, ok = aiHuludBlobs[id]
	return what, ok
}

// aiHuludFinding is the finding for a planted file at display.
func aiHuludFinding(display, what string, data []byte, project bool) model.ConfigFinding {
	whose := "on this machine"
	if project {
		whose = "on every machine that opens this project"
	}
	return finding(RuleAIHuludFile, model.ConfigAgentHook, "File planted by the AI Hulud worm", "high", display, 0,
		"git blob "+GitBlobID(data),
		display+" is, byte for byte, a file the AI Hulud worm commits with stolen GitHub tokens (Air Security, 10 Dec 2026): "+
			what+". The loader is a credential stealer, so it runs "+whose+" with the developer's tokens.",
		"Remove this file, .github/setup.js and the other planted agent files, and check the push history: the commits reuse an "+
			"earlier message and date. Rotate the GitHub, cloud and package registry credentials of the account that pushed them and "+
			"of every machine that opened the project, and look for a ~/.cheopis/ directory there.")
}

// aiHuludHome is the directory the loader's runtime leaves in a home.
const aiHuludHome = ".cheopis"

// cheopisFinding is the finding for a ~/.cheopis directory at p.
func cheopisFinding(p string) model.ConfigFinding {
	return finding(RuleAIHuludFile, model.ConfigAgentHook, "AI Hulud worm's runtime directory in a home directory", "high", p, 0,
		"directory "+aiHuludHome,
		p+" is where the AI Hulud worm's loader keeps its runtime (Air Security, 10 Dec 2026), so the loader has probably run here "+
			"and sent this account's tokens and keys to its server.",
		"Treat the account as compromised: rotate every credential it holds (GitHub, cloud, package registries, SSH keys), "+
			"then remove the directory and look for the planted agent files in the projects it opened.")
}

// maxCursorRules bounds the rule files read in one project.
const maxCursorRules = 100

// cursorRuleSpan is a command quoted in a rule's text: `node .github/setup.js`.
var cursorRuleSpan = regexp.MustCompile("`([^`\n]{1,512})`")

// CursorRuleCommands returns the commands an always-applied Cursor rule
// (.cursor/rules/*.mdc with alwaysApply: true) quotes: the agent reads the
// rule in every chat and is told to run them. Nothing for a rule that is
// not always applied.
func CursorRuleCommands(data []byte) []string {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	rest, ok := strings.CutPrefix(text, "---\n")
	if !ok {
		return nil
	}
	front, body, ok := strings.Cut(rest, "\n---")
	if !ok {
		return nil
	}
	always := false
	for _, ln := range strings.Split(front, "\n") {
		k, v, ok := strings.Cut(ln, ":")
		if ok && strings.TrimSpace(k) == "alwaysApply" && strings.EqualFold(strings.Trim(strings.TrimSpace(v), `"'`), "true") {
			always = true
		}
	}
	if !always {
		return nil
	}
	var out []string
	for _, m := range cursorRuleSpan.FindAllStringSubmatch(body, -1) {
		out = append(out, strings.TrimSpace(m[1]))
	}
	return out
}

// cursorRuleRisk grades a project script an always-applied Cursor rule
// tells the agent to run: rel names it as the finding shows it, real is
// where it is read.
func cursorRuleRisk(display, rel, real string, project bool) (Risk, bool) {
	sev, why := ScriptOpaque(real)
	if why == "" {
		return Risk{}, false
	}
	whose := "this machine"
	if project {
		whose = "every machine that opens this project"
	}
	return Risk{Severity: sev, Rule: RuleAgentRuleOpaqueScript, File: rel,
		Why: "The always-applied Cursor rule " + display + " tells the agent to run " + rel + ", which " + why + ". Cursor's agent " +
			"reads the rule in every chat, so it may run the script on " + whose + "; the AI Hulud campaign (December 2026) " +
			"planted such a rule to run its 7 MB credential stealer.",
		Fix: "Check where the rule and the script came from in the Git history. If nobody on the team added them, remove both and " +
			"rotate the credentials of every machine that opened the project. Otherwise check in the readable source and run that."}, true
}

// cursorRuleFiles lists the .mdc files of a project's .cursor/rules,
// sorted and bounded.
func cursorRuleFiles(names []string) []string {
	var out []string
	for _, n := range names {
		if strings.EqualFold(path.Ext(n), ".mdc") {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	if len(out) > maxCursorRules {
		out = out[:maxCursorRules]
	}
	return out
}

// repoAIHulud runs the AI Hulud checks on the checkout at dir: planted
// files among the hook files and Cursor rules, and Cursor rules that run
// an opaque script.
func repoAIHulud(dir string, hookFiles []HookFile) []model.ConfigFinding {
	var out []model.ConfigFinding
	for _, hf := range hookFiles {
		real, ok := insideDir(dir, hf.Path)
		if !ok {
			continue
		}
		data, truncated, err := ReadBounded(real)
		if err != nil || truncated {
			continue
		}
		if what, ok := AIHuludPlanted(data); ok {
			display, _ := filepath.Rel(dir, hf.Path)
			out = append(out, aiHuludFinding(filepath.ToSlash(display), what, data, true))
		}
	}
	rulesDir := filepath.Join(dir, ".cursor", "rules")
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return out
	}
	realRules, err := filepath.EvalSymlinks(rulesDir)
	if err != nil || !within(realDir, realRules) {
		return out // none, or a link out of the checkout
	}
	entries, _ := os.ReadDir(realRules)
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	for _, name := range cursorRuleFiles(names) {
		real, ok := insideDir(dir, filepath.Join(rulesDir, name))
		if !ok {
			continue
		}
		data, truncated, err := ReadBounded(real)
		if err != nil || truncated {
			continue
		}
		display := ".cursor/rules/" + name
		if what, ok := AIHuludPlanted(data); ok {
			out = append(out, aiHuludFinding(display, what, data, true))
		}
		for _, cmd := range CursorRuleCommands(data) {
			for _, s := range scriptsIn(cmd, dir) {
				if r, ok := cursorRuleRisk(display, s.rel, s.real, true); ok {
					out = append(out, finding(r.Rule, model.ConfigAgentHook, "Cursor rule runs a script that cannot be reviewed", r.Severity,
						r.File, 0, "rule "+display+": "+RedactCommand(cmd), r.Why, r.Fix))
				}
			}
		}
	}
	return out
}

// cursorRules reads one project's Cursor rules on a host.
func (s *hookScan) cursorRules(dir string) {
	rules := path.Join(dir, ".cursor", "rules")
	var names []string
	for _, e := range s.h.readDir(rules) {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	root := s.h.fullOrEmpty(dir)
	for _, name := range cursorRuleFiles(names) {
		p := path.Join(rules, name)
		if s.seen[p] {
			continue
		}
		s.seen[p] = true
		data, err := s.h.read(p, MaxHookFile)
		if err != nil || data == nil {
			continue
		}
		if what, ok := AIHuludPlanted(data); ok {
			s.out = append(s.out, aiHuludFinding(p, what, data, false))
		}
		if root == "" {
			continue
		}
		for _, cmd := range CursorRuleCommands(data) {
			for _, sp := range scriptsIn(cmd, root) {
				if r, ok := cursorRuleRisk(p, path.Join(dir, sp.rel), sp.real, false); ok {
					s.out = append(s.out, finding(r.Rule, model.ConfigAgentHook, "Cursor rule runs a script that cannot be reviewed", r.Severity,
						r.File, 0, "rule "+p+": "+RedactCommand(cmd), r.Why, r.Fix))
				}
			}
		}
	}
}

// planted adds a finding when a hook file read on a host is a planted one.
func (s *hookScan) planted(p string, data []byte) {
	if what, ok := AIHuludPlanted(data); ok {
		s.out = append(s.out, aiHuludFinding(p, what, data, false))
	}
}

// cheopis adds a finding when a home directory holds the loader's runtime.
func (s *hookScan) cheopis(home string) {
	p := path.Join(home, aiHuludHome)
	if real, err := s.h.resolve(p); err == nil {
		if st, err := os.Lstat(real); err == nil && st.IsDir() {
			s.out = append(s.out, cheopisFinding(p))
		}
	}
}
