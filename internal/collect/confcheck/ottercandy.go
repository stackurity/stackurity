package confcheck

import (
	"bufio"
	"bytes"
	"path"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// OtterCandy and Git filter lures (Security Alliance, 10 Dec 2026). North
// Korea's "Contagious Interview" operators send developers a coding test as
// a zip or Fossil repository that carries its own .git folder. Its
// .git/info/attributes holds "* filter=ltr" and its .git/config a filter
// whose clean command is a script in that .git folder:
//
//	[filter "ltr"]
//		clean = .git/ltr
//
// Git runs a clean filter on every file it compares or stages, so the first
// git status or git diff in the folder runs .git/ltr, which downloads
// OtterCandy, a cross-platform Node.js stealer and remote access tool. No
// hook is used, and git clone never copies a .git/config, so only a folder
// that arrived whole (a zip, a copy) does this.
//
// Two rules, both from files only (nothing is run):
//
//   - git-filter-hidden-script: a working tree's .git/config defines a
//     filter (clean, smudge or process) whose command runs a file inside a
//     .git folder. Real filters (git-lfs, git-crypt, nbstripout) run an
//     installed program; nothing legitimate keeps its filter in .git, a
//     folder Git does not version. Homes, the folders under them two
//     levels down, and the reported application folders are looked at.
//   - ottercandy-stealer-files: the files OtterCandy writes in a home on
//     Linux: the autostart entry ~/.config/autostart/unixkernalloader.desktop,
//     ~/.vs_cache with main.js and key-agent.js, or ~/.cache/rt with d.js
//     and its w.sh or private Node runtime. Each is a set of names the
//     stealer uses together, so a match is high.

// Git filter lure and OtterCandy rules.
const (
	// RuleGitFilterHiddenScript: a Git filter command runs a script kept in
	// a .git folder.
	RuleGitFilterHiddenScript = "git-filter-hidden-script"
	// RuleOtterCandyFiles: files the OtterCandy stealer writes in a home.
	RuleOtterCandyFiles = "ottercandy-stealer-files"
)

// GitFilterLureDoc is the how-to every finding of these rules links to.
const GitFilterLureDoc = "https://stackurity.ai/docs/config-checks#git-filter-lures"

const (
	// maxFilterDirs bounds the folders under one home (or application
	// folder) looked at for a .git folder.
	maxFilterDirs = 2000
	// maxGitConfig bounds a .git/config read.
	maxGitConfig = 1 << 20
)

// gitFilterLures reports Git filters that run a script from a .git folder,
// and OtterCandy's files, in each account's home and the application
// folders.
func (h *hostFS) gitFilterLures(accounts []account, appDirs []string) []model.ConfigFinding {
	var out []model.ConfigFinding
	seen := map[string]bool{}
	for _, a := range accounts {
		out = append(out, h.otterCandyFiles(a.Home)...)
		out = append(out, h.filterTrees(a.Home, seen)...)
	}
	for _, d := range appDirs {
		out = append(out, h.filterTrees(path.Clean("/"+d), seen)...)
	}
	return out
}

// filterTrees checks base and the folders one and two levels under it
// (hidden ones skipped) for a .git/config with a filter that runs a script
// from a .git folder.
func (h *hostFS) filterTrees(base string, seen map[string]bool) []model.ConfigFinding {
	var out []model.ConfigFinding
	n := 0
	var visit func(dir string, depth int) bool
	visit = func(dir string, depth int) bool {
		if n >= maxFilterDirs {
			h.problem(base, "has more than 2000 folders two levels down; the first were checked for Git filter lures")
			return false
		}
		n++
		if !seen[dir] {
			seen[dir] = true
			out = append(out, h.gitFilterFindings(dir)...)
		}
		if depth == 2 {
			return true
		}
		for _, e := range h.readDir(dir) {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || e.Name() == "node_modules" {
				continue
			}
			if !visit(path.Join(dir, e.Name()), depth+1) {
				return false
			}
		}
		return true
	}
	visit(base, 0)
	return out
}

// gitFilterFindings reads dir/.git/config, when .git is a folder.
func (h *hostFS) gitFilterFindings(dir string) []model.ConfigFinding {
	gitDir := path.Join(dir, ".git")
	if len(h.readDir(gitDir)) == 0 {
		return nil // no .git folder (a .git file is a linked worktree or submodule)
	}
	p := path.Join(gitDir, "config")
	data, err := h.read(p, maxGitConfig)
	if err != nil || data == nil {
		return nil
	}
	var out []model.ConfigFinding
	for _, f := range hiddenFilterScripts(data) {
		why := "Git runs the " + f.key + " command of filter \"" + f.name + "\" by itself, on git status, git diff, git add " +
			"and checkouts, for every file .gitattributes or .git/info/attributes assigns to it. This one runs " + f.script +
			", a file kept inside the .git folder, which Git does not version or show in a diff. That is how the fake " +
			"coding tests of North Korea's Contagious Interview campaign (OtterCandy, December 2026) run their payload: " +
			"the test arrives as a zip with its own .git folder, and the first git status installs a stealer."
		fix := "Do not run Git in " + dir + " again. Delete the \"" + f.name + "\" filter section from " + p + " and the " +
			"filter= lines from .git/info/attributes, or delete the folder. If Git already ran there, treat the account as " +
			"compromised: look for ~/.vs_cache, ~/.cache/rt and ~/.config/autostart/unixkernalloader.desktop, and rotate " +
			"the SSH keys, tokens, browser sessions and wallet keys it could read."
		subject := "filter \"" + f.name + "\" " + f.key + " = " + RedactCommand(f.command)
		out = append(out, finding(RuleGitFilterHiddenScript, model.ConfigAttackTool,
			"Git filter runs a script hidden in a .git folder", "high", p, f.line, subject, why, fix))
	}
	return out
}

// hiddenFilter is one filter command that runs a file in a .git folder.
type hiddenFilter struct {
	name, key, command, script string
	line                       int
}

// hiddenFilterScripts lists the clean, smudge and process commands of the
// [filter "..."] sections of a Git configuration file that run a file
// inside a .git folder.
func hiddenFilterScripts(data []byte) []hiddenFilter {
	var out []hiddenFilter
	name, inFilter := "", false
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), maxGitConfig+1)
	n := 0
	for sc.Scan() {
		n++
		l := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if strings.HasPrefix(l, "[") {
			name, inFilter = filterSection(l)
			// A key may follow the header on the same line: [filter "x"] clean = y
			if i := strings.Index(l, "]"); i >= 0 {
				l = strings.TrimSpace(l[i+1:])
			} else {
				l = ""
			}
		}
		if !inFilter || l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		key, value, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if key != "clean" && key != "smudge" && key != "process" {
			continue
		}
		value = strings.TrimSpace(value)
		if script := gitDirScript(value); script != "" {
			out = append(out, hiddenFilter{name: name, key: key, command: value, script: script, line: n})
		}
	}
	return out
}

// filterSection reads a section header line: the name of a
// [filter "name"] section, and whether it is one.
func filterSection(l string) (string, bool) {
	end := strings.Index(l, "]")
	if end < 0 {
		return "", false
	}
	head := strings.TrimSpace(l[1:end])
	kind, rest, _ := strings.Cut(head, " ")
	if !strings.EqualFold(kind, "filter") {
		// [filter.name] is the older spelling of the same section.
		k, sub, ok := strings.Cut(head, ".")
		if ok && strings.EqualFold(k, "filter") && !strings.ContainsAny(sub, " \t") {
			return sub, true
		}
		return "", false
	}
	return strings.Trim(strings.TrimSpace(rest), `"`), true
}

// gitDirScript returns the word of a filter command that names a file
// inside a .git folder (.git/ltr, ./.git/x, $GIT_DIR/x, /home/a/t/.git/x),
// or "".
func gitDirScript(command string) string {
	for _, w := range strings.FieldsFunc(command, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ';' || r == '&' || r == '|' || r == '(' || r == ')' || r == '`'
	}) {
		w = strings.Trim(w, `"'\`)
		w = strings.TrimPrefix(w, "./")
		switch {
		case strings.HasPrefix(w, ".git/") && len(w) > len(".git/"),
			strings.HasPrefix(w, "$GIT_DIR/"), strings.HasPrefix(w, "${GIT_DIR}/"),
			strings.Contains(w, "/.git/") && !strings.HasSuffix(w, "/.git/"):
			return w
		}
	}
	return ""
}

// otterCandyFiles reports the files OtterCandy writes in one home.
func (h *hostFS) otterCandyFiles(home string) []model.ConfigFinding {
	var out []model.ConfigFinding
	add := func(p, subject, what string) {
		why := what + " These are the names OtterCandy uses on Linux (Security Alliance, December 2026): a Node.js " +
			"stealer and remote access tool that North Korea's Contagious Interview operators install through fake " +
			"job-interview coding tests. It records keystrokes and the clipboard and takes browser sessions, SSH keys " +
			"and wallet data."
		fix := "Treat this account (" + home + ") as compromised: stop its node processes, delete ~/.vs_cache, ~/.cache/rt " +
			"and ~/.config/autostart/unixkernalloader.desktop, then rotate the SSH keys, tokens, passwords and wallet keys " +
			"it could read, from another machine. Find the coding test that started it (a folder whose .git/config has a " +
			"filter running a script in .git) and delete it."
		out = append(out, finding(RuleOtterCandyFiles, model.ConfigAttackTool, "OtterCandy stealer files in a home folder",
			"high", p, 0, subject, why, fix))
	}
	if p := path.Join(home, ".config", "autostart", "unixkernalloader.desktop"); h.isRegular(p) {
		add(p, "unixkernalloader.desktop", p+" starts a program each time this user logs in to a desktop.")
	}
	vs := path.Join(home, ".vs_cache")
	if h.isRegular(path.Join(vs, "main.js")) && h.isRegular(path.Join(vs, "key-agent.js")) {
		add(vs, ".vs_cache/main.js + key-agent.js", vs+" holds main.js and key-agent.js.")
	}
	rt := path.Join(home, ".cache", "rt")
	if h.isRegular(path.Join(rt, "d.js")) && (h.isRegular(path.Join(rt, "w.sh")) || h.exists(path.Join(rt, "n", "bin", "node"))) {
		add(rt, ".cache/rt/d.js", rt+" holds d.js with its w.sh or a private Node runtime.")
	}
	return out
}

// isRegular reports whether host path p is a regular file.
func (h *hostFS) isRegular(p string) bool {
	_, ok := h.regular(p)
	return ok
}
