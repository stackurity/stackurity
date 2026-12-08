package confcheck

import (
	"bufio"
	"bytes"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// Python startup hooks: .pth files in a site-packages directory. Python's
// site module reads every *.pth file there each time any Python program
// starts, and runs each line that begins with "import" (MITRE ATT&CK
// T1546.018). Malicious PyPI packages use one to stay on a machine: it runs
// at every interpreter start, with no import of the package, and keeps
// running after the package is uninstalled. DevGating (Island, reported 3
// Dec 2026: mailreader, confext, colook, basic-crypt and four others) writes
// a .pth file once its payload is unlocked.
//
// Legitimate .pth lines import a module and call one function
// (distutils-precedence.pth, _virtualenv.pth, editable installs, coverage,
// namespace packages). Only lines that decode, download, unpickle or start
// a process are reported, so a finding needs no second look to be worth
// one. A .pth file that only imports a module the attacker dropped next to
// it is not recognised.

// RulePythonStartupHook: an executed line of a .pth file decodes,
// downloads or runs code.
const RulePythonStartupHook = "python-startup-hook-exec"

// PythonStartupDoc is the how-to every startup hook finding links to.
const PythonStartupDoc = "https://stackurity.ai/docs/config-checks#python-startup-hooks"

const (
	// maxPthFiles bounds the .pth files read on one host.
	maxPthFiles = 500
	// maxPthLine is how much of the line a finding quotes.
	maxPthLine = 160
)

// pthRunsCode matches what a startup hook line has no ordinary reason to
// do: run a string as code, decode or unpack hidden content, unpickle,
// start a process or open a connection.
var pthRunsCode = regexp.MustCompile(`\b(exec|eval|compile)\s*\(|\b(b64decode|b32decode|b16decode|a85decode|b85decode|` +
	`decodebytes|fromhex)\b|\bbase64\b|\bcodecs\.decode\b|\bzlib\b|\bmarshal\b|\bpickle\b|\bsubprocess\b|` +
	`\bos\.(system|popen|exec[lv]p?e?|spawn[lv]p?e?|fork|posix_spawn)\b|\bpty\b|\bsocket\b|\burllib\b|\burlopen\b|` +
	`\bhttp\.client\b|\brequests\b|\bctypes\b|https?://`)

// pythonLibBases are where Python installations keep python3.X
// directories, each with site-packages or dist-packages under it.
var pythonLibBases = []string{"/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/local/lib64", "/opt/conda/lib"}

// pthRunsLine returns the first line of a .pth file that Python runs and
// that runs code, with its line number.
func pthRunsLine(data []byte) (line string, n int, ok bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), MaxHookFile+1)
	for sc.Scan() {
		n++
		l := strings.TrimRight(sc.Text(), "\r")
		// site.py runs a line only when it starts with "import" followed by
		// a space or a tab; everything else is a path or a comment.
		if !strings.HasPrefix(l, "import ") && !strings.HasPrefix(l, "import\t") {
			continue
		}
		if pthRunsCode.MatchString(l) {
			return l, n, true
		}
	}
	return "", 0, false
}

// sitePackageDirs lists the site-packages and dist-packages directories
// under the python3* directories of base (base/python3.12/site-packages,
// base/python3/dist-packages).
func (h *hostFS) sitePackageDirs(base string) []string {
	var out []string
	for _, e := range h.readDir(base) {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "python3") {
			continue
		}
		for _, sub := range []string{"site-packages", "dist-packages"} {
			out = append(out, path.Join(base, e.Name(), sub))
		}
	}
	return out
}

// pythonStartupHooks reports .pth files whose executed lines run code, in
// the system Python installations, each login account's user site and
// the virtual environments of the application directories.
func (h *hostFS) pythonStartupHooks(accounts []account, appDirs []string) []model.ConfigFinding {
	bases := append([]string{}, pythonLibBases...)
	for _, a := range accounts {
		bases = append(bases, path.Join(a.Home, ".local", "lib"))
	}
	for _, d := range appDirs {
		d = path.Clean("/" + d)
		for _, env := range []string{"", "venv", ".venv", "env"} {
			bases = append(bases, path.Join(d, env, "lib"))
		}
	}
	var out []model.ConfigFinding
	seen := map[string]bool{}
	read := 0
	for _, base := range bases {
		for _, dir := range h.sitePackageDirs(base) {
			real, err := h.resolve(dir)
			if err != nil || seen[real] {
				continue
			}
			seen[real] = true
			var names []string
			for _, e := range h.readDir(dir) {
				if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".pth") {
					names = append(names, e.Name())
				}
			}
			sort.Strings(names)
			for _, name := range names {
				if read >= maxPthFiles {
					h.problem(dir, "was not fully checked for Python startup hooks (file limit reached)")
					return out
				}
				read++
				p := path.Join(dir, name)
				data, err := h.read(p, MaxHookFile)
				if err != nil || data == nil {
					continue
				}
				if l, n, ok := pthRunsLine(data); ok {
					out = append(out, pythonStartupFinding(p, l, n))
				}
			}
		}
	}
	return out
}

func pythonStartupFinding(p, line string, n int) model.ConfigFinding {
	quoted := line
	if len(quoted) > maxPthLine {
		quoted = quoted[:maxPthLine] + "…"
	}
	why := path.Base(p) + " is a Python path configuration file. Python runs its \"import\" lines every time any Python " +
		"program starts here, without importing any package, and keeps running them after the package that wrote the " +
		"file is uninstalled. This line decodes, downloads or runs code or starts a process, which is how malicious " +
		"PyPI packages such as DevGating (December 2026) stay on a machine."
	fix := "Find the package that installed it (grep -l " + path.Base(p) + " " + path.Dir(p) + "/*.dist-info/RECORD), " +
		"then delete the file and uninstall the package. If you did not put it there, treat the server as compromised: " +
		"rotate the credentials Python programs here can read (cloud keys, CI and Git tokens, .env files). If the line " +
		"is yours, dismiss this finding with a note."
	return finding(RulePythonStartupHook, model.ConfigAttackTool, "Python startup hook (.pth) runs hidden code", "high",
		p, n, quoted, why, fix)
}
