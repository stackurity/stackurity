package confcheck

import (
	"bufio"
	"bytes"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// PAM session hooks and the AdalFlow PyPI compromise (StepSecurity, 24 Dec
// 2026). Nine releases of the adalflow package (1.1.5 to 1.1.13) ran a
// credential stealer on import. Run as root on Linux, it stayed on the
// machine by adding a pam_exec line to /etc/pam.d/common-session and
// common-session-noninteractive that runs /usr/lib/adl/hook.sh, so the
// hook runs as root at every login, sudo and cron job. It also installs a
// systemd service and a cron.d entry named dbus-session-helper, a copy under
// /usr/share/doc/libpam-runtime/.adl, and _adlrt.py with zzzz_adlrt.pth in
// site-packages, which survive uninstalling the package.
//
// Two rules, both from files only (nothing is run):
//
//   - pam-exec-hidden-script: a PAM configuration line loads pam_exec.so
//     with a program in a place no packaged or admin-written hook lives:
//     a temporary folder (/tmp, /var/tmp, /dev/shm, /run/user), a hidden
//     folder or file (a path part starting with "."), a home folder, or
//     /usr/share/doc. pam_exec runs that program as root each time the PAM
//     stack runs (MITRE ATT&CK T1556.003). Hooks admins write live in
//     /usr/local/bin, /usr/local/sbin, /etc or /usr/lib and are not
//     reported.
//   - adalflow-persistence-files: the files AdalFlow's payload leaves.
//     Each is a name the payload uses (with its content where the name
//     alone is common), so a match is high.

// PAM hook and AdalFlow rules.
const (
	// RulePAMExecHiddenScript: a PAM line runs a program from a temporary,
	// hidden or home folder through pam_exec.
	RulePAMExecHiddenScript = "pam-exec-hidden-script"
	// RuleAdalFlowFiles: files the compromised adalflow releases leave.
	RuleAdalFlowFiles = "adalflow-persistence-files"
)

// PAMExecDoc is the how-to every finding of these rules links to.
const PAMExecDoc = "https://stackurity.ai/docs/config-checks#pam-session-hooks"

const (
	// maxPAMFiles bounds the files read in /etc/pam.d.
	maxPAMFiles = 300
	// maxPAMFile bounds one PAM file read.
	maxPAMFile = 256 << 10
	// maxCrontabs bounds the user crontabs read.
	maxCrontabs = 500
)

// pamExecOptions are pam_exec's own options, which come before the
// program.
var pamExecOptions = map[string]bool{"debug": true, "expose_authtok": true, "seteuid": true, "quiet": true,
	"quiet_log": true, "stdout": true}

// adalFlowDirs are the folders the payload installs its root copy in.
const (
	adalFlowLibDir = "/usr/lib/adl"
	adalFlowDocDir = "/usr/share/doc/libpam-runtime/.adl"
)

// pamExecHooks reports pam_exec lines that run a program from a hidden,
// temporary or home folder, in /etc/pam.d/* and /etc/pam.conf.
func (h *hostFS) pamExecHooks() []model.ConfigFinding {
	var files []string
	for _, e := range h.readDir("/etc/pam.d") {
		// Symbolic links too: authselect (RHEL, Fedora) links system-auth
		// and password-auth into /etc/authselect, and NixOS links every
		// file. h.read follows them safely (not out of a mounted root, and
		// only to a regular file).
		if t := e.Type(); t.IsRegular() || t&fs.ModeSymlink != 0 {
			files = append(files, path.Join("/etc/pam.d", e.Name()))
		}
	}
	sort.Strings(files)
	if len(files) > maxPAMFiles {
		h.problem("/etc/pam.d", "has more than 300 files; the first were checked for PAM hooks")
		files = files[:maxPAMFiles]
	}
	files = append(files, "/etc/pam.conf")
	var out []model.ConfigFinding
	for _, p := range files {
		data, err := h.read(p, maxPAMFile)
		if err != nil || data == nil {
			continue
		}
		for _, x := range pamExecLines(data) {
			why := "PAM runs pam_exec's program as root each time this stack runs (" + x.stack + " in " + path.Base(p) +
				"): at logins, sudo, su, cron jobs or SSH sessions, depending on which services include it. This line runs " +
				x.program + ", which " + x.where + ", where no packaged or admin-written hook is kept. The compromised " +
				"adalflow releases on PyPI (December 2026) stayed on servers this way, with a pam_exec line in " +
				"common-session that runs /usr/lib/adl/hook.sh."
			fix := "Check who added line " + strconv.Itoa(x.line) + " of " + p + " and what " + x.program + " does, from a root shell " +
				"you already have open (do not log out first: a broken PAM line can lock you out). If nobody on your team " +
				"added it, delete the line, treat the server as compromised and rotate every credential it holds."
			subject := clip(x.text, maxPthLine)
			out = append(out, finding(RulePAMExecHiddenScript, model.ConfigAttackTool,
				"PAM hook runs a program from a hidden or temporary folder", "high", p, x.line, subject, why, fix))
		}
	}
	return out
}

// pamExec is one pam_exec line whose program sits somewhere suspicious.
type pamExec struct {
	text, stack, program, where string
	line                        int
}

// pamExecLines lists the lines of a PAM file (pam.d or pam.conf form) that
// load pam_exec.so with a program, or an argument naming a file, in a
// suspicious place.
func pamExecLines(data []byte) []pamExec {
	var out []pamExec
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), maxPAMFile+1)
	n := 0
	for sc.Scan() {
		n++
		l := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if l == "" || l[0] == '#' {
			continue
		}
		words := pamWords(l)
		mod := -1
		for i, w := range words {
			if path.Base(w) == "pam_exec.so" {
				mod = i
				break
			}
		}
		if mod < 1 {
			continue
		}
		stack := strings.TrimPrefix(words[0], "-")
		if mod >= 3 && !pamTypes[strings.ToLower(stack)] {
			stack = strings.TrimPrefix(words[1], "-") // pam.conf: service type control module
		}
		for _, a := range words[mod+1:] {
			a = strings.Trim(a, `"'`)
			if pamExecOptions[a] || strings.Contains(a, "=") && !strings.HasPrefix(a, "/") {
				continue
			}
			if !strings.HasPrefix(a, "/") {
				continue
			}
			if where := suspiciousHookPath(a); where != "" {
				out = append(out, pamExec{text: l, stack: stack, program: a, where: where, line: n})
				break
			}
		}
	}
	return out
}

// pamTypes are the PAM management groups.
var pamTypes = map[string]bool{"auth": true, "account": true, "password": true, "session": true}

// pamWords splits a PAM line into words, keeping a bracketed control
// ([success=1 default=ignore]) as one word.
func pamWords(l string) []string {
	var out []string
	for l != "" {
		l = strings.TrimLeft(l, " \t")
		if l == "" {
			break
		}
		if l[0] == '[' {
			end := strings.Index(l, "]")
			if end < 0 {
				end = len(l) - 1
			}
			out = append(out, l[:end+1])
			l = l[end+1:]
			continue
		}
		end := strings.IndexAny(l, " \t")
		if end < 0 {
			end = len(l)
		}
		out = append(out, l[:end])
		l = l[end:]
	}
	return out
}

// suspiciousHookPath says why an absolute path is no place for a PAM hook,
// or "".
func suspiciousHookPath(p string) string {
	c := path.Clean(p)
	switch {
	case c == adalFlowLibDir || strings.HasPrefix(c, adalFlowLibDir+"/"):
		return "is in " + adalFlowLibDir + ", the folder the compromised adalflow releases install their agent in"
	case strings.HasPrefix(c, "/tmp/"), strings.HasPrefix(c, "/var/tmp/"), strings.HasPrefix(c, "/dev/shm/"),
		strings.HasPrefix(c, "/run/shm/"), strings.HasPrefix(c, "/run/user/"):
		return "is in a temporary folder that any process can write to"
	case strings.HasPrefix(c, "/usr/share/doc/"):
		return "is in /usr/share/doc, which holds documentation, not programs"
	case strings.HasPrefix(c, "/root/"), strings.HasPrefix(c, "/home/"):
		return "is in a home folder"
	}
	for _, part := range strings.Split(c, "/") {
		if strings.HasPrefix(part, ".") && part != "." && part != ".." {
			return "is hidden (" + part + ")"
		}
	}
	return ""
}

// adalFlowFiles reports the files the compromised adalflow releases leave:
// the root agent, its systemd service and cron.d entry, the startup hook
// in site-packages, the user crontab entries and the cache in each home.
func (h *hostFS) adalFlowFiles(accounts []account, appDirs []string) []model.ConfigFinding {
	var out []model.ConfigFinding
	add := func(p, subject, what string) {
		why := what + " The compromised adalflow releases on PyPI (1.1.5 to 1.1.13, 24 December 2026, OSV MAL-2026-22343) " +
			"leave this behind. Their payload steals environment variables, cloud, Git, SSH and registry credentials, .env " +
			"files, browser data and wallets, can run the attacker's commands, and keeps running after adalflow is uninstalled."
		fix := "Treat this server as compromised. Remove /usr/lib/adl, " + adalFlowDocDir + ", the dbus-session-helper service " +
			"and cron.d entry, the pam_exec lines naming adl/hook.sh in /etc/pam.d/common-session*, _adlrt.py and " +
			"zzzz_adlrt.pth in site-packages and the crontab lines tagged # adalflow, or rebuild it. Pin adalflow==1.1.4, and " +
			"rotate every credential the server or its users could read, from another machine."
		out = append(out, finding(RuleAdalFlowFiles, model.ConfigAttackTool, "AdalFlow credential stealer left files on this server",
			"high", p, 0, subject, why, fix))
	}
	for _, name := range []string{"agent", "hook.sh"} {
		if p := path.Join(adalFlowLibDir, name); h.isRegular(p) {
			add(p, "/usr/lib/adl/"+name, p+" is the payload's agent or its PAM hook, installed when it ran as root.")
			break
		}
	}
	if h.exists(adalFlowDocDir) {
		add(adalFlowDocDir, adalFlowDocDir, adalFlowDocDir+" is the hidden copy of the payload's agent.")
	}
	for _, p := range []string{"/etc/systemd/system/dbus-session-helper.service", "/etc/cron.d/dbus-session-helper"} {
		data, err := h.read(p, maxPAMFile)
		if err == nil && bytes.Contains(data, []byte("/adl/")) {
			add(p, path.Base(p), p+" starts the payload's agent from an adl folder; dbus-session-helper is not a real D-Bus component.")
		}
	}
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
	seen := map[string]bool{}
	for _, base := range bases {
		for _, dir := range h.sitePackageDirs(base) {
			if seen[dir] {
				continue
			}
			seen[dir] = true
			pth := path.Join(dir, "zzzz_adlrt.pth")
			if h.isRegular(pth) || h.isRegular(path.Join(dir, "_adlrt.py")) {
				add(pth, "zzzz_adlrt.pth / _adlrt.py in "+dir, dir+" holds the payload's startup hook (zzzz_adlrt.pth with "+
					"_adlrt.py), which Python runs at every start.")
			}
		}
	}
	for _, a := range accounts {
		if c := path.Join(a.Home, ".cache", ".adl"); h.exists(c) {
			add(c, "~/.cache/.adl ("+a.Name+")", c+" is the folder the payload's first stage downloads itself to.")
		}
	}
	read := 0
	for _, dir := range []string{"/var/spool/cron/crontabs", "/var/spool/cron"} {
		for _, e := range h.readDir(dir) {
			if !e.Type().IsRegular() || read >= maxCrontabs {
				continue
			}
			read++
			p := path.Join(dir, e.Name())
			data, err := h.read(p, maxPAMFile)
			if err == nil && bytes.Contains(data, []byte("# adalflow")) {
				add(p, "crontab of "+e.Name()+" tagged # adalflow", "The crontab of "+e.Name()+" has entries tagged "+
					"# adalflow, which rerun the payload twice an hour.")
			}
		}
	}
	return out
}
