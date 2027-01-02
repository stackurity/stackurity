package confcheck

import (
	"bufio"
	"bytes"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// The Linux/VC2 botnet (MalwareMustDie, MMD-074-2026, 31 Dec 2026). An ELF
// bot for routers, cameras, DVRs and small Linux servers with weak logins
// or old firmware, used for floods, as a proxy for other people's traffic
// and for remote control. Its installer (section 5.1.1 of the report)
// copies the bot as sshd into the first writable one of five hidden
// folders, writes a helper script .kc.sh next to it, and registers in
// every start-up place it finds: the user's crontab, /etc/cron.d/.vc2,
// /etc/init.d/S99vc2, a last line in /etc/rc.local, and the systemd unit
// /etc/systemd/system/.b.service whose Description is only sshd. Lock
// files .l.h and .l2.h to .l12.h (section 5.1.2) sit in those folders and
// in /tmp, /dev/shm, /var/lib/misc and /etc.
//
// Two rules, from listings and small text reads only (nothing is run, the
// bot's copies are never opened):
//
//   - vc2-botnet-persistence (high): /etc/cron.d/.vc2 or
//     /etc/init.d/S99vc2; a .kc.sh or sshd file in one of the five
//     folders; a crontab, /etc/cron.d file or /etc/rc.local line that
//     runs a .kc.sh script; a dot-named unit in /etc/systemd/system
//     whose Description= is exactly sshd, or that sets both VC2_NOSLEEP
//     and VC2_G.
//   - vc2-botnet-name (medium): only a name matches: one of the five
//     folders with neither file in it, a lock file in /tmp, /dev/shm,
//     /var/lib/misc or /etc, /etc/systemd/system/.b.service that does not
//     look like the bot's, or a unit named vc2b-* (older units the
//     installer removes).

// Linux/VC2 rules.
const (
	// RuleVC2Persistence: a start-up entry, helper script or copy of the
	// Linux/VC2 bot.
	RuleVC2Persistence = "vc2-botnet-persistence"
	// RuleVC2Name: a folder, lock file or unit only named like the bot's.
	RuleVC2Name = "vc2-botnet-name"
)

// VC2Doc is the how-to every finding of these rules links to.
const VC2Doc = "https://stackurity.ai/docs/config-checks#linuxvc2-botnet"

// VC2Folders are the folders the Linux/VC2 installer copies the bot to.
var VC2Folders = []string{"/var/lib/.httpd_cache", "/root/.vc", "/usr/local/bin/.vc", "/var/tmp/.vc", "/home/.vc"}

const (
	vc2Helper = ".kc.sh"
	vc2Copy   = "sshd"
	// maxVC2Read bounds each crontab, rc.local or unit file read.
	maxVC2Read = 64 << 10
	// maxVC2Files bounds the crontab and unit files read.
	maxVC2Files = 200
	// maxVC2Findings bounds the findings one scan reports.
	maxVC2Findings = 30
)

// vc2LockDirs are the shared folders the bot's lock files are looked for in.
var vc2LockDirs = []string{"/tmp", "/dev/shm", "/var/lib/misc", "/etc"}

// vc2LockNames are the bot's lock files: .l.h and .l2.h to .l12.h.
func vc2LockNames() []string {
	out := []string{".l.h"}
	for i := 2; i <= 12; i++ {
		out = append(out, ".l"+strconv.Itoa(i)+".h")
	}
	return out
}

const vc2Why = " The Linux/VC2 botnet (MalwareMustDie MMD-074-2026, 31 December 2026) installs itself this way on routers, " +
	"cameras and small Linux servers with weak logins or old firmware, and uses them for floods, as a proxy for " +
	"other people's traffic and for remote control."

const vc2Fix = "Treat the server as compromised: cut its internet access but keep it running, save memory and the files as " +
	"evidence, disable and delete /etc/systemd/system/.b.service and every start-up entry that runs .kc.sh (crontabs, " +
	"/etc/cron.d/.vc2, /etc/init.d/S99vc2, the last line of /etc/rc.local), then stop the bot (it runs as sshd) and " +
	"delete its folders and lock files. Rebuild the server from clean media when you can, and change every password and " +
	"key that was on it: the bot spreads by guessing weak Telnet logins and gave its operator full access."

// vc2Botnet reports the Linux/VC2 bot's files and start-up entries.
func (h *hostFS) vc2Botnet() []model.ConfigFinding {
	var out []model.ConfigFinding
	capped := false
	add := func(rule, severity, title, p string, line int, subject, why string) {
		if len(out) == maxVC2Findings {
			if !capped {
				capped = true
				h.problem(p, "was not reported: more than 30 Linux/VC2 traces were found")
			}
			return
		}
		out = append(out, finding(rule, model.ConfigAttackTool, title, severity, p, line, subject, why+vc2Why, vc2Fix))
	}
	exact := map[string]bool{}
	for _, p := range []string{"/etc/cron.d/.vc2", "/etc/init.d/S99vc2"} {
		if h.isRegular(p) {
			exact[p] = true
			add(RuleVC2Persistence, "high", "Linux/VC2 botnet start-up file", p, 0, p,
				p+" is the start-up file the Linux/VC2 bot writes to run its helper script .kc.sh.")
		}
	}
	for _, d := range VC2Folders {
		if !h.isDir(d) {
			continue
		}
		hit := false
		for _, n := range []string{vc2Helper, vc2Copy} {
			p := path.Join(d, n)
			if !h.isRegular(p) {
				continue
			}
			hit = true
			what := "the helper script the Linux/VC2 bot runs every minute to start itself again"
			if n == vc2Copy {
				what = "where the Linux/VC2 bot keeps its copy, named sshd so that it looks like the SSH server"
			}
			add(RuleVC2Persistence, "high", "Linux/VC2 botnet file", p, 0, p, p+" is "+what+"; its content was not read.")
		}
		if !hit {
			add(RuleVC2Name, "medium", "Folder named like the Linux/VC2 botnet's", d, 0, d,
				d+" is one of the five hidden folders the Linux/VC2 bot copies itself to. Neither its sshd copy nor its "+
					".kc.sh script is there, so only the name matches: look at what the folder holds and who made it.")
		}
	}
	for _, s := range h.vc2StartLines(exact) {
		add(RuleVC2Persistence, "high", "Start-up entry runs the Linux/VC2 helper script", s.path, s.line, s.script,
			"Line "+strconv.Itoa(s.line)+" of "+s.path+" runs "+s.script+", the helper script the Linux/VC2 bot writes next to "+
				"its copy and registers in cron and the init scripts.")
	}
	h.vc2Units(add)
	for _, d := range vc2LockDirs {
		for _, n := range vc2LockNames() {
			p := path.Join(d, n)
			if h.isRegular(p) {
				add(RuleVC2Name, "medium", "Lock file named like the Linux/VC2 botnet's", p, 0, p,
					p+" has the name of a Linux/VC2 lock file (.l.h, .l2.h to .l12.h), which holds the bot's process ID "+
						"and build number. Only the name matches: its content was not read.")
			}
		}
	}
	return out
}

// isDir reports whether host path p is a directory (inside a mounted root).
func (h *hostFS) isDir(p string) bool {
	real, err := h.resolve(p)
	if err != nil {
		return false
	}
	st, err := os.Lstat(real)
	return err == nil && st.IsDir()
}

// vc2Start is a start-up line that runs a .kc.sh script.
type vc2Start struct {
	path   string
	line   int
	script string
}

// vc2StartLines finds lines that run a .kc.sh script in the crontabs
// (Debian, Red Hat and BusyBox spools, /etc/crontab, /etc/cron.d) and
// /etc/rc.local. Files in skip are already reported.
func (h *hostFS) vc2StartLines(skip map[string]bool) []vc2Start {
	files := []string{"/etc/crontab", "/etc/rc.local"}
	for _, d := range []string{"/var/spool/cron/crontabs", "/var/spool/cron", "/etc/crontabs", "/etc/cron.d"} {
		var names []string
		for _, e := range h.readDir(d) {
			if e.Type().IsRegular() {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			files = append(files, path.Join(d, n))
		}
	}
	if len(files) > maxVC2Files {
		h.problem("/var/spool/cron", "and the other crontab folders hold more than 200 files; the first were checked for Linux/VC2")
		files = files[:maxVC2Files]
	}
	var out []vc2Start
	seen := map[string]bool{}
	for _, p := range files {
		if skip[p] {
			continue
		}
		data, _, err := h.readHead(p, maxVC2Read)
		if err != nil || !bytes.Contains(data, []byte(vc2Helper)) {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 0, 4096), maxVC2Read)
		for n := 1; sc.Scan(); n++ {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "#") {
				continue
			}
			for _, f := range strings.FieldsFunc(line, func(r rune) bool {
				return r == ' ' || r == '\t' || r == ';' || r == '&' || r == '|' || r == '"' || r == '\'' || r == '>' || r == '<'
			}) {
				if path.Base(f) == vc2Helper && path.IsAbs(f) {
					// One finding per file and script: the bot writes two
					// lines (at boot and every minute) for the same script.
					if k := p + "\x00" + path.Clean(f); !seen[k] {
						seen[k] = true
						out = append(out, vc2Start{path: p, line: n, script: path.Clean(f)})
					}
					break
				}
			}
		}
	}
	return out
}

// vc2Units checks the units in /etc/systemd/system: dot-named ones that
// look like the bot's .b.service, and names the bot uses.
func (h *hostFS) vc2Units(add func(rule, severity, title, p string, line int, subject, why string)) {
	const dir = "/etc/systemd/system"
	var names []string
	for _, e := range h.readDir(dir) {
		n := e.Name()
		if e.Type().IsRegular() && (strings.HasPrefix(n, ".") && strings.HasSuffix(n, ".service") || strings.HasPrefix(n, "vc2b-")) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if len(names) > maxVC2Files {
		names = names[:maxVC2Files]
	}
	for _, n := range names {
		p := path.Join(dir, n)
		if strings.HasPrefix(n, "vc2b-") {
			add(RuleVC2Name, "medium", "systemd unit named like the Linux/VC2 botnet's", p, 0, p,
				p+" is named vc2b-*, the name of the older units the Linux/VC2 installer removes when it writes "+
					".b.service. Only the name matches.")
			continue
		}
		data, _, err := h.readHead(p, maxVC2Read)
		if err != nil {
			continue
		}
		if line, ok := vc2UnitMatch(data); ok {
			add(RuleVC2Persistence, "high", "Linux/VC2 botnet systemd unit", p, line, p,
				p+" is a hidden systemd unit (its name starts with a dot) that looks like the one the Linux/VC2 bot "+
					"installs: its Description is only sshd, or it sets the bot's VC2_NOSLEEP and VC2_G variables. "+
					"It starts the bot again 20 seconds after it stops.")
		} else if n == ".b.service" {
			add(RuleVC2Name, "medium", "systemd unit named like the Linux/VC2 botnet's", p, 0, p,
				p+" has the name of the unit the Linux/VC2 bot installs, but its Description is not sshd and it sets "+
					"no VC2_ variables. Only the name matches.")
		}
	}
}

// vc2UnitMatch reports whether a unit file is described only as sshd, or
// sets both VC2_NOSLEEP and VC2_G, and the line that shows it.
func vc2UnitMatch(data []byte) (int, bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), maxVC2Read)
	noSleep, g := 0, 0
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "Description" && strings.TrimSpace(v) == "sshd" {
			return n, true
		}
		if strings.HasPrefix(line, "Environment=") {
			if strings.Contains(line, "VC2_NOSLEEP=") {
				noSleep = n
			}
			if strings.Contains(line, "VC2_G=") {
				g = n
			}
		}
	}
	if noSleep > 0 && g > 0 {
		return min(noSleep, g), true
	}
	return 0, false
}
