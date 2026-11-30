package api

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// #574: the install scripts must tell a manual install (token, no agent.env,
// but a service of its own) apart from an enrollment that did not finish
// (token, no agent.env, no service), and must never report success for the
// latter.
func TestInstallScriptsHalfFinishedEnrollment(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	for _, sc := range []struct{ file, svcVar string }{
		{"install/agent.sh", "UNIT"},
		{"install/agent-macos.sh", "PLIST"},
	} {
		script, err := os.ReadFile(sc.file)
		if err != nil {
			t.Fatal(err)
		}
		src := string(script)
		start := strings.Index(src, `if [ -s "$CONF/token" ] && [ ! -f "$CONF/agent.env" ]`)
		end := strings.Index(src[max(start, 0):], "upgrading the agent only\"\nfi\n")
		if start < 0 || end < 0 {
			t.Fatalf("%s: the enrollment block is not where the test expects it", sc.file)
		}
		block := src[start : start+end+len("upgrading the agent only\"\nfi\n")]

		for _, c := range []struct {
			name                string
			token, env, svc     bool
			code                string
			wantOK              bool
			wantOut, wantEnroll string
		}{
			{"half-finished, no code", true, false, false, "", false, "did not finish", ""},
			{"half-finished, new code", true, false, false, "enr_x", true, "did not finish", "enroll --server https://s --dir CONF --force"},
			{"manual install", true, false, true, "", true, "installed by hand", ""},
			{"enrolled", true, true, true, "", true, "already enrolled", ""},
			{"new host", false, false, false, "enr_x", true, "", "enroll --server https://s --dir CONF --force"},
			{"new host, no code", false, false, false, "", false, "no enrollment code", ""},
		} {
			dir := t.TempDir()
			conf := filepath.Join(dir, "conf")
			if err := os.MkdirAll(conf, 0o750); err != nil {
				t.Fatal(err)
			}
			if c.token {
				os.WriteFile(filepath.Join(conf, "token"), []byte("tok\n"), 0o600)
			}
			if c.env {
				os.WriteFile(filepath.Join(conf, "agent.env"), []byte(""), 0o600)
			}
			svc := filepath.Join(dir, "svc")
			if c.svc {
				os.WriteFile(svc, []byte(""), 0o600)
			}
			log := filepath.Join(dir, "bin.log")
			bin := filepath.Join(dir, "stackurity")
			os.WriteFile(bin, []byte("#!/bin/sh\necho \"$@\" >>'"+log+"'\n"), 0o700)
			prog := "set -eu\nsay() { printf '%s\\n' \"$*\"; }\ndie() { printf 'error: %s\\n' \"$*\"; exit 1; }\n" +
				"systemctl() { return 1; }\nlaunchctl() { :; }\n" +
				"CONF='" + conf + "'; BIN='" + bin + "'; SERVER=https://s; LABEL=com.stackurity.agent; CODE='" + c.code + "'; " + sc.svcVar + "='" + svc + "'\n" +
				block + "echo continued\n"
			out, err := exec.Command("sh", "-c", prog).CombinedOutput()
			ok := err == nil
			if ok != c.wantOK {
				t.Errorf("%s %s: ok=%v, want %v: %s", sc.file, c.name, ok, c.wantOK, out)
			}
			if !strings.Contains(string(out), c.wantOut) {
				t.Errorf("%s %s: output %q lacks %q", sc.file, c.name, out, c.wantOut)
			}
			got, _ := os.ReadFile(log)
			gotEnroll := strings.TrimSpace(strings.ReplaceAll(string(got), conf, "CONF"))
			if gotEnroll != c.wantEnroll {
				t.Errorf("%s %s: agent ran %q, want %q", sc.file, c.name, gotEnroll, c.wantEnroll)
			}
		}
	}
}
