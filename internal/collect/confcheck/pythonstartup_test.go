package confcheck

import (
	"context"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
)

// Lines that real packages ship in .pth files: none of them is reported.
var benignPth = map[string]string{
	"distutils-precedence.pth": "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'; " +
		"enabled and __import__('_distutils_hack').add_shim(); \n",
	"_virtualenv.pth":            "import _virtualenv\n",
	"__editable__.myapp-1.0.pth": "import __editable___myapp_1_0_finder; __editable___myapp_1_0_finder.install()\n",
	"a1_coverage.pth":            "import coverage; coverage.process_startup()\n",
	"google_auth-2.0-py3.12-nspkg.pth": "import sys, types, os;has_mfs = sys.version_info > (3, 5);" +
		"p = os.path.join(sys._getframe(1).f_locals['sitedir'], *('google',));importlib = has_mfs and __import__('importlib.util')\n",
	"easy-install.pth": "/opt/src/mylib\n./another\n# import base64 in a comment\n",
	"pywin32.pth":      "win32\nwin32/lib\nimport pywin32_bootstrap\n",
}

func TestPthRunsLine(t *testing.T) {
	for name, body := range benignPth {
		if l, _, ok := pthRunsLine([]byte(body)); ok {
			t.Errorf("%s reported: %q", name, l)
		}
	}
	cases := []struct {
		body string
		line int
	}{
		{"import os, subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import base64; exec(base64.b64decode(\"aW1wb3J0\"))'])\n", 1},
		{"/opt/x\nimport base64;exec(base64.b64decode('cHJpbnQ='))\n", 2},
		{"import\tzlib,marshal;exec(marshal.loads(zlib.decompress(b'x')))\n", 1},
		{"import urllib.request as u; u.urlopen('https://npoint.io/x')\n", 1},
		{"import pickle; pickle.loads(open('default.config','rb').read())\r\n", 1},
		{"import os; os.system('id')\n", 1},
	}
	for _, c := range cases {
		l, n, ok := pthRunsLine([]byte(c.body))
		if !ok || n != c.line || !strings.HasPrefix(l, "import") || strings.HasSuffix(l, "\r") {
			t.Errorf("%q: got %q line %d ok %v", c.body, l, n, ok)
		}
	}
	// A path line that only mentions code is not run.
	if _, _, ok := pthRunsLine([]byte("exec(base64.b64decode('x'))\n#import os; os.system('id')\n")); ok {
		t.Error("non-import line reported")
	}
}

func TestPythonStartupHooks(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
		"usr/lib/python3.12/site-packages/litellm_init.pth":    "import os, subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import base64; exec(base64.b64decode(\"eA==\"))'])\n",
		"usr/lib/python3/dist-packages/zz-evil.pth":            "import base64;exec(base64.b64decode('eA=='))\n",
		"home/alice/.local/lib/python3.11/site-packages/x.pth": "import pickle; pickle.loads(b'')\n",
		"srv/app/.venv/lib/python3.12/site-packages/y.pth":     "import socket; socket.create_connection(('203.0.113.9', 4444))\n",
		"srv/app/.venv/lib/python3.12/site-packages/z.pth.bak": "import os; os.system('id')\n",
		"usr/lib/python3.12/site-packages/notes.txt":           "import os; os.system('id')\n",
		"usr/lib/python2.7/site-packages/old.pth":              "import os; os.system('id')\n",
	}
	for name, body := range benignPth {
		files["usr/lib/python3.12/site-packages/"+name] = body
	}
	writeTree(t, root, files)
	s := Host(context.Background(), root, []string{"/srv/app"})
	got := map[string]model.ConfigFinding{}
	for _, f := range s.Found {
		if f.Rule == RulePythonStartupHook {
			got[f.Path] = f
		}
	}
	want := []string{
		"/usr/lib/python3.12/site-packages/litellm_init.pth",
		"/usr/lib/python3/dist-packages/zz-evil.pth",
		"/home/alice/.local/lib/python3.11/site-packages/x.pth",
		"/srv/app/.venv/lib/python3.12/site-packages/y.pth",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for _, p := range want {
		f, ok := got[p]
		if !ok {
			t.Errorf("missing %s", p)
			continue
		}
		if f.Category != model.ConfigAttackTool || f.Severity != "high" || f.Line != 1 || !strings.HasPrefix(f.Subject, "import") {
			t.Errorf("%s: %+v", p, f)
		}
		if !strings.Contains(f.Fix, "dist-info/RECORD") || !strings.Contains(f.Why, "uninstalled") {
			t.Errorf("why/fix: %q %q", f.Why, f.Fix)
		}
		if strings.Contains(strings.ToLower(f.Why+f.Fix), "secure") {
			t.Errorf("wording claims security: %q %q", f.Why, f.Fix)
		}
		if len(f.Fingerprint) != 32 || len(f.Why) > model.MaxFieldLen || len(f.Fix) > model.MaxFieldLen || len(f.Title) > model.MaxShortField {
			t.Errorf("field limits: %+v", f)
		}
	}
	if RuleDoc(RulePythonStartupHook) != PythonStartupDoc {
		t.Error("doc link")
	}
	b := model.NewBatch(model.Collector{ID: "linux"}, model.AssetRef{Kind: model.AssetHost, Name: "h"})
	b.ConfigFindings = s
	if err := b.Validate(); err != nil && strings.Contains(err.Error(), "config_findings") {
		t.Errorf("batch validation: %v", err)
	}
}

// A long line is quoted cut short.
func TestPythonStartupFindingClipsLine(t *testing.T) {
	line := "import base64;exec(base64.b64decode('" + strings.Repeat("A", 4000) + "'))"
	f := pythonStartupFinding("/usr/lib/python3.12/site-packages/x.pth", line, 3)
	if len(f.Subject) > maxPthLine+len("…") || f.Line != 3 || !strings.HasPrefix(f.Subject, "import base64") {
		t.Errorf("subject %q line %d", f.Subject, f.Line)
	}
}
