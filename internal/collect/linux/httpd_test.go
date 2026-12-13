package linux

import (
	"context"
	"strings"
	"testing"
)

// httpdBinary is the part of an httpd binary that matters: the version and
// platform are compiled in as one string, among others that mention
// Apache/ in paths and messages.
func httpdBinary(more ...string) string {
	s := "\x7fELF\x00/usr/local/apache2/conf/httpd.conf\x00Apache/\x00"
	for _, m := range more {
		s += m + "\x00"
	}
	return s + "\x00httpd (pid %d) already running\x00"
}

func TestHttpdFromOutput(t *testing.T) {
	for out, want := range map[string][2]string{
		"Server version: Apache/2.4.71 (Unix)\nServer built:   Nov 12 2026\n": {"2.4.71", "apache"},
		"Server version: Apache/2.4.57 (Red Hat)\n":                           {"2.4.57", "vendor-build"},
		"Server version: Apache/2.4.62 (Debian)\n":                            {"2.4.62", "vendor-build"},
	} {
		v, ed, ok := httpdFromOutput([]byte(out))
		if !ok || v != want[0] || ed != want[1] {
			t.Errorf("%q: %q %q %v, want %v", out, v, ed, ok, want)
		}
	}
	if _, _, ok := httpdFromOutput([]byte("Server version: IBM_HTTP_Server/9.0.5.20 (Unix)\n")); ok {
		t.Error("IBM HTTP Server read as Apache httpd")
	}
}

// The official httpd images build httpd from source into /usr/local/apache2:
// no package owns it, and in an image nothing is run, so the version comes
// from the binary's strings.
func TestImageHttpdFromBinary(t *testing.T) {
	for name, tc := range map[string]struct {
		strs             []string
		version, edition string
	}{
		"official image": {[]string{"Apache/2.4.71 (Unix)"}, "2.4.71", "apache"},
		"vendor build":   {[]string{"Apache/2.4.57 (Red Hat)"}, "2.4.57", "vendor-build"},
		"ibm":            {[]string{"IBM_HTTP_Server/9.0.5.20", "Apache/2.4.12 (Unix)"}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := officialRuntimeRoot(t, "usr/local/apache2/bin/httpd", "", "")
			r.file("usr/local/apache2/bin/httpd", httpdBinary(tc.strs...), 0o755)
			got, _ := runtimes(t, imageCollector(r.root, nil))
			o := onlyRuntime(t, got, "apache-http-server")
			if tc.version == "" {
				if o.Version != "" {
					t.Errorf("read as Apache httpd %s: %+v", o.Version, o)
				}
				return
			}
			if o.Purl != "pkg:generic/apache-http-server@"+tc.version || o.Evidence["detected_by"] != "binary-strings" ||
				o.Evidence["edition"] != tc.edition || o.Evidence["version_file"] != "/usr/local/apache2/bin/httpd" ||
				o.Evidence["install"] != "unmanaged" {
				t.Errorf("httpd = %+v", o)
			}
		})
	}
}

// A distribution's httpd is owned by its package and is not reported again.
func TestHttpdOwnedByPackage(t *testing.T) {
	r := officialRuntimeRoot(t, "usr/sbin/httpd", "", "")
	r.file("usr/sbin/httpd", httpdBinary("Apache/2.4.62 (Unix)"), 0o755)
	r.file("var/lib/dpkg/info/apache2-bin:amd64.list", "/.\n/usr/sbin/httpd\n", 0o644)
	got, _ := runtimes(t, imageCollector(r.root, nil))
	for _, o := range got {
		if strings.HasPrefix(o.Purl, "pkg:generic/apache-http-server") {
			t.Errorf("packaged httpd reported as a runtime: %+v", o)
		}
	}
}

// On a host the binary is run, and the edition comes from what it prints.
func TestHostHttpdVersionOutput(t *testing.T) {
	r := officialRuntimeRoot(t, "usr/local/apache2/bin/httpd", "", "")
	c := fixture(r.root)
	c.RunVersion = func(context.Context, string, []string) ([]byte, error) {
		return []byte("Server version: Apache/2.4.70 (Unix)\nServer built:   Oct  1 2026 10:00:00\n"), nil
	}
	got, _ := runtimes(t, c)
	o := onlyRuntime(t, got, "apache-http-server")
	if o.Purl != "pkg:generic/apache-http-server@2.4.70" || o.Evidence["detected_by"] != "version-output" || o.Evidence["edition"] != "apache" {
		t.Errorf("httpd = %+v", o)
	}
}
