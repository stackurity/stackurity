package linux

import (
	"bytes"
	"io"
	"os"
	"regexp"

	"github.com/stackurity/stackurity/internal/model"
)

// Apache httpd found outside a package manager (the official httpd images
// build it from source into /usr/local/apache2, source builds in
// /usr/local or /opt) is matched against Apache httpd's vulnerabilities by
// the release it reports (internal/intel). Distributions' apache2 and httpd
// packages own their binaries and keep their own advisories.
//
// httpd -v prints "Server version: Apache/2.4.66 (Unix)". The part after
// "Server version: " is compiled into the binary as one string
// (AP_SERVER_BASEVERSION " (" PLATFORM ")"), so in a container image, where
// nothing is run, the version is read from the binary itself.
//
// The platform in parentheses says whose build it is. Apache's own source
// build says "(Unix)" (or "(Win32)"); a vendor's build that backports fixes
// names the vendor ("(Red Hat)" from Red Hat JBoss Core Services, "(Debian)")
// and is reported with the edition "vendor-build", which is not matched.

// httpdVersionLine is the version string compiled into the binary.
var httpdVersionLine = regexp.MustCompile(`Apache/(\d+\.\d+\.\d+) \(([^)\x00\n]{1,64})\)`)

// maxHttpdBinary bounds how much of a binary is read (httpd is under 1 MB
// with its modules built as shared objects, a few MB with them built in).
const maxHttpdBinary = 64 << 20

// httpdEdition reads the edition from the platform httpd reports.
func httpdEdition(platform string) string {
	switch platform {
	case "Unix", "Win32", "Win64", "NetWare", "OS/2":
		return "apache"
	}
	return "vendor-build"
}

// httpdFromOutput reads the version and edition from httpd -v output or
// the binary's strings.
func httpdFromOutput(out []byte) (version, edition string, ok bool) {
	m := httpdVersionLine.FindSubmatch(out)
	if m == nil {
		return "", "", false
	}
	return string(m[1]), httpdEdition(string(m[2])), true
}

// httpdVersionFromBinary reads httpd's version from the binary at bin (a
// host path with symlinks resolved).
func (c *Collector) httpdVersionFromBinary(bin string) (pythonFileVersion, bool) {
	f, err := os.Open(c.path(bin))
	if err != nil {
		return pythonFileVersion{}, false
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return pythonFileVersion{}, false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxHttpdBinary))
	if err != nil {
		return pythonFileVersion{}, false
	}
	// IBM HTTP Server and Oracle HTTP Server are builds of httpd that print
	// their own product names; their binaries can still carry Apache's
	// string, so they are never read as Apache's release.
	for _, other := range [][]byte{[]byte("IBM_HTTP_Server/"), []byte("Oracle-HTTP-Server")} {
		if bytes.Contains(data, other) {
			return pythonFileVersion{}, false
		}
	}
	v, edition, ok := httpdFromOutput(data)
	if !ok {
		return pythonFileVersion{}, false
	}
	return pythonFileVersion{v, model.ConfidenceConfirmed, "binary-strings",
		map[string]string{"version_file": bin, "edition": edition}}, true
}
