package threats

import (
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/collect/apps"
)

// The Movable Type notice tells customers where the agent reads the
// release. Since 0.20.79 (#869) installs in the cgi-bin directories of
// apps.CGIBins are found, so the notice must name each of them as read and
// must not say they are not read.
func TestMovableTypeNoticeNamesCGIBins(t *testing.T) {
	mt, ok := Embedded().Find("movabletype-cve-2026-125615")
	if !ok {
		t.Fatal("movabletype-cve-2026-125615 not in the embedded catalogue")
	}
	var host string
	for _, n := range mt.Needs {
		if n.Connection == "host_agent" {
			host = n.Checks
		}
	}
	if host == "" {
		t.Fatal("no host_agent need")
	}
	for _, dir := range apps.CGIBins {
		if !strings.Contains(host, dir) {
			t.Errorf("host_agent checks do not name %s, which the agent reads: %q", dir, host)
		}
		if strings.Contains(host, dir+" are not read") || strings.Contains(host, dir+" is not read") {
			t.Errorf("host_agent checks say %s is not read: %q", dir, host)
		}
	}
}
