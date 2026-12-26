package confcheck

import (
	"path"
	"sort"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// The pyxcp 0.31.1 and 0.31.2 compromise (Socket, 23 Dec 2026; OSV
// MAL-2026-22224). A launcher compiled into the native extension runs on
// import and, after a random delay, downloads a Linux binary over plain
// HTTP, writes it to /tmp/pyxcp-tcg.bin and runs it as python3-config.
// The package itself is matched through OSV and the curated record; this
// rule reports the downloaded binary, which shows the payload ran, and
// stays after the package is removed. A service with systemd's PrivateTmp
// writes it under /tmp/systemd-private-*-<unit>/tmp instead. The file is
// only stat'ed, never read or run.

// RulePyxcpBinary: the binary the compromised pyxcp releases download.
const RulePyxcpBinary = "pyxcp-dropped-binary"

// PyxcpDoc is the how-to every finding of this rule links to.
const PyxcpDoc = "https://stackurity.ai/docs/config-checks#pyxcp-downloaded-binary"

const (
	pyxcpBinaryName = "pyxcp-tcg.bin"
	// maxPrivateTmps bounds the systemd private /tmp folders looked in.
	maxPrivateTmps = 200
)

// pyxcpBinaries reports /tmp/pyxcp-tcg.bin and the same file in systemd's
// per-service private /tmp folders.
func (h *hostFS) pyxcpBinaries() []model.ConfigFinding {
	paths := []string{path.Join("/tmp", pyxcpBinaryName)}
	var private []string
	for _, e := range h.readDir("/tmp") {
		if e.IsDir() && strings.HasPrefix(e.Name(), "systemd-private-") {
			private = append(private, e.Name())
		}
	}
	sort.Strings(private)
	if len(private) > maxPrivateTmps {
		h.problem("/tmp", "has more than 200 systemd private folders; the first were checked for the pyxcp binary")
		private = private[:maxPrivateTmps]
	}
	for _, d := range private {
		paths = append(paths, path.Join("/tmp", d, "tmp", pyxcpBinaryName))
	}
	var out []model.ConfigFinding
	for _, p := range paths {
		if !h.isRegular(p) {
			continue
		}
		why := p + " is the Linux binary the compromised pyxcp releases on PyPI (0.31.1 and 0.31.2, December 2026, " +
			"OSV MAL-2026-22224) download from dl.deployreport.io and run under the name python3-config: it shows " +
			"the payload ran on this server, and it stays after pyxcp is uninstalled."
		fix := "Treat this server as compromised: stop any process named python3-config that is not Python's own " +
			"tool, keep a copy of " + p + " for investigation and delete it, pin pyxcp==0.31.0 and rebuild virtual " +
			"environments and images, block dl.deployreport.io, and rotate every credential the server and its " +
			"users could read, from another machine."
		out = append(out, finding(RulePyxcpBinary, model.ConfigAttackTool, "pyxcp malware binary downloaded on this server",
			"high", p, 0, p, why, fix))
	}
	return out
}
