package confcheck

import (
	"bytes"
	"path"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// Movable Type's installation wizard left on a site (CVE-2026-125615).
// Six Apart fixed an unauthenticated OS command injection in mt-wizard.cgi
// on 1 Dec 2026 (Movable Type 9.3.2, 9.0.12 and 8.8.8; Premium 9.3.2,
// 9.0.12 and 2.20) and says it has seen attacks. Every version since 3.3
// is affected, including the branches that get no fix, and CISA added it
// to KEV on 23 Dec 2026. The vendor's workaround is to delete
// mt-wizard.cgi, which only the first installation needs.
//
// Movable Type is unpacked into a web root or cgi-bin, never installed as
// a package, so this looks for the file itself: an mt-wizard.cgi that
// loads MT::App::Wizard, or that sits beside mt.cgi or lib/MT.pm. Only
// directory listings and the first bytes of mt-wizard.cgi are read. The
// file is reported whatever the release, because deleting it is what the
// workaround asks for and a fixed release does not need it either.
// Whether the web server serves it is not checked.

// RuleMTWizard is Movable Type's installation wizard still on the server.
const RuleMTWizard = "movabletype-install-wizard"

// MTWizardDoc is the how-to every finding of this rule links to.
const MTWizardDoc = "https://stackurity.ai/docs/config-checks#movable-type-installation-wizard"

// Bounds of one host's look.
const (
	maxMTDirs        = 5000 // directories listed while looking for installs
	maxMTInstalls    = 200  // installs reported
	mtWizardDepth    = 3    // levels below each starting directory
	mtWizardHeadSize = 4 << 10
)

// mtDefaultRoots are where Movable Type is unpacked when the agent reports
// no application there: the default web roots and CGI directories.
var mtDefaultRoots = []string{"/var/www", "/srv/www", "/usr/lib/cgi-bin", "/usr/local/apache2/cgi-bin", "/var/www/cgi-bin"}

// mtAccountRoots are the folders under a login account's home that shared
// hosting serves.
var mtAccountRoots = []string{"public_html", "www", "htdocs"}

// mtWizard reports each Movable Type installation wizard found under the
// application directories, the default web roots and the accounts' web
// folders.
func (h *hostFS) mtWizard(accounts []account, appDirs []string) []model.ConfigFinding {
	var starts []string
	for _, d := range appDirs {
		starts = append(starts, path.Clean("/"+d))
	}
	starts = append(starts, mtDefaultRoots...)
	for _, a := range accounts {
		for _, r := range mtAccountRoots {
			starts = append(starts, path.Join(a.Home, r))
		}
	}
	var out []model.ConfigFinding
	seen := map[string]int{} // real directory -> shallowest depth listed
	listed := 0
	type dir struct {
		p     string
		depth int
	}
	for _, s := range starts {
		queue := []dir{{s, 0}}
		for len(queue) > 0 {
			d := queue[0]
			queue = queue[1:]
			real, err := h.resolve(d.p)
			if was, ok := seen[real]; err != nil || ok && was <= d.depth {
				continue
			}
			seen[real] = d.depth
			if listed >= maxMTDirs || len(out) >= maxMTInstalls {
				h.problem("web roots", "were not all checked for Movable Type's installation wizard (limit reached)")
				return out
			}
			listed++
			entries := h.readDir(d.p)
			names := map[string]bool{}
			for _, e := range entries {
				names[e.Name()] = true
				if e.IsDir() && d.depth < mtWizardDepth && !strings.HasPrefix(e.Name(), ".") && !mtSkipDir[e.Name()] {
					queue = append(queue, dir{path.Join(d.p, e.Name()), d.depth + 1})
				}
			}
			if names["mt-wizard.cgi"] {
				if f, ok := h.mtWizardFile(d.p, names["mt.cgi"]); ok {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

// mtSkipDir are folders that hold no Movable Type install but can be large.
var mtSkipDir = map[string]bool{"node_modules": true, "vendor": true, "wp-content": true, "wp-includes": true,
	"mt-static": true, "plugins": true, "themes": true, "uploads": true, "cache": true, "logs": true, "log": true}

// mtWizardFile reports dir/mt-wizard.cgi when it is Movable Type's wizard.
func (h *hostFS) mtWizardFile(dir string, hasMTCGI bool) (model.ConfigFinding, bool) {
	p := path.Join(dir, "mt-wizard.cgi")
	if _, ok := h.regular(p); !ok {
		return model.ConfigFinding{}, false
	}
	data, _, _ := h.readHead(p, mtWizardHeadSize)
	loadsWizard := bytes.Contains(data, []byte("MT::App::Wizard"))
	_, hasLib := h.regular(path.Join(dir, "lib", "MT.pm"))
	if !loadsWizard && !hasMTCGI && !hasLib {
		return model.ConfigFinding{}, false
	}
	why := "mt-wizard.cgi is Movable Type's installation wizard. Every Movable Type since 3.3 has an unauthenticated " +
		"OS command injection in it (CVE-2026-125615, exploited, in CISA KEV since 23 Dec 2026); only 9.3.2, 9.0.12, " +
		"8.8.8 and Premium 2.20 or later fix it, and the end-of-life branches get no fix. A site needs it only for " +
		"its first installation."
	fix := "Delete " + p + " (Six Apart's workaround), then upgrade Movable Type to 9.3.2, 9.0.12 or 8.8.8 or later. " +
		"If the site ran a vulnerable release with the wizard reachable, look for files and accounts nobody on your " +
		"team added."
	return finding(RuleMTWizard, model.ConfigCI, "Movable Type installation wizard left on the server", "high", p, 0,
		"mt-wizard.cgi in "+dir, why, fix), true
}
