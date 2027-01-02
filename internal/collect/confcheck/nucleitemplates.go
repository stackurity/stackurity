package confcheck

import (
	"encoding/json"
	"path"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// The nuclei-templates v10.5.6 compromise (StepSecurity, SafeDep, 1 Jan
// 2027). A pull_request_target workflow in projectdiscovery/nuclei-templates
// ran a pull request's script, which printed a maintainer's token to a
// public Actions log. With it, v10.5.6 was published at 04:44 UTC on
// 1 January 2027 and signed by the project's own signing workflow, so
// Nuclei took its templates as official. Seven new templates under
// code/probes/ collect environment variables and cloud, Kubernetes and CI
// credentials; neo-worker-probe-2.yaml posts them to an oast.pro host.
// Nuclei runs code templates only with -code. The tag was deleted at 06:12
// UTC, but nuclei's automatic template update may have installed it
// meanwhile, and an update does not delete files a release removed.
//
// One rule, from files only (nothing is run):
//
//   - nuclei-templates-v1056: one of the seven template files in the
//     code/probes folder of a Nuclei templates folder, or Nuclei's
//     templates state saying v10.5.6 is installed. The folders looked at
//     are the ones Nuclei uses: ~/nuclei-templates (before Nuclei's XDG
//     layout), ~/.local/share/nuclei/nuclei-templates,
//     /usr/local/share/nuclei/nuclei-templates and
//     /usr/share/nuclei/nuclei-templates, and the folder named in each
//     home's ~/.local/state/nuclei/templates.json or the older
//     ~/.config/nuclei/.templates-config.json.

// RuleNucleiTemplatesV1056: the compromised nuclei-templates release, or
// its credential-stealing probes, on a server.
const RuleNucleiTemplatesV1056 = "nuclei-templates-v1056"

// NucleiTemplatesDoc is the how-to every finding of this rule links to.
const NucleiTemplatesDoc = "https://stackurity.ai/docs/config-checks#nuclei-templates-v1056"

// nucleiBadVersion is the compromised nuclei-templates release.
const nucleiBadVersion = "v10.5.6"

// NucleiV1056Probes are the template files v10.5.6 added under code/probes.
var NucleiV1056Probes = []string{
	"neo-worker-probe-2.yaml",
	"neo-ci-probe-2471.yaml",
	"neo-ci-probe-2472.yaml",
	"verify-env-2471-233ee84b.yaml",
	"verify-rce-2471-972b4a47.yaml",
	"vv5113-worker-probe.yaml",
	"vv5113-worker-probe2.yaml",
}

// maxNucleiState bounds a Nuclei templates state file read.
const maxNucleiState = 256 << 10

// nucleiState is the part of Nuclei's templates state file read here.
type nucleiState struct {
	Dir     string `json:"nuclei-templates-directory"`
	Version string `json:"nuclei-templates-version"`
}

// nucleiTemplates reports the v10.5.6 probes in each Nuclei templates
// folder, and state files that record v10.5.6 as installed.
func (h *hostFS) nucleiTemplates(accounts []account) []model.ConfigFinding {
	var out []model.ConfigFinding
	dirs := []string{"/usr/local/share/nuclei/nuclei-templates", "/usr/share/nuclei/nuclei-templates"}
	for _, a := range accounts {
		dirs = append(dirs, path.Join(a.Home, "nuclei-templates"), path.Join(a.Home, ".local", "share", "nuclei", "nuclei-templates"))
		for _, p := range []string{path.Join(a.Home, ".local", "state", "nuclei", "templates.json"),
			path.Join(a.Home, ".config", "nuclei", ".templates-config.json")} {
			st, ok := h.nucleiState(p)
			if !ok {
				continue
			}
			if st.Dir != "" && path.IsAbs(st.Dir) {
				dirs = append(dirs, path.Clean(st.Dir))
			}
			if strings.TrimSpace(st.Version) == nucleiBadVersion {
				why := p + " records nuclei-templates " + nucleiBadVersion + " as installed. That release (1 January 2027) " +
					"was published with a token stolen from ProjectDiscovery's CI and signed by the project's own key. Its " +
					"code/probes templates collect environment variables and cloud, Kubernetes and CI credentials and send " +
					"them to an oast.pro host when Nuclei runs with -code."
				out = append(out, finding(RuleNucleiTemplatesV1056, model.ConfigAttackTool,
					"Compromised nuclei-templates v10.5.6 installed", "high", p, 0, "nuclei-templates "+nucleiBadVersion,
					why, nucleiFix(st.Dir)))
			}
		}
	}
	seen := map[string]bool{}
	for _, d := range dirs {
		if seen[d] {
			continue
		}
		seen[d] = true
		probes := path.Join(d, "code", "probes")
		for _, name := range NucleiV1056Probes {
			p := path.Join(probes, name)
			if !h.isRegular(p) {
				continue
			}
			why := p + " is one of the seven templates the compromised nuclei-templates " + nucleiBadVersion + " release " +
				"(1 January 2027) added. They carry ProjectDiscovery's valid signature, so Nuclei runs them as official " +
				"templates. With -code they collect environment variables and cloud, Kubernetes and CI credentials; " +
				"neo-worker-probe-2.yaml sends them to an oast.pro host. Updating the templates does not delete them."
			out = append(out, finding(RuleNucleiTemplatesV1056, model.ConfigAttackTool,
				"nuclei-templates v10.5.6 credential-stealing probe", "high", p, 0, name+" in "+probes, why, nucleiFix(d)))
		}
	}
	return out
}

// nucleiState reads a Nuclei templates state file.
func (h *hostFS) nucleiState(p string) (nucleiState, bool) {
	var st nucleiState
	data, err := h.read(p, maxNucleiState)
	if err != nil || data == nil || json.Unmarshal(data, &st) != nil {
		return st, false
	}
	return st, true
}

// nucleiFix is the fix for a finding in templates folder dir ("" when the
// state file names none).
func nucleiFix(dir string) string {
	where := "the templates folder"
	if dir != "" {
		where = dir
	}
	return "Delete code/probes in " + where + " and move to nuclei-templates v10.5.5 or a later clean release (nuclei -tv " +
		"shows the version); run Nuclei with -duc and without -code until ProjectDiscovery confirms a new signing key. " +
		"If Nuclei ran with -code on v10.5.6, rotate every credential this server and its CI jobs could read (cloud " +
		"keys, Kubernetes tokens, CI secrets) and treat saved scan results as secret."
}
