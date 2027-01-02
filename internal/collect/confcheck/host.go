package confcheck

import (
	"context"
	"sort"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// Host runs the host checks on the filesystem under root ("/" for this
// host): AI coding-agent hooks and MCP start commands in each login
// account's home, the projects directly under it and appDirs (host paths of
// the applications the agent reports), and SSH access for root and for CI
// keys, weak SSH keys and algorithms (sshcrypto.go), known attack tools
// (attacktools.go), Python startup hooks that run
// hidden code (pythonstartup.go), and kernel modules that turn
// local code into root (kernel.go), Shirudo micropatches that are
// archived but not loaded (shirudo.go), and the backdoor the poisoned
// ExtendThemes WordPress notices install (wpfeedbackdoor.go), and PHP
// files planted in WordPress uploads and WP Rocket's config folder
// (wpplantedphp.go), and GitHub
// CLI tokens and Git credentials kept in plain text in each account's
// home (gitcreds.go), and package signing keys their vendor revoked as
// compromised that APT or DNF still trusts (signingkeys.go), and Movable
// Type's installation wizard left in a web root (mtwizard.go), and files
// added to a PaperCut server's lib-ext folder (papercutlibext.go), and Git
// filters that run a script hidden in a .git folder and the files of the
// OtterCandy stealer they install (ottercandy.go), and PAM hooks that run
// a program from a hidden or temporary folder and the files the
// compromised adalflow releases leave (pamexec.go), and the binary the
// compromised pyxcp releases download (pyxcp.go), and files shaped like the
// anacron backdoor's trigger (anacron.go), and the compromised
// nuclei-templates v10.5.6 release and its probes (nucleitemplates.go), and
// the Linux/VC2 botnet's files and start-up entries (vc2botnet.go).
// Nothing is run; files
// are only read.
func Host(ctx context.Context, root string, appDirs []string) *model.ConfigScan {
	h := &hostFS{Root: root}
	accounts := h.accounts()
	var found []model.ConfigFinding
	found = append(found, h.hostHooks(accounts, appDirs)...)
	if ctx.Err() == nil {
		found = append(found, h.sshAccess(accounts, h.rootKeyLogins())...)
	}
	if ctx.Err() == nil {
		found = append(found, h.attackTools(accounts, appDirs)...)
	}
	if ctx.Err() == nil {
		found = append(found, h.pythonStartupHooks(accounts, appDirs)...)
	}
	if ctx.Err() == nil {
		found = append(found, h.wpFeedBackdoor(appDirs)...)
		found = append(found, h.wpPlantedPHP(appDirs)...)
	}
	if ctx.Err() == nil {
		found = append(found, h.mtWizard(accounts, appDirs)...)
		found = append(found, h.paperCutLibExt(appDirs)...)
	}
	if ctx.Err() == nil {
		found = append(found, h.gitFilterLures(accounts, appDirs)...)
	}
	if ctx.Err() == nil {
		found = append(found, h.pamExecHooks()...)
		found = append(found, h.adalFlowFiles(accounts, appDirs)...)
		found = append(found, h.pyxcpBinaries()...)
		found = append(found, h.anacronTriggers()...)
		found = append(found, h.nucleiTemplates(accounts)...)
		found = append(found, h.vc2Botnet()...)
	}
	if ctx.Err() == nil {
		found = append(found, h.plaintextGitTokens(accounts)...)
	}
	if ctx.Err() == nil {
		found = append(found, h.revokedSigningKeys()...)
	}
	if ctx.Err() == nil {
		found = append(found, h.kernelModules()...)
		found = append(found, h.nfsdFindings()...)
		found = append(found, h.shirudo()...)
	}
	out := &model.ConfigScan{Found: dedupe(found), Complete: ctx.Err() == nil && len(h.problems) == 0}
	if ctx.Err() != nil {
		out.Reason = "stopped before every check ran"
	} else if len(h.problems) > 0 {
		out.Reason = clip("not read: "+strings.Join(h.problems, "; "), model.MaxFieldLen)
	}
	return out
}

// Dedupe keeps one finding per fingerprint and bounds the list, most
// severe first, for collectors outside this package (container images).
func Dedupe(in []model.ConfigFinding) []model.ConfigFinding { return dedupe(in) }

// dedupe keeps one finding per fingerprint and bounds the list, most
// severe first.
func dedupe(in []model.ConfigFinding) []model.ConfigFinding {
	rank := map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}
	sort.SliceStable(in, func(i, j int) bool { return rank[in[i].Severity] < rank[in[j].Severity] })
	seen := map[string]bool{}
	out := []model.ConfigFinding{}
	for _, f := range in {
		if seen[f.Fingerprint] || len(out) >= model.MaxConfigFindings {
			continue
		}
		seen[f.Fingerprint] = true
		out = append(out, f)
	}
	return out
}
