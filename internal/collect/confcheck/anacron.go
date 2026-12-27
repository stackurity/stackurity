package confcheck

import (
	"path"
	"sort"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// The anacron backdoor (CVE-2026-159651; oss-security, 24 Dec 2026). Debian's
// anacron 2.3-46 to 2.3-53 hid code that runs a 4096-byte /tmp/anacron-XXXXXXX
// file as root when its SHA-256 matches a hard-coded value. The package is
// matched through the Debian and Ubuntu advisories; this rule reports a file
// of that name and size in /tmp, which is how a local user would trigger the
// backdoor and which nothing else is known to write. The hash is not
// published, so the file is only stat'ed, never read or run.

// RuleAnacronTrigger: a file shaped like the anacron backdoor's trigger.
const RuleAnacronTrigger = "anacron-backdoor-trigger"

// AnacronDoc is the how-to every finding of this rule links to.
const AnacronDoc = "https://stackurity.ai/docs/config-checks#anacron-backdoor-trigger-file"

const (
	anacronTriggerSize = 4096
	// maxAnacronTriggers bounds the findings one scan reports.
	maxAnacronTriggers = 10
)

// isAnacronTriggerName reports whether name is anacron- followed by the
// letters and digits a temporary-file suffix uses.
func isAnacronTriggerName(name string) bool {
	suffix, ok := strings.CutPrefix(name, "anacron-")
	if !ok || len(suffix) == 0 || len(suffix) > 16 {
		return false
	}
	for _, c := range suffix {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// anacronTriggers reports regular files /tmp/anacron-* of exactly 4096 bytes.
func (h *hostFS) anacronTriggers() []model.ConfigFinding {
	var names []string
	for _, e := range h.readDir("/tmp") {
		if isAnacronTriggerName(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out []model.ConfigFinding
	for _, n := range names {
		p := path.Join("/tmp", n)
		st, ok := h.regular(p)
		if !ok || st.Size() != anacronTriggerSize {
			continue
		}
		if len(out) == maxAnacronTriggers {
			h.problem("/tmp", "has more than 10 files shaped like the anacron backdoor's trigger; the first 10 were reported")
			break
		}
		why := p + " is a 4096-byte /tmp/anacron-* file, the shape of the file the anacron backdoor (CVE-2026-159651, " +
			"anacron 2.3-46 to 2.3-53) runs as root when its hash matches: a local user may have staged it to become root. " +
			"Nothing else is known to write such a file; its content was not read."
		fix := "Update anacron (Debian 2.3-53.1 or later, Ubuntu 2.3-50ubuntu1.1 or later), keep a copy of " + p +
			" for investigation and delete it, find which account owns it, and, if anacron was an affected version, " +
			"treat the server as compromised and check for new root-owned files, accounts and keys."
		out = append(out, finding(RuleAnacronTrigger, model.ConfigAttackTool, "anacron backdoor trigger file in /tmp",
			"high", p, 0, p, why, fix))
	}
	return out
}
