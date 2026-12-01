package confcheck

import (
	"strconv"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// The kernel NFS server (nfsd) with NFSv4.1 or 4.2 sessions turned on. In
// November 2026 NFS2Root (CVE-2026-99362) showed that a client reaching
// TCP port 2049 can write past a session's reply buffer in nfsd4_sequence()
// and become root, with no login. The bug is in every kernel since 3.16
// that lacks the fix (5.10.275, 5.15.226, 6.1.193, 6.6.163, 6.12.117,
// 6.18.61, 7.3.2). The kernel package's CVE finding says whether the
// installed kernel has the fix; this check says where the vulnerable code
// is actually serving, which is where the attack works.
//
// Only /proc/fs/nfsd is read: it exists while the nfsd file system is
// mounted, "versions" lists the protocol versions nfsd serves ("-2 +3 +4
// +4.1 +4.2") and "threads" how many server threads run (0: stopped).
// Images and mounted roots without /proc report nothing.

// RuleKernelNFSD: nfsd is running with NFSv4.1 or 4.2 sessions.
const RuleKernelNFSD = "kernel-nfsd-v4-sessions"

// nfsdState is what /proc/fs/nfsd says. ok is false when nfsd is not
// serving NFSv4.1 or 4.2 (or it cannot be told).
type nfsdState struct {
	versions []string // the enabled 4.x minor versions, "4.1", "4.2"
	threads  int      // -1 when unknown
	release  string
}

func (h *hostFS) nfsd() (nfsdState, bool) {
	s := nfsdState{threads: -1}
	v, err := h.read("/proc/fs/nfsd/versions", 4096)
	if err != nil {
		return s, false
	}
	v4 := false
	for _, f := range strings.Fields(string(v)) {
		switch f {
		case "+4":
			v4 = true
		case "+4.1", "+4.2":
			s.versions = append(s.versions, f[1:])
		}
	}
	if !v4 || len(s.versions) == 0 {
		return s, false
	}
	if t, err := h.read("/proc/fs/nfsd/threads", 64); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(t))); err == nil {
			s.threads = n
		}
	}
	if s.threads == 0 {
		return s, false // the file system is mounted but the server is stopped
	}
	rel, _ := h.read("/proc/sys/kernel/osrelease", 4096)
	if r := strings.TrimSpace(string(rel)); r != "" && !strings.ContainsAny(r, "/ \t") {
		s.release = r
	}
	return s, true
}

// nfsdFindings reports nfsd serving NFSv4.1 or 4.2 sessions.
func (h *hostFS) nfsdFindings() []model.ConfigFinding {
	s, ok := h.nfsd()
	if !ok {
		return nil
	}
	vers := "NFSv" + strings.Join(s.versions, " and NFSv")
	subject := "nfsd serving " + vers
	if s.release != "" {
		subject += " on kernel " + s.release
	}
	why := "The kernel NFS server is running here with " + vers + " sessions (/proc/fs/nfsd/versions)"
	if s.threads > 0 {
		why += ", " + strconv.Itoa(s.threads) + " server threads"
	}
	why += ". NFS2Root (CVE-2026-99362, Nov 2026) lets anyone who reaches TCP port 2049 become root on a kernel without " +
		"the fix, with no login: it is in every kernel since 3.16 older than 5.10.275, 5.15.226, 6.1.193, 6.6.163, 6.12.117, " +
		"6.18.61 or 7.3.2. The kernel package's CVE-2026-99362 finding says whether this server's kernel has the fix."
	fix := "Install your distribution's kernel update with the CVE-2026-99362 fix and reboot into it. Until then, allow TCP " +
		"port 2049 only from the NFS clients that need it, or, if no client needs NFSv4.1 or 4.2, set vers4.1=n and vers4.2=n " +
		"under [nfsd] in /etc/nfs.conf and restart nfs-server. If nothing uses NFS here, stop and disable nfs-server. " +
		"Once the fixed kernel runs and port 2049 is limited, dismiss this finding with a note."
	return []model.ConfigFinding{finding(RuleKernelNFSD, model.ConfigKernel, "Kernel NFS server runs NFSv4.1 sessions (NFS2Root)",
		"medium", "/proc/fs/nfsd/versions", 0, subject, why, fix)}
}
