package confcheck

import (
	"bufio"
	"bytes"
	"io/fs"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/stackurity/stackurity/internal/model"
)

// GitHub and Git hosting tokens kept in plain text in a login account's
// home on a server. A token there lets whoever reads the file, or runs
// code as the account, read private repositories and push code, tags and
// workflows as its owner until it is revoked. In December 2026 1Password
// reported that an attacker used a GitHub token taken from a developer's
// Linux machine to copy private repositories and ship an unreviewed
// release; GitHub's own May 2026 incident began with a stolen GitHub CLI
// OAuth token.
//
// Two files are read in the home of root and of every account that can
// log in:
//
//   - ~/.config/gh/hosts.yml: the GitHub CLI writes oauth_token there when
//     no system keyring is available, which is the case on most headless
//     servers (gh auth login --insecure-storage does it anywhere).
//   - ~/.git-credentials: Git's "store" credential helper keeps one URL per
//     line, https://user:token@host.
//
// Only the host name and the login are reported, never the token.

// Rules for plain-text Git hosting tokens.
const (
	RuleGHCLIToken     = "gh-cli-token-plaintext"
	RuleGitCredentials = "git-credentials-plaintext"
)

// maxCredFile bounds how much of either file is read.
const maxCredFile = 1 << 20

// ghHost is one host's entry in gh's hosts.yml: the active login's token
// at the top (older gh, and the active account in newer gh) and one entry
// per login under users (gh 2.40 and later).
type ghHost struct {
	OAuthToken string `yaml:"oauth_token"`
	User       string `yaml:"user"`
	Users      map[string]struct {
		OAuthToken string `yaml:"oauth_token"`
	} `yaml:"users"`
}

// plaintextGitTokens reports gh tokens and stored Git credentials in the
// accounts' homes, and package registry credentials (registrytokens.go,
// langtokens.go).
func (h *hostFS) plaintextGitTokens(accounts []account) []model.ConfigFinding {
	var out []model.ConfigFinding
	for _, a := range accounts {
		out = append(out, h.ghHostsTokens(a)...)
		out = append(out, h.gitCredentials(a)...)
	}
	out = append(out, h.registryTokens(accounts)...)
	out = append(out, h.langRegistryTokens(accounts)...)
	return out
}

// othersCanRead reports whether a file's group or other users can read it.
func othersCanRead(st fs.FileInfo) bool { return st != nil && st.Mode().Perm()&0o044 != 0 }

// readableNote is the part of Why about who else can read the file.
func readableNote(st fs.FileInfo) string {
	if othersCanRead(st) {
		return " The file can also be read by other users on this server (mode " + strconv.FormatUint(uint64(st.Mode().Perm()), 8) + ")."
	}
	return ""
}

func credSeverity(st fs.FileInfo) string {
	if othersCanRead(st) {
		return "high"
	}
	return "medium"
}

const tokenIncident = " In December 2026 1Password reported that an attacker used a GitHub token taken from a developer's Linux machine to copy private repositories and ship an unreviewed release."

func (h *hostFS) ghHostsTokens(a account) []model.ConfigFinding {
	p := path.Join(a.Home, ".config/gh/hosts.yml")
	st, ok := h.regular(p)
	if !ok {
		return nil
	}
	data, err := h.read(p, maxCredFile)
	if err != nil || len(data) == 0 {
		return nil
	}
	var hosts map[string]ghHost
	if yaml.Unmarshal(data, &hosts) != nil {
		return nil
	}
	names := make([]string, 0, len(hosts))
	for n := range hosts {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []model.ConfigFinding
	for _, host := range names {
		e := hosts[host]
		logins := map[string]bool{}
		if strings.TrimSpace(e.OAuthToken) != "" {
			logins[e.User] = true
		}
		for login, u := range e.Users {
			if strings.TrimSpace(u.OAuthToken) != "" {
				logins[login] = true
			}
		}
		for _, login := range sortedKeys(logins) {
			who := host
			if login != "" {
				who += " as " + login
			}
			why := "The GitHub CLI (gh) keeps " + a.Name + "'s token for " + who + " in plain text in this file, as it does when no " +
				"system keyring is available. Anyone who reads the file or runs code as " + a.Name + " can use the token to read " +
				"private repositories and push code, tags or workflows until it is revoked." + readableNote(st) + tokenIncident
			fix := "If this server does not need to act on " + host + ", run gh auth logout --hostname " + host + " as " + a.Name +
				" and revoke the token in the account's GitHub settings (Applications). If it does, use a deploy key or a fine-grained " +
				"token limited to the repositories it needs, read-only where possible, and keep the file at mode 0600."
			out = append(out, finding(RuleGHCLIToken, model.ConfigCI, "GitHub CLI token stored in plain text", credSeverity(st), p, 0,
				"gh token for "+who+" ("+a.Name+")", why, fix))
		}
	}
	return out
}

func (h *hostFS) gitCredentials(a account) []model.ConfigFinding {
	p := path.Join(a.Home, ".git-credentials")
	st, ok := h.regular(p)
	if !ok {
		return nil
	}
	data, err := h.read(p, maxCredFile)
	if err != nil || len(data) == 0 {
		return nil
	}
	var out []model.ConfigFinding
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), maxCredFile)
	for n := 1; sc.Scan(); n++ {
		u, err := url.Parse(strings.TrimSpace(sc.Text()))
		if err != nil || u.User == nil || u.Host == "" {
			continue
		}
		name := u.User.Username()
		pw, _ := u.User.Password()
		tokenName := tokenLike(name)
		if pw == "" && !tokenName {
			continue
		}
		who := u.Hostname()
		if name != "" && !tokenName {
			who += " as " + name
		}
		if seen[who] {
			continue
		}
		seen[who] = true
		why := "Git's store credential helper keeps " + a.Name + "'s password or token for " + who + " in plain text in this " +
			"file. Anyone who reads the file or runs code as " + a.Name + " can use it to read private repositories and push " +
			"code, tags or workflows until it is revoked." + readableNote(st) + tokenIncident
		fix := "Revoke the token at " + u.Hostname() + " and delete its line from the file. If this server must pull from the " +
			"repository, use a read-only deploy key or a fine-grained token limited to that repository, and a credential helper " +
			"that does not write the token to disk (git config --global --unset credential.helper)."
		out = append(out, finding(RuleGitCredentials, model.ConfigCI, "Git credentials stored in plain text", credSeverity(st), p, n,
			"git credential for "+who+" ("+a.Name+")", why, fix))
	}
	return out
}

// tokenLike reports whether a URL's user name is itself a token
// (https://ghp_…@github.com), which is then never reported.
func tokenLike(name string) bool {
	for _, p := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return len(name) >= 32 && !strings.ContainsAny(name, " @.")
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
