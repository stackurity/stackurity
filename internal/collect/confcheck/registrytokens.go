package confcheck

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// Package registry credentials kept in plain text in a login account's
// home on a server. A publish token there lets whoever reads the file, or
// runs code as the account, publish a new version of every package its
// owner maintains (npm, PyPI) or push an image over the one servers pull
// (Docker): the supply-chain step after a stolen GitHub token (gitcreds.go).
//
// Three files are read in the home of root and of every account that can
// log in:
//
//   - ~/.npmrc: npm login writes "//registry/:_authToken=<token>"; older
//     setups keep "_auth" (base64 user:password) or "_password".
//   - ~/.pypirc: twine and setuptools read "password" from each
//     repository's section (a PyPI API token, pypi-…).
//   - ~/.docker/config.json: docker login stores base64 user:password in
//     "auth" (or an "identitytoken") under "auths" when no credential
//     helper is configured, which is the default on Linux servers.
//
// Only the registry and the account are reported, never the credential.
// A value that names an environment variable (${NPM_TOKEN}) is not stored
// in the file and is not reported.

// Rules for plain-text package registry credentials.
const (
	RuleNPMToken     = "npm-token-plaintext"
	RulePyPIToken    = "pypi-token-plaintext"
	RuleDockerConfig = "docker-registry-auth-plaintext"
)

// registryTokens reports registry credentials in the accounts' homes.
func (h *hostFS) registryTokens(accounts []account) []model.ConfigFinding {
	var out []model.ConfigFinding
	for _, a := range accounts {
		out = append(out, h.npmrcTokens(a)...)
		out = append(out, h.pypircTokens(a)...)
		out = append(out, h.dockerConfigAuths(a)...)
	}
	return out
}

// envReference reports whether a configuration value names an environment
// variable instead of holding the secret (${NPM_TOKEN}, $TOKEN, %TOKEN%).
func envReference(v string) bool {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	return strings.HasPrefix(v, "$") || (len(v) > 2 && strings.HasPrefix(v, "%") && strings.HasSuffix(v, "%"))
}

const registryIncident = " In December 2026 an attacker used a token taken from a developer's Linux machine to reach private code and ship an unreviewed release (1Password); a registry token lets the same attacker publish a package or image directly."

// readCredFile reads one of the files, or nil when it is absent, empty or
// unreadable.
func (h *hostFS) readCredFile(p string) ([]byte, bool) {
	if _, ok := h.regular(p); !ok {
		return nil, false
	}
	data, err := h.read(p, maxCredFile)
	if err != nil || len(data) == 0 {
		return nil, false
	}
	return data, true
}

func (h *hostFS) npmrcTokens(a account) []model.ConfigFinding {
	p := path.Join(a.Home, ".npmrc")
	data, ok := h.readCredFile(p)
	if !ok {
		return nil
	}
	st, _ := h.regular(p)
	var out []model.ConfigFinding
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), maxCredFile)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		key, val, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		if val == "" || envReference(val) {
			continue
		}
		// "//registry.npmjs.org/:_authToken" is scoped to a registry;
		// a bare "_authToken" or "_auth" applies to the default one.
		scope, name := "", key
		if i := strings.LastIndex(key, ":"); i >= 0 && strings.HasPrefix(key, "//") {
			scope, name = key[:i], key[i+1:]
		}
		switch name {
		case "_authToken", "_auth", "_password":
		default:
			continue
		}
		registry := "the default npm registry"
		if scope != "" {
			if u, err := url.Parse("https:" + scope); err == nil && u.Host != "" {
				registry = u.Host
			}
		}
		if seen[registry] {
			continue
		}
		seen[registry] = true
		why := "npm keeps " + a.Name + "'s credential for " + registry + " (" + name + ") in plain text in this file. Anyone who " +
			"reads the file or runs code as " + a.Name + " can publish new versions of every package the token's owner maintains " +
			"until it is revoked." + readableNote(st) + registryIncident
		logout := "delete the line"
		if scope != "" {
			logout = "run npm logout --registry https://" + registry + "/ (or delete the line)"
		}
		fix := "If this server does not publish packages, " + logout + " as " + a.Name + " and revoke the token in the registry's " +
			"account settings. If it must install private packages, use a read-only granular token passed as an environment " +
			"variable (_authToken=${NPM_TOKEN}) and keep the file at mode 0600."
		out = append(out, finding(RuleNPMToken, model.ConfigCI, "npm registry token stored in plain text", credSeverity(st), p, n,
			"npm token for "+registry+" ("+a.Name+")", why, fix))
	}
	return out
}

func (h *hostFS) pypircTokens(a account) []model.ConfigFinding {
	p := path.Join(a.Home, ".pypirc")
	data, ok := h.readCredFile(p)
	if !ok {
		return nil
	}
	st, _ := h.regular(p)
	type section struct {
		name, repository string
		passwordLine     int
	}
	var sections []*section
	var cur *section
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), maxCredFile)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			cur = &section{name: strings.TrimSpace(line[1 : len(line)-1])}
			sections = append(sections, cur)
			continue
		}
		if cur == nil || cur.name == "distutils" {
			continue
		}
		key, val, found := strings.Cut(line, "=")
		if !found {
			key, val, found = strings.Cut(line, ":")
		}
		if !found {
			continue
		}
		key, val = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val)
		switch key {
		case "repository":
			if u, err := url.Parse(val); err == nil && u.Host != "" {
				cur.repository = u.Hostname()
			}
		case "password":
			if val != "" && !envReference(val) && cur.passwordLine == 0 {
				cur.passwordLine = n
			}
		}
	}
	var out []model.ConfigFinding
	for _, s := range sections {
		if s.passwordLine == 0 {
			continue
		}
		where := s.repository
		switch {
		case where == "" && s.name == "pypi":
			where = "upload.pypi.org"
		case where == "" && s.name == "testpypi":
			where = "test.pypi.org"
		case where == "":
			where = "the " + s.name + " repository"
		}
		why := "twine reads " + a.Name + "'s password or API token for " + where + " (section [" + s.name + "]) from this file, " +
			"where it is kept in plain text. Anyone who reads the file or runs code as " + a.Name + " can upload new releases of " +
			"every project the token may publish until it is revoked." + readableNote(st) + registryIncident
		fix := "If this server does not publish packages, delete the password line from [" + s.name + "] and revoke the token in " +
			"the account settings of " + where + ". A release job can use trusted publishing (OIDC) or a project-scoped token " +
			"passed as TWINE_PASSWORD instead, and the file should be at mode 0600."
		out = append(out, finding(RulePyPIToken, model.ConfigCI, "PyPI token stored in plain text", credSeverity(st), p, s.passwordLine,
			"pypi token for "+where+" ("+a.Name+")", why, fix))
	}
	return out
}

// dockerConfig is the part of ~/.docker/config.json that holds credentials.
type dockerConfig struct {
	Auths map[string]struct {
		Auth          string `json:"auth"`
		IdentityToken string `json:"identitytoken"`
		Password      string `json:"password"`
	} `json:"auths"`
}

func (h *hostFS) dockerConfigAuths(a account) []model.ConfigFinding {
	p := path.Join(a.Home, ".docker/config.json")
	data, ok := h.readCredFile(p)
	if !ok {
		return nil
	}
	st, _ := h.regular(p)
	var c dockerConfig
	if json.Unmarshal(data, &c) != nil {
		return nil
	}
	names := make([]string, 0, len(c.Auths))
	for n := range c.Auths {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []model.ConfigFinding
	seen := map[string]bool{}
	for _, n := range names {
		e := c.Auths[n]
		if strings.TrimSpace(e.Auth) == "" && strings.TrimSpace(e.IdentityToken) == "" && strings.TrimSpace(e.Password) == "" {
			continue // kept by a credential helper
		}
		registry := dockerRegistryHost(n)
		if registry == "" || seen[registry] {
			continue
		}
		seen[registry] = true
		why := "docker login stored " + a.Name + "'s credentials for " + registry + " in this file, base64-encoded but not " +
			"encrypted, as it does when no credential helper is configured. Anyone who reads the file or runs code as " + a.Name +
			" can pull private images and push images over the ones servers deploy until the password or token is revoked." +
			readableNote(st) + registryIncident
		fix := "Run docker logout " + registry + " as " + a.Name + " if this server does not push images, and revoke the token at " +
			registry + ". A server that pulls private images can use a read-only token and a credential helper (credsStore, for " +
			"example docker-credential-pass or the cloud provider's helper), and the file should be at mode 0600."
		out = append(out, finding(RuleDockerConfig, model.ConfigCI, "Docker registry credentials stored in plain text", credSeverity(st), p, 0,
			"docker login for "+registry+" ("+a.Name+")", why, fix))
	}
	return out
}

// dockerRegistryHost is the host name of an "auths" key, which is a host
// ("ghcr.io", "registry:5000") or a URL ("https://index.docker.io/v1/").
func dockerRegistryHost(key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}
	if !strings.Contains(key, "://") {
		key = "https://" + key
	}
	u, err := url.Parse(key)
	if err != nil || u.Host == "" || u.User != nil {
		return ""
	}
	if u.Hostname() == "index.docker.io" {
		return "docker.io"
	}
	return u.Host
}
