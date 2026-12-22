package confcheck

import (
	"encoding/json"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"go.yaml.in/yaml/v3"

	"github.com/stackurity/stackurity/internal/model"
)

// Publish and private-repository credentials of the Rust, Ruby and PHP
// package managers kept in plain text in a login account's home on a
// server, next to the npm, PyPI and Docker ones (registrytokens.go):
//
//   - ~/.cargo/credentials.toml (and the older ~/.cargo/credentials):
//     cargo login writes the crates.io token under [registry] and other
//     registries' under [registries.<name>].
//   - ~/.gem/credentials: gem signin writes :rubygems_api_key (and named
//     keys), and one key per gem server URL.
//   - ~/.config/composer/auth.json and ~/.composer/auth.json: Composer's
//     global auth file, http-basic passwords and github-oauth, gitlab-token,
//     gitlab-oauth, bitbucket-oauth and bearer tokens, one per host. On PHP
//     servers it is often written to reach private packages and GitHub.
//
// Only the registry or host and the account are reported, never the
// credential.

// Rules for plain-text Rust, Ruby and PHP package manager credentials.
const (
	RuleCargoToken   = "cargo-token-plaintext"
	RuleRubyGemsKey  = "rubygems-key-plaintext"
	RuleComposerAuth = "composer-auth-plaintext"
)

// maxCredEntries bounds the findings one file gives.
const maxCredEntries = 20

// langRegistryTokens reports Cargo, RubyGems and Composer credentials in
// the accounts' homes.
func (h *hostFS) langRegistryTokens(accounts []account) []model.ConfigFinding {
	var out []model.ConfigFinding
	for _, a := range accounts {
		out = append(out, h.cargoTokens(a)...)
		out = append(out, h.gemCredentials(a)...)
		out = append(out, h.composerAuth(a)...)
	}
	return out
}

type cargoRegistry struct {
	Token     string `toml:"token"`
	SecretKey string `toml:"secret-key"`
}

func (r cargoRegistry) set() bool {
	return strings.TrimSpace(r.Token) != "" || strings.TrimSpace(r.SecretKey) != ""
}

func (h *hostFS) cargoTokens(a account) []model.ConfigFinding {
	var out []model.ConfigFinding
	for _, name := range []string{".cargo/credentials.toml", ".cargo/credentials"} {
		p := path.Join(a.Home, name)
		data, ok := h.readCredFile(p)
		if !ok {
			continue
		}
		st, _ := h.regular(p)
		var c struct {
			Registry   cargoRegistry            `toml:"registry"`
			Registries map[string]cargoRegistry `toml:"registries"`
		}
		if _, err := toml.Decode(string(data), &c); err != nil {
			continue
		}
		var regs []string
		if c.Registry.set() {
			regs = append(regs, "crates.io")
		}
		var named []string
		for n, r := range c.Registries {
			if r.set() {
				named = append(named, n)
			}
		}
		sort.Strings(named)
		for _, n := range named {
			regs = append(regs, "the "+clip(n, 64)+" registry")
		}
		for i, reg := range regs {
			if i >= maxCredEntries {
				break
			}
			why := "cargo login keeps " + a.Name + "'s token for " + reg + " in plain text in this file. Anyone who reads " +
				"the file or runs code as " + a.Name + " can publish new versions of every crate the token may publish, or " +
				"yank them, until it is revoked." + readableNote(st) + registryIncident
			fix := "If this server does not publish crates, run cargo logout (cargo logout --registry <name> for another " +
				"registry) as " + a.Name + " and revoke the token in the registry's account settings. A release job can use " +
				"crates.io trusted publishing or pass the token as CARGO_REGISTRY_TOKEN, or configure a credential-provider " +
				"that does not write it to disk; keep the file at mode 0600."
			out = append(out, finding(RuleCargoToken, model.ConfigCI, "Cargo registry token stored in plain text", credSeverity(st), p, 0,
				"cargo token for "+reg+" ("+a.Name+")", why, fix))
		}
	}
	return out
}

func (h *hostFS) gemCredentials(a account) []model.ConfigFinding {
	p := path.Join(a.Home, ".gem/credentials")
	data, ok := h.readCredFile(p)
	if !ok {
		return nil
	}
	st, _ := h.regular(p)
	var m map[string]any
	if yaml.Unmarshal(data, &m) != nil {
		return nil
	}
	hosts := map[string]bool{}
	for k, v := range m {
		s, isStr := v.(string)
		if !isStr || strings.TrimSpace(s) == "" || envReference(s) {
			continue
		}
		switch {
		case strings.HasPrefix(k, ":"):
			// :rubygems_api_key and named keys (gem push --key) are for
			// rubygems.org unless the gem's own host is set.
			hosts["rubygems.org"] = true
		default:
			if u, err := url.Parse(k); err == nil && u.Host != "" && u.User == nil {
				hosts[clip(u.Host, 120)] = true
			}
		}
	}
	var out []model.ConfigFinding
	for i, host := range sortedKeys(hosts) {
		if i >= maxCredEntries {
			break
		}
		why := "gem keeps " + a.Name + "'s API key for " + host + " in plain text in this file. Anyone who reads the file " +
			"or runs code as " + a.Name + " can push new versions of every gem the key may push, or yank them, until it is " +
			"revoked." + readableNote(st) + registryIncident
		fix := "If this server does not publish gems, run gem signout as " + a.Name + " (or delete the key's line) and revoke " +
			"the key in the account settings of " + host + ". A release job can use RubyGems trusted publishing or pass a " +
			"scoped key as GEM_HOST_API_KEY; keep the file at mode 0600."
		out = append(out, finding(RuleRubyGemsKey, model.ConfigCI, "RubyGems API key stored in plain text", credSeverity(st), p, 0,
			"gem key for "+host+" ("+a.Name+")", why, fix))
	}
	return out
}

// composerKinds are the sections of Composer's auth.json that hold a
// credential per host.
var composerKinds = []string{"http-basic", "github-oauth", "gitlab-token", "gitlab-oauth", "bitbucket-oauth", "bearer", "forgejo-token"}

// composerSecret reports whether an auth.json entry holds a credential: a
// non-empty string (a token) or an object with a password, token or secret.
func composerSecret(raw json.RawMessage) bool {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s) != ""
	}
	var o map[string]any
	if json.Unmarshal(raw, &o) != nil {
		return false
	}
	for _, k := range []string{"password", "token", "consumer-secret", "access-token"} {
		if v, ok := o[k].(string); ok && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

func (h *hostFS) composerAuth(a account) []model.ConfigFinding {
	var out []model.ConfigFinding
	for _, name := range []string{".config/composer/auth.json", ".composer/auth.json"} {
		p := path.Join(a.Home, name)
		data, ok := h.readCredFile(p)
		if !ok {
			continue
		}
		st, _ := h.regular(p)
		// Each section on its own: Composer writes a section it emptied as
		// [], and one that is not an object must not hide the others.
		var c map[string]json.RawMessage
		if json.Unmarshal(data, &c) != nil {
			continue
		}
		n := 0
		for _, kind := range composerKinds {
			var section map[string]json.RawMessage
			if json.Unmarshal(c[kind], &section) != nil {
				continue
			}
			hosts := make([]string, 0, len(section))
			for host, v := range section {
				if composerSecret(v) {
					hosts = append(hosts, host)
				}
			}
			sort.Strings(hosts)
			for _, host := range hosts {
				if n >= maxCredEntries {
					break
				}
				n++
				host = clip(host, 120)
				why := "Composer keeps " + a.Name + "'s " + kind + " credential for " + host + " in plain text in this file. " +
					"Anyone who reads the file or runs code as " + a.Name + " can use it to read private packages and " +
					"repositories on " + host + ", and push to them if the token allows, until it is revoked." +
					readableNote(st) + registryIncident
				fix := "Run composer config --global --unset " + kind + "." + host + " as " + a.Name + " and revoke the " +
					"credential at " + host + ". A server that installs private packages can pass a read-only token in the " +
					"COMPOSER_AUTH environment variable of the deploy job instead; keep the file at mode 0600."
				out = append(out, finding(RuleComposerAuth, model.ConfigCI, "Composer credentials stored in plain text", credSeverity(st), p, 0,
					"composer "+kind+" for "+host+" ("+a.Name+")", why, fix))
			}
		}
	}
	return out
}
