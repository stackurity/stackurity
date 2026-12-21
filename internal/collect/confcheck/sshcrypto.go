package confcheck

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"path"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// Weak and legacy SSH cryptography on a server. On 2 December 2026 the NSA
// told National Security System owners to accelerate the move to
// post-quantum cryptography, starting with an inventory of where
// quantum-vulnerable algorithms are used; SSH is one of the first places
// named. Before any of that, a server should not still accept what is
// already weak today: DSA keys, RSA keys under 2048 bits, and the CBC
// ciphers, SHA-1 key exchanges and MD5 MACs that sshd turns off by default
// but a hardening guide or an old client sometimes turns back on. Only
// public keys (authorized_keys and the host keys' .pub files) and
// sshd_config are read; private host keys never are.

// SSH cryptography rules.
const (
	RuleSSHWeakKey     = "ssh-key-weak"
	RuleSSHWeakHostKey = "ssh-host-key-weak"
	RuleSSHLegacyAlgos = "ssh-legacy-algorithms"
	RuleSSHNoPQKex     = "ssh-kex-no-post-quantum"
)

// minRSABits: NIST SP 800-131A has disallowed RSA under 2048 bits for
// signatures since 2014.
const minRSABits = 2048

// rsaBits is the modulus size of an ssh-rsa public key blob (string
// "ssh-rsa", mpint e, mpint n), or 0 when the blob is not one.
func rsaBits(raw []byte) int {
	typ, rest, ok := sshString(raw)
	if !ok || string(typ) != "ssh-rsa" {
		return 0
	}
	if _, rest, ok = sshString(rest); !ok {
		return 0
	}
	n, _, ok := sshString(rest)
	if !ok {
		return 0
	}
	return new(big.Int).SetBytes(n).BitLen()
}

// sshString reads one length-prefixed string of the SSH wire format.
func sshString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func isDSA(typ string) bool {
	return typ == "ssh-dss" || typ == "ssh-dss-cert-v01@openssh.com"
}

// weakKeyFinding reports an authorized key of account a that uses DSA or
// an RSA modulus under 2048 bits.
func weakKeyFinding(a account, file string, k authKey) (model.ConfigFinding, bool) {
	switch {
	case isDSA(k.Type):
		return finding(RuleSSHWeakKey, model.ConfigSSH, "DSA key in authorized_keys", "low", file, k.Line, k.subject(),
			"This key for "+a.Name+" is DSA (ssh-dss), which is limited to 1024 bits and SHA-1. OpenSSH stopped accepting DSA "+
				"keys by default in 7.0 and removed DSA in 10.0, so the key works only where sshd was told to accept it, "+
				"and stops working at the next OpenSSH upgrade.",
			"Give the key's owner a new Ed25519 key (ssh-keygen -t ed25519), add it to "+file+", then delete line "+
				fmt.Sprint(k.Line)+"."), true
	case k.Type == "ssh-rsa" && k.Bits > 0 && k.Bits < minRSABits:
		why := fmt.Sprintf("This key for %s is %d-bit RSA. NIST has disallowed RSA under %d bits for signatures since 2014, "+
			"and 1024-bit RSA is within reach of a well-funded attacker.", a.Name, k.Bits, minRSABits)
		if k.Bits < 1024 {
			why += " OpenSSH 9.1 and later refuse RSA keys under 1024 bits by default, so it may no longer log in at all."
		}
		return finding(RuleSSHWeakKey, model.ConfigSSH, fmt.Sprintf("%d-bit RSA key in authorized_keys", k.Bits), "medium", file,
			k.Line, k.subject(), why,
			"Give the key's owner a new Ed25519 key (ssh-keygen -t ed25519) or RSA of 3072 bits or more, add it to "+file+
				", then delete line "+fmt.Sprint(k.Line)+"."), true
	}
	return model.ConfigFinding{}, false
}

// defaultHostKeys are the host keys sshd loads when sshd_config names none
// (OpenSSH 7.0 and later; DSA is not among them).
var defaultHostKeys = []string{"/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ecdsa_key", "/etc/ssh/ssh_host_ed25519_key"}

// weakHostKeys reports host keys sshd loads that are DSA or short RSA, from
// their public halves (<key>.pub).
func (h *hostFS) weakHostKeys(cfg sshdConfig) []model.ConfigFinding {
	type hk struct {
		path, file string
		line       int
	}
	var keys []hk
	for _, v := range cfg.hostKeys {
		p := v.Value
		if !path.IsAbs(p) {
			p = path.Join("/etc/ssh", p)
		}
		keys = append(keys, hk{path.Clean(p), v.File, v.Line})
	}
	if len(cfg.hostKeys) == 0 {
		for _, p := range defaultHostKeys {
			keys = append(keys, hk{path: p})
		}
	}
	var out []model.ConfigFinding
	seen := map[string]bool{}
	for _, k := range keys {
		pub := k.path + ".pub"
		if seen[pub] {
			continue
		}
		seen[pub] = true
		data, _ := h.read(pub, 64<<10)
		parsed := parseAuthorizedKeys(data)
		if len(parsed) == 0 {
			continue
		}
		pk := parsed[0]
		where := "sshd loads it by default"
		if k.file != "" {
			where = fmt.Sprintf("HostKey in %s:%d loads it", k.file, k.line)
		}
		switch {
		case isDSA(pk.Type):
			out = append(out, finding(RuleSSHWeakHostKey, model.ConfigSSH, "sshd offers a DSA host key", "low", pub, 0,
				pk.Fingerprint,
				"The host key "+k.path+" is DSA (1024 bits, SHA-1) and "+where+". Clients use the host key to check they "+
					"reached this server; OpenSSH clients no longer accept DSA, and a client that still does gets a weak check.",
				"Remove the HostKey line for "+k.path+" and reload sshd; the server keeps its Ed25519 and ECDSA host keys."))
		case pk.Type == "ssh-rsa" && pk.Bits > 0 && pk.Bits < minRSABits:
			out = append(out, finding(RuleSSHWeakHostKey, model.ConfigSSH, fmt.Sprintf("sshd offers a %d-bit RSA host key", pk.Bits),
				"medium", pub, 0, pk.Fingerprint,
				fmt.Sprintf("The host key %s is %d-bit RSA and %s. Clients use the host key to check they reached this server, "+
					"and RSA under %d bits no longer gives that check the strength it needs.", k.path, pk.Bits, where, minRSABits),
				"Replace it (ssh-keygen -t rsa -b 3072 -f "+k.path+") or drop its HostKey line and rely on the Ed25519 key, "+
					"then reload sshd. Clients that saved the old key will warn once that it changed."))
		}
	}
	return out
}

// legacySSH are algorithms current OpenSSH turns off by default because
// they are weak: CBC and RC4 ciphers, SHA-1 key exchanges, MD5 and
// truncated MACs, DSA, and RSA signatures with SHA-1 ("ssh-rsa" as a
// signature algorithm).
var legacySSH = map[string]bool{
	"3des-cbc": true, "aes128-cbc": true, "aes192-cbc": true, "aes256-cbc": true, "blowfish-cbc": true, "cast128-cbc": true,
	"arcfour": true, "arcfour128": true, "arcfour256": true, "rijndael-cbc@lysator.liu.se": true,
	"diffie-hellman-group1-sha1": true, "diffie-hellman-group14-sha1": true, "diffie-hellman-group-exchange-sha1": true,
	"hmac-md5": true, "hmac-md5-96": true, "hmac-sha1-96": true, "hmac-md5-etm@openssh.com": true,
	"hmac-md5-96-etm@openssh.com": true, "hmac-sha1-96-etm@openssh.com": true,
	"ssh-dss": true, "ssh-dss-cert-v01@openssh.com": true, "ssh-rsa": true, "ssh-rsa-cert-v01@openssh.com": true,
}

// algoKeywords are the sshd_config settings that list algorithms, with
// the spelling sshd's manual uses.
var algoKeywords = []struct{ key, name string }{
	{"ciphers", "Ciphers"}, {"kexalgorithms", "KexAlgorithms"}, {"macs", "MACs"},
	{"hostkeyalgorithms", "HostKeyAlgorithms"}, {"pubkeyacceptedalgorithms", "PubkeyAcceptedAlgorithms"},
	{"pubkeyacceptedkeytypes", "PubkeyAcceptedKeyTypes"}, {"casignaturealgorithms", "CASignatureAlgorithms"},
	{"hostbasedacceptedalgorithms", "HostbasedAcceptedAlgorithms"},
}

// pqKex are the hybrid post-quantum key exchanges OpenSSH offers.
var pqKex = map[string]bool{"mlkem768x25519-sha256": true, "sntrup761x25519-sha512": true,
	"sntrup761x25519-sha512@openssh.com": true}

// legacyAlgorithms reports sshd settings that turn legacy algorithms back
// on, and a KexAlgorithms list that leaves out every post-quantum key
// exchange.
func legacyAlgorithms(cfg sshdConfig) []model.ConfigFinding {
	var out []model.ConfigFinding
	for _, kw := range algoKeywords {
		v, ok := cfg.values[kw.key]
		if !ok || strings.HasPrefix(v.Value, "-") {
			continue // "-" only removes algorithms
		}
		mode, list := "", v.Value
		if strings.HasPrefix(list, "+") || strings.HasPrefix(list, "^") {
			mode, list = list[:1], list[1:]
		}
		names := strings.Split(list, ",")
		var weak []string
		hasPQ := false
		for _, n := range names {
			n = strings.TrimSpace(n)
			if legacySSH[n] {
				weak = append(weak, n)
			}
			hasPQ = hasPQ || pqKex[n]
		}
		subject := kw.name + " " + v.Value
		if len(weak) > 0 {
			out = append(out, finding(RuleSSHLegacyAlgos, model.ConfigSSH, "Legacy algorithms turned on in "+kw.name, "low", v.File, v.Line, subject,
				kw.name+" turns on "+strings.Join(weak, ", ")+", which current OpenSSH leaves off because "+legacyWhy(weak)+
					". A connection that agrees on one of them is less protected than sshd's defaults give.",
				"Remove "+strings.Join(weak, ", ")+" from "+kw.name+" in "+v.File+" and reload sshd; update the clients or "+
					"devices that still need them."))
		}
		if kw.key == "kexalgorithms" && mode == "" && !hasPQ {
			out = append(out, finding(RuleSSHNoPQKex, model.ConfigSSH, "SSH key exchange has no post-quantum option", "info",
				v.File, v.Line, subject,
				"KexAlgorithms replaces sshd's defaults with a list that has no post-quantum key exchange, so every session "+
					"uses a classical one, even with clients that support ML-KEM. Traffic recorded today could be decrypted "+
					"once a large quantum computer exists. The NSA's 2 December 2026 advisory asks for SSH to be inventoried "+
					"and moved to post-quantum key exchange.",
				"Put mlkem768x25519-sha256 (OpenSSH 9.9 or later) or sntrup761x25519-sha512@openssh.com (8.5 or later) first in "+
					"KexAlgorithms in "+v.File+", or remove the line to use OpenSSH's defaults, then reload sshd."))
		}
	}
	return out
}

// legacyWhy says what is wrong with the listed algorithms, by kind.
func legacyWhy(names []string) string {
	var why []string
	add := func(s string) {
		for _, w := range why {
			if w == s {
				return
			}
		}
		why = append(why, s)
	}
	for _, n := range names {
		switch {
		case strings.Contains(n, "-cbc"):
			add("CBC mode is open to plaintext-recovery attacks")
		case strings.HasPrefix(n, "arcfour"):
			add("RC4 is broken")
		case strings.HasPrefix(n, "diffie-hellman"):
			add("SHA-1 key exchange is deprecated")
		case strings.HasPrefix(n, "hmac-"):
			add("MD5 and truncated MACs are weak")
		case strings.HasPrefix(n, "ssh-dss"):
			add("DSA is limited to 1024 bits and SHA-1")
		case strings.HasPrefix(n, "ssh-rsa"):
			add("ssh-rsa signs with SHA-1, which has practical collisions")
		}
	}
	return strings.Join(why, "; ")
}
