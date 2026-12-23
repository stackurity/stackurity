package confcheck

import (
	"bufio"
	"bytes"
	"crypto/sha1" //nolint:gosec // OpenPGP v4 fingerprints are defined as SHA-1 (RFC 4880 12.2); not used for security here.
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"path"
	"sort"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
)

// Package signing keys that their vendor has revoked as compromised but
// that APT or DNF on this server still trusts. A package manager installs
// any package signed by a key it trusts, so whoever holds the compromised
// key can sign packages this server will accept: from the vendor's
// repository if they can serve it, and from any repository at all when
// the key sits in APT's global trust store (/etc/apt/trusted.gpg and
// /etc/apt/trusted.gpg.d), which every source trusts.
//
// The catalogue starts with Redis: after attackers ran code in Redis's
// GitHub Actions on 14 December 2026, Redis replaced its packages.redis.io
// signing key on 16 December and says the old key "has been compromised
// and is revoked".
//
// What is read:
//
//   - APT keyrings: /etc/apt/trusted.gpg, /etc/apt/trusted.gpg.d/*,
//     /etc/apt/keyrings/*, /usr/share/keyrings/*, and keys written inline
//     in deb822 sources (/etc/apt/sources.list.d/*.sources, Signed-By).
//   - RPM key files in /etc/pki/rpm-gpg/*, and .repo files in
//     /etc/yum.repos.d whose gpgkey still points to the revoked key's URL.
//
// Keys already imported into the RPM database (gpg-pubkey-bf53aa0c) are
// not read: that needs rpm itself, and nothing is run. Keyrings may be
// binary or ASCII-armoured; only v4 and v6 primary keys and subkeys are
// fingerprinted, and nothing in a key is trusted or verified.

// RuleRevokedSigningKey is a revoked package signing key still trusted.
const RuleRevokedSigningKey = "revoked-package-signing-key"

// revokedKey is one compromised and revoked package signing key.
type revokedKey struct {
	// Fingerprint is the primary key's fingerprint, upper-case hex.
	Fingerprint string
	// KeyID is the long key id, as apt-key del takes it.
	KeyID string
	// RPMName is the name the key has in the RPM database once imported.
	RPMName string
	Vendor  string
	Repo    string
	// OldURLs are where the key used to be downloaded from; a .repo file
	// whose gpgkey names one still imports it.
	OldURLs []string
	// Event says in one sentence what happened, with the source.
	Event string
	// NewKeys says where the replacement keys are.
	NewKeys string
}

var revokedKeys = []revokedKey{{
	Fingerprint: "54318FA4052D1E61A6B6F7BB5F4349D6BF53AA0C",
	KeyID:       "5F4349D6BF53AA0C",
	RPMName:     "gpg-pubkey-bf53aa0c",
	Vendor:      "Redis",
	Repo:        "packages.redis.io",
	OldURLs:     []string{"packages.redis.io/gpg"},
	Event: "After attackers ran code in Redis's GitHub Actions on 14 December 2026, Redis replaced this key on 16 December " +
		"and says it has been compromised and is revoked (redis.io install docs, Signing key change).",
	NewKeys: "https://packages.redis.io/keys/deb for APT and https://packages.redis.io/keys/rpm for RPM",
}}

// Limits on what is read.
const (
	maxKeyringFile  = 4 << 20
	maxKeyringFiles = 200
)

// revokedSigningKeys reports revoked keys in APT keyrings, inline deb822
// keys, RPM key files and .repo files.
func (h *hostFS) revokedSigningKeys() []model.ConfigFinding {
	var out []model.ConfigFinding
	files := 0
	keyring := func(p string, global bool) {
		if files >= maxKeyringFiles {
			return
		}
		if _, ok := h.regular(p); !ok {
			return
		}
		files++
		data, err := h.read(p, maxKeyringFile)
		if err != nil || len(data) == 0 {
			return
		}
		for _, k := range matchRevoked(openPGPFingerprints(data)) {
			out = append(out, revokedKeyFinding(k, p, global, "key"))
		}
	}
	dir := func(d string, global bool, keep func(string) bool) {
		names := []string{}
		for _, e := range h.readDir(d) {
			if !e.IsDir() && keep(e.Name()) {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			keyring(path.Join(d, n), global)
		}
	}
	all := func(string) bool { return true }
	keyring("/etc/apt/trusted.gpg", true)
	dir("/etc/apt/trusted.gpg.d", true, func(n string) bool { return strings.HasSuffix(n, ".gpg") || strings.HasSuffix(n, ".asc") })
	dir("/etc/apt/keyrings", false, all)
	dir("/usr/share/keyrings", false, all)
	dir("/etc/pki/rpm-gpg", false, all)

	// deb822 sources may carry the key inline in Signed-By.
	for _, e := range h.readDir("/etc/apt/sources.list.d") {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sources") {
			continue
		}
		p := path.Join("/etc/apt/sources.list.d", e.Name())
		if _, ok := h.regular(p); !ok {
			continue
		}
		data, err := h.read(p, maxCredFile)
		if err != nil || !bytes.Contains(data, []byte("BEGIN PGP PUBLIC KEY BLOCK")) {
			continue
		}
		for _, k := range matchRevoked(openPGPFingerprints(inlineSignedBy(data))) {
			out = append(out, revokedKeyFinding(k, p, false, "key"))
		}
	}

	// A .repo file whose gpgkey still names the old key's URL.
	for _, e := range h.readDir("/etc/yum.repos.d") {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".repo") {
			continue
		}
		p := path.Join("/etc/yum.repos.d", e.Name())
		if _, ok := h.regular(p); !ok {
			continue
		}
		data, err := h.read(p, maxCredFile)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		for n := 1; sc.Scan(); n++ {
			line := strings.TrimSpace(sc.Text())
			name, val, ok := strings.Cut(line, "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(name), "gpgkey") {
				continue
			}
			for _, k := range revokedKeys {
				for _, u := range k.OldURLs {
					if repoKeyURLIs(val, u) {
						f := revokedKeyFinding(k, p, false, "repo")
						f.Line = n
						out = append(out, f)
					}
				}
			}
		}
	}
	return out
}

// repoKeyURLIs reports whether a gpgkey value (one or more URLs) names
// the old key URL u exactly, so https://packages.redis.io/gpg matches and
// https://packages.redis.io/keys/rpm does not.
func repoKeyURLIs(val, u string) bool {
	for _, f := range strings.FieldsFunc(val, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' }) {
		f = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(f, "https://"), "http://"), "/")
		if strings.EqualFold(f, u) {
			return true
		}
	}
	return false
}

func revokedKeyFinding(k revokedKey, p string, global bool, kind string) model.ConfigFinding {
	subject := k.Vendor + " signing key " + k.KeyID
	sev := "medium"
	var why, fix string
	switch {
	case kind == "repo":
		subject += " (repository key URL)"
		why = "This repository's gpgkey still points to " + k.Vendor + "'s old signing key, which " + k.Vendor +
			" has revoked as compromised. DNF imports that key when it installs from the repository, and then accepts any " +
			"package signed with it. " + k.Event
		fix = "Set gpgkey to " + k.NewKeys + ", remove the old key with sudo rpm -e " + k.RPMName +
			" (if rpm says it is not installed, it was never imported), then sudo rpm --import the new key."
	case global:
		sev = "high"
		why = "APT trusts " + k.Vendor + "'s old package signing key (" + k.Fingerprint + ") for every source on this server, " +
			"because it is in the global trust store. " + k.Vendor + " has revoked it as compromised, so whoever holds it can " +
			"sign packages this server will install. " + k.Event
		fix = "Remove it: sudo apt-key del " + k.KeyID + " (for /etc/apt/trusted.gpg) or delete this file, then install " +
			"the new key from " + k.NewKeys + " into /usr/share/keyrings and name it with signed-by in the source."
	default:
		why = "This keyring holds " + k.Vendor + "'s old package signing key (" + k.Fingerprint + "), which " + k.Vendor +
			" has revoked as compromised. Any source that names this keyring with signed-by accepts packages signed " +
			"with it. " + k.Event
		fix = "Replace the keyring with the new key from " + k.NewKeys + " (for RPM, also sudo rpm -e " + k.RPMName +
			"), and change any script or Dockerfile that downloads https://" + k.OldURLs[0] + "."
	}
	return finding(RuleRevokedSigningKey, model.ConfigCI, "Revoked package signing key still trusted ("+k.Vendor+")",
		sev, p, 0, subject, why, fix)
}

func matchRevoked(fps []string) []revokedKey {
	var out []revokedKey
	for _, k := range revokedKeys {
		for _, fp := range fps {
			if fp == k.Fingerprint {
				out = append(out, k)
				break
			}
		}
	}
	return out
}

// inlineSignedBy returns the armoured key blocks written inline in a
// deb822 sources file: continuation lines start with a space, and a line
// of a single "." is an empty line.
func inlineSignedBy(data []byte) []byte {
	var b bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), maxCredFile)
	in := false
	for sc.Scan() {
		line := sc.Text()
		t := strings.TrimSpace(line)
		if strings.HasSuffix(t, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
			in = true
			b.WriteString("-----BEGIN PGP PUBLIC KEY BLOCK-----\n")
			continue
		}
		if !in {
			continue
		}
		if t == "." {
			t = ""
		}
		b.WriteString(t + "\n")
		if strings.HasPrefix(t, "-----END PGP PUBLIC KEY BLOCK-----") {
			in = false
		}
	}
	return b.Bytes()
}

// openPGPFingerprints returns the fingerprints (upper-case hex) of the
// v4 and v6 public keys and subkeys in a keyring, binary or armoured.
// Anything it cannot parse ends the walk of that block quietly.
func openPGPFingerprints(data []byte) []string {
	var out []string
	if bytes.Contains(data, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
		for _, block := range dearmor(data) {
			out = append(out, packetFingerprints(block)...)
		}
		return out
	}
	return packetFingerprints(data)
}

// dearmor decodes every ASCII-armoured public key block in data.
func dearmor(data []byte) [][]byte {
	var out [][]byte
	rest := data
	for {
		i := bytes.Index(rest, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----"))
		if i < 0 {
			return out
		}
		rest = rest[i:]
		end := bytes.Index(rest, []byte("-----END PGP PUBLIC KEY BLOCK-----"))
		if end < 0 {
			end = len(rest)
		}
		lines := strings.Split(strings.ReplaceAll(string(rest[:end]), "\r", ""), "\n")
		var b64 strings.Builder
		body := false
		for _, l := range lines[1:] {
			l = strings.TrimSpace(l)
			if !body {
				// Armour headers (Comment:, Version:) end at the first blank line.
				if l == "" {
					body = true
				} else if !strings.Contains(l, ": ") {
					body = true
					b64.WriteString(l)
				}
				continue
			}
			if strings.HasPrefix(l, "=") {
				break // CRC-24 checksum
			}
			b64.WriteString(l)
		}
		if raw, err := base64.StdEncoding.DecodeString(b64.String()); err == nil {
			out = append(out, raw)
		}
		if end >= len(rest) {
			return out
		}
		rest = rest[end+1:]
	}
}

// packetFingerprints walks OpenPGP packets (RFC 4880 4.2, RFC 9580) and
// fingerprints public key (tag 6) and public subkey (tag 14) packets.
func packetFingerprints(b []byte) []string {
	var out []string
	for len(b) > 0 {
		hdr := b[0]
		if hdr&0x80 == 0 {
			return out
		}
		var tag int
		var n, hl int
		if hdr&0x40 != 0 { // new format
			tag = int(hdr & 0x3f)
			if len(b) < 2 {
				return out
			}
			switch o := int(b[1]); {
			case o < 192:
				n, hl = o, 2
			case o < 224:
				if len(b) < 3 {
					return out
				}
				n, hl = (o-192)<<8+int(b[2])+192, 3
			case o == 255:
				if len(b) < 6 {
					return out
				}
				n, hl = int(binary.BigEndian.Uint32(b[2:6])), 6
			default:
				return out // partial lengths are not used for keys
			}
		} else { // old format
			tag = int(hdr>>2) & 0x0f
			switch hdr & 3 {
			case 0:
				if len(b) < 2 {
					return out
				}
				n, hl = int(b[1]), 2
			case 1:
				if len(b) < 3 {
					return out
				}
				n, hl = int(binary.BigEndian.Uint16(b[1:3])), 3
			case 2:
				if len(b) < 5 {
					return out
				}
				n, hl = int(binary.BigEndian.Uint32(b[1:5])), 5
			default:
				n, hl = len(b)-1, 1
			}
		}
		if n < 0 || hl+n > len(b) {
			return out
		}
		body := b[hl : hl+n]
		if (tag == 6 || tag == 14) && len(body) > 0 {
			if fp := keyFingerprint(body); fp != "" {
				out = append(out, fp)
			}
		}
		b = b[hl+n:]
	}
	return out
}

// keyFingerprint is a v4 (SHA-1) or v6 (SHA-256) key packet's
// fingerprint; other versions give "".
func keyFingerprint(body []byte) string {
	switch body[0] {
	case 4:
		if len(body) > 0xffff {
			return ""
		}
		h := sha1.New() //nolint:gosec // see import
		h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
		h.Write(body)
		return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
	case 6:
		h := sha256.New()
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(body)))
		h.Write([]byte{0x9b})
		h.Write(l[:])
		h.Write(body)
		return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
	}
	return ""
}
