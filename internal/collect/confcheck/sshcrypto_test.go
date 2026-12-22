package confcheck

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

// wire appends SSH wire-format strings.
func wire(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

// rsaPub is an ssh-rsa public key line with a made-up modulus of exactly
// bits bits, encoded as an mpint (a leading zero byte when the top bit is
// set, as OpenSSH writes it).
func rsaPub(bits int, comment string) (line, blob string) {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Or(n, big.NewInt(0x10001))
	nb := append([]byte{0}, n.Bytes()...)
	blob = base64.StdEncoding.EncodeToString(wire([]byte("ssh-rsa"), []byte{1, 0, 1}, nb))
	return "ssh-rsa " + blob + " " + comment, blob
}

func dsaPub(comment string) (line, blob string) {
	blob = base64.StdEncoding.EncodeToString(wire([]byte("ssh-dss"), []byte("p-made-up"), []byte("q"), []byte("g"), []byte("y")))
	return "ssh-dss " + blob + " " + comment, blob
}

func TestRSABits(t *testing.T) {
	for _, bits := range []int{1023, 1024, 2048, 3072} {
		line, _ := rsaPub(bits, "x")
		if k := parseAuthorizedKeys([]byte(line)); len(k) != 1 || k[0].Bits != bits {
			t.Errorf("%d bits: %+v", bits, k)
		}
	}
	ed, _ := pubKey("ed", "x")
	if k := parseAuthorizedKeys([]byte(ed)); len(k) != 1 || k[0].Bits != 0 {
		t.Errorf("ed25519: %+v", k)
	}
	if rsaBits(wire([]byte("ssh-rsa"), []byte{1})) != 0 || rsaBits([]byte{0, 0, 0, 99, 's'}) != 0 {
		t.Error("truncated blobs must give 0")
	}
}

func TestSSHWeakCrypto(t *testing.T) {
	root := t.TempDir()
	short, shortBlob := rsaPub(1024, "old@laptop")
	ok2048, _ := rsaPub(2048, "admin@desk")
	ok3072, _ := rsaPub(3072, "ops@desk")
	dsa, dsaBlob := dsaPub("legacy@box")
	ed, _ := pubKey("ed", "dev@desk")
	hostRSA, hostRSABlob := rsaPub(1024, "root@web")
	hostDSA, _ := dsaPub("root@web")
	hostEd, _ := pubKey("host", "root@web")

	writeTree(t, root, map[string]string{
		"etc/passwd": passwd,
		"etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n" +
			"HostKey /etc/ssh/ssh_host_rsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\nHostKey ssh_host_dsa_key\n" +
			"Ciphers +aes128-cbc,3des-cbc\nMACs -hmac-md5\nKexAlgorithms curve25519-sha256,diffie-hellman-group1-sha1\n" +
			"PubkeyAcceptedAlgorithms +ssh-rsa\nMatch User legacy\n  Ciphers arcfour\n",
		"etc/ssh/sshd_config.d/10-x.conf":  "PermitRootLogin prohibit-password\n",
		"etc/ssh/ssh_host_rsa_key.pub":     hostRSA + "\n",
		"etc/ssh/ssh_host_ed25519_key.pub": hostEd + "\n",
		"etc/ssh/ssh_host_dsa_key.pub":     hostDSA + "\n",
		"etc/ssh/ssh_host_ecdsa_key.pub":   hostDSA + "\n", // not loaded: HostKey lines replace the defaults
		"root/.ssh/authorized_keys":        short + "\n" + ok2048 + "\n" + ed + "\n",
		"home/deploy/.ssh/authorized_keys": dsa + "\n" + ok3072 + "\n",
	})

	scan := Host(context.Background(), root, nil)
	got := byRule(scan.Found)
	js, _ := json.Marshal(scan)
	for _, secret := range []string{shortBlob, dsaBlob, hostRSABlob} {
		if strings.Contains(string(js), secret) {
			t.Fatalf("output holds key material %q", secret)
		}
	}

	weak := map[string]string{}
	for _, f := range got[RuleSSHWeakKey] {
		weak[f.Path+":"+f.Subject[strings.Index(f.Subject, " ")+1:]] = f.Severity
	}
	if len(weak) != 2 || weak["/root/.ssh/authorized_keys:old@laptop"] != "medium" || weak["/home/deploy/.ssh/authorized_keys:legacy@box"] != "low" {
		t.Errorf("weak keys: %+v", got[RuleSSHWeakKey])
	}
	for _, f := range got[RuleSSHWeakKey] {
		if f.Path == "/root/.ssh/authorized_keys" && (f.Line != 1 || !strings.Contains(f.Title, "1024-bit") || !strings.Contains(f.Fix, "delete line 1")) {
			t.Errorf("short RSA key: %+v", f)
		}
	}

	hosts := map[string]string{}
	for _, f := range got[RuleSSHWeakHostKey] {
		hosts[f.Path] = f.Severity
		if !strings.HasPrefix(f.Subject, "SHA256:") || !strings.Contains(f.Why, "HostKey in /etc/ssh/sshd_config:") {
			t.Errorf("host key: %+v", f)
		}
	}
	if len(hosts) != 2 || hosts["/etc/ssh/ssh_host_rsa_key.pub"] != "medium" || hosts["/etc/ssh/ssh_host_dsa_key.pub"] != "low" {
		t.Errorf("host keys: %+v", got[RuleSSHWeakHostKey])
	}

	legacy := map[string]string{}
	for _, f := range got[RuleSSHLegacyAlgos] {
		legacy[strings.Fields(f.Subject)[0]] = f.Why
		if f.Severity != "low" || f.Path != "/etc/ssh/sshd_config" || f.Line == 0 {
			t.Errorf("legacy: %+v", f)
		}
	}
	if len(legacy) != 3 || !strings.Contains(legacy["Ciphers"], "aes128-cbc, 3des-cbc") ||
		!strings.Contains(legacy["KexAlgorithms"], "diffie-hellman-group1-sha1") || !strings.Contains(legacy["PubkeyAcceptedAlgorithms"], "SHA-1") ||
		strings.Contains(legacy["Ciphers"], "arcfour") {
		t.Errorf("legacy algorithms (a Match block and a removal are not reported): %+v", got[RuleSSHLegacyAlgos])
	}
	if pq := got[RuleSSHNoPQKex]; len(pq) != 1 || pq[0].Severity != "info" || pq[0].Line != 7 || !strings.Contains(pq[0].Fix, "mlkem768x25519-sha256") {
		t.Errorf("post-quantum: %+v", pq)
	}
}

func TestSSHWeakCryptoDefaults(t *testing.T) {
	root := t.TempDir()
	hostRSA, _ := rsaPub(1024, "root@old")
	short, _ := rsaPub(1024, "old@laptop")
	writeTree(t, root, map[string]string{
		"etc/passwd":                   passwd,
		"etc/ssh/sshd_config":          "PermitRootLogin no\nKexAlgorithms ^diffie-hellman-group14-sha256\n",
		"etc/ssh/ssh_host_rsa_key.pub": hostRSA + "\n",
		"root/.ssh/authorized_keys":    short + "\n", // root cannot log in, so its keys are not reported
	})
	got := byRule(Host(context.Background(), root, nil).Found)
	if h := got[RuleSSHWeakHostKey]; len(h) != 1 || !strings.Contains(h[0].Why, "sshd loads it by default") {
		t.Errorf("default host key: %+v", h)
	}
	if len(got[RuleSSHWeakKey]) != 0 || len(got[RuleSSHNoPQKex]) != 0 || len(got[RuleSSHLegacyAlgos]) != 0 {
		t.Errorf("unexpected: %+v %+v %+v", got[RuleSSHWeakKey], got[RuleSSHNoPQKex], got[RuleSSHLegacyAlgos])
	}

	// A replacing list with a post-quantum exchange is fine; no sshd, nothing.
	writeTree(t, root, map[string]string{"etc/ssh/sshd_config": "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"})
	if pq := byRule(Host(context.Background(), root, nil).Found)[RuleSSHNoPQKex]; len(pq) != 0 {
		t.Errorf("post-quantum listed: %+v", pq)
	}
	other := t.TempDir()
	writeTree(t, other, map[string]string{"etc/passwd": passwd, "etc/ssh/ssh_host_rsa_key.pub": hostRSA + "\n"})
	if f := byRule(Host(context.Background(), other, nil).Found)[RuleSSHWeakHostKey]; len(f) != 0 {
		t.Errorf("no sshd_config, no sshd: %+v", f)
	}
}
