package threats

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestEmbedded(t *testing.T) {
	c := Embedded()
	if c.Schema != Schema || c.Serial < 1 || len(c.Threats) == 0 {
		t.Fatalf("embedded catalogue: %+v", c)
	}
	a, ok := c.Find("  ScopeWeaver ")
	if !ok || a.ID != "artex" || a.Source != "embedded" {
		t.Fatalf("Find(ScopeWeaver) = %+v, %v", a, ok)
	}
	if _, ok := c.Find("ARTEX"); !ok {
		t.Error("Find(ARTEX) by name")
	}
	if _, ok := c.Find("nothing"); ok {
		t.Error("Find(nothing) matched")
	}
	want := []string{"attack-tool-artex", "attack-tool-artex-backdoored-image"}
	if strings.Join(a.Detects.ConfigRules, ",") != strings.Join(want, ",") || strings.Join(a.Detects.SignalRules, ",") != "attack-tool-artex-name" {
		t.Errorf("ARTEX rules = %v / %v, want %v and the name rule as a signal (internal/collect/confcheck/attacktools.go)",
			a.Detects.ConfigRules, a.Detects.SignalRules, want)
	}
	cs, ok := c.Find("cyberstrike-ai")
	if !ok || cs.ID != "cyberstrikeai" || cs.Kind != KindAttackTool ||
		strings.Join(cs.Detects.ConfigRules, ",") != "attack-tool-cyberstrikeai" ||
		strings.Join(cs.Detects.SignalRules, ",") != "attack-tool-cyberstrikeai-name" {
		t.Errorf("Find(cyberstrike-ai) = %+v, %v (rules: internal/collect/confcheck/attacktools.go)", cs, ok)
	}
	pa, ok := c.Find("vxcontrol/pentagi")
	if !ok || pa.ID != "pentagi" || pa.Kind != KindAttackTool ||
		strings.Join(pa.Detects.ConfigRules, ",") != "attack-tool-pentagi" ||
		strings.Join(pa.Detects.SignalRules, ",") != "attack-tool-pentagi-name" {
		t.Errorf("Find(vxcontrol/pentagi) = %+v, %v (rules: internal/collect/confcheck/attacktools.go)", pa, ok)
	}
	ax, ok := c.Find("AdaptixServer")
	if !ok || ax.ID != "adaptixc2" || ax.Kind != KindAttackTool ||
		strings.Join(ax.Detects.ConfigRules, ",") != "attack-tool-adaptixc2" ||
		strings.Join(ax.Detects.SignalRules, ",") != "attack-tool-adaptixc2-name" {
		t.Errorf("Find(AdaptixServer) = %+v, %v (rules: internal/collect/confcheck/attacktools.go)", ax, ok)
	}
	// Nu Html Checker: the CVE CISA added to KEV on 29 Dec 2026 is what a
	// finding from OSV's record carries, so the threat must detect it.
	nu, ok := c.Find("CVE-2026-161211")
	if !ok || nu.ID != "nu-html-checker-ghsa-h42g-x9f9-rgvr" || nu.Kind != KindExploitedVuln || nu.Revision < 2 ||
		strings.Join(nu.Detects.CVEs, ",") != "CVE-2026-161211,GHSA-h42g-x9f9-rgvr" {
		t.Errorf("Find(CVE-2026-161211) = %+v, %v", nu, ok)
	}
	d, ok := c.Find("SA-CORE-2026-017")
	if !ok || d.ID != "drupal-cve-2026-132165" || d.Kind != KindExploitedVuln || strings.Join(d.Detects.CVEs, ",") != "CVE-2026-132165" {
		t.Errorf("Find(SA-CORE-2026-017) = %+v, %v", d, ok)
	}
	d2, ok := c.Find("SA-CORE-2026-019")
	if !ok || d2.ID != "drupal-cve-2026-136716" || d2.Kind != KindExploitedVuln || strings.Join(d2.Detects.CVEs, ",") != "CVE-2026-136716" {
		t.Errorf("Find(SA-CORE-2026-019) = %+v, %v", d2, ok)
	}
	d3, ok := c.Find("SA-CORE-2026-020")
	if !ok || d3.ID != "drupal-cve-2026-154269" || d3.Kind != KindExploitedVuln || strings.Join(d3.Detects.CVEs, ",") != "CVE-2026-154269" {
		t.Errorf("Find(SA-CORE-2026-020) = %+v, %v", d3, ok)
	}
	for _, q := range []string{"CVE-2026-125615", "CVE-2026-144980", "CVE-2026-139968", "Movable Type"} {
		mt, ok := c.Find(q)
		if !ok || mt.ID != "movabletype-cve-2026-125615" || mt.Kind != KindExploitedVuln ||
			strings.Join(mt.Detects.ConfigRules, ",") != "movabletype-install-wizard" || strings.Join(mt.Detects.CVEs, ",") != "CVE-2026-125615,CVE-2026-139968,CVE-2026-144980" {
			t.Errorf("Find(%s) = %+v, %v", q, mt, ok)
		}
	}
	for _, q := range []string{"CVE-2026-162901", "GHSA-cg89-42h7-9c3p", "Dolibarr", "google_oauthcallback.php"} {
		dl, ok := c.Find(q)
		if !ok || dl.ID != "dolibarr-cve-2026-162901" || dl.Kind != KindDisclosedVuln || dl.MinVersion != "0.20.86" ||
			strings.Join(dl.Detects.CVEs, ",") != "CVE-2026-162901" {
			t.Errorf("Find(%s) = %+v, %v", q, dl, ok)
		}
	}
	for _, q := range []string{"CVE-2026-160795", "GHSA-q32f-prv7-wr9v", "mailcow", "SOGo", "ghcr.io/mailcow/sogo"} {
		mc, ok := c.Find(q)
		if !ok || mc.ID != "mailcow-sogo-cve-2026-160795" || mc.Kind != KindExploitedVuln || mc.Severity != "critical" || mc.MinVersion != "0.20.87" ||
			strings.Join(mc.Detects.CVEs, ",") != "CVE-2026-160795" || len(mc.Needs) != 2 || mc.Needs[0].Connection != ConnDocker || !mc.Needs[0].Required ||
			!strings.Contains(mc.Needs[0].Checks, "not read") || !strings.Contains(mc.Summary, "not assessed") {
			t.Errorf("Find(%s) = %+v, %v", q, mc, ok)
		}
	}
	for _, q := range []string{"CVE-2020-15175", "CVE-2026-52728", "GLPI", "GenericObject"} {
		g, ok := c.Find(q)
		if !ok || g.ID != "glpi-cve-2020-15175" || g.Kind != KindExploitedVuln || strings.Join(g.Detects.CVEs, ",") != "CVE-2020-15175,CVE-2026-52728" {
			t.Errorf("Find(%s) = %+v, %v", q, g, ok)
		}
	}
	for _, q := range []string{"CVE-2026-160619", "CVE-2026-94182", "PaperCut", "PaperCut MF"} {
		pc, ok := c.Find(q)
		if !ok || pc.ID != "papercut-cve-2026-160619" || pc.Kind != KindExploitedVuln || pc.MinVersion != "0.20.84" ||
			strings.Join(pc.Detects.CVEs, ",") != "CVE-2026-160619,CVE-2026-160616,CVE-2026-160618,CVE-2026-94182" {
			t.Errorf("Find(%s) = %+v, %v", q, pc, ok)
		}
	}
	pm, ok := c.Find("MAL-2026-22228")
	if !ok || pm.ID != "pymilvus-3-0-6-compromise" || pm.Kind != KindCampaign || strings.Join(pm.Detects.CVEs, ",") != "MAL-2026-22228" {
		t.Errorf("Find(MAL-2026-22228) = %+v, %v", pm, ok)
	}
	for _, q := range []string{"MAL-2026-22343", "MAL-2026-22345", "adalflow"} {
		af, ok := c.Find(q)
		if !ok || af.ID != "adalflow-pypi-compromise" || af.Kind != KindCampaign ||
			strings.Join(af.Detects.ConfigRules, ",") != "pam-exec-hidden-script,adalflow-persistence-files" ||
			strings.Join(af.Detects.CVEs, ",") != "MAL-2026-22343,MAL-2026-22344,MAL-2026-22345" {
			t.Errorf("Find(%s) = %+v, %v", q, af, ok)
		}
	}
	for _, q := range []string{"CVE-2026-159651", "anacron", "USN-9926-1"} {
		an, ok := c.Find(q)
		if !ok || an.ID != "anacron-backdoor-cve-2026-159651" || an.Kind != KindCampaign ||
			strings.Join(an.Detects.CVEs, ",") != "CVE-2026-159651" || an.Revision < 2 ||
			strings.Join(an.Detects.ConfigRules, ",") != "anacron-backdoor-trigger" {
			t.Errorf("Find(%s) = %+v, %v", q, an, ok)
		}
	}
	for _, q := range []string{"MAL-2026-22224", "pyxcp"} {
		px, ok := c.Find(q)
		if !ok || px.ID != "pyxcp-0-31-compromise" || px.Kind != KindCampaign || strings.Join(px.Detects.CVEs, ",") != "MAL-2026-22224" {
			t.Errorf("Find(%s) = %+v, %v", q, px, ok)
		}
	}
	oc, ok := c.Find("OtterCandy")
	if !ok || oc.ID != "ottercandy-git-filter-lures" || oc.Kind != KindCampaign ||
		strings.Join(oc.Detects.ConfigRules, ",") != "git-filter-hidden-script,ottercandy-stealer-files" {
		t.Errorf("Find(OtterCandy) = %+v, %v", oc, ok)
	}
	m, ok := c.Find("massimotest2028")
	if !ok || m.ID != "massimotest2028-ci-pull-requests" || m.Kind != KindCampaign ||
		strings.Join(m.Detects.ConfigRules, ",") != "gha-workflow-run-checkout,gha-pull-request-target-checkout" {
		t.Errorf("Find(massimotest2028) = %+v, %v", m, ok)
	}
	n, ok := c.Find("CVE-2026-123007")
	if !ok || n.ID != "nginx2root" || n.Kind != KindDisclosedVuln || len(n.Detects.CVEs) != 5 || len(n.Detects.ConfigRules) != 0 {
		// Only the CVEs make it found: a loadable SCTP module is a risky
		// setting of its own, not a sign that nginx2root is there.
		t.Errorf("Find(CVE-2026-123007) = %+v, %v", n, ok)
	}
	// NFS2Root is found from its kernel CVE alone: nfsd running with
	// NFSv4.1 sessions is a risky setting of its own, also on a patched kernel.
	nf, ok := c.Find("NFS2Root")
	if !ok || nf.ID != "nfs2root" || nf.Kind != KindDisclosedVuln || strings.Join(nf.Detects.CVEs, ",") != "CVE-2026-99362" || len(nf.Detects.ConfigRules) != 0 {
		t.Errorf("Find(NFS2Root) = %+v, %v", nf, ok)
	}
	for _, q := range []string{"DirtyWrap", "dirty wrap", "CVE-2026-145930"} {
		dw, ok := c.Find(q)
		if !ok || dw.ID != "dirtywrap-cve-2026-145930" || dw.Kind != KindDisclosedVuln ||
			strings.Join(dw.Detects.CVEs, ",") != "CVE-2026-145930" || len(dw.Detects.ConfigRules) != 0 {
			t.Errorf("Find(%s) = %+v, %v", q, dw, ok)
		}
	}
	// Found from its CVE wherever Brotli is: distribution packages, Node.js
	// (packaged or not), Go modules and Python packages; and in Brotli4j
	// from GHSA-x524-jrqf-vwq6, which does not name the CVE.
	br, ok := c.Find("Node2Shell")
	if !ok || br.ID != "brotli-cve-2026-111497" || br.Kind != KindExploitedVuln || strings.Join(br.Detects.CVEs, ",") != "CVE-2026-111497,GHSA-x524-jrqf-vwq6" {
		t.Errorf("Find(Node2Shell) = %+v, %v", br, ok)
	}
	// A word of one threat's name or short name finds it (threat_check
	// "Brotli"); a word several threats share finds none.
	for q, want := range map[string]string{
		"Brotli":                 "brotli-cve-2026-111497",
		" brotli ":               "brotli-cve-2026-111497",
		"Brotli CVE-2026-111497": "brotli-cve-2026-111497",
		"Roller":                 "", // CVE-2026-129448 and CVE-2026-134176
		"Roller CVE-2026-134176": "apache-roller-cve-2026-134176",
		"CVE-2026-129448":        "apache-roller-cve-2026-129448",
		"nginx":                  "nginx2root",
		"Hounded":                "artex", // alias: Microsoft, 1 Dec 2026
		"GHSA-37w2-qqmw-fjcw":    "sshpiper-cve-2026-160651",
		"Brotli4j":               "brotli-cve-2026-111497",
		"GHSA-x524-jrqf-vwq6":    "brotli-cve-2026-111497",
		"GHSA-cj62-77f8-5j8p":    "livewire-ghsa-cj62-77f8-5j8p",
		"Livewire":               "livewire-ghsa-cj62-77f8-5j8p",
		"Drupal":                 "",
		"core":                   "",
		"in":                     "",
		"brot":                   "",
		"":                       "",
	} {
		got, ok := c.Find(q)
		if want == "" {
			if ok {
				t.Errorf("Find(%q) = %s, want no match", q, got.ID)
			}
		} else if !ok || got.ID != want {
			t.Errorf("Find(%q) = %s, %v, want %s", q, got.ID, ok, want)
		}
	}
	if c.ExpiresAt != nil {
		t.Error("the embedded catalogue never expires")
	}
	if len(TrustedKeyIDs()) == 0 {
		t.Error("no embedded feed key")
	}
}

func catalogue(t *testing.T, edit func(*Threat)) []byte {
	t.Helper()
	c := *Embedded()
	th := c.Threats[0]
	th.Aliases = append([]string(nil), th.Aliases...)
	th.Source = ""
	edit(&th)
	c.Threats = []Threat{th}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseRefuses(t *testing.T) {
	cases := map[string]func(*Threat){
		"bad id":          func(x *Threat) { x.ID = "ARTEX!" },
		"unknown kind":    func(x *Threat) { x.Kind = "rumour" },
		"http source":     func(x *Threat) { x.Sources = []string{"http://example.com/a"} },
		"foreign help":    func(x *Threat) { x.Needs[0].Help = "https://evil.example/help" },
		"javascript help": func(x *Threat) { x.Needs[0].Help = "javascript:alert(1)" },
		"unknown conn":    func(x *Threat) { x.Needs = []Need{{Connection: "telepathy", Checks: "x", Help: "/help/x"}} },
		"no detects":      func(x *Threat) { x.Detects = Detects{} },
		"no needs":        func(x *Threat) { x.Needs = nil },
		"bad version":     func(x *Threat) { x.MinVersion = "latest" },
		"bad cve":         func(x *Threat) { x.Detects.CVEs = []string{"cve 2026"} },
		"bad date":        func(x *Threat) { x.PublishedAt = "2026-13-40" },
	}
	for name, edit := range cases {
		b := catalogue(t, func(th *Threat) {
			th.Needs = append([]Need(nil), th.Needs...)
			edit(th)
		})
		if _, err := Parse(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := Parse([]byte(`{"schema":1,"serial":1,"threats":[],"extra":true}`)); err == nil {
		t.Error("unknown field parsed")
	}
	if _, err := Parse([]byte(`{"schema":2,"serial":1,"threats":[]}`)); !errors.Is(err, ErrNewerSchema) {
		t.Errorf("schema 2: %v", err)
	}
	// stackurity.ai pages are fine as Help links.
	if _, err := Parse(catalogue(t, func(th *Threat) {
		th.Needs = []Need{{Connection: ConnHostAgent, Required: true, Checks: "x", Help: "https://stackurity.ai/docs/agent"}}
	})); err != nil {
		t.Errorf("stackurity.ai help: %v", err)
	}
}

func TestMergeNewerRevisionWins(t *testing.T) {
	base := Embedded()
	feedJSON := catalogue(t, func(th *Threat) { th.Revision++; th.Summary = "updated" })
	feed, err := Parse(feedJSON)
	if err != nil {
		t.Fatal(err)
	}
	feed.Serial = 7
	feed.Threats = append(feed.Threats, Threat{ID: "new-one", Revision: 1, Name: "New", Kind: KindExploitedVuln, Severity: "critical",
		Summary: "s", FirstSeen: "2026-11-01", PublishedAt: "2026-11-21", MinVersion: "0.1.0",
		Detects: Detects{CVEs: []string{"CVE-2026-0001"}}, Needs: []Need{{Connection: ConnHostAgent, Checks: "c", Help: "/help/add-server"}}})
	m := Merge(base, feed)
	if n, ok := m.Get("new-one"); m.Serial != 7 || len(m.Threats) != len(base.Threats)+1 || !ok || n.Source != "feed" {
		t.Fatalf("merged: serial %d, %+v", m.Serial, m.Threats)
	}
	for i := 1; i < len(m.Threats); i++ {
		if m.Threats[i-1].PublishedAt < m.Threats[i].PublishedAt {
			t.Errorf("not newest first: %s before %s", m.Threats[i-1].ID, m.Threats[i].ID)
		}
	}
	a, _ := m.Get("artex")
	if a.Summary != "updated" || a.Source != "feed" {
		t.Errorf("artex from feed with a higher revision: %+v", a)
	}
	// An older revision in the feed does not replace the embedded entry.
	old, _ := Parse(catalogue(t, func(th *Threat) { th.Summary = "stale" }))
	if a, _ := Merge(base, old).Get("artex"); a.Summary == "stale" || a.Source != "embedded" {
		t.Errorf("same revision replaced the embedded entry: %+v", a)
	}
	if a, _ := Merge(base, nil).Get("artex"); a.Source != "embedded" {
		t.Error("nil feed")
	}
}

func TestSignVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := map[string]ed25519.PublicKey{KeyID(pub): pub}
	feed := []byte(`{"schema":1}`)
	sig := Sign(feed, priv)
	if err := verifyWith(keys, feed, sig); err != nil {
		t.Fatalf("valid signature: %v", err)
	}
	for name, c := range map[string]struct{ feed, sig []byte }{
		"changed feed": {[]byte(`{"schema":2}`), sig},
		"unsigned":     {feed, nil},
		"garbage":      {feed, []byte("not json")},
		"other key":    {feed, Sign(feed, func() ed25519.PrivateKey { _, p, _ := ed25519.GenerateKey(rand.Reader); return p }())},
	} {
		if err := verifyWith(keys, c.feed, c.sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The envelope carries both; a changed feed inside it fails.
	env := SignEnvelope(feed, priv)
	if got, err := openWith(keys, env); err != nil || string(got) != string(feed) {
		t.Fatalf("envelope: %q %v", got, err)
	}
	var e Envelope
	_ = json.Unmarshal(env, &e)
	e.Feed = base64.StdEncoding.EncodeToString([]byte(`{"schema":2}`))
	bad, _ := json.Marshal(e)
	if _, err := openWith(keys, bad); !errors.Is(err, ErrBadSignature) {
		t.Errorf("changed envelope: %v", err)
	}
	if _, err := openWith(keys, []byte(`{"schema":1}`)); !errors.Is(err, ErrBadSignature) {
		t.Errorf("a bare catalogue: %v", err)
	}
	// The embedded keys do not trust a key made up here.
	if err := Verify(feed, sig); !errors.Is(err, ErrBadSignature) {
		t.Errorf("Verify with an untrusted key: %v", err)
	}
}

func TestAssess(t *testing.T) {
	artex, _ := Embedded().Get("artex")
	all := map[string]int{ConnHostAgent: 2, ConnDocker: 1, ConnRepository: 3}
	cases := []struct {
		name    string
		ev      Evidence
		conns   map[string]int
		running string
		cloud   bool
		want    string
		ok      bool
		missing int
	}{
		{"found", Evidence{Findings: 1, Assets: 1}, all, "0.20.17", false, Found, true, 0},
		{"found on an older server (a CVE)", Evidence{Findings: 1, Assets: 1}, all, "0.20.10", false, Found, true, 0},
		{"covered", Evidence{}, all, "0.20.17", false, Covered, true, 0},
		{"covered, repositories would widen it", Evidence{}, map[string]int{ConnHostAgent: 1}, "0.20.18", false, Covered, true, 2},
		{"no agent", Evidence{}, map[string]int{ConnRepository: 1, ConnDocker: 1}, "0.20.17", false, NeedsConnection, true, 1},
		{"nothing connected", Evidence{}, nil, "0.20.17", false, NeedsConnection, true, 3},
		{"older self-hosted", Evidence{}, all, "0.20.15", false, Upgrade, true, 0},
		{"older cloud waits", Evidence{}, all, "0.20.15", true, "", false, 0},
		{"development build", Evidence{}, all, "", false, Covered, true, 0},
		{"cloud never upgrade", Evidence{}, nil, "0.20.17", true, NeedsConnection, true, 3},
	}
	for _, c := range cases {
		a, ok := Assess(artex, c.ev, c.conns, nil, c.running, c.cloud)
		if ok != c.ok || (ok && (a.Verdict != c.want || len(a.Missing) != c.missing)) {
			t.Errorf("%s: %s ok=%v missing=%d, want %s ok=%v missing=%d", c.name, a.Verdict, ok, len(a.Missing), c.want, c.ok, c.missing)
		}
	}
	// Servers whose agent predates the check are not connected: the
	// threat is not covered, the notice says to update them.
	a, _ := Assess(artex, Evidence{Signals: 2}, nil, map[string]int{ConnHostAgent: 3}, "0.20.17", true)
	if a.Verdict != NeedsConnection || a.Outdated[ConnHostAgent] != 3 || a.Evidence.Signals != 2 {
		t.Errorf("outdated agents: %+v", a)
	}
	// A signal rule alone is never found.
	if a, _ := Assess(artex, Evidence{Signals: 1}, all, nil, "0.20.17", true); a.Verdict != Covered {
		t.Errorf("signals only: %s", a.Verdict)
	}
	// One updated agent among old ones is not covered: the required
	// connection still has outdated servers.
	a, _ = Assess(artex, Evidence{}, map[string]int{ConnHostAgent: 1, ConnDocker: 1, ConnRepository: 1}, map[string]int{ConnHostAgent: 9}, "0.20.17", true)
	if a.Verdict != NeedsConnection || a.Outdated[ConnHostAgent] != 9 || len(a.Missing) != 1 || a.Missing[0].Connection != ConnHostAgent {
		t.Errorf("1 of 10 agents updated: %+v", a)
	}
	// Outdated optional assets with others checked do not stop covered.
	if a, _ := Assess(artex, Evidence{}, all, map[string]int{ConnDocker: 4}, "0.20.17", true); a.Verdict != Covered {
		t.Errorf("old images beside checked ones: %s", a.Verdict)
	}
	for _, c := range []struct {
		id, v string
		dev   bool
		want  bool
	}{
		{"linux-agent", "0.20.17", false, true},
		{"linux-agent", "v0.20.18-ee", false, true},
		{"linux-docker", "0.20.17-3-gabcdef0", false, true},
		{"linux-agent", "0.20.16", false, false},
		{"linux-agent", "dev", false, false},
		{"linux-agent", "", false, false},
		{"plugin:kubernetes", "1.0.0", false, false},
		{"stackurity-scan", "9.9.9", false, false},
		{"linux-agent", "dev", true, true},
	} {
		if got := artex.CollectorChecked(c.id, c.v, c.dev); got != c.want {
			t.Errorf("CollectorChecked(%q, %q, dev %v) = %v", c.id, c.v, c.dev, got)
		}
	}
	if !Worsened(Covered, Found) || !Worsened(NeedsConnection, Found) || Worsened(Found, Covered) || Worsened(Covered, NeedsConnection) || Worsened(Found, Found) {
		t.Error("Worsened")
	}
}

// The pyxcp entry detects the downloaded binary as well as the package.
func TestPyxcpDetectsDroppedBinary(t *testing.T) {
	px, ok := Embedded().Find("pyxcp-tcg.bin")
	if !ok || px.ID != "pyxcp-0-31-compromise" || px.Revision < 2 ||
		strings.Join(px.Detects.ConfigRules, ",") != "pyxcp-dropped-binary" {
		t.Errorf("Find(pyxcp-tcg.bin) = %+v, %v", px, ok)
	}
}

// The nuclei-templates entry detects the v10.5.6 probes on servers and
// unpinned ProjectDiscovery actions in repositories.
func TestNucleiTemplatesV1056Entry(t *testing.T) {
	for _, q := range []string{"nuclei-templates v10.5.6", "neo-worker-probe-2.yaml"} {
		e, ok := Embedded().Find(q)
		if !ok || e.ID != "nuclei-templates-v10-5-6-compromise" || e.Kind != KindCampaign ||
			strings.Join(e.Detects.ConfigRules, ",") != "nuclei-templates-v1056,gha-action-unpinned-secrets,gha-action-unpinned" {
			t.Errorf("Find(%q) = %+v, %v", q, e, ok)
		}
	}
}

// The Linux/VC2 entry detects the bot's files and start-up entries on
// servers, with its folder and lock file names as signals.
func TestLinuxVC2BotnetEntry(t *testing.T) {
	for _, q := range []string{"Linux/VC2", "VC2", "MMD-074-2026"} {
		e, ok := Embedded().Find(q)
		if !ok || e.ID != "linux-vc2-botnet" || e.Kind != KindCampaign || e.MinVersion != "0.20.86" ||
			strings.Join(e.Detects.ConfigRules, ",") != "vc2-botnet-persistence" ||
			strings.Join(e.Detects.SignalRules, ",") != "vc2-botnet-name" {
			t.Errorf("Find(%q) = %+v, %v", q, e, ok)
		}
	}
}
