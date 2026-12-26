package osv

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/version"
)

func TestTargetFor(t *testing.T) {
	cases := []struct {
		purl, ver string
		ev        map[string]string
		eco, name string
		ok        bool
	}{
		{"pkg:npm/%40babel/core@7.23.0", "", nil, "npm", "@babel/core", true},
		{"pkg:composer/laravel/framework@10.48.4", "", nil, "Packagist", "laravel/framework", true},
		{"pkg:pypi/Django@4.2.0", "", nil, "PyPI", "django", true},
		{"pkg:pypi/typing_extensions@4.9.0", "", nil, "PyPI", "typing-extensions", true},
		{"pkg:pypi/zope.interface@6.1", "", nil, "PyPI", "zope-interface", true},
		{"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl", "", nil, "Debian:12", "openssl", true},
		{"pkg:deb/ubuntu/libc6@2.35-0ubuntu3?distro=ubuntu-22.04&upstream=glibc", "", nil, "Ubuntu:22.04", "glibc", true},
		{"pkg:apk/alpine/libcrypto3@3.1.4-r5?distro=alpine-3.19.1&upstream=openssl", "", nil, "Alpine:v3.19", "openssl", true},
		{"pkg:rpm/rocky/openssl-libs@3.0.7-24.el9?distro=rocky-9.3&epoch=1", "1:3.0.7-24.el9", map[string]string{"evr": "1:3.0.7-24.el9"}, "Rocky Linux:9", "openssl-libs", true},
		// Rocky advisories name source packages, so the binary maps to its source rpm.
		{"pkg:rpm/rocky/openssl-libs@3.0.7-24.el9?distro=rocky-9.3", "", map[string]string{"evr": "1:3.0.7-24.el9", "source_rpm": "openssl-3.0.7-24.el9.src.rpm"}, "Rocky Linux:9", "openssl", true},
		{"pkg:rpm/rocky/krb5-libs@1.21.1-1.el9?distro=rocky-9.4&upstream=krb5-1.21.1-1.el9.src.rpm", "", nil, "Rocky Linux:9", "krb5", true},
		// Alma and Red Hat list every binary package, so the binary name is kept.
		{"pkg:rpm/almalinux/openssl-libs@3.0.7-24.el9?distro=almalinux-9.3", "", map[string]string{"source_rpm": "openssl-3.0.7-24.el9.src.rpm"}, "AlmaLinux:9", "openssl-libs", true},
		// Syft names Red Hat packages "redhat" with an epoch qualifier; the agent uses the os-release ID.
		{"pkg:rpm/redhat/openssl@3.0.7-27.el9?distro=rhel-9.4&epoch=1", "", nil, "Red Hat:enterprise_linux:9", "openssl", true},
		{"pkg:rpm/rhel/openssl-libs@3.0.7-27.el9?distro=rhel-9.4", "1:3.0.7-27.el9", map[string]string{"evr": "1:3.0.7-27.el9"}, "Red Hat:enterprise_linux:9", "openssl-libs", true},
		{"pkg:rpm/rhel/openssl-libs@3.5.1-6.el10_1?distro=rhel-10.1", "", map[string]string{"evr": "1:3.5.1-6.el10_1"}, "Red Hat:enterprise_linux:10.1", "openssl-libs", true},
		// SUSE advisories are keyed by source package.
		{"pkg:rpm/sles/libopenssl3@3.0.8-150500.5.3.1?distro=sles-15.5", "", map[string]string{"source_rpm": "openssl-3-3.0.8-150500.5.3.1.src.rpm"}, "SUSE:15 SP5", "openssl-3", true},
		{"pkg:rpm/suse/libopenssl3@3.0.8-150500.5.3.1?distro=sles_sap-15&upstream=openssl-3-3.0.8-150500.5.3.1.src.rpm", "", nil, "SUSE:15", "openssl-3", true},
		{"pkg:rpm/opensuse-leap/grafana@8.3.5-150200.3.21.1?distro=opensuse-leap-15.5", "", map[string]string{"source_rpm": "grafana-8.3.5-150200.3.21.1.src.rpm"}, "openSUSE:Leap 15.5", "grafana", true},
		{"pkg:rpm/amzn/kernel@5.10.192-183.736.amzn2?distro=amzn-2", "", nil, "Amazon Linux:2", "kernel", true},
		{"pkg:rpm/amazon/curl-minimal@8.3.0-1.amzn2023.0.2?distro=amzn-2023", "", nil, "Amazon Linux:2023", "curl-minimal", true},
		{"pkg:rpm/amzn/curl@7.61.1-12.95.amzn1?distro=amzn-2018.03", "", nil, "", "", false}, // Amazon Linux 1
		{"pkg:rpm/centos/bash@4.2.46-35.el7?distro=centos-7", "", nil, "", "", false},
		// Oracle advisories (ELSA) name binary packages, per major release.
		{"pkg:rpm/ol/bash@4.4.20-4.el8?distro=ol-8.9", "", nil, "Oracle Linux:8", "bash", true},
		{"pkg:rpm/oracle/glibc@2.34-60.0.3.el9?distro=ol-9.4", "", map[string]string{"source_rpm": "glibc-2.34-60.0.3.el9.src.rpm"}, "Oracle Linux:9", "glibc", true},
		{"pkg:rpm/ol/kernel-uek@6.12.0-100.28.2.el10uek?distro=ol-10.0", "", nil, "Oracle Linux:10", "kernel-uek", true},
		{"pkg:rpm/ol/bash@3.2-33.el5?distro=ol-5.11", "", nil, "", "", false}, // no ELSA data before Oracle Linux 6
		{"pkg:generic/debian@12", "", nil, "", "", false},
		{"pkg:deb/debian/bash@5.2", "", nil, "", "", false}, // no distro qualifier
		// Swift packages are named by repository URL (OSV's SwiftURL),
		// compared in lower case.
		{"pkg:swift/github.com/apple/swift-nio@2.38.0", "", nil, "SwiftURL", "github.com/apple/swift-nio", true},
		{"pkg:swift/github.com/sparkle-project/Sparkle@2.6.0", "", nil, "SwiftURL", "github.com/sparkle-project/sparkle", true},
		{"pkg:swift/mona/LinkedList@1.1.0", "", nil, "", "", false}, // a registry identity
		{"pkg:hex/plug@1.1.6", "", nil, "Hex", "plug", true},
		{"pkg:hex/acme/plug@1.1.6", "", nil, "", "", false}, // a private organisation's package
		{"pkg:cocoapods/Alamofire@5.4.0", "", nil, "", "", false},
		{"pkg:conan/openssl@1.1.1n", "", nil, "", "", false},
	}
	for _, c := range cases {
		got, ok := TargetFor(c.purl, c.ver, c.ev)
		if ok != c.ok || got.Ecosystem != c.eco || got.Name != c.name {
			t.Errorf("TargetFor(%s) = %+v %v", c.purl, got, ok)
		}
	}
}

func TestTargetForVersionSpelling(t *testing.T) {
	for _, c := range []struct{ purl, ver, want string }{
		{"pkg:golang/stdlib@1.22.1", "go1.22.1", "1.22.1"},
		{"pkg:golang/stdlib@1.22.1", "", "1.22.1"},
		{"pkg:golang/golang.org/x/net@v0.22.0", "", "v0.22.0"},
		{"pkg:gem/nokogiri@1.16.0-x86_64-linux", "", "1.16.0"},
		{"pkg:gem/nokogiri@1.16.0-arm64-darwin", "", "1.16.0"},
		{"pkg:gem/rack@3.0.0.beta1", "", "3.0.0.beta1"},
		{"pkg:gem/rails@7.1.0-rc1", "", "7.1.0-rc1"},
	} {
		if got, ok := TargetFor(c.purl, c.ver, nil); !ok || got.Version != c.want {
			t.Errorf("TargetFor(%s, %q) = %+v %v", c.purl, c.ver, got, ok)
		}
	}
}

func TestMatchEcosystem(t *testing.T) {
	if !MatchEcosystem("Ubuntu:22.04:LTS", "Ubuntu:22.04") || !MatchEcosystem("Ubuntu:Pro:18.04:LTS", "Ubuntu:18.04") ||
		!IsPro("Ubuntu:Pro:18.04:LTS") || IsPro("Ubuntu:18.04:LTS") || MatchEcosystem("Ubuntu:Pro:20.04:LTS", "Ubuntu:18.04") ||
		MatchEcosystem("Debian:11", "Debian:12") || !MatchEcosystem("npm", "npm") ||
		!MatchEcosystem("Packagist:https://packages.drupal.org/8", "Packagist") || MatchEcosystem("Packagist", "npm") {
		t.Error("MatchEcosystem")
	}
}

func TestMatchEcosystemRPM(t *testing.T) {
	cases := []struct {
		advisory, target string
		want             bool
		sub              string
	}{
		{"Red Hat:enterprise_linux:9::appstream", "Red Hat:enterprise_linux:9", true, ""},
		{"Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9", true, ""},
		{"Red Hat:enterprise_linux:8::baseos", "Red Hat:enterprise_linux:9", false, ""},
		{"Red Hat:rhel_eus:9.4::baseos", "Red Hat:enterprise_linux:9", false, ""},
		{"Red Hat:enterprise_linux:90::baseos", "Red Hat:enterprise_linux:9", false, ""},
		// RHEL 10 publishes one stream per minor release, plus major-level layered repositories.
		{"Red Hat:enterprise_linux:10.1", "Red Hat:enterprise_linux:10.1", true, ""},
		{"Red Hat:enterprise_linux:10.0", "Red Hat:enterprise_linux:10.1", false, ""},
		{"Red Hat:enterprise_linux_eus:10.0", "Red Hat:enterprise_linux:10.0", false, ""},
		{"Red Hat:enterprise_linux:10::fastdatapath", "Red Hat:enterprise_linux:10.1", true, ""},
		{"Red Hat:enterprise_linux:10::fastdatapath", "Red Hat:enterprise_linux:1", false, ""},
		{"SUSE:Linux Enterprise Module for Basesystem 15 SP5", "SUSE:15 SP5", true, ""},
		{"SUSE:Linux Enterprise Server for SAP Applications 15 SP5", "SUSE:15 SP5", true, ""},
		{"SUSE:Linux Enterprise Server 15 SP5-LTSS", "SUSE:15 SP5", true, "SUSE LTSS"},
		{"SUSE:Linux Enterprise High Performance Computing 15 SP5-ESPOS", "SUSE:15 SP5", true, "SUSE ESPOS"},
		{"SUSE:Linux Enterprise Server 15 SP4", "SUSE:15 SP5", false, ""},
		{"SUSE:Linux Enterprise Server 15 SP5", "SUSE:15", false, ""},
		{"SUSE:Linux Enterprise Server 15-LTSS", "SUSE:15", true, "SUSE LTSS"},
		{"SUSE:Linux Enterprise Server 12 SP5", "SUSE:15 SP5", false, ""},
		{"openSUSE:Leap 15.5", "openSUSE:Leap 15.5", true, ""},
		{"openSUSE:Leap 15.4", "openSUSE:Leap 15.5", false, ""},
		{"Amazon Linux:2", "Amazon Linux:2023", false, ""},
	}
	for _, c := range cases {
		if got := MatchEcosystem(c.advisory, c.target); got != c.want {
			t.Errorf("MatchEcosystem(%q, %q) = %v", c.advisory, c.target, got)
		}
		if got := Subscription(c.advisory); got != c.sub {
			t.Errorf("Subscription(%q) = %q, want %q", c.advisory, got, c.sub)
		}
	}
	if Subscription("Ubuntu:Pro:20.04:LTS") != "Ubuntu Pro" || IsPro("Red Hat:enterprise_linux:9::baseos") {
		t.Error("Subscription")
	}
}

func TestSourceRPMName(t *testing.T) {
	for in, want := range map[string]string{
		"openssl-3-3.0.8-150500.5.3.1.src.rpm": "openssl-3",
		"glibc-2.34-100.el9.src.rpm":           "glibc",
		"kernel-5.14.0-427.13.1.el9_4.src.rpm": "kernel",
		"bash-5.1.nosrc.rpm":                   "",
		"(none)":                               "",
		"":                                     "",
	} {
		if got := sourceRPMName(in); got != want {
			t.Errorf("sourceRPMName(%q) = %q, want %q", in, got, want)
		}
	}
}

func affected(t *testing.T, js string) Affected {
	var a Affected
	if err := json.Unmarshal([]byte(js), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestCheck(t *testing.T) {
	npm := affected(t, `{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}`)
	two := affected(t, `{"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0.0"},{"fixed":"1.2.5"},{"introduced":"2.0.0"},{"fixed":"2.0.3"}]}]}`)
	last := affected(t, `{"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"last_affected":"3.1"}]}]}`)
	deb := affected(t, `{"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.11-1~deb12u2"}]}]}`)
	listed := affected(t, `{"versions":["1.0.0","1.0.1"]}`)

	semver := func(v string) Target { return Target{Version: v, Compare: version.SemVer} }
	cases := []struct {
		name string
		a    Affected
		t    Target
		hit  bool
		fix  string
	}{
		{"lodash old", npm, semver("4.17.15"), true, "4.17.21"},
		{"lodash fixed", npm, semver("4.17.21"), false, ""},
		{"lodash newer", npm, semver("4.18.0"), false, ""},
		{"first span", two, semver("1.2.0"), true, "1.2.5"},
		{"between spans", two, semver("1.5.0"), false, ""},
		{"second span", two, semver("2.0.1"), true, "2.0.3"},
		{"before intro", two, semver("0.9.0"), false, ""},
		{"last affected equal", last, semver("3.1"), true, ""},
		{"last affected above", last, semver("3.1.1"), false, ""},
		{"debian backport fixed", deb, Target{Version: "3.0.11-1~deb12u2", Compare: version.Debian}, false, ""},
		{"debian vulnerable", deb, Target{Version: "3.0.11-1~deb12u1", Compare: version.Debian}, true, "3.0.11-1~deb12u2"},
		{"listed", listed, semver("1.0.1"), true, ""},
		{"not listed", listed, semver("1.0.2"), false, ""},
	}
	for _, c := range cases {
		m, err := Check(c.a, c.t)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if m.Affected != c.hit || m.FixedVersion != c.fix {
			t.Errorf("%s: got %+v", c.name, m)
		}
	}
	if _, err := Check(npm, semver("not-a-version")); err == nil {
		t.Error("unparseable installed version must surface an error, not a clean result")
	}
}

func TestSeverity(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 5.5,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	}
	for vec, want := range cases {
		if got, ok := CVSS3Score(vec); !ok || got != want {
			t.Errorf("%s = %v %v, want %v", vec, got, ok, want)
		}
	}
	var v Vulnerability
	_ = json.Unmarshal([]byte(`{"id":"GHSA-x","database_specific":{"severity":"MODERATE"},"severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N"}]}`), &v)
	if r := Rate(&v); r.Level != "medium" || r.Source != "database" {
		t.Errorf("rate = %+v", r)
	}
	// An all-None v3 vector must not override a HIGH vendor rating.
	var mixed Vulnerability
	_ = json.Unmarshal([]byte(`{"id":"GHSA-gv7v","database_specific":{"severity":"HIGH"},"severity":[
	  {"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"},
	  {"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N"}]}`), &mixed)
	// The v4 vector is scored (8.7, high); at the same level the score beats
	// the bare label.
	if r := Rate(&mixed); r.Level != "high" || r.Source != "cvss_v4" || r.Score != 8.7 || r.Vector != mixed.Severity[1].Score {
		t.Errorf("mixed = %+v", r)
	}
	// v3 and v4 both scored: the higher rating wins, either way round.
	var both Vulnerability
	_ = json.Unmarshal([]byte(`{"id":"x","severity":[
	  {"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
	  {"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U"}]}`), &both)
	if r := Rate(&both); r.Source != "cvss_v3" || r.Score != 9.8 || r.Level != "critical" {
		t.Errorf("v3 above v4 = %+v", r)
	}
	_ = json.Unmarshal([]byte(`{"id":"x","severity":[
	  {"type":"CVSS_V3","score":"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"},
	  {"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}`), &both)
	if r := Rate(&both); r.Source != "cvss_v4" || r.Score != 9.3 || r.Level != "critical" {
		t.Errorf("v4 above v3 = %+v", r)
	}
	// A v4 score below the label: the label wins, the vector is kept for reference.
	var low Vulnerability
	_ = json.Unmarshal([]byte(`{"id":"x","database_specific":{"severity":"CRITICAL"},"severity":[
	  {"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"}]}`), &low)
	if r := Rate(&low); r.Level != "critical" || r.Source != "database" || r.Score != 0 || r.Vector != low.Severity[0].Score {
		t.Errorf("low v4 = %+v", r)
	}
	// An all-None v4 vector scores 0.0 and does not hide a label.
	var zero Vulnerability
	_ = json.Unmarshal([]byte(`{"id":"x","severity":[
	  {"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"}]}`), &zero)
	if r := Rate(&zero); r.Level != "none" || r.Source != "cvss_v4" || r.Score != 0 {
		t.Errorf("zero v4 = %+v", r)
	}
	// A real v3 score above the label is kept with its vector.
	var scored Vulnerability
	_ = json.Unmarshal([]byte(`{"id":"x","database_specific":{"severity":"MODERATE"},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`), &scored)
	if r := Rate(&scored); r.Level != "critical" || r.Score != 9.8 {
		t.Errorf("scored = %+v", r)
	}
	var none Vulnerability
	if r := Rate(&none); r.Level != "unknown" {
		t.Errorf("no data should be unknown, got %+v", r)
	}
	if GroupKey("GHSA-1", []string{"CVE-2024-2", "CVE-2023-9"}) != "CVE-2023-9" || GroupKey("DSA-1", nil) != "DSA-1" ||
		GroupKey("DEBIAN-CVE-2023-52426", nil, "CVE-2023-52426") != "CVE-2023-52426" {
		t.Error("GroupKey")
	}
}

func TestSubscriptionFor(t *testing.T) {
	sles := Target{Ecosystem: "SUSE:15 SP4", Variant: "sles"}
	sap := Target{Ecosystem: "SUSE:15 SP4", Variant: "sles_sap"}
	cases := []struct {
		eco    string
		target Target
		want   string
	}{
		{"SUSE:Linux Enterprise Server 15 SP4-LTSS", sles, "SUSE LTSS"},
		{"SUSE:Linux Enterprise Server for SAP Applications 15 SP4", sles, "SUSE Linux Enterprise Server for SAP Applications"},
		{"SUSE:Linux Enterprise Server for SAP Applications 15 SP4", sap, ""},
		{"SUSE:Linux Enterprise High Performance Computing 15 SP4-LTSS", sles, "SUSE LTSS"},
		{"SUSE:Linux Enterprise High Performance Computing 15 SP4", sap, "SUSE Linux Enterprise High Performance Computing"},
		{"SUSE:Linux Enterprise Module for Basesystem 15 SP4", sles, ""},
		{"Ubuntu:Pro:22.04:LTS", Target{Ecosystem: "Ubuntu:22.04"}, "Ubuntu Pro"},
	}
	for _, c := range cases {
		if got := SubscriptionFor(c.eco, c.target); got != c.want {
			t.Errorf("SubscriptionFor(%q, %s) = %q, want %q", c.eco, c.target.Variant, got, c.want)
		}
	}
	if !PreferredSubscription("SUSE LTSS", "SUSE ESPOS") || PreferredSubscription("SUSE ESPOS", "SUSE LTSS") {
		t.Error("LTSS is named before other SUSE channels")
	}
}

func TestWhyNoTarget(t *testing.T) {
	cases := []struct {
		purl, ver   string
		reason      string
		unsupported bool
	}{
		{"pkg:rpm/centos/bash@4.2.46-35.el7?distro=centos-7", "", "centos has no vulnerability source", true},
		{"pkg:rpm/amzn/curl@7.61.1-12.95.amzn1?distro=amzn-2018.03", "", "Amazon Linux 2018.03 has no vulnerability source", true},
		{"pkg:rpm/ol/bash@3.2-33.el5?distro=ol-5.11", "", "Oracle Linux 5.11 has no vulnerability source (Oracle Linux 6 and later are supported)", true},
		{"pkg:rpm/fedora/bash@5.2?distro=fedora-40", "", "fedora has no vulnerability source (supported rpm distributions: RHEL, Rocky Linux, AlmaLinux, Oracle Linux,", true},
		{"pkg:deb/debian/bash@5.2", "", "no distro qualifier", false},
		{"pkg:rpm/rhel/bash@5.1", "", "no distro qualifier", false},
		{"pkg:deb/kali/bash@5.2?distro=kali-2024.1", "", `from "kali" have no vulnerability source`, true},
		{"pkg:apk/wolfi/openssl@3.3.0-r0?distro=wolfi-20230201", "", `from "wolfi" have no vulnerability source`, true},
		{"pkg:deb/debian/bash@5.2?distro=bookworm", "", `distro release "bookworm" is not understood`, false},
		{"pkg:hex/acme/phoenix@1.7.0", "", `private Hex organisation or repository "acme" have no vulnerability source`, true},
		{"pkg:hex/phoenix", "", "no installed version", false},
		{"pkg:swift/mona/LinkedList@1.1.0", "", "matched by repository URL", true},
		{"pkg:cocoapods/Alamofire@5.4.0", "", "OSV publishes no CocoaPods advisories", true},
		{"pkg:conan/openssl@1.1.1n?user=conan&channel=stable", "", "OSV publishes no ConanCenter advisories", true},
		{"pkg:generic/vcpkg/curl@8.13.0", "", "vcpkg ports have no vulnerability source", true},
		{"pkg:generic/openssl@3.0.2", "", "no vulnerability source for generic packages", true},
		{"pkg:npm/lodash", "", "no installed version", false},
	}
	for _, c := range cases {
		if _, ok := TargetFor(c.purl, c.ver, nil); ok {
			t.Errorf("TargetFor(%s) should fail", c.purl)
			continue
		}
		reason, unsupported := WhyNoTarget(c.purl, c.ver)
		if !strings.Contains(reason, c.reason) || unsupported != c.unsupported {
			t.Errorf("WhyNoTarget(%s) = %q %v", c.purl, reason, unsupported)
		}
	}
}

// A malicious-package record has no CVSS vector or severity label; before,
// it was rated unknown and an installed credential stealer ranked like an
// unrated flaw.
func TestRateMaliciousPackage(t *testing.T) {
	var mal Vulnerability
	_ = json.Unmarshal([]byte(`{"id":"MAL-2026-20101","summary":"Malicious code in agent-framework (PyPI)",
	  "affected":[{"package":{"ecosystem":"PyPI","name":"agent-framework"},"versions":["1.26.1","1.26.2"]}],
	  "database_specific":{"malicious-packages-origins":[{"source":"amazon-inspector","versions":["1.26.1"]}]}}`), &mal)
	if r := Rate(&mal); r.Level != "critical" || r.Source != "malicious_package" {
		t.Errorf("MAL- record = %+v, want critical from malicious_package", r)
	}
	// Recognised by its origins too, under another id (an alias stored first).
	var ghsa Vulnerability
	_ = json.Unmarshal([]byte(`{"id":"GHSA-x8qh-82wg-v39h","database_specific":{"malicious-packages-origins":[{"source":"ghsa-malware"}]}}`), &ghsa)
	if r := Rate(&ghsa); r.Level != "critical" || r.Source != "malicious_package" {
		t.Errorf("record with origins = %+v", r)
	}
	// Stackurity's curated copy of a MAL- record is malicious too.
	var curated Vulnerability
	_ = json.Unmarshal([]byte(`{"id":"STACKURITY-MAL-2026-22224","aliases":["MAL-2026-22224"]}`), &curated)
	if r := Rate(&curated); r.Level != "critical" || r.Source != "malicious_package" {
		t.Errorf("curated MAL- record = %+v", r)
	}
	// Ordinary records are untouched.
	for _, raw := range []string{
		`{"id":"STACKURITY-CVE-2026-61500","aliases":["CVE-2026-61500"]}`,
		`{"id":"XMAL-1"}`,
		`{"id":"GHSA-y","database_specific":{"severity":"LOW"}}`,
		`{"id":"GHSA-z","database_specific":{"malicious-packages-origins":[]}}`,
		`{"id":"CVE-2026-1","database_specific":"not an object"}`,
	} {
		var v Vulnerability
		_ = json.Unmarshal([]byte(raw), &v)
		if IsMalicious(&v) {
			t.Errorf("%s: called malicious", raw)
		}
	}
}
