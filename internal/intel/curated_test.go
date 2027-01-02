package intel

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/javaapps"
	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/osv"
	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/tenant"
	"github.com/stackurity/stackurity/internal/vendorbuilds"
	"github.com/stackurity/stackurity/internal/version"
	"github.com/stackurity/stackurity/internal/winprograms"
)

// Every embedded curated advisory is a well-formed OSV record that the
// matcher can use: its own id, the upstream ids it stands for, a package of
// an ecosystem Stackurity has an OSV feed for, a range with a fix, a score
// and its sources.
func TestCuratedAdvisoriesWellFormed(t *testing.T) {
	vs, err := parseCurated(curatedJSON)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) == 0 {
		t.Fatal("no curated advisories")
	}
	seen := map[string]bool{}
	for _, v := range vs {
		if !strings.HasPrefix(v.ID, CuratedPrefix) || seen[v.ID] {
			t.Errorf("%s: id must start %q and be unique", v.ID, CuratedPrefix)
		}
		seen[v.ID] = true
		if len(v.Aliases) == 0 || v.ID != CuratedPrefix+v.Aliases[0] {
			t.Errorf("%s: the first alias must be the upstream id the record stands for: %v", v.ID, v.Aliases)
		}
		// A withdrawn record is rewritten with its withdrawn time: an
		// older modified time would leave the stored copy active.
		if v.Withdrawn != nil && v.Modified.Before(*v.Withdrawn) {
			t.Errorf("%s: modified %s is before withdrawn %s", v.ID, v.Modified, *v.Withdrawn)
		}
		if v.Modified.IsZero() || v.Published.IsZero() || v.Summary == "" || v.Details == "" {
			t.Errorf("%s: needs published, modified, summary and details", v.ID)
		}
		// A curated copy of a malicious-package record (STACKURITY-MAL-)
		// is rated critical as malicious and lists the published
		// versions: it has no CVSS score and no fixed release.
		malicious := osv.IsMalicious(v)
		if r := osv.Rate(v); malicious && r.Level != "critical" {
			t.Errorf("%s: malicious record rated %+v", v.ID, r)
		} else if !malicious && r.Score <= 0 {
			t.Errorf("%s: no score from its severity %v", v.ID, v.Severity)
		}
		if len(v.References) == 0 {
			t.Errorf("%s: cite its sources", v.ID)
		}
		for _, ref := range v.References {
			if !strings.HasPrefix(ref.URL, "https://") {
				t.Errorf("%s: reference %q", v.ID, ref.URL)
			}
		}
		if len(v.Affected) == 0 {
			t.Errorf("%s: names no package", v.ID)
		}
		for _, a := range v.Affected {
			base := osv.BaseEcosystem(a.Package.Ecosystem)
			if base == javaapps.Ecosystem {
				// A Java web application of the curated catalogue,
				// stored with its NVD records under the product's own
				// ecosystem and name.
				if p := javaapps.Default().Product(a.Package.Name); p == nil || p.Ecosystem() != a.Package.Ecosystem {
					t.Errorf("%s: package %+v is not a product of the Java web application catalogue", v.ID, a.Package)
				}
			} else if base == winprograms.Ecosystem {
				// A Windows program of the curated catalogue with a source
				// the Windows programs feed reads, stored under the
				// program's own ecosystem and name.
				p := winprograms.Default().Program(a.Package.Name)
				if p == nil || p.Ecosystem() != a.Package.Ecosystem || p.Source == nil || p.Source.Type == winprograms.SourceMSRC {
					t.Errorf("%s: package %+v is not a program the Windows programs feed reads", v.ID, a.Package)
				}
			} else if base == vendorbuilds.Ecosystem {
				// A vendor build or runtime of the curated catalogue,
				// stored with its NVD records under the product's own
				// ecosystem and name.
				if p := vendorbuilds.Default().Product(a.Package.Name); p == nil || p.Ecosystem() != a.Package.Ecosystem {
					t.Errorf("%s: package %+v is not a product of the vendor build catalogue", v.ID, a.Package)
				}
			} else if a.Package.Name == "" || purlTypesFor(base) == nil {
				t.Errorf("%s: package %+v is not in an ecosystem with an OSV feed", v.ID, a.Package)
			}
			fixed := false
			for _, r := range a.Ranges {
				if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
					t.Errorf("%s: range type %s is not matched", v.ID, r.Type)
				}
				for _, e := range r.Events {
					fixed = fixed || e.Fixed != ""
				}
			}
			if malicious {
				if len(a.Versions) == 0 || len(a.Ranges) > 0 {
					t.Errorf("%s: %s must list the malicious versions and no ranges", v.ID, a.Package.Name)
				}
			} else if !fixed && !fixedOnOtherRelease(v, a) {
				t.Errorf("%s: %s has no fixed version", v.ID, a.Package.Name)
			}
		}
	}
}

// The curated ranges match the affected releases and not the fixed ones, as
// the matcher compares them.
func TestCuratedAdvisoriesMatch(t *testing.T) {
	vs, err := parseCurated(curatedJSON)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]*osv.Vulnerability{}
	for _, v := range vs {
		byID[v.ID] = v
	}
	for _, c := range []struct {
		id, purl string
		affected bool
		fix      string
	}{
		{"STACKURITY-CVE-2026-61500", "pkg:npm/hfs@3.2.0", true, "3.2.1"},
		{"STACKURITY-CVE-2026-61500", "pkg:npm/hfs@3.0.0", true, "3.2.1"},
		{"STACKURITY-CVE-2026-61500", "pkg:npm/hfs@3.2.1", false, ""},
		{"STACKURITY-CVE-2026-61500", "pkg:npm/hfs@3.4.2", false, ""},
		{"STACKURITY-CVE-2026-61500", "pkg:npm/hfs@0.57.26", false, ""}, // HFS 2 line, not affected
		{"STACKURITY-CVE-2026-125160", "pkg:composer/typo3/cms-form@13.4.39", true, "13.4.40"},
		{"STACKURITY-CVE-2026-125160", "pkg:composer/typo3/cms-form@v12.4.51", true, "12.4.52"},
		{"STACKURITY-CVE-2026-125160", "pkg:composer/typo3/cms-form@14.3.12", false, ""},
		{"STACKURITY-CVE-2026-125160", "pkg:composer/typo3/cms-form@11.5.57", false, ""},
		{"STACKURITY-CVE-2026-125160", "pkg:composer/typo3/cms-form@9.5.40", false, ""},
		{"STACKURITY-GHSA-gfjg-c3x6-24gw", "pkg:pypi/monailabel@0.8.7", true, "0.8.8"},
		{"STACKURITY-GHSA-gfjg-c3x6-24gw", "pkg:pypi/monailabel@0.6.0", false, ""},
		{"STACKURITY-GHSA-gfjg-c3x6-24gw", "pkg:pypi/monailabel@0.8.8", false, ""},
		{"STACKURITY-GHSA-xhxp-5f3g-gxxx", "pkg:pypi/monailabel@0.8.5", true, "0.8.8"},
		{"STACKURITY-GHSA-xhxp-5f3g-gxxx", "pkg:pypi/monailabel@0.8.8", false, ""},
		{"STACKURITY-CVE-2026-132092", "pkg:pypi/django@5.2.19", true, "5.2.20"},
		{"STACKURITY-CVE-2026-132092", "pkg:pypi/django@5.2", true, "5.2.20"},
		{"STACKURITY-CVE-2026-132092", "pkg:pypi/django@6.0.10", true, "6.0.11"},
		{"STACKURITY-CVE-2026-132092", "pkg:pypi/django@6.1.3", true, "6.1.4"},
		{"STACKURITY-CVE-2026-132092", "pkg:pypi/django@5.2.20", false, ""},
		{"STACKURITY-CVE-2026-132092", "pkg:pypi/django@6.0.11", false, ""},
		{"STACKURITY-CVE-2026-132092", "pkg:pypi/django@6.1.4", false, ""},
		{"STACKURITY-CVE-2026-132092", "pkg:pypi/django@5.1.15", false, ""}, // not evaluated by Django, not matched
		{"STACKURITY-CVE-2026-132092", "pkg:pypi/django@4.2.30", false, ""},
		{"STACKURITY-CVE-2026-145055", "pkg:pypi/praisonai@4.7.9", true, "4.8.0"},
		{"STACKURITY-CVE-2026-145055", "pkg:pypi/praisonai@2.0.0", true, "4.8.0"},
		{"STACKURITY-CVE-2026-145055", "pkg:pypi/praisonai@4.8.0", false, ""},
		{"STACKURITY-CVE-2026-145055", "pkg:pypi/praisonaiagents@1.7.2", true, "1.8.0"},
		{"STACKURITY-CVE-2026-145055", "pkg:pypi/praisonaiagents@1.8.0", false, ""},
		{"STACKURITY-CVE-2026-145055", "pkg:pypi/praisonai-mcp@0.1.4", true, "0.2.0"},
		{"STACKURITY-CVE-2026-145055", "pkg:pypi/praisonai-mcp@0.2.0", false, ""},
		{"STACKURITY-CVE-2026-145055", "pkg:npm/praisonai@1.7.0", true, "1.8.0"},
		{"STACKURITY-CVE-2026-145055", "pkg:npm/praisonai@1.8.0", false, ""},
		{"STACKURITY-CVE-2026-145055", "pkg:npm/praisonai@4.7.0", false, ""}, // the npm package has its own numbering
		{"STACKURITY-CVE-2026-145672", "pkg:pypi/litellm@1.103.9", true, "1.103.10"},
		{"STACKURITY-CVE-2026-145672", "pkg:pypi/litellm@1.80.0", true, "1.103.10"},
		{"STACKURITY-CVE-2026-145672", "pkg:pypi/litellm@1.103.10", false, ""},
		{"STACKURITY-CVE-2026-145672", "pkg:pypi/litellm@1.104.7", true, "1.104.8"},
		{"STACKURITY-CVE-2026-145672", "pkg:pypi/litellm@1.104.8", false, ""},
		{"STACKURITY-CVE-2026-145672", "pkg:pypi/litellm@1.105.5", true, "1.105.6"},
		{"STACKURITY-CVE-2026-145672", "pkg:pypi/litellm@1.106.4", true, "1.106.5"},
		{"STACKURITY-CVE-2026-145672", "pkg:pypi/litellm@1.106.5", false, ""},
		{"STACKURITY-CVE-2026-145672", "pkg:pypi/litellm@1.107.0", false, ""},
		// LiteLLM proxy advisories of 18 Dec 2026 (no CVE, not in OSV).
		{"STACKURITY-GHSA-pr9m-xfj5-j534", "pkg:pypi/litellm@1.108.20", true, "1.108.21"},
		{"STACKURITY-GHSA-pr9m-xfj5-j534", "pkg:pypi/litellm@1.108.21", false, ""},
		{"STACKURITY-GHSA-pr9m-xfj5-j534", "pkg:pypi/litellm@1.109.0", true, "1.111.1"},
		{"STACKURITY-GHSA-pr9m-xfj5-j534", "pkg:pypi/litellm@1.111.0", true, "1.111.1"},
		{"STACKURITY-GHSA-pr9m-xfj5-j534", "pkg:pypi/litellm@1.111.1", false, ""},
		{"STACKURITY-GHSA-pr9m-xfj5-j534", "pkg:pypi/litellm@1.114.0", false, ""},
		{"STACKURITY-GHSA-6g5v-v6mm-qqfv", "pkg:pypi/litellm@1.108.32", true, "1.108.33"},
		{"STACKURITY-GHSA-6g5v-v6mm-qqfv", "pkg:pypi/litellm@1.108.33", false, ""},
		{"STACKURITY-GHSA-6g5v-v6mm-qqfv", "pkg:pypi/litellm@1.112.8", true, "1.112.9"},
		{"STACKURITY-GHSA-6g5v-v6mm-qqfv", "pkg:pypi/litellm@1.112.9", false, ""},
		{"STACKURITY-GHSA-6g5v-v6mm-qqfv", "pkg:pypi/litellm@1.113.6", true, "1.113.7"},
		{"STACKURITY-GHSA-6g5v-v6mm-qqfv", "pkg:pypi/litellm@1.113.7", false, ""},
		{"STACKURITY-GHSA-6g5v-v6mm-qqfv", "pkg:pypi/litellm@1.114.0", true, "1.114.1"},
		{"STACKURITY-GHSA-6g5v-v6mm-qqfv", "pkg:pypi/litellm@1.114.1", false, ""},
		{"STACKURITY-GHSA-w3rf-r5cc-8jcg", "pkg:pypi/litellm@1.110.4", true, "1.112.9"},
		{"STACKURITY-GHSA-w3rf-r5cc-8jcg", "pkg:pypi/litellm@1.115.0", false, ""},
		{"STACKURITY-GHSA-9wxp-g93x-vmcv", "pkg:pypi/litellm@1.80.0", true, "1.108.33"},
		{"STACKURITY-GHSA-9wxp-g93x-vmcv", "pkg:pypi/litellm@1.113.7", false, ""},
		{"STACKURITY-GHSA-p8hg-wgxh-3m7x", "pkg:pypi/litellm@1.113.0", true, "1.113.7"},
		{"STACKURITY-GHSA-p8hg-wgxh-3m7x", "pkg:pypi/litellm@1.112.9", false, ""},
		{"STACKURITY-CVE-2026-145650", "pkg:npm/pnpm@12.0.0", true, "12.10.0"},
		{"STACKURITY-CVE-2026-145650", "pkg:npm/pnpm@12.9.3", true, "12.10.0"},
		{"STACKURITY-CVE-2026-145650", "pkg:npm/pnpm@12.10.0", false, ""},
		{"STACKURITY-CVE-2026-145650", "pkg:npm/pnpm@11.9.0", false, ""},                                 // no global virtual store slot code before 12
		{"STACKURITY-GHSA-qjwx-wccq-qmj5", "pkg:composer/openmage/magento-lts@20.19.1", true, "20.19.4"}, // the store exploited in the wild
		{"STACKURITY-GHSA-qjwx-wccq-qmj5", "pkg:composer/openmage/magento-lts@20.19.3", true, "20.19.4"},
		{"STACKURITY-GHSA-qjwx-wccq-qmj5", "pkg:composer/openmage/magento-lts@v20.18.5", true, "20.18.6"},
		{"STACKURITY-GHSA-qjwx-wccq-qmj5", "pkg:composer/openmage/magento-lts@19.5.3", true, "20.18.6"},
		{"STACKURITY-GHSA-qjwx-wccq-qmj5", "pkg:composer/openmage/magento-lts@21.0.0-beta6", true, "21.0.0-beta7"},
		{"STACKURITY-GHSA-qjwx-wccq-qmj5", "pkg:composer/openmage/magento-lts@21.0.0-beta1", true, "21.0.0-beta7"},
		{"STACKURITY-GHSA-qjwx-wccq-qmj5", "pkg:composer/openmage/magento-lts@20.18.6", false, ""},
		{"STACKURITY-GHSA-qjwx-wccq-qmj5", "pkg:composer/openmage/magento-lts@20.19.4", false, ""},
		{"STACKURITY-GHSA-qjwx-wccq-qmj5", "pkg:composer/openmage/magento-lts@21.0.0-beta7", false, ""},
		{"STACKURITY-GHSA-qjwx-wccq-qmj5", "pkg:composer/openmage/magento-lts@21.0.0", false, ""},
		{"STACKURITY-CVE-2026-77647", "pkg:composer/spip/spip@4.4.19", true, "4.4.20"},
		{"STACKURITY-CVE-2026-77647", "pkg:composer/spip/spip@4.4.20", false, ""},
		{"STACKURITY-CVE-2026-77647", "pkg:composer/spip/spip@4.4.21", false, ""},
		{"STACKURITY-CVE-2026-77647", "pkg:composer/spip/spip@4.4.33", false, ""},
		{"STACKURITY-CVE-2026-77647", "pkg:composer/spip/spip@4.3.9", true, "4.4.20"},
		{"STACKURITY-CVE-2026-77647", "pkg:composer/spip/spip@3.2.19", true, "4.4.20"},
		{"STACKURITY-CVE-2026-77647", "pkg:composer/spip/spip@4.2.0-alpha2", true, "4.4.20"},
		{"STACKURITY-CVE-2026-77647", "pkg:composer/spip/spip@5.0.0-beta", false, ""},
		{"STACKURITY-CVE-2026-77647", "pkg:composer/spip/ecrire@4.4.19", true, "4.4.20"},
		{"STACKURITY-CVE-2026-77647", "pkg:composer/spip/ecrire@4.4.20", false, ""},
		{"STACKURITY-CVE-2026-77647", "pkg:composer/spip/ecrire@4.4.21", false, ""},
		{"STACKURITY-CVE-2026-77806", "pkg:composer/spip/spip@4.4.19", true, "4.4.21"},
		{"STACKURITY-CVE-2026-77806", "pkg:composer/spip/spip@4.4.20", true, "4.4.21"},
		{"STACKURITY-CVE-2026-77806", "pkg:composer/spip/spip@4.4.21", false, ""},
		{"STACKURITY-CVE-2026-77806", "pkg:composer/spip/spip@4.4.33", false, ""},
		{"STACKURITY-CVE-2026-77806", "pkg:composer/spip/spip@4.3.9", true, "4.4.21"},
		{"STACKURITY-CVE-2026-77806", "pkg:composer/spip/spip@3.2.19", true, "4.4.21"},
		{"STACKURITY-CVE-2026-77806", "pkg:composer/spip/spip@4.2.0-alpha2", true, "4.4.21"},
		{"STACKURITY-CVE-2026-77806", "pkg:composer/spip/spip@5.0.0-beta", false, ""},
		{"STACKURITY-CVE-2026-77806", "pkg:composer/spip/ecrire@4.4.19", true, "4.4.21"},
		{"STACKURITY-CVE-2026-77806", "pkg:composer/spip/ecrire@4.4.20", true, "4.4.21"},
		{"STACKURITY-CVE-2026-77806", "pkg:composer/spip/ecrire@4.4.21", false, ""},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@7.3.7", true, "7.3.8"},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@7.3.8", false, ""},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@4.0.0", true, "6.4.6"},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@6.4.5", true, "6.4.6"},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@6.4.6", false, ""},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@3.2.11", false, ""}, // before 4.0.0, not named by the advisory
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@8.0.0", true, "8.1.7"},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@8.1.6", true, "8.1.7"},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@8.1.7", false, ""},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@8.2.4", true, "8.2.5"},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@8.2.5", false, ""},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@8.3.6", true, "8.3.7"},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@8.3.7", false, ""},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite@8.4.1", false, ""},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite-plus@1.5.0", true, "1.5.1"},
		{"STACKURITY-CVE-2026-140097", "pkg:npm/vite-plus@1.5.1", false, ""},
		{"STACKURITY-CVE-2026-149132", "pkg:npm/omniroute@3.8.51", true, "3.8.52"},
		{"STACKURITY-CVE-2026-149132", "pkg:npm/omniroute@3.8.49", true, "3.8.52"}, // the CVE-2026-88062 fix, which this bypasses
		{"STACKURITY-CVE-2026-149132", "pkg:npm/omniroute@1.0.0", true, "3.8.52"},
		{"STACKURITY-CVE-2026-149132", "pkg:npm/omniroute@3.8.52", false, ""},
		{"STACKURITY-CVE-2026-149132", "pkg:npm/omniroute@3.8.55", false, ""},
		{"STACKURITY-GHSA-h42g-x9f9-rgvr", "pkg:npm/vnu-jar@26.12.17", true, "26.12.22"},
		{"STACKURITY-GHSA-h42g-x9f9-rgvr", "pkg:npm/vnu-jar@21.7.12", true, "26.12.22"}, // the "next" dist-tag
		{"STACKURITY-GHSA-h42g-x9f9-rgvr", "pkg:npm/vnu-jar@26.12.22", false, ""},
		{"STACKURITY-GHSA-h42g-x9f9-rgvr", "pkg:maven/nu.validator/validator@26.12.12", true, "26.12.22"},
		{"STACKURITY-GHSA-h42g-x9f9-rgvr", "pkg:maven/nu.validator/validator@20.6.30", true, "26.12.22"},
		{"STACKURITY-GHSA-h42g-x9f9-rgvr", "pkg:maven/nu.validator/validator@26.12.22", false, ""},
		{"STACKURITY-GHSA-h42g-x9f9-rgvr", "pkg:maven/nu.validator/jing-shaded@1.0.0", false, ""}, // bundled in vnu.jar, not the checker
		{"STACKURITY-CVE-2026-154719", "pkg:npm/%40remix-run/data-table@1.0.0", true, "1.1.0"},
		{"STACKURITY-CVE-2026-154719", "pkg:npm/%40remix-run/data-table@0.7.0", true, "1.1.0"},
		{"STACKURITY-CVE-2026-154719", "pkg:npm/%40remix-run/data-table@1.1.0", false, ""},
		{"STACKURITY-CVE-2026-154719", "pkg:npm/%40remix-run/data-table@1.2.3", false, ""},
		{"STACKURITY-CVE-2026-154719", "pkg:npm/%40remix-run/data-table-postgres@1.0.0", false, ""}, // a sibling package, not affected
		{"STACKURITY-CVE-2026-127227", "pkg:maven/org.keycloak/keycloak-services@26.8.2", true, "26.8.3"},
		{"STACKURITY-CVE-2026-127227", "pkg:maven/org.keycloak/keycloak-services@26.4.7", true, "26.8.3"}, // no community fix on older lines
		{"STACKURITY-CVE-2026-127227", "pkg:maven/org.keycloak/keycloak-services@18.0.2", true, "26.8.3"},
		{"STACKURITY-CVE-2026-127227", "pkg:maven/org.keycloak/keycloak-services@26.8.3", false, ""},
		{"STACKURITY-CVE-2026-127227", "pkg:maven/org.keycloak/keycloak-services@26.9.0", false, ""},
		{"STACKURITY-CVE-2026-127227", "pkg:maven/org.keycloak/keycloak-core@26.8.2", false, ""}, // the fix is in keycloak-services
		{"STACKURITY-CVE-2026-138352", "pkg:maven/org.apache.pinot/pinot-protobuf@1.6.0", true, "1.6.1"},
		{"STACKURITY-CVE-2026-138352", "pkg:maven/org.apache.pinot/pinot-protobuf@1.2.0", true, "1.6.1"},
		{"STACKURITY-CVE-2026-138352", "pkg:maven/org.apache.pinot/pinot-protobuf@1.6.1", false, ""},
		{"STACKURITY-CVE-2026-138352", "pkg:maven/org.apache.pinot/pinot-protobuf@1.1.0", false, ""}, // before the codegen decoder
		{"STACKURITY-CVE-2026-138352", "pkg:maven/org.apache.pinot/pinot-core@1.6.0", false, ""},     // the decoder is in pinot-protobuf
		{"STACKURITY-MAL-2026-22224", "pkg:pypi/pyxcp@0.31.2", true, ""},                             // not in OSV's MAL-2026-22224
		{"STACKURITY-MAL-2026-22224", "pkg:pypi/pyxcp@0.31.1", true, ""},
		{"STACKURITY-MAL-2026-22224", "pkg:pypi/pyxcp@0.31.0", false, ""}, // the last clean release
		{"STACKURITY-MAL-2026-22224", "pkg:pypi/pyxcp@0.30.6", false, ""},
		// Proxmox VE's own Debian packages (PSA-2026-00144-1): fixed for
		// Proxmox VE 9 (trixie) only; VE 8 (bookworm) and 7 (bullseye) have
		// no fixed build, so they are affected with no fixed version.
		{"STACKURITY-CVE-2026-157312", "pkg:deb/debian/spiceterm@3.4.2?arch=amd64&distro=debian-13", true, "3.4.3"},
		{"STACKURITY-CVE-2026-157312", "pkg:deb/debian/spiceterm@3.4.0?arch=amd64&distro=debian-13", true, "3.4.3"},
		{"STACKURITY-CVE-2026-157312", "pkg:deb/debian/spiceterm@3.4.3?arch=amd64&distro=debian-13", false, ""},
		{"STACKURITY-CVE-2026-157312", "pkg:deb/debian/spiceterm@3.3.1?arch=amd64&distro=debian-12", true, ""},
		{"STACKURITY-CVE-2026-157312", "pkg:deb/debian/spiceterm@3.2-2?arch=amd64&distro=debian-11", true, ""},
		{"STACKURITY-CVE-2026-157312", "pkg:deb/ubuntu/spiceterm@3.4.2?arch=amd64&distro=ubuntu-24.04", false, ""}, // Proxmox VE is Debian only
		{"STACKURITY-CVE-2026-157311", "pkg:deb/debian/spiceterm@3.4.2?arch=amd64&distro=debian-13", true, "3.4.3"},
		{"STACKURITY-CVE-2026-157313", "pkg:deb/debian/spiceterm@3.4.3?arch=amd64&distro=debian-13", false, ""},
		{"STACKURITY-CVE-2026-157310", "pkg:deb/debian/vncterm@1.9.2?arch=amd64&distro=debian-13", true, "1.9.3"},
		{"STACKURITY-CVE-2026-157310", "pkg:deb/debian/vncterm@1.9.3?arch=amd64&distro=debian-13", false, ""},
		{"STACKURITY-CVE-2026-157866", "pkg:deb/debian/vncterm@1.9.2?arch=amd64&distro=debian-13", true, "1.9.3"},
		{"STACKURITY-CVE-2026-157866", "pkg:deb/debian/vncterm@1.8.2?arch=amd64&distro=debian-12", true, ""},
		{"STACKURITY-CVE-2026-157866", "pkg:deb/debian/vncterm@1.9.3?arch=amd64&distro=debian-13", false, ""},
		{"STACKURITY-CVE-2026-157866", "pkg:deb/debian/libvncserver1@0.9.15%2Bdfsg-1?arch=amd64&distro=debian-13&upstream=libvncserver", false, ""}, // Debian's own build, matched by Debian's records
		{"STACKURITY-GHSA-ppcf-545x-q33p", "pkg:composer/vrana/adminer@6.3.3", true, "6.3.4"},
		{"STACKURITY-GHSA-ppcf-545x-q33p", "pkg:composer/vrana/adminer@6.3.2", true, "6.3.4"},
		{"STACKURITY-GHSA-ppcf-545x-q33p", "pkg:composer/vrana/adminer@5.5.1", true, "6.3.4"},
		{"STACKURITY-GHSA-ppcf-545x-q33p", "pkg:composer/vrana/adminer@4.8.1", true, "6.3.4"},
		{"STACKURITY-GHSA-ppcf-545x-q33p", "pkg:composer/vrana/adminer@6.3.4", false, ""},
		{"STACKURITY-GHSA-ppcf-545x-q33p", "pkg:composer/vrana/adminer@6.4.0", false, ""},
		{"STACKURITY-GHSA-g58q-jvwr-x3pg", "pkg:composer/vrana/adminer@6.3.3", true, "6.3.4"},
		{"STACKURITY-GHSA-g58q-jvwr-x3pg", "pkg:composer/vrana/adminer@4.8.1", true, "6.3.4"},
		{"STACKURITY-GHSA-g58q-jvwr-x3pg", "pkg:composer/vrana/adminer@4.8.0", false, ""},
		{"STACKURITY-GHSA-g58q-jvwr-x3pg", "pkg:composer/vrana/adminer@6.3.4", false, ""},
		// HestiaCP's own Debian package from apt.hestiacp.com, versioned
		// 1.10.6-1+debian12 and so on; Ubuntu 20.04's repository stops at
		// 1.9.11, so it is affected with no fixed version.
		{"STACKURITY-CVE-2026-160185", "pkg:deb/debian/hestia@1.10.5-1%2Bdebian12?arch=amd64&distro=debian-12", true, "1.10.6"},
		{"STACKURITY-CVE-2026-160185", "pkg:deb/debian/hestia@1.10.6-1%2Bdebian12?arch=amd64&distro=debian-12", false, ""},
		{"STACKURITY-CVE-2026-160185", "pkg:deb/debian/hestia@1.10.11-1%2Bdebian13?arch=amd64&distro=debian-13", false, ""},
		{"STACKURITY-CVE-2026-160185", "pkg:deb/debian/hestia@1.9.4?arch=amd64&distro=debian-11", true, "1.10.6"},
		{"STACKURITY-CVE-2026-160185", "pkg:deb/ubuntu/hestia@1.10.5-1%2Bubuntu24.04?arch=amd64&distro=ubuntu-24.04", true, "1.10.6"},
		{"STACKURITY-CVE-2026-160185", "pkg:deb/ubuntu/hestia@1.10.7-1%2Bubuntu22.04?arch=amd64&distro=ubuntu-22.04", false, ""},
		{"STACKURITY-CVE-2026-160185", "pkg:deb/ubuntu/hestia@1.9.11?arch=amd64&distro=ubuntu-20.04", true, ""},
		{"STACKURITY-CVE-2026-160184", "pkg:deb/debian/hestia@1.10.5-1%2Bdebian12?arch=amd64&distro=debian-12", true, "1.10.6"},
		{"STACKURITY-CVE-2026-160184", "pkg:deb/ubuntu/hestia@1.10.11-1%2Bubuntu24.04?arch=amd64&distro=ubuntu-24.04", false, ""},
		{"STACKURITY-CVE-2026-160184", "pkg:deb/debian/hestia-nginx@1.10.5?arch=amd64&distro=debian-12", false, ""}, // the panel's own web server, not the scripts
		{"STACKURITY-CVE-2026-149118", "pkg:maven/org.apache.activemq/activemq-broker@6.4.0", true, "6.4.1"},
		{"STACKURITY-CVE-2026-149118", "pkg:maven/org.apache.activemq/activemq-broker@6.0.0", true, "6.4.1"},
		{"STACKURITY-CVE-2026-149118", "pkg:maven/org.apache.activemq/activemq-broker@6.4.1", false, ""},
		{"STACKURITY-CVE-2026-149118", "pkg:maven/org.apache.activemq/activemq-broker@5.19.12", true, "5.19.13"},
		{"STACKURITY-CVE-2026-149118", "pkg:maven/org.apache.activemq/activemq-broker@5.14.0", true, "5.19.13"},
		{"STACKURITY-CVE-2026-149118", "pkg:maven/org.apache.activemq/activemq-broker@5.19.13", false, ""},
		{"STACKURITY-CVE-2026-149118", "pkg:maven/org.apache.activemq/activemq-broker@5.13.5", false, ""}, // before the advisory's range
		{"STACKURITY-CVE-2026-149118", "pkg:maven/org.apache.activemq/activemq-http@6.3.0", true, "6.4.1"},
		{"STACKURITY-CVE-2026-149118", "pkg:maven/org.apache.activemq/activemq-all@5.18.6", true, "5.19.13"},
		{"STACKURITY-CVE-2026-149118", "pkg:maven/org.apache.activemq/activemq-osgi@6.4.0", true, "6.4.1"},
		{"STACKURITY-CVE-2026-149118", "pkg:maven/org.apache.activemq/activemq-client@6.4.0", false, ""}, // not named by the advisory
		{"STACKURITY-CVE-2026-160651", "pkg:golang/github.com/tg123/sshpiper@v1.6.3", true, "1.6.4"},
		{"STACKURITY-CVE-2026-160651", "pkg:golang/github.com/tg123/sshpiper@v1.0.0", true, "1.6.4"},
		{"STACKURITY-CVE-2026-160651", "pkg:golang/github.com/tg123/sshpiper@v0.0.0-20251120102030-0123456789ab", true, "1.6.4"}, // a pseudo-version from before the fix
		{"STACKURITY-CVE-2026-160651", "pkg:golang/github.com/tg123/sshpiper@v1.6.4", false, ""},
		{"STACKURITY-CVE-2026-160651", "pkg:golang/github.com/tg123/sshpiper@v1.7.0", false, ""},
		{"STACKURITY-CVE-2026-160651", "pkg:golang/github.com/tg123/sshpiper/crypto@v1.6.3", false, ""}, // another module
		{"STACKURITY-GHSA-cj62-77f8-5j8p", "pkg:composer/livewire/livewire@v4.4.13", true, "4.4.14"},
		{"STACKURITY-GHSA-cj62-77f8-5j8p", "pkg:composer/livewire/livewire@4.3.2", true, "4.4.14"}, // the first affected release
		{"STACKURITY-GHSA-cj62-77f8-5j8p", "pkg:composer/livewire/livewire@v4.3.1", false, ""},
		{"STACKURITY-GHSA-cj62-77f8-5j8p", "pkg:composer/livewire/livewire@v3.8.15", false, ""}, // 3.x is not affected
		{"STACKURITY-GHSA-cj62-77f8-5j8p", "pkg:composer/livewire/livewire@v4.4.14", false, ""},
		{"STACKURITY-GHSA-cj62-77f8-5j8p", "pkg:composer/livewire/livewire@v4.5.0", false, ""},
		{"STACKURITY-GHSA-cj62-77f8-5j8p", "pkg:composer/livewire/flux@v4.4.13", false, ""}, // another package
	} {
		v := byID[c.id]
		if v == nil {
			t.Fatalf("%s missing", c.id)
		}
		name, ver, _ := strings.Cut(c.purl, "@")
		tg, ok := osv.TargetFor(c.purl, ver, nil)
		if !ok {
			t.Fatalf("%s: no OSV target", c.purl)
		}
		var got osv.Match
		for _, a := range v.Affected {
			if a.Package.Name != tg.Name || !osv.MatchEcosystem(a.Package.Ecosystem, tg.Ecosystem) {
				continue
			}
			if got, err = osv.Check(a, tg); err != nil {
				t.Fatalf("%s %s: %v", c.id, c.purl, err)
			}
		}
		if got.Affected != c.affected || (c.affected && strings.TrimPrefix(got.FixedVersion, "v") != c.fix) {
			t.Errorf("%s %s (%s): affected %v fix %q; want %v %q", c.id, c.purl, name, got.Affected, got.FixedVersion, c.affected, c.fix)
		}
	}
}

// An OSV sync stores the curated advisories of its own ecosystem only, an
// unchanged one is not written again, and a component they cover gets a
// finding grouped under the upstream CVE.
func TestCuratedAdvisoriesSync(t *testing.T) {
	ctx := tenant.WithWorkspace(context.Background(), tenant.DefaultWorkspace)
	st, sy, ev, up := setup(t)
	vs, err := parseCurated(curatedJSON)
	if err != nil {
		t.Fatal(err)
	}
	sy.curated = func() []*osv.Vulnerability { return vs }

	repo := ingest(t, st, model.AssetRepository, "files", true, confirmed("pkg:npm/hfs@3.2.0", nil), confirmed("pkg:npm/left-pad@1.3.0", nil))
	if err := EnsureFeeds(ctx, st); err != nil {
		t.Fatal(err)
	}
	up.set("/osv/npm/all.zip", zipOf(t, map[string]string{}))
	res, err := sy.Sync(ctx, "osv:npm")
	if err != nil {
		t.Fatal(err)
	}
	// Every curated record naming an npm package, and none of the others.
	npmRecords := 0
	for _, v := range vs {
		if curatedIn(v, "npm") {
			npmRecords++
		}
	}
	if res.Changed != npmRecords || !res.Packages[store.PackageRef{BaseEcosystem: "npm", Name: "hfs"}] ||
		res.Packages[store.PackageRef{BaseEcosystem: "PyPI", Name: "monailabel"}] {
		t.Errorf("first sync: changed %d, packages %v; want the %d npm records, HFS among them", res.Changed, res.Packages, npmRecords)
	}
	up.set("/osv/npm/modified_id.csv", "")
	if res, err := sy.Sync(ctx, "osv:npm"); err != nil || res.Changed != 0 {
		t.Errorf("unchanged curated record written again: %v %+v", err, res)
	}
	if _, err := ev.Evaluate(ctx, nil, 0); err != nil {
		t.Fatal(err)
	}
	fs, _, err := st.ListFindings(ctx, store.FindingFilter{AssetID: repo})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, f := range fs {
		if f.Kind == "vulnerability" {
			ids = append(ids, f.ComponentName+" "+f.Key)
		}
	}
	if !slices.Contains(ids, "hfs CVE-2026-61500") || len(ids) != 1 {
		t.Errorf("findings %v; want CVE-2026-61500 on hfs 3.2.0 only", ids)
	}
}

// A curated record for a Windows program matches the registry's version as
// the catalogue reads it, per TeamViewer's fixed lines.
func TestCuratedProgramsMatch(t *testing.T) {
	vs, err := parseCurated(curatedJSON)
	if err != nil {
		t.Fatal(err)
	}
	var tv *osv.Vulnerability
	for _, v := range vs {
		if v.ID == "STACKURITY-CVE-2026-125690" {
			tv = v
		}
	}
	if tv == nil {
		t.Fatal("STACKURITY-CVE-2026-125690 missing")
	}
	p := winprograms.Default().Program("teamviewer")
	for _, c := range []struct {
		name, registry string
		affected       bool
		fix            string
	}{
		{"TeamViewer", "15.84.6", true, "15.84.7"},
		{"TeamViewer", "15.84.6.0", true, "15.84.7"},
		{"TeamViewer", "15.70.3", true, "15.84.7"},
		{"TeamViewer", "15.65.0", true, "15.84.7"},
		{"TeamViewer", "15.84.7", false, ""},
		{"TeamViewer", "15.85.1", false, ""},
		{"TeamViewer", "15.64.11", true, "15.64.12"}, // the Windows 7 and 8 line
		{"TeamViewer", "15.64.12", false, ""},
		{"TeamViewer", "15.30.3", true, "15.64.12"},
		{"TeamViewer", "14.7.48882", true, "14.7.48883"},
		{"TeamViewer", "14.7.48883", false, ""},
		{"TeamViewer", "14.2.2558", true, "14.7.48883"},
		{"TeamViewer 13", "13.2.36232", true, "13.2.36233"},
		{"TeamViewer 13", "13.2.36233", false, ""},
		{"TeamViewer 12", "12.0.259142", true, "13.2.36233"},
	} {
		id := winprograms.Default().Identify(c.name, "TeamViewer Germany GmbH", c.registry)
		if id.Program != p {
			t.Fatalf("%q %s: not identified as TeamViewer (%s)", c.name, c.registry, id.Reason)
		}
		ver, err := p.NormaliseVersion(c.name, c.registry)
		if err != nil {
			t.Fatalf("%q %s: %v", c.name, c.registry, err)
		}
		tg := osv.Target{Ecosystem: p.Ecosystem(), Name: p.ID, Version: ver, Compare: version.Generic}
		var got osv.Match
		for _, a := range tv.Affected {
			if a.Package.Name != tg.Name || !osv.MatchEcosystem(a.Package.Ecosystem, tg.Ecosystem) {
				continue
			}
			if got, err = osv.Check(a, tg); err != nil {
				t.Fatalf("%s: %v", c.registry, err)
			}
		}
		if got.Affected != c.affected || (c.affected && got.FixedVersion != c.fix) {
			t.Errorf("TeamViewer %s: affected %v fix %q; want %v %q", c.registry, got.Affected, got.FixedVersion, c.affected, c.fix)
		}
	}
}

// The Windows programs feed stores the curated records of the programs
// installed somewhere, and only those.
func TestCuratedProgramsSelected(t *testing.T) {
	vs, err := parseCurated(curatedJSON)
	if err != nil {
		t.Fatal(err)
	}
	cat := winprograms.Default()
	ids := func(got []*osv.Vulnerability) []string {
		var out []string
		for _, v := range got {
			out = append(out, v.ID)
		}
		return out
	}
	if got := ids(curatedPrograms(vs, []*winprograms.Program{cat.Program("teamviewer"), cat.Program("7-zip")})); !slices.Equal(got, []string{"STACKURITY-CVE-2026-125690"}) {
		t.Errorf("TeamViewer and 7-Zip installed: %v", got)
	}
	if got := curatedPrograms(vs, []*winprograms.Program{cat.Program("7-zip")}); len(got) != 0 {
		t.Errorf("TeamViewer not installed: %v", ids(got))
	}
}

// The curated records for vendor builds (Node.js CVE-2026-143945 and PHP's
// mod_php CVE-2026-151113 and CVE-2026-150630, published before NVD analysed
// them) match the affected releases and not the fixed ones, as the vendor
// build evaluator compares them: PHP's lines one at a time (side by side).
func TestCuratedVendorBuildsMatch(t *testing.T) {
	vs, err := parseCurated(curatedJSON)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]*osv.Vulnerability{}
	for _, v := range vs {
		byID[v.ID] = v
	}
	cat := vendorbuilds.Default()
	for _, c := range []struct {
		rec, product, version string
		affected              bool
		fix                   string
	}{
		{"STACKURITY-CVE-2026-143945", "nodejs", "26.15.0", true, "26.15.1"},
		{"STACKURITY-CVE-2026-143945", "nodejs", "26.0.0", true, "26.15.1"},
		{"STACKURITY-CVE-2026-143945", "nodejs", "26.15.1", false, ""},
		{"STACKURITY-CVE-2026-143945", "nodejs", "26.16.0", false, ""},
		{"STACKURITY-CVE-2026-143945", "nodejs", "24.12.0", false, ""},
		{"STACKURITY-CVE-2026-143945", "nodejs", "22.23.5", false, ""},
		{"STACKURITY-CVE-2026-143941", "nodejs", "22.23.5", true, "22.24.0"},
		{"STACKURITY-CVE-2026-143941", "nodejs", "22.24.0", false, ""},
		{"STACKURITY-CVE-2026-143942", "nodejs", "24.23.0", true, "24.24.0"},
		{"STACKURITY-CVE-2026-143942", "nodejs", "24.24.0", false, ""},
		{"STACKURITY-CVE-2026-143943", "nodejs", "26.14.2", true, "26.15.0"},
		{"STACKURITY-CVE-2026-143943", "nodejs", "26.15.0", false, ""},
		{"STACKURITY-CVE-2026-143948", "nodejs", "18.20.8", true, "22.24.0"},
		{"STACKURITY-CVE-2026-143948", "nodejs", "26.15.1", false, ""},
		{"STACKURITY-CVE-2026-151113", "php", "8.3.37", true, "8.3.38"},
		{"STACKURITY-CVE-2026-151113", "php", "8.3.38", false, ""},
		{"STACKURITY-CVE-2026-151113", "php", "8.2.36", true, "8.2.37"},
		{"STACKURITY-CVE-2026-151113", "php", "8.2.37", false, ""},
		{"STACKURITY-CVE-2026-151113", "php", "8.4.28", true, "8.4.29"},
		{"STACKURITY-CVE-2026-151113", "php", "8.4.29", false, ""},
		{"STACKURITY-CVE-2026-151113", "php", "8.5.13", true, "8.5.14"},
		{"STACKURITY-CVE-2026-151113", "php", "8.5.14", false, ""},
		{"STACKURITY-CVE-2026-151113", "php", "8.6.0", true, "8.6.1"},
		{"STACKURITY-CVE-2026-151113", "php", "8.6.1", false, ""},
		{"STACKURITY-CVE-2026-150630", "php", "8.3.6", true, "8.3.38"},
		{"STACKURITY-CVE-2026-150630", "php", "8.6.1", false, ""},
		// The Acronis cPanel plugin, by build: 1.9.4's build 1022 (Current
		// channel) is older than the 1039 fix; the stable channel has 1040.
		{"STACKURITY-CVE-2026-152070", "acronis-backup-cpanel", "1031", true, "1039"},
		{"STACKURITY-CVE-2026-152070", "acronis-backup-cpanel", "1022", true, "1039"},
		{"STACKURITY-CVE-2026-152070", "acronis-backup-cpanel", "1039", false, ""},
		{"STACKURITY-CVE-2026-152070", "acronis-backup-cpanel", "1040", false, ""},
		{"STACKURITY-CVE-2026-152079", "acronis-backup-cpanel", "998", true, "1039"},
		{"STACKURITY-CVE-2026-152079", "acronis-backup-cpanel", "1040", false, ""},
		{"STACKURITY-CVE-2026-152072", "acronis-backup-cpanel", "1038", true, "1039"},
		{"STACKURITY-CVE-2026-152074", "acronis-backup-cpanel", "1038", true, "1039"},
		{"STACKURITY-CVE-2026-152075", "acronis-backup-cpanel", "1038", true, "1039"},
		{"STACKURITY-CVE-2026-152078", "acronis-backup-cpanel", "1038", true, "1039"},
		// CVE-2026-155513 is fixed only in build 1040: the 1039 fix of the
		// other December CVEs is still affected.
		{"STACKURITY-CVE-2026-155513", "acronis-backup-cpanel", "1039", true, "1040"},
		{"STACKURITY-CVE-2026-155513", "acronis-backup-cpanel", "1022", true, "1040"},
		{"STACKURITY-CVE-2026-155513", "acronis-backup-cpanel", "1040", false, ""},
		{"STACKURITY-CVE-2026-87887", "acronis-backup-cpanel", "1022", true, "1031"},
		{"STACKURITY-CVE-2026-87887", "acronis-backup-cpanel", "1031", false, ""},
		{"STACKURITY-CVE-2026-87886", "acronis-backup-cpanel", "998", true, "1021"},
		{"STACKURITY-CVE-2026-87886", "acronis-backup-cpanel", "1022", false, ""},
		// mailcow's sogo image by tag, revision included: 5.12.14-2 has
		// the patched SOPE, 5.12.14-1 (2026-12a) does not.
		{"STACKURITY-CVE-2026-160795", "mailcow-sogo", "5.12.14-1", true, "5.12.14-2"},
		{"STACKURITY-CVE-2026-160795", "mailcow-sogo", "5.12.9-2", true, "5.12.14-2"},
		{"STACKURITY-CVE-2026-160795", "mailcow-sogo", "5.11.2-1", true, "5.12.14-2"},
		{"STACKURITY-CVE-2026-160795", "mailcow-sogo", "5.12.14-2", false, ""},
		{"STACKURITY-CVE-2026-160795", "mailcow-sogo", "5.12.14-3", false, ""},
		{"STACKURITY-CVE-2026-160795", "mailcow-sogo", "5.12.15-1", false, ""},
	} {
		v := byID[c.rec]
		if v == nil {
			t.Fatalf("%s missing", c.rec)
		}
		p := cat.Product(c.product)
		advs := []store.AdvisoryMatch{{ID: v.ID, Ecosystem: p.Ecosystem(), Affected: v.Affected[0]}}
		if p.SideBySide != "" {
			advs = sameLineOnly(p.Line, p.Line(c.version), advs)
		}
		tg := osv.Target{Ecosystem: p.Ecosystem(), Name: p.ID, Version: c.version, Compare: version.Generic}
		var got osv.Match
		for _, a := range advs {
			if a.Affected.Package.Name != tg.Name || !osv.MatchEcosystem(a.Affected.Package.Ecosystem, tg.Ecosystem) {
				t.Fatalf("%s: package %+v not the product's", c.rec, a.Affected.Package)
			}
			m, err := osv.Check(a.Affected, tg)
			if err != nil {
				t.Fatalf("%s %s: %v", c.rec, c.version, err)
			}
			if m.Affected {
				got = m
			}
		}
		if got.Affected != c.affected || (c.affected && got.FixedVersion != c.fix) {
			t.Errorf("%s %s %s: affected %v fix %q; want %v %q", c.rec, c.product, c.version, got.Affected, got.FixedVersion, c.affected, c.fix)
		}
	}
}

// The vendor build feed stores the curated records of the products
// installed somewhere, and only those; an OSV feed never stores them.
func TestCuratedVendorBuildsSelected(t *testing.T) {
	vs, err := parseCurated(curatedJSON)
	if err != nil {
		t.Fatal(err)
	}
	cat := vendorbuilds.Default()
	ids := func(got []*osv.Vulnerability) []string {
		var out []string
		for _, v := range got {
			out = append(out, v.ID)
		}
		return out
	}
	if got := ids(curatedVendorBuilds(vs, []*vendorbuilds.Product{cat.Product("nodejs"), cat.Product("nginx")})); !slices.Equal(got, []string{"STACKURITY-CVE-2026-143945", "STACKURITY-CVE-2026-143941", "STACKURITY-CVE-2026-143942", "STACKURITY-CVE-2026-143943", "STACKURITY-CVE-2026-143948"}) {
		t.Errorf("Node.js and nginx installed: %v", got)
	}
	if got := ids(curatedVendorBuilds(vs, []*vendorbuilds.Product{cat.Product("php")})); !slices.Equal(got, []string{"STACKURITY-CVE-2026-151113", "STACKURITY-CVE-2026-150630"}) {
		t.Errorf("PHP installed: %v", got)
	}
	if got := ids(curatedVendorBuilds(vs, []*vendorbuilds.Product{cat.Product("acronis-backup-cpanel")})); len(got) != 9 || !slices.Contains(got, "STACKURITY-CVE-2026-152070") || !slices.Contains(got, "STACKURITY-CVE-2026-155513") || !slices.Contains(got, "STACKURITY-CVE-2026-87886") {
		t.Errorf("Acronis cPanel plugin installed: %v", got)
	}
	if got := ids(curatedVendorBuilds(vs, []*vendorbuilds.Product{cat.Product("mailcow-sogo")})); !slices.Equal(got, []string{"STACKURITY-CVE-2026-160795"}) {
		t.Errorf("mailcow's sogo image running: %v", got)
	}
	if got := curatedVendorBuilds(vs, []*vendorbuilds.Product{cat.Product("nginx")}); len(got) != 0 {
		t.Errorf("only nginx installed: %v", ids(got))
	}
	if got := curatedVendorBuilds(vs, nil); len(got) != 0 {
		t.Errorf("nothing installed: %v", ids(got))
	}
	for _, v := range vs {
		if !strings.HasPrefix(v.Affected[0].Package.Ecosystem, vendorbuilds.Ecosystem+":") {
			continue
		}
		for _, eco := range []string{"npm", "Packagist", "Maven", "PyPI", "Go"} {
			if curatedIn(v, eco) {
				t.Errorf("%s would be stored with the %s OSV feed", v.ID, eco)
			}
		}
	}
}

// fixedOnOtherRelease reports whether a, a package of one distribution
// release (Debian:12), is fixed by v on another release of that distribution
// (Debian:13). A vendor that fixes only its current release (Proxmox VE 9,
// not 8) leaves the older releases affected with no fixed version, as the
// distributions' own records do for a package they have not fixed.
func fixedOnOtherRelease(v *osv.Vulnerability, a osv.Affected) bool {
	base := osv.BaseEcosystem(a.Package.Ecosystem)
	if base == a.Package.Ecosystem || purlTypesFor(base) == nil {
		return false
	}
	for _, o := range v.Affected {
		if o.Package.Name != a.Package.Name || o.Package.Ecosystem == a.Package.Ecosystem || osv.BaseEcosystem(o.Package.Ecosystem) != base {
			continue
		}
		for _, r := range o.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					return true
				}
			}
		}
	}
	return false
}
