package intel

import (
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/intel/eoloverlay"
	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/vendorbuilds"
)

// A product only its vendor ships (vendor_only in the vendor build
// catalogue, not tracked by endoflife.date) is that vendor's build
// whatever its version looks like, so it is matched as a vendor build
// rather than against the distribution's advisories, which would find
// nothing and look clean.
func TestVendorRepositoryVendorOnly(t *testing.T) {
	cat, ov := vendorbuilds.Default(), eoloverlay.Default()
	row := func(typ, purl, version string) store.EvalRow {
		key, _, _ := strings.Cut(purl, "?")
		return store.EvalRow{Type: typ, Purl: purl, PurlKey: key, Version: version}
	}
	for _, c := range []struct {
		r    store.EvalRow
		want string
	}{
		{row("rpm", "pkg:rpm/almalinux/acronis-backup-cpanel?distro=almalinux-9.6", "1.9.3-1040.el7"), "Acronis's repository (dl.acronis.com/u/ci/cpanel)"},
		{row("deb", "pkg:deb/ubuntu/acronis-backup-cpanel?distro=ubuntu-22.04", "1.9.4.1022"), "Acronis's repository (dl.acronis.com/u/ci/cpanel)"},
		// The distribution's own packages stay the distribution's.
		{row("rpm", "pkg:rpm/almalinux/openssl?distro=almalinux-9.6", "3.2.2-6.el9_5"), ""},
		{row("deb", "pkg:deb/ubuntu/nginx?distro=ubuntu-24.04", "1.24.0-2ubuntu7.3"), ""},
		// A vendor build recognised by the overlay keeps its repository.
		{row("deb", "pkg:deb/ubuntu/grafana?distro=ubuntu-24.04", "12.3.10"), "Grafana's repository (apt.grafana.com, rpm.grafana.com)"},
	} {
		if got := vendorRepository(cat, ov, c.r); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.r.Purl, c.r.Version, got, c.want)
		}
	}
	plans := planVendorBuilds(cat, ov, []store.EvalRow{
		{InventoryID: 1, AssetID: 7, Type: "rpm", Purl: "pkg:rpm/almalinux/acronis-backup-cpanel?distro=almalinux-9.6",
			PurlKey: "pkg:rpm/almalinux/acronis-backup-cpanel", Version: "1.9.4-1022.el7"},
	})
	vp := plans[1]
	if vp == nil || vp.product.ID != "acronis-backup-cpanel" || vp.version != "1022" || !vp.rep || vp.verr != nil {
		t.Fatalf("plan: %+v", vp)
	}
}
