package intel

import (
	"fmt"

	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/vendorbuilds"
)

// A vendor image that compiles its product from source (mailcow's
// ghcr.io/mailcow/sogo, with SOGo and SOPE built in) lists no package of
// it, so the agent reports the product from the image's reference
// (pkg:generic/<id>, evidence kind vendorbuilds.KindImage) at the release
// its tag names, revision included. It is matched, through the vendor
// build feed, against Stackurity's curated records for the product; an
// image whose tag is not a release (latest, nightly, pulled by digest) is
// unsupported with the reason, never clean.

// installImage is a vendorPlan's install for a product read from an image
// reference.
const installImage = "image"

// imagePlan returns the plan for an image reference row the catalogue
// lists, or nil.
func imagePlan(cat *vendorbuilds.Catalogue, r store.EvalRow) *vendorPlan {
	if r.Type != "generic" || r.Evidence["kind"] != vendorbuilds.KindImage {
		return nil
	}
	p := cat.Product(purlName(r.Purl))
	if p == nil || len(p.Images) == 0 {
		return nil
	}
	vp := &vendorPlan{product: p, repo: p.VendorOnly, install: installImage, image: r.Evidence["image"], rep: true}
	if tags := r.Evidence["tags"]; r.Version == "" && tags != "" {
		// The agent found no release among the image's tags.
		vp.verr = fmt.Errorf("the image's tags (%s) name no release of %s, so its release was not read", tags, p.Label)
		return vp
	}
	vp.version, vp.verr = p.ImageVersion(r.Version)
	return vp
}

// genericPurlKeys are the purl keys a catalogued product is reported under
// outside a package manager: its runtime's and its image reference's.
func genericPurlKeys(p *vendorbuilds.Product) []string {
	var keys []string
	if p.Runtime != "" {
		keys = append(keys, "pkg:generic/"+p.Runtime)
	}
	if len(p.Images) > 0 {
		keys = append(keys, "pkg:generic/"+p.ID)
	}
	return keys
}
