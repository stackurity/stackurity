package docker

import (
	"slices"
	"sort"
	"strings"

	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/vendorbuilds"
	"github.com/stackurity/stackurity/internal/version"
)

// imageReferenceObservations reports the products of the vendor build
// catalogue a vendor compiles into its own image (mailcow's
// ghcr.io/mailcow/sogo, with SOGo and SOPE built from source), which the
// image's packages never name, from the image's references: its tags and
// digests, and the references its containers were created from, whose
// repository counts but whose tag does not (the image may no longer carry
// it: the tag moved to a newer image since).
//
// Each product is reported once, as pkg:generic/<id> with evidence kind
// vendorbuilds.KindImage: at the release its tag names, the oldest when it
// carries several, or, when no tag is a release (latest, nightly, pulled
// by digest), with no version, so the server reports that its release was
// not read instead of leaving the image out.
func imageReferenceObservations(info *Image, containerRefs []string) []model.Observation {
	cat := vendorbuilds.Default()
	type found struct {
		product  *vendorbuilds.Product
		image    string   // a repository it was found under
		releases []string // release tags
		tagRef   []string // the references carrying them
		other    []string // tags that are not releases
	}
	byID := map[string]*found{}
	var order []string
	add := func(ref string, tagged bool) {
		repo, tag, _ := vendorbuilds.SplitImageRef(ref)
		p := cat.ForImage(repo)
		if p == nil {
			return
		}
		f := byID[p.ID]
		if f == nil {
			f = &found{product: p, image: repo}
			byID[p.ID] = f
			order = append(order, p.ID)
		}
		if !tagged || tag == "" {
			return
		}
		if v, err := p.ImageVersion(tag); err == nil {
			f.releases = append(f.releases, v)
			f.tagRef = append(f.tagRef, ref)
		} else if !slices.Contains(f.other, tag) {
			f.other = append(f.other, tag)
		}
	}
	for _, t := range info.RepoTags {
		add(t, true)
	}
	for _, d := range info.RepoDigests {
		add(d, false)
	}
	for _, r := range containerRefs {
		add(r, false) // the repository only: see above
	}
	var out []model.Observation
	for _, id := range order {
		f := byID[id]
		ev := map[string]string{"kind": vendorbuilds.KindImage, "product": id, "image": f.image}
		o := model.Observation{Purl: "pkg:generic/" + id, Evidence: ev, Confidence: model.ConfidenceUnknown}
		if len(f.releases) > 0 {
			i := oldest(f.releases)
			o.Purl += "@" + f.releases[i]
			o.Version = f.releases[i]
			o.Location = f.tagRef[i]
			o.Confidence = model.ConfidenceInferred // a tag says it, not the image's files
		} else {
			sort.Strings(f.other)
			ev["tags"] = clip(strings.Join(f.other, ", "))
		}
		out = append(out, o)
	}
	return out
}

// oldest is the index of the lowest release ("5.12.14-9" before
// "5.12.14-10").
func oldest(vs []string) int {
	best := 0
	for i := 1; i < len(vs); i++ {
		if c, err := version.CompareGeneric(vs[i], vs[best]); err == nil && c < 0 {
			best = i
		}
	}
	return best
}
