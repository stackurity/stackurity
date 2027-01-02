package docker

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/vendorbuilds"
)

const sogoDigest = "ghcr.io/mailcow/sogo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// mailcow's sogo image is reported from its reference, release with
// revision; a tag that is not a release, or a digest alone, is reported
// with no version (the server says it was not read), never left out.
func TestImageReferenceObservations(t *testing.T) {
	for _, tc := range []struct {
		name     string
		tags     []string
		digests  []string
		refs     []string
		version  string // "" with want: reported without a release
		want     bool
		tagsEvid string
	}{
		{name: "affected", tags: []string{"ghcr.io/mailcow/sogo:5.12.14-1"}, digests: []string{sogoDigest}, version: "5.12.14-1", want: true},
		{name: "patched", tags: []string{"ghcr.io/mailcow/sogo:5.12.14-2"}, version: "5.12.14-2", want: true},
		{name: "fixed", tags: []string{"ghcr.io/mailcow/sogo:5.12.15-1"}, version: "5.12.15-1", want: true},
		{name: "docker hub", tags: []string{"mailcow/sogo:5.12.14-1"}, version: "5.12.14-1", want: true},
		{name: "release beside latest", tags: []string{"ghcr.io/mailcow/sogo:latest", "ghcr.io/mailcow/sogo:5.12.14-2"}, version: "5.12.14-2", want: true},
		// Two releases on one image ID: the older is reported, as the
		// image cannot be newer than what it was first tagged as.
		{name: "two releases", tags: []string{"ghcr.io/mailcow/sogo:5.12.15-1", "ghcr.io/mailcow/sogo:5.12.14-2"}, version: "5.12.14-2", want: true},
		{name: "revision order", tags: []string{"ghcr.io/mailcow/sogo:5.12.14-10", "ghcr.io/mailcow/sogo:5.12.14-9"}, version: "5.12.14-9", want: true},
		{name: "latest", tags: []string{"ghcr.io/mailcow/sogo:latest"}, want: true, tagsEvid: "latest"},
		{name: "nightly", tags: []string{"ghcr.io/mailcow/sogo:nightly"}, want: true, tagsEvid: "nightly"},
		{name: "old hub numbering", tags: []string{"mailcow/sogo:1.133"}, want: true, tagsEvid: "1.133"},
		{name: "digest only", digests: []string{sogoDigest}, refs: []string{sogoDigest}, want: true},
		// A container created from a tag the image no longer carries (the
		// tag moved to a newer image): the repository is known, the
		// release is not.
		{name: "stale container tag", refs: []string{"ghcr.io/mailcow/sogo:5.12.15-1"}, want: true},
		{name: "container digest", refs: []string{sogoDigest}, want: true},
		// Not mailcow's sogo image.
		{name: "dovecot", tags: []string{"ghcr.io/mailcow/dovecot:2.3.21.1-7"}},
		{name: "lookalike owner", tags: []string{"ghcr.io/evil/sogo:5.12.14-1"}},
		{name: "lookalike name", tags: []string{"mailcow/sogo-fake:5.12.14-1"}},
		{name: "lookalike ghcr name", tags: []string{"ghcr.io/mailcow/sogo-fake:5.12.14-1"}},
		{name: "other registry", tags: []string{"registry.example.com/mailcow/sogo:5.12.14-1"}},
		{name: "untagged", tags: []string{"<none>:<none>"}, digests: []string{"<none>@<none>"}},
		{name: "nothing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := imageReferenceObservations(&Image{RepoTags: tc.tags, RepoDigests: tc.digests}, tc.refs)
			if !tc.want {
				if len(obs) != 0 {
					t.Fatalf("reported %+v", obs)
				}
				return
			}
			if len(obs) != 1 {
				t.Fatalf("%d observations, want 1: %+v", len(obs), obs)
			}
			o := obs[0]
			wantPurl := "pkg:generic/mailcow-sogo"
			if tc.version != "" {
				wantPurl += "@" + tc.version
			}
			if o.Purl != wantPurl || o.Version != tc.version || o.Evidence["kind"] != vendorbuilds.KindImage ||
				o.Evidence["product"] != "mailcow-sogo" || !strings.Contains(o.Evidence["image"], "mailcow/sogo") {
				t.Errorf("observation = %+v", o)
			}
			if tc.version != "" && (o.Confidence != model.ConfidenceInferred || !strings.HasSuffix(o.Location, ":"+tc.version)) {
				t.Errorf("release observation = %+v", o)
			}
			if tc.version == "" && (o.Confidence != model.ConfidenceUnknown || o.Evidence["tags"] != tc.tagsEvid) {
				t.Errorf("observation without a release = %+v", o)
			}
		})
	}
}

// Through a collection: the image's packages say nothing about SOGo, the
// reference does, even when the image itself could not be read.
func TestCollectMailcowSOGo(t *testing.T) {
	d := startDocker(t)
	d.add(idShop, []string{"ghcr.io/mailcow/sogo:5.12.14-1"}, "", debianLayers()...)
	d.add(idAPI, []string{"ghcr.io/mailcow/dovecot:2.3.21.1-6"}, "", alpineLayers()...)
	d.run(Container{ID: "c1", Names: []string{"/mailcowdockerized-sogo-mailcow-1"}, Image: "ghcr.io/mailcow/sogo:5.12.14-1", ImageID: idShop, State: "running"},
		Container{ID: "c2", Names: []string{"/mailcowdockerized-dovecot-mailcow-1"}, Image: "ghcr.io/mailcow/dovecot:2.3.21.1-6", ImageID: idAPI, State: "running"})
	s := newScanner(t, d.socket)
	bs := s.Collect(context.Background(), hostRef)
	for _, b := range bs {
		if err := b.Validate(); err != nil {
			t.Fatalf("%s: %v", b.Asset.Name, err)
		}
	}
	got := byIdentity(bs)
	sogo := got["ghcr.io/mailcow/sogo:5.12.14-1"]
	if sogo == nil || !slices.Contains(purls(sogo), "pkg:generic/mailcow-sogo@5.12.14-1") {
		t.Fatalf("sogo image = %v", sogo)
	}
	if dv := got["ghcr.io/mailcow/dovecot:2.3.21.1-6"]; dv == nil || slices.ContainsFunc(purls(dv), func(p string) bool { return strings.Contains(p, "mailcow") }) {
		t.Errorf("dovecot image = %v", dv)
	}

	// An image too large to read still reports its reference.
	s = newScanner(t, d.socket)
	s.MaxImageBytes = 1
	got = byIdentity(s.Collect(context.Background(), hostRef))
	if sogo := got["ghcr.io/mailcow/sogo:5.12.14-1"]; sogo == nil || sogo.Complete || !slices.Equal(purls(sogo), []string{"pkg:generic/mailcow-sogo@5.12.14-1"}) {
		t.Errorf("unread sogo image = %+v", sogo)
	}
}
