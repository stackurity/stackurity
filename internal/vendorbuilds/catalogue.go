// Package vendorbuilds is Stackurity's curated catalogue of vendor builds of
// Linux packages: products a vendor ships from its own APT or RPM repository
// (nginx.org, NodeSource, PGDG, Ondřej Surý's PHP packages, MongoDB, Redis,
// MariaDB, MySQL, Elastic, HashiCorp) that are matched against the upstream
// product's NVD records.
//
// The distribution's advisories describe the distribution's own builds, so
// a vendor's build is not matched against them (internal/intel recognises
// one by its package name or version form). Vendor repositories ship the
// upstream release itself (nginx 1.26.2-1~jammy is nginx 1.26.2), so its
// upstream version can be matched against NVD's ranges for the product.
// Only the packages listed here are: a package of the product's own
// version (nginx, php8.3-common), never a separately versioned one built
// alongside it (php8.3-redis, a PECL extension, has its own version).
//
// A product a vendor compiles into its own container image instead
// (mailcow's SOGo in ghcr.io/mailcow/sogo) is listed by the image's
// repository (Product.Images) and read from the image's tag; only
// Stackurity's curated records are matched for it.
//
// The data is a versioned JSON document (catalogue.json, embedded in the
// binary). Every pattern is a regular expression anchored at both ends and
// matched without regard to case.
package vendorbuilds

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/stackurity/stackurity/internal/winprograms"
)

//go:embed catalogue.json
var embedded []byte

// Schema is the document version this code reads.
const Schema = 1

// Ecosystem is the base ecosystem vendor build advisories are stored under;
// a product's own ecosystem is Ecosystem + ":" + its id.
const Ecosystem = "Vendor builds"

// defaultVersion reads the upstream version of most vendor builds: an
// optional epoch, the upstream release, and the packaging revision
// ("6:7.4.1-1rl1~jammy1" is 7.4.1). A pre-release ("2.0.0~rc1-1") or an
// edition marker ("1.20.1+ent-1") does not match.
const defaultVersion = `^(?:\d+:)?(\d+(?:\.\d+)+)(?:-.*)?$`

// Document is the catalogue file.
type Document struct {
	Schema      int       `json:"schema"`
	Version     string    `json:"version"`
	Description string    `json:"description,omitempty"`
	Products    []Product `json:"products"`
}

// Product is one catalogued product.
type Product struct {
	// ID names the product's advisories (package name) and is lower case
	// letters, digits and hyphens.
	ID    string `json:"id"`
	Label string `json:"label"`
	// Packages match "<purl type>/<package name>" ("deb/nginx",
	// "rpm/php-common", "apk/nginx": an apk only counts when Alpine did not
	// build it, see internal/intel thirdPartyRepo); none for a product listed
	// only as a runtime (Tomcat). When several of a product's packages are
	// installed at one version on a host, its findings are reported once, on
	// the package of the earliest pattern that matches.
	Packages []string `json:"packages"`
	// Version reads the upstream version from the installed package
	// version, in its first group; defaultVersion when empty.
	Version string `json:"version,omitempty"`
	// SideBySide is "major" or "major.minor" for a product whose release
	// lines install side by side (postgresql-15 and postgresql-16, php8.2
	// and php8.3): each line is updated on its own.
	SideBySide string `json:"side_by_side,omitempty"`
	// CPEs are the NVD products read, as in the Windows program catalogue
	// ("cpe:2.3:a:<vendor>:<product>", optionally with further fields that
	// must match, such as a sw_edition).
	CPEs []string `json:"cpes"`
	// CuratedOnly marks a product whose advisories are only Stackurity's
	// curated records (internal/intel/curated), never NVD's: its vendor
	// numbers releases in a way NVD's CPE versions cannot be compared with
	// (the Acronis Backup plugin for cPanel & WHM is fixed "before build
	// 1039", one build sequence across its 1.9.3 and 1.9.4 lines, while
	// NVD records 1.9.3 with hotfix updates). It lists no CPEs.
	CuratedOnly bool `json:"curated_only,omitempty"`
	// VendorOnly names the vendor's repository for a product no
	// distribution ships a package of, so every installed package of it is
	// that vendor's build (the lifecycle overlay's vendor_only, for a
	// product endoflife.date does not track).
	VendorOnly string `json:"vendor_only,omitempty"`
	// CoverageNote is shown on every evaluated row of the product: what the
	// source is known not to cover.
	CoverageNote string `json:"coverage_note,omitempty"`
	// Update says how the product is usually updated, for the action plan.
	Update string `json:"update,omitempty"`
	// Runtime is the product name the agent reports the product under when
	// it finds the binary outside a package manager (pkg:generic/<runtime>,
	// evidence kind "runtime": a source build in /usr/local/nginx, a binary
	// copied into a container image, a Homebrew keg). Such a binary is the
	// upstream release it prints, so it is matched against the same NVD
	// records; "" when it is not matched.
	Runtime string `json:"runtime,omitempty"`
	// RuntimeEdition is the edition evidence a binary found outside a
	// package manager must carry to be matched ("open-source" for nginx, not
	// NGINX Plus or OpenResty, which have releases of their own). Homebrew
	// builds the open-source edition and is not asked. Empty for a product
	// with no other editions (PHP): every build is matched by its release.
	RuntimeEdition string `json:"runtime_edition,omitempty"`
	// RuntimeUpdate says how such a binary is usually updated.
	RuntimeUpdate string `json:"runtime_update,omitempty"`
	// Images match the repository of a container image its vendor builds
	// the product from source into, so the image's packages never name it
	// (mailcow's ghcr.io/mailcow/sogo, with SOGo and SOPE compiled in): the
	// agent reports such an image's release from its tag as
	// pkg:generic/<id> (evidence kind KindImage). The repository is
	// compared lower case, with docker.io/ and index.docker.io/ removed
	// (SplitImageRef); each pattern names a namespace. Only for a
	// curated_only product with vendor_only (the vendor whose images these
	// are): Version reads the tag, whose first group may keep a "-N"
	// revision (ImageVersion).
	Images   []string `json:"images,omitempty"`
	Sources  []string `json:"sources"`
	Verified string   `json:"verified"`
	Note     string   `json:"note,omitempty"`

	packages []*regexp.Regexp
	images   []*regexp.Regexp
	version  *regexp.Regexp
}

// KindImage is the evidence kind of a product the agent identified from a
// container image's reference (Product.Images).
const KindImage = "image-reference"

var (
	idPattern  = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	dottedNums = regexp.MustCompile(`^\d+(?:\.\d+)*$`)
	// imageRelease is an image tag's release: dotted numbers and an
	// optional "-N" revision (mailcow's 5.12.14-2).
	imageRelease = regexp.MustCompile(`^\d+(?:\.\d+)+(?:-\d+)?$`)
	cpePattern   = regexp.MustCompile(`^cpe:2\.3:a:[^:*]+:[^:*]+(?::\*:\*(?::[^:]+){0,6})?$`)
)

// Catalogue is a parsed, validated document.
type Catalogue struct {
	doc       Document
	byID      map[string]*Product
	byRuntime map[string]*Product
}

func compileAnchored(what, p string) (*regexp.Regexp, error) {
	if !strings.HasPrefix(p, "^") || !strings.HasSuffix(p, "$") {
		return nil, fmt.Errorf("%s pattern %q must be anchored with ^ and $", what, p)
	}
	re, err := regexp.Compile("(?i)" + p)
	if err != nil {
		return nil, fmt.Errorf("%s pattern %q: %w", what, p, err)
	}
	return re, nil
}

// Parse reads and validates a catalogue document.
func Parse(b []byte) (*Catalogue, error) {
	var d Document
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("vendor build catalogue: %w", err)
	}
	if d.Schema != Schema {
		return nil, fmt.Errorf("vendor build catalogue: schema %d, this version reads %d", d.Schema, Schema)
	}
	if d.Version == "" {
		return nil, errors.New("vendor build catalogue: no version")
	}
	c := &Catalogue{doc: d, byID: map[string]*Product{}, byRuntime: map[string]*Product{}}
	cpes := map[string]string{}
	for i := range c.doc.Products {
		p := &c.doc.Products[i]
		fail := func(err error) error { return fmt.Errorf("vendor build catalogue: %s: %w", p.ID, err) }
		if !idPattern.MatchString(p.ID) {
			return nil, fmt.Errorf("vendor build catalogue: product %d: id %q is not lower-case words joined by hyphens", i, p.ID)
		}
		if c.byID[p.ID] != nil {
			return nil, fmt.Errorf("vendor build catalogue: %s is listed twice", p.ID)
		}
		if p.Label == "" || len(p.Sources) == 0 {
			return nil, fail(errors.New("needs a label and sources"))
		}
		switch {
		case p.CuratedOnly && len(p.CPEs) > 0:
			return nil, fail(errors.New("a curated_only product lists no CPEs: NVD's records are not read for it"))
		case p.CuratedOnly && (p.Runtime != "" || len(p.Packages)+len(p.Images) == 0):
			return nil, fail(errors.New("a curated_only product is read from its packages or images only"))
		case !p.CuratedOnly && len(p.CPEs) == 0:
			return nil, fail(errors.New("needs CPEs (or curated_only)"))
		case len(p.Images) > 0 && (!p.CuratedOnly || p.VendorOnly == ""):
			return nil, fail(errors.New("a product read from images is curated_only and names its vendor (vendor_only)"))
		}
		// A product its vendor ships no packages of (Apache Tomcat, a
		// tarball) is listed for its runtime alone.
		if len(p.Packages) == 0 && p.Runtime == "" && len(p.Images) == 0 {
			return nil, fail(errors.New("needs packages or a runtime"))
		}
		for _, s := range p.Images {
			re, err := compileAnchored("image", s)
			if err != nil {
				return nil, fail(err)
			}
			if !strings.Contains(s, "/") {
				return nil, fail(fmt.Errorf("image pattern %q names no namespace", s))
			}
			p.images = append(p.images, re)
		}
		if _, err := time.Parse("2006-01-02", p.Verified); err != nil {
			return nil, fail(fmt.Errorf("verified %q is not a date", p.Verified))
		}
		for _, s := range p.Packages {
			re, err := compileAnchored("package", s)
			if err != nil {
				return nil, fail(err)
			}
			if !strings.HasPrefix(s, "^deb/") && !strings.HasPrefix(s, "^rpm/") && !strings.HasPrefix(s, "^apk/") {
				return nil, fail(fmt.Errorf("package pattern %q must start with ^deb/, ^rpm/ or ^apk/", s))
			}
			p.packages = append(p.packages, re)
		}
		vp := p.Version
		if vp == "" {
			vp = defaultVersion
		}
		re, err := compileAnchored("version", vp)
		if err != nil {
			return nil, fail(err)
		}
		if re.NumSubexp() < 1 {
			return nil, fail(fmt.Errorf("version pattern %q has no group for the upstream version", vp))
		}
		p.version = re
		if p.SideBySide != "" && p.SideBySide != "major" && p.SideBySide != "major.minor" {
			return nil, fail(fmt.Errorf("side_by_side %q is not major or major.minor", p.SideBySide))
		}
		for _, cpe := range p.CPEs {
			if !cpePattern.MatchString(cpe) {
				return nil, fail(fmt.Errorf("CPE %q is not cpe:2.3:a:<vendor>:<product>[:*:*:<more fields>]", cpe))
			}
			if prev, dup := cpes[cpe]; dup {
				return nil, fail(fmt.Errorf("CPE %s is also the source of %s", cpe, prev))
			}
			cpes[cpe] = p.ID
		}
		if p.Runtime != "" {
			if !idPattern.MatchString(p.Runtime) {
				return nil, fail(fmt.Errorf("runtime %q is not lower-case words joined by hyphens", p.Runtime))
			}
			if prev := c.byRuntime[p.Runtime]; prev != nil {
				return nil, fail(fmt.Errorf("runtime %s is also listed for %s", p.Runtime, prev.ID))
			}
			if p.RuntimeUpdate == "" {
				return nil, fail(errors.New("a runtime needs runtime_update"))
			}
			c.byRuntime[p.Runtime] = p
		} else if p.RuntimeEdition != "" || p.RuntimeUpdate != "" {
			return nil, fail(errors.New("runtime_edition and runtime_update need a runtime"))
		}
		c.byID[p.ID] = p
	}
	// An image product is reported as pkg:generic/<id>, which must not be
	// a runtime's name.
	for _, p := range c.doc.Products {
		if len(p.Images) > 0 && c.byRuntime[p.ID] != nil {
			return nil, fmt.Errorf("vendor build catalogue: %s is read from images and is the runtime name of %s", p.ID, c.byRuntime[p.ID].ID)
		}
	}
	// A package belongs to one product at most.
	for _, p := range c.doc.Products {
		for _, q := range c.doc.Products {
			if p.ID >= q.ID {
				continue
			}
			for _, s := range p.Packages {
				for _, t := range q.Packages {
					if s == t {
						return nil, fmt.Errorf("vendor build catalogue: package pattern %s is listed for %s and %s", s, p.ID, q.ID)
					}
				}
			}
		}
	}
	return c, nil
}

var (
	defaultOnce sync.Once
	defaultCat  *Catalogue
)

// Default returns the catalogue embedded in the binary.
func Default() *Catalogue {
	defaultOnce.Do(func() {
		c, err := Parse(embedded)
		if err != nil {
			panic(err)
		}
		defaultCat = c
	})
	return defaultCat
}

// Version is the document's version.
func (c *Catalogue) Version() string { return c.doc.Version }

// Products lists the catalogued products in document order.
func (c *Catalogue) Products() []*Product {
	out := make([]*Product, len(c.doc.Products))
	for i := range c.doc.Products {
		out[i] = &c.doc.Products[i]
	}
	return out
}

// Product returns the product with an id, or nil.
func (c *Catalogue) Product(id string) *Product { return c.byID[id] }

// ForRuntime returns the product a runtime found outside a package manager
// (pkg:generic/<name>) is matched as, or nil.
func (c *Catalogue) ForRuntime(name string) *Product { return c.byRuntime[strings.ToLower(name)] }

// Identify returns the product a package of a purl type ("deb", "rpm") and
// name belongs to, and the rank of the pattern it matched (lower is where
// findings are reported), or nil.
func (c *Catalogue) Identify(purlType, name string) (*Product, int) {
	key := strings.ToLower(purlType) + "/" + name
	for i := range c.doc.Products {
		p := &c.doc.Products[i]
		for rank, re := range p.packages {
			if re.MatchString(key) {
				return p, rank
			}
		}
	}
	return nil, 0
}

// ForImage returns the product a container image repository (as
// SplitImageRef returns it) is a vendor's build of, or nil.
func (c *Catalogue) ForImage(repository string) *Product {
	if repository == "" {
		return nil
	}
	for i := range c.doc.Products {
		p := &c.doc.Products[i]
		for _, re := range p.images {
			if re.MatchString(repository) {
				return p
			}
		}
	}
	return nil
}

// SplitImageRef splits an image reference ("ghcr.io/mailcow/sogo:5.12.14-2",
// "mailcow/sogo@sha256:…") into its repository, tag and digest. The
// repository is lower case, without the docker.io/ or index.docker.io/
// Docker Hub prefix Docker itself leaves out; a registry with a port
// (localhost:5000/...) keeps it. "<none>:<none>" is no reference.
func SplitImageRef(ref string) (repository, tag, digest string) {
	ref = strings.TrimSpace(ref)
	if at := strings.Index(ref, "@"); at >= 0 {
		ref, digest = ref[:at], ref[at+1:]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref, tag = ref[:i], ref[i+1:]
	}
	if ref == "<none>" || tag == "<none>" || digest == "<none>" {
		return "", "", ""
	}
	repository = strings.ToLower(ref)
	for _, hub := range []string{"docker.io/", "index.docker.io/"} {
		repository = strings.TrimPrefix(repository, hub)
	}
	return repository, tag, digest
}

// ImageVersion reads the release of an image product from an image tag:
// the Version pattern's first group, dotted numbers with an optional "-N"
// revision that is kept, as the vendor's rebuilds of one upstream release
// differ (mailcow's sogo 5.12.14-2 has the patched SOPE, 5.12.14-1 not).
// A tag that is not a release (latest, nightly, a branch) is an error.
func (p *Product) ImageVersion(tag string) (string, error) {
	t := strings.TrimSpace(tag)
	if t == "" {
		return "", fmt.Errorf("the image has no tag (pulled by digest), so its %s release was not read", p.Label)
	}
	m := p.version.FindStringSubmatch(t)
	if m == nil || !imageRelease.MatchString(m[1]) {
		return "", fmt.Errorf("the image tag %q is not in the release form read for %s (numbers and a -N revision, such as 5.12.14-2), so its release was not read", t, p.Label)
	}
	return m[1], nil
}

// NamePattern is one regular expression (POSIX, for a database query)
// matching the name of every package the catalogue lists, whatever its
// type; Identify decides.
func (c *Catalogue) NamePattern() string {
	var alts []string
	for _, p := range c.doc.Products {
		for _, s := range p.Packages {
			s = strings.TrimSuffix(strings.TrimPrefix(s, "^"), "$")
			_, name, _ := strings.Cut(s, "/")
			alts = append(alts, "(?:"+name+")")
		}
	}
	return "^(?:" + strings.Join(alts, "|") + ")$"
}

// UpstreamVersion reads the upstream version from an installed package
// version ("1:11.4.3+maria~ubu2404" is 11.4.3).
func (p *Product) UpstreamVersion(installed string) (string, error) {
	v := strings.TrimSpace(installed)
	if v == "" {
		return "", fmt.Errorf("no version was recorded for %s", p.Label)
	}
	m := p.version.FindStringSubmatch(v)
	if m == nil || !dottedNums.MatchString(m[1]) {
		return "", fmt.Errorf("the version %q of %s is not in the form the vendor build catalogue reads (a pre-release or another edition)", v, p.Label)
	}
	return m[1], nil
}

// Ecosystem is the product's own ecosystem string.
func (p *Product) Ecosystem() string { return Ecosystem + ":" + p.ID }

// AdvisoryName is the package name the product's advisories are stored under.
func (p *Product) AdvisoryName() string { return p.ID }

// DisplayLabel is the product's name for people.
func (p *Product) DisplayLabel() string { return p.Label }

// AdvisoryPrefix starts the id of every advisory read for the product. It
// differs from the Windows programs' ("NVD-<id>-"), as advisory ids are
// unique across feeds.
func (p *Product) AdvisoryPrefix() string { return "NVD-vendor-" + p.ID + "-" }

// CPEList is the CPE products read from NVD: none for a curated_only
// product, whose advisories are Stackurity's curated records alone.
func (p *Product) CPEList() []string { return p.CPEs }

// OwnsCPE reports whether a CPE match string names one of the product's
// CPE products, in an edition it reads, for Linux or any platform.
func (p *Product) OwnsCPE(criteria string) bool {
	return winprograms.CPEsOwn(p.CPEs, criteria, func(ts string) bool { return strings.Contains(ts, "linux") })
}

// linuxVendors are the operating system CPE vendors of Linux distributions
// whose product names do not say "linux" (fedoraproject:fedora).
var linuxVendors = map[string]bool{"fedoraproject": true, "redhat": true, "centos": true, "rockylinux": true, "almalinux": true,
	"opensuse": true, "suse": true, "debian": true, "canonical": true, "amazon": true, "oracle": true}

// PlatformAllows reports whether a platform CPE of an AND configuration
// ("X running on Y") allows a Linux host: Linux, a Linux distribution, or
// any operating system ("*").
func (p *Product) PlatformAllows(criteria string) bool {
	f := winprograms.SplitCPE(criteria)
	if len(f) < 5 || f[2] != "o" {
		return false
	}
	vendor, product := strings.ToLower(f[3]), strings.ToLower(f[4])
	switch {
	case vendor == "*":
		return true
	case strings.Contains(product, "linux"):
		return true
	case linuxVendors[vendor] && !strings.Contains(product, "windows"):
		return true
	}
	return false
}

// SourceVersion reads one of NVD's versions; only dotted numbers are read.
func (p *Product) SourceVersion(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if !dottedNums.MatchString(v) {
		return "", false
	}
	return v, true
}

// Line is the release line an upstream version is on, for a product whose
// lines install side by side ("16" for PostgreSQL 16.4, "8.3" for PHP
// 8.3.13); "" for other products.
func (p *Product) Line(version string) string {
	parts := strings.Split(version, ".")
	switch {
	case p.SideBySide == "major":
		return parts[0]
	case p.SideBySide == "major.minor" && len(parts) >= 2:
		return parts[0] + "." + parts[1]
	}
	return ""
}
