package intel

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/stackurity/stackurity/internal/osv"
)

// Curated advisories are OSV records Stackurity writes itself for a
// vulnerability that is exploited (or critical) in a package Stackurity
// inventories, while the upstream record does not name that package yet: OSV
// often holds only a Git commit range for a new CVE (no npm, PyPI or Composer
// package), and a project's own GitHub advisory reaches OSV only after GitHub
// reviews it. Each record is stored with the OSV feed of its package's
// ecosystem, on every sync of that feed, so it matches like any other
// advisory. A record may instead name a Java web application of the curated
// catalogue (ecosystem "Java web applications:<id>"), whose advisories come
// from NVD: the nvd:java-apps feed stores it for deployed products
// (javaapps.go). A record may also name a product of the vendor build
// catalogue (ecosystem "Vendor builds:<id>": NodeSource's Node.js, a PHP
// binary in a container image) while NVD has not analysed the CVE: the
// nvd:vendor-builds feed stores it for installed products (vendorbuilds.go).
// Its id is the upstream id with the CuratedPrefix and it carries
// the upstream ids as aliases, so a finding groups with the CVE (and with
// KEV). A record whose upstream copy has caught up is not deleted from the
// file: it gets a "withdrawn" time, which retires it.
//
//go:embed curated/advisories.json
var curatedJSON []byte

// CuratedPrefix starts the id of every curated advisory.
const CuratedPrefix = "STACKURITY-"

var curatedOnce = sync.OnceValues(func() ([]*osv.Vulnerability, error) {
	return parseCurated(curatedJSON)
})

func parseCurated(b []byte) ([]*osv.Vulnerability, error) {
	var vs []*osv.Vulnerability
	if err := json.Unmarshal(b, &vs); err != nil {
		return nil, fmt.Errorf("curated advisories: %w", err)
	}
	return vs, nil
}

// curatedAdvisories returns the curated advisories (the embedded file, or
// in tests the Syncer's replacement).
func (s *Syncer) curatedAdvisories() ([]*osv.Vulnerability, error) {
	if s.curated != nil {
		return s.curated(), nil
	}
	return curatedOnce()
}

// addCurated stores the curated advisories of ecosystem eco with feed. An
// unchanged record is not written again, so this costs one lookup a sync.
func (s *Syncer) addCurated(ctx context.Context, feed, eco string, res *SyncResult) error {
	all, err := s.curatedAdvisories()
	if err != nil {
		return err
	}
	b := s.newBatcher(ctx, feed, res)
	for _, v := range all {
		if !curatedIn(v, eco) {
			continue
		}
		if err := b.add(v, 0); err != nil {
			return err
		}
	}
	return b.flush()
}

// curatedIn reports whether v names a package of ecosystem eco.
func curatedIn(v *osv.Vulnerability, eco string) bool {
	for _, a := range v.Affected {
		if a.Package.Ecosystem != "" && osv.BaseEcosystem(a.Package.Ecosystem) == eco {
			return true
		}
	}
	return false
}
