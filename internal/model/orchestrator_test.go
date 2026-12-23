package model

import (
	"strings"
	"testing"
)

// A collector plugin says what a cluster or workload runs on (#811); the
// value is a short lower-case name, and only cluster and workload assets
// take it.
func TestOrchestratorAttribute(t *testing.T) {
	batch := func(kind AssetKind, v string) *ObservationBatch {
		return NewBatch(Collector{ID: "nomad", Method: "plugin"}, AssetRef{Kind: kind, Name: "prod/web",
			Identifiers: []Identifier{{Scheme: "nomad-job", Value: "prod/web"}},
			Attributes:  map[string]string{AttrOrchestrator: v}})
	}
	for _, tc := range []struct {
		kind AssetKind
		v    string
		ok   bool
	}{
		{AssetCluster, "nomad", true},
		{AssetWorkload, "nomad", true},
		{AssetWorkload, "docker-swarm", true},
		{AssetCluster, "kubernetes", true},
		{AssetWorkload, "", false},
		{AssetWorkload, "Nomad", false},
		{AssetWorkload, "<b>nomad</b>", false},
		{AssetWorkload, "-nomad", false},
		{AssetWorkload, strings.Repeat("n", 33), false},
		{AssetHost, "nomad", false},
		{AssetImage, "nomad", false},
	} {
		err := batch(tc.kind, tc.v).Validate()
		if (err == nil) != tc.ok {
			t.Errorf("%s %q: %v", tc.kind, tc.v, err)
		}
		if err != nil && !strings.Contains(err.Error(), AttrOrchestrator) {
			t.Errorf("%s %q: error does not name the attribute: %v", tc.kind, tc.v, err)
		}
	}
	// Without it a cluster is Kubernetes, as before.
	b := batch(AssetCluster, "")
	delete(b.Asset.Attributes, AttrOrchestrator)
	if err := b.Validate(); err != nil {
		t.Error(err)
	}
}
