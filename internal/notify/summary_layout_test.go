package notify

import (
	"strings"
	"testing"

	"github.com/stackurity/stackurity/internal/store"
)

// Do these first: a fix on several assets is one line, urgent fixes come
// first, and no line carries buttons.
func TestFirstFixItems(t *testing.T) {
	d := &Dispatcher{BaseURL: "https://stk.example"}
	open := []store.FixInfo{
		{ID: "a1", AssetID: 1, AssetName: "web-1", Title: "Upgrade lodash 4.17.10 → 4.18.1", FindingCount: 8, TopPriority: "P3"},
		{ID: "a2", AssetID: 2, AssetName: "web-2", Title: "Upgrade lodash 4.17.10 → 4.18.1", FindingCount: 8, TopPriority: "P3"},
		{ID: "k1", AssetID: 3, AssetName: "db-1", Title: "Install the kernel update and reboot", FindingCount: 416, TopPriority: "P1"},
		{ID: "s1", AssetID: 1, AssetName: "web-1", Title: "Upgrade stdlib 1.27.3 → 1.27.4", FindingCount: 1, TopPriority: "P4"},
		{ID: "x1", AssetID: 2, AssetName: "web-2", Title: "Upgrade minimist", FindingCount: 1, TopPriority: "P4"},
	}
	items := d.firstFixItems(open)
	var texts []string
	for _, it := range items {
		texts = append(texts, it.Text)
		if len(it.Actions) != 0 {
			t.Errorf("%q has buttons", it.Text)
		}
	}
	want := []string{
		"Install the kernel update and reboot on db-1 (clears 416 issues)",
		"Upgrade lodash 4.17.10 → 4.18.1 on 2 assets (clears 16 issues)",
		"Upgrade stdlib 1.27.3 → 1.27.4 on web-1 (clears 1 issue)",
		"+1 more fix",
	}
	if strings.Join(texts, "|") != strings.Join(want, "|") {
		t.Errorf("items:\n%s\nwant:\n%s", strings.Join(texts, "\n"), strings.Join(want, "\n"))
	}
	if items[0].Link != "https://stk.example/fixes/k1" {
		t.Errorf("single-asset fix opens %s", items[0].Link)
	}
}

func TestAssetNames(t *testing.T) {
	list := func(names ...string) (out []*assetIssues) {
		for _, n := range names {
			out = append(out, &assetIssues{Name: n})
		}
		return out
	}
	for _, c := range []struct {
		in   []*assetIssues
		want string
	}{
		{list("a"), "a"},
		{list("a", "b"), "a and b"},
		{list("a", "b", "c"), "a, b and c"},
		{list("a", "b", "c", "d", "e"), "a, b, c and 2 more assets"},
	} {
		if got := assetNames(c.in); got != c.want {
			t.Errorf("assetNames = %q, want %q", got, c.want)
		}
	}
}
