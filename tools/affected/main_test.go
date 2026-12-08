package main

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const mod = "example.com/m"

// A small module: api imports intel; intel imports nothing; tool is alone.
// The test variants carry what each package's tests build with.
func testPkgs() []pkg {
	return []pkg{
		{ImportPath: mod + "/internal/intel", Dir: "/r/internal/intel"},
		{ImportPath: mod + "/internal/api", Dir: "/r/internal/api", Deps: []string{mod + "/internal/intel"}},
		{ImportPath: mod + "/internal/api [" + mod + "/internal/api.test]", Dir: "/r/internal/api", ForTest: mod + "/internal/api", Deps: []string{mod + "/internal/intel"}},
		{ImportPath: mod + "/internal/notify", Dir: "/r/internal/notify"},
		// notify's tests (only they) import the test helper package.
		{ImportPath: mod + "/internal/notify [" + mod + "/internal/notify.test]", Dir: "/r/internal/notify", ForTest: mod + "/internal/notify", Deps: []string{mod + "/internal/testhelp"}},
		{ImportPath: mod + "/internal/testhelp", Dir: "/r/internal/testhelp"},
		{ImportPath: mod + "/web", Dir: "/r/web"},
		{ImportPath: mod + "/internal/api.test", Dir: "/r/internal/api", Deps: []string{mod + "/internal/api"}},
	}
}

func TestAffected(t *testing.T) {
	for _, c := range []struct {
		name  string
		files []string
		want  []string
		all   bool
	}{
		{"own source", []string{"internal/api/x.go"}, []string{"internal/api"}, false},
		{"importers too", []string{"internal/intel/x.go"}, []string{"internal/api", "internal/intel"}, false},
		{"embedded data and testdata belong to their package", []string{"internal/intel/testdata/a/b.json"}, []string{"internal/api", "internal/intel"}, false},
		{"test-only import", []string{"internal/testhelp/h.go"}, []string{"internal/notify", "internal/testhelp"}, false},
		{"front end only", []string{"web/src/App.tsx", "tests/ui/layout.mjs"}, nil, false},
		{"front end file a Go test reads", []string{"web/src/api.ts"}, []string{"internal/api"}, false},
		{"docs reach their readers only", []string{"docs/install.md"}, []string{"internal/notify"}, false},
		{"go.mod", []string{"internal/api/x.go", "go.mod"}, nil, true},
		{"workflow", []string{".github/workflows/ci.yml"}, nil, true},
		{"migration", []string{"internal/db/migrations/0200_x.sql"}, nil, true},
		{"unknown file outside every package", []string{"newdir/thing.yaml"}, nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			saved := readers
			// In the test module docs/ is read by notify only.
			readers = map[string][]string{"internal/api": {"web/src/api.ts"}, "internal/notify": {"docs/"}}
			defer func() { readers = saved }()
			got, all := affected(c.files, testPkgs(), "/r")
			if (all != "") != c.all {
				t.Fatalf("all = %q, want all %v", all, c.all)
			}
			var want []string
			for _, w := range c.want {
				want = append(want, mod+"/"+w)
			}
			if !c.all && !reflect.DeepEqual(got, want) && !(len(got) == 0 && len(want) == 0) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

// A test that reads files outside its own directory must be in readers, or
// a pull request changing those files would not run it. This catches the
// usual ways the repository's tests do it; main still runs everything.
func TestReadersListed(t *testing.T) {
	root := filepath.Join("..", "..")
	reach := regexp.MustCompile(`Join\("\.\.",|Join\(filepath\.Dir\([a-z]+\), "\.\."|(ReadFile|Glob|DirFS|Load|ReadDir|WalkDir|Open)\("\.\./|\{"\.\./\.\./[a-z]+"`)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "node_modules" || d.Name() == ".git" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, "_test.go") || strings.HasPrefix(filepath.ToSlash(p), "../../tools/affected/") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if reach.Match(b) {
			dir, _ := filepath.Rel(root, filepath.Dir(p))
			if _, ok := readers[filepath.ToSlash(dir)]; !ok {
				t.Errorf("%s reads outside its directory: add %s to readers in tools/affected/main.go with the paths it reads", p, filepath.ToSlash(dir))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
