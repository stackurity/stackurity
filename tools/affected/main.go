// Command affected prints the Go packages whose tests a change can reach,
// so a pull request's CI runs those and not every package
// (tools/ci/go-test-shard.sh). main and releases always run everything.
//
//	go run ./tools/affected -base HEAD^1
//
// It prints "all" when the whole suite must run, or one import path per
// line (nothing at all when no Go test can be affected). A package is
// affected when a file in its directory changed, when its tests import an
// affected package (directly or not), or when its tests read a changed file
// from elsewhere in the repository (readers, below).
//
// Missing a reader cannot break main: main runs every test on every push.
// It can let a pull request pass that main then fails, so keep readers in
// step; TestReadersListed fails when a test reaches outside its directory
// in a way the list does not cover.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"sort"
	"strings"
)

// Changes under these force every test: the build itself (modules, CI,
// this tool and the shard script), and migrations, which every database
// test runs.
var forceAll = []string{
	"go.mod", "go.sum", "go.work", "go.work.sum",
	".github/", "tools/ci/", "tools/affected/",
	"Makefile", "Dockerfile",
	"internal/db/migrations/",
}

// Tests that read files outside their own directory: reader package
// directory -> the repository paths (prefixes) it reads. "" reads the
// whole repository (it walks the source tree or checks the docs).
var readers = map[string][]string{
	"cmd/stackurity":            {"docs/", "README.md", "internal/codefindings/testdata/", "plugins/kubernetes/kube/testdata/"},
	"deploy/kubernetes":         {"deploy/helm/"},
	"deploy/prometheus":         {"docs/operations.md", "internal/metrics/", "deploy/helm/"},
	"internal/api":              {"web/src/api.ts", "internal/codefindings/testdata/", "internal/vex/testdata/", "packs/"},
	"internal/awsconnect":       {"deploy/aws/"},
	"internal/collect/lockfile": {"packs/"},
	"internal/intel":            {"packs/", "internal/collect/darwin/testdata/"},
	"internal/notify":           {"internal/", "cmd/"},
	"internal/packs":            {"packs/"},
	"internal/plugins":          {"examples/plugins/"},
	"internal/store":            {"internal/codefindings/testdata/"},
	"internal/trustbadge":       {""},
	"plugins/kubernetes/kube":   {"deploy/helm/stackurity-reporter/"},
	"tools/changelog":           {""},
	"tools/docslint":            {""},
	"tools/eedeps":              {""},
	"tools/internal/fragments":  {""},
	"tools/release":             {""},
	"tools/releaselint":         {""},
}

// Files outside every Go package that no Go test reads except through
// readers: a change here affects the readers that list it and nothing
// else. Any other file outside a Go package forces every test, since
// nothing says who reads it.
var dataOnly = []string{
	"docs/", "changelog.d/", "CHANGELOG.md", "README.md", "RELEASING.md",
	"SECURITY.md", "CONTRIBUTING.md", "LICENSE", ".gitignore",
	"deploy/helm/", "deploy/aws/", "deploy/docker-compose.yml",
	"examples/plugins/", "tests/ui/", "packs/", "server.json",
}

// web/ is a Go package only for embedding the built dashboard (web/dist);
// the front end's sources reach no Go test except through readers.
var notGo = []string{"web/src/", "web/public/", "web/package.json", "web/package-lock.json", "web/tsconfig", "web/vite.config", "web/index.html", "web/.oxlintrc"}

type pkg struct {
	ImportPath string
	Dir        string
	Deps       []string
	ForTest    string
}

func main() {
	base := flag.String("base", "HEAD^1", "git revision to compare HEAD with (a pull request's merge commit's first parent is its base)")
	head := flag.String("head", "HEAD", "git revision with the change")
	flag.Parse()
	files, err := changedFiles(*base, *head)
	if err != nil {
		fmt.Fprintln(os.Stderr, "affected:", err)
		os.Exit(1)
	}
	root, err := gitRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "affected:", err)
		os.Exit(1)
	}
	pkgs, err := listPackages()
	if err != nil {
		fmt.Fprintln(os.Stderr, "affected:", err)
		os.Exit(1)
	}
	out, all := affected(files, pkgs, root)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	if all != "" {
		fmt.Fprintln(os.Stderr, "affected: every package:", all)
		fmt.Fprintln(w, "all")
		return
	}
	for _, p := range out {
		fmt.Fprintln(w, p)
	}
}

func changedFiles(base, head string) ([]string, error) {
	// --no-renames: a moved file counts at its old place and its new one.
	b, err := exec.Command("git", "diff", "--name-only", "--no-renames", base, head).Output()
	if err != nil {
		return nil, fmt.Errorf("git diff %s %s: %w", base, head, err)
	}
	return strings.Fields(string(b)), nil
}

func gitRoot() (string, error) {
	b, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	return strings.TrimSpace(string(b)), err
}

// listPackages lists every package with its test variants, whose Deps hold
// everything the package's tests build with.
func listPackages() ([]pkg, error) {
	cmd := exec.Command("go", "list", "-e", "-test", "-json=ImportPath,Dir,Deps,ForTest", "./...")
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}
	var pkgs []pkg
	dec := json.NewDecoder(bytes.NewReader(b))
	for {
		var p pkg
		if err := dec.Decode(&p); err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, nil
}

func hasPrefix(f string, prefixes []string) bool {
	for _, p := range prefixes {
		if p == "" || f == p || strings.HasPrefix(f, p) {
			return true
		}
	}
	return false
}

// affected returns the affected packages' import paths, sorted, or a
// non-empty reason when every package must run. root is the repository's
// directory, against which package Dirs are made relative.
func affected(files []string, pkgs []pkg, root string) ([]string, string) {
	byDir := map[string]string{} // repo-relative dir -> import path (non-test packages)
	for _, p := range pkgs {
		if p.ForTest != "" || strings.HasSuffix(p.ImportPath, ".test") {
			continue
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(p.Dir, root), "/")
		if rel == "" {
			rel = "."
		}
		byDir[rel] = p.ImportPath
	}

	changed := map[string]bool{} // import paths whose own files changed
	hit := map[string]bool{}     // import paths affected by being readers
	for _, f := range files {
		if hasPrefix(f, forceAll) {
			return nil, f
		}
		for dir, reads := range readers {
			if hasPrefix(f, reads) {
				if ip, ok := byDir[dir]; ok {
					hit[ip] = true
				}
			}
		}
		if hasPrefix(f, notGo) {
			continue
		}
		// The nearest directory at or above f that is a Go package owns it
		// (its sources, embedded files and testdata).
		owner := ""
		for d := path.Dir(f); ; d = path.Dir(d) {
			if ip, ok := byDir[d]; ok {
				owner = ip
				break
			}
			if d == "." || d == "/" {
				break
			}
		}
		switch {
		case owner != "":
			changed[owner] = true
		case hasPrefix(f, dataOnly):
		default:
			return nil, f + " (outside every Go package; no rule says which tests read it)"
		}
	}

	out := map[string]bool{}
	for ip := range changed {
		out[ip] = true
	}
	for ip := range hit {
		out[ip] = true
	}
	// A package's tests are affected when its test build depends on a
	// changed package: the test variants (ForTest set) carry those Deps.
	for _, p := range pkgs {
		under := p.ImportPath
		if p.ForTest != "" {
			under = p.ForTest
		}
		if strings.HasSuffix(under, ".test") {
			continue
		}
		for _, d := range p.Deps {
			// Deps of a test variant name the variant, e.g. "x [x.test]".
			if i := strings.IndexByte(d, ' '); i >= 0 {
				d = d[:i]
			}
			if changed[d] {
				out[under] = true
				break
			}
		}
	}
	real := map[string]bool{}
	for _, ip := range byDir {
		real[ip] = true
	}
	list := make([]string, 0, len(out))
	for ip := range out {
		if real[ip] {
			list = append(list, ip)
		}
	}
	sort.Strings(list)
	return list, ""
}
