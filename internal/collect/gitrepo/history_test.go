package gitrepo

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stackurity/stackurity/internal/collect/leaks"
	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/netguard"
	"github.com/stackurity/stackurity/internal/tenant"
)

// gitServer serves bare repositories under root over HTTPS (git smart
// HTTP), with partial clone and fetching objects by id allowed, as GitHub
// and GitLab do. It returns the scanner's CA file and a function that
// gives a repository's URL and the number of fetches (upload-pack POSTs)
// served so far.
func gitServer(t *testing.T, root string) (caFile string, url func(repo string) string, fetches func() int) {
	t.Helper()
	execPath, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("git --exec-path")
	}
	backend := filepath.Join(strings.TrimSpace(string(execPath)), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git http-backend not available")
	}
	var mu sync.Mutex
	n := 0
	h := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}, InheritEnv: []string{"PATH"}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git-upload-pack") {
			mu.Lock()
			n++
			mu.Unlock()
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	caFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := netguard.FromEnv()
	netguard.Set(netguard.Config{Mode: "default", Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	restore := netguard.SetResolver(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})
	t.Cleanup(func() { restore(); netguard.Set(prev) })
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	return caFile, func(repo string) string { return "https://example.com:" + port + "/" + repo },
		func() int { mu.Lock(); defer mu.Unlock(); return n }
}

// The history scan finds a key deleted from the files and a key on another
// branch, reports a key still in the files once (as the files' leak), keeps
// no value, reads only new file versions on the next scan, and follows the
// history as it changes: a key deleted since is found there, one removed
// by a rewrite is gone.
func TestHistoryScan(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root, work := t.TempDir(), t.TempDir()
	git := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
			"GIT_CONFIG_NOSYSTEM=1", "HOME="+t.TempDir())
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(name, body string) {
		t.Helper()
		_ = os.MkdirAll(filepath.Dir(filepath.Join(work, name)), 0o755)
		if err := os.WriteFile(filepath.Join(work, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Made up at run time, so no scanner flags this file.
	deleted := strings.Join([]string{"ghp", "_", "Hx7Lm2Xr9Tb4Kc8Vn3Pw6Hy1Jd5Fs0Ga2Qa1"}, "")
	current := strings.Join([]string{"ghp", "_", "Cu7Lm2Xr9Tb4Kc8Vn3Pw6Hy1Jd5Fs0Ga2Qb2"}, "")
	branch := strings.Join([]string{"sk", "_live_", "Br4nchK3yAbCdEfGhIjKlMn0p"}, "")
	later := strings.Join([]string{"ghp", "_", "La7Lm2Xr9Tb4Kc8Vn3Pw6Hy1Jd5Fs0Ga2Qc3"}, "")
	values := []string{deleted, current, branch, later}

	git(work, "init", "-q", "-b", "main")
	write("deploy.sh", "export GH="+deleted+"\n")
	write("README.md", "shop\n")
	git(work, "add", ".")
	git(work, "commit", "-qm", "deploy script")
	git(work, "rm", "-q", "deploy.sh")
	write("src/app.js", "const gh = '"+current+"';\n")
	write("src/app.test.js", "const fake = '"+later+"';\n") // a test: left out, in history too
	git(work, "add", ".")
	git(work, "commit", "-qm", "app")
	git(work, "checkout", "-qb", "feature")
	write("billing.js", "const stripe = '"+branch+"';\n")
	git(work, "add", ".")
	git(work, "commit", "-qm", "billing")
	git(work, "checkout", "-q", "main")

	bare := filepath.Join(root, "acme", "shop.git")
	push := func() {
		t.Helper()
		git(work, "push", "-q", "--force", "--all", bare)
	}
	git("", "init", "-q", "--bare", "-b", "main", bare)
	git(bare, "config", "uploadpack.allowFilter", "true")
	git(bare, "config", "uploadpack.allowAnySHA1InWant", "true")
	push()

	caFile, url, fetches := gitServer(t, root)
	s := &Scanner{WorkDir: t.TempDir(), Version: "test", CAFile: caFile, Timeout: time.Minute}
	scan := func() *model.LeakScan {
		t.Helper()
		b, err := s.Scan(tenant.WithWorkspace(context.Background(), 2), Config{URL: url("acme/shop.git")}, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Validate(); err != nil {
			t.Fatal(err)
		}
		if !b.Leaks.Complete || !b.Leaks.HistoryChecked || b.Leaks.HistoryReason != "" {
			t.Fatalf("scan %+v", b.Leaks)
		}
		return b.Leaks
	}
	got := func(ls *model.LeakScan) []string {
		var out []string
		for _, l := range ls.Found {
			out = append(out, l.Path+" "+l.Exposure+" "+l.Severity)
			for _, v := range values {
				if strings.Contains(l.Preview+l.Fingerprint+l.Name, v[4:20]) {
					t.Errorf("leak %s holds a value", l.Path)
				}
			}
		}
		sort.Strings(out)
		return out
	}
	check := func(ls *model.LeakScan, want ...string) {
		t.Helper()
		if g := got(ls); strings.Join(g, "\n") != strings.Join(want, "\n") {
			t.Errorf("leaks:\n%s\nwant:\n%s", strings.Join(g, "\n"), strings.Join(want, "\n"))
		}
	}

	before := fetches()
	check(scan(), "billing.js git_history high", "deploy.sh git_history high", "src/app.js  critical")
	firstFetches := fetches() - before

	// The cache keeps ids, fingerprints and previews, never a value.
	cache, err := os.ReadFile(s.historyCachePath(url("acme/shop.git")))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range values {
		if strings.Contains(string(cache), v[4:20]) {
			t.Error("the cache holds a value")
		}
	}

	// Nothing new: the same leaks, without fetching old file versions.
	before = fetches()
	check(scan(), "billing.js git_history high", "deploy.sh git_history high", "src/app.js  critical")
	if again := fetches() - before; again >= firstFetches {
		t.Errorf("second scan made %d fetches, the first %d: old file versions fetched again", again, firstFetches)
	}

	// The key in app.js is deleted: it is now in the history.
	git(work, "rm", "-q", "src/app.js")
	git(work, "commit", "-qm", "move key to env")
	push()
	check(scan(), "billing.js git_history high", "deploy.sh git_history high", "src/app.js git_history high")

	// The history is rewritten without deploy.sh: that leak is gone.
	git(work, "checkout", "-q", "--orphan", "clean")
	git(work, "rm", "-rq", "--cached", ".")
	_ = os.RemoveAll(filepath.Join(work, "src"))
	_ = os.Remove(filepath.Join(work, "billing.js"))
	write("README.md", "shop\n")
	git(work, "add", "README.md")
	git(work, "commit", "-qm", "fresh start")
	git(work, "branch", "-D", "main")
	git(work, "branch", "-D", "feature")
	git(work, "branch", "-m", "main")
	git(bare, "symbolic-ref", "HEAD", "refs/heads/main")
	git(work, "push", "-q", "--force", "--prune", bare, "refs/heads/*:refs/heads/*")
	git(bare, "reflog", "expire", "--expire=now", "--all")
	git(bare, "gc", "-q", "--prune=now")
	check(scan())
}

// A history scan that stops on a git error keeps git's message, which has
// several lines and can be long, as one line within the batch limit: a
// multi-line reason made the server refuse the whole batch (#690).
func TestHistoryReasonIsOneLine(t *testing.T) {
	stderr := "remote: GitLab: The project you were looking for could not be found.\nfatal: could not read from remote repository.\r\n\x1b[31m" +
		strings.Repeat("remote: é progress\n", 300)
	for _, reason := range []string{
		"Git history not checked: git history clone failed: exit status 128: " + stderr,
		"Git history partly checked: " + stderr,
	} {
		scan := &model.LeakScan{Found: []model.Leak{}, Complete: true}
		(&Scanner{}).addHistory(scan, historyResult{Reason: reason}, nil)
		got := scan.HistoryReason
		if scan.HistoryChecked || !strings.HasPrefix(got, "Git history ") || !strings.Contains(got, "could not be found. fatal: could not read") {
			t.Errorf("reason %q", got)
		}
		b := &model.ObservationBatch{
			SchemaVersion: model.BatchSchemaVersion,
			Collector:     model.Collector{ID: "git-repository", Version: "test", Method: "scanner"},
			Asset: model.AssetRef{Kind: model.AssetRepository, Name: "acme/shop",
				Identifiers: []model.Identifier{{Scheme: "git-url", Value: "https://example.com/acme/shop"}}},
			ObservedAt: time.Now(),
			Leaks:      scan,
		}
		if err := b.Validate(); err != nil {
			t.Errorf("batch refused: %v (reason %d bytes)", err, len(got))
		}
	}
}

// GradeHistory lowers a leak one step and marks it as only in the history.
func TestGradeHistory(t *testing.T) {
	for in, want := range map[string]string{"critical": "high", "high": "medium", "medium": "low", "low": "low"} {
		l := leaks.Leak{Severity: in}
		leaks.GradeHistory(&l)
		if l.Severity != want || l.Exposure != model.ExposureGitHistory {
			t.Errorf("%s: got %s %s", in, l.Severity, l.Exposure)
		}
	}
}
