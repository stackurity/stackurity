package gitrepo

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/stackurity/stackurity/internal/collect/leaks"
	"github.com/stackurity/stackurity/internal/collect/limits"
	"github.com/stackurity/stackurity/internal/model"
)

// Bounds of a history scan. What is past one is reported as not checked:
// the leaks found so far are added, and none found before is resolved.
const (
	// HistoryMaxBlobs bounds the old file versions one repository's history
	// may hold for the scan to cover it.
	HistoryMaxBlobs = 50_000
	// historyMaxBlobSize: a larger file version is data, not a key file.
	historyMaxBlobSize = 1 << 20
	// historyFetchBatch is how many file versions one fetch asks for.
	historyFetchBatch = 1_000
	// historyTimeout bounds a history scan, within the repository scan's own
	// time.
	historyTimeout = 6 * time.Minute
)

// historyResult is what a history scan found.
type historyResult struct {
	Leaks []model.Leak
	// Complete is true when every file version in the history was read (or
	// was read by an earlier scan): leaks found before and not found now are
	// then gone from the history. When false, Reason says why.
	Complete bool
	Reason   string
}

// historyCache is what an earlier scan of the same repository read, kept in
// the work directory so a later scan reads only new file versions. It holds
// the file versions' ids and the leaks' fingerprints and masked previews,
// never a value.
type historyCache struct {
	Rules   string                  `json:"rules"`   // leaks.RulesVersion when written
	Scanned map[string]bool         `json:"scanned"` // file version (blob) ids read
	Leaks   map[string][]model.Leak `json:"leaks"`   // blob id → the leaks in it
}

// historyBlob is one old file version and the path it had.
type historyBlob struct{ id, path string }

// history scans every version of every file on every branch of the
// repository for keys, except the versions in the scanned commit (head),
// which the scan of the checkout read. Only commits and trees are cloned;
// the file versions are fetched by id, and only those no earlier scan of
// this repository read (historyCache). The result is always the whole
// history's leaks, so a key removed by rewriting the history is gone.
func (s *Scanner) history(ctx context.Context, cfg Config, token, head string) historyResult {
	ctx, cancel := context.WithTimeout(ctx, historyTimeout)
	defer cancel()
	fail := func(reason string) historyResult { return historyResult{Reason: "Git history not checked: " + reason} }

	dir, err := os.MkdirTemp(s.WorkDir, "history-")
	if err != nil {
		return fail(err.Error())
	}
	defer os.RemoveAll(dir)
	dest := filepath.Join(dir, "repo.git")
	max := s.MaxBytes
	if max <= 0 {
		max = DefaultMaxCloneBytes
	}
	cctx, stop := limits.WatchDir(ctx, dir, max, time.Second, "the history clone")
	defer stop()
	run, err := s.gitRunner(cctx, cfg, token, dest)
	if err != nil {
		return fail(err.Error())
	}
	// Every branch's commits and trees; no file contents, no tags.
	if err := run("history clone", "", "clone", "--bare", "--filter=blob:none", "--no-tags", "--no-recurse-submodules",
		"--", cfg.URL, dest); err != nil {
		return fail(limits.Cause(cctx, err).Error())
	}
	local := s.localGit(dest, dir)

	inHead := map[string]bool{}
	if head != "" {
		out, err := local.output(cctx, "", "ls-tree", "-r", "-z", "--full-tree", head)
		if err == nil {
			for _, e := range bytes.Split(out, []byte{0}) {
				if f := strings.Fields(string(bytes.SplitN(e, []byte{'\t'}, 2)[0])); len(f) == 3 && f[1] == "blob" {
					inHead[f[2]] = true
				}
			}
		}
	}
	blobs, err := historyBlobs(cctx, local)
	if err != nil {
		return fail(limits.Cause(cctx, err).Error())
	}
	reachable := make(map[string]bool, len(blobs))
	var want []historyBlob
	for _, b := range blobs {
		reachable[b.id] = true
		if !inHead[b.id] && !leaks.Skipped(b.path) {
			want = append(want, b)
		}
	}
	res := historyResult{Complete: true}
	if len(want) > HistoryMaxBlobs {
		want = want[:HistoryMaxBlobs]
		res.Complete, res.Reason = false, "the Git history has more than "+strconv.Itoa(HistoryMaxBlobs)+" old file versions; the first were read"
	}

	cachePath := s.historyCachePath(cfg.URL)
	cache := loadHistoryCache(cachePath)
	var todo []historyBlob
	for _, b := range want {
		if !cache.Scanned[b.id] {
			todo = append(todo, b)
		}
	}
	read, err := readBlobs(cctx, run, local, dest, todo, func(b historyBlob, data []byte) {
		cache.Scanned[b.id] = true
		if found := leaks.Scan(b.path, data); len(found) > 0 {
			cache.Leaks[b.id] = found
		}
	})
	if err != nil {
		res.Complete, res.Reason = false, "Git history partly checked: "+limits.Cause(cctx, err).Error()
	}
	if read < len(todo) && res.Complete {
		res.Complete, res.Reason = false, "Git history partly checked: "+strconv.Itoa(len(todo)-read)+" old file versions could not be fetched"
	}
	// Forget file versions no longer in the history (a rewrite, a deleted
	// branch), so the cache does not grow without end.
	for id := range cache.Scanned {
		if !reachable[id] {
			delete(cache.Scanned, id)
			delete(cache.Leaks, id)
		}
	}
	saveHistoryCache(cachePath, cache)

	for _, b := range want {
		for _, l := range cache.Leaks[b.id] {
			res.Leaks = append(res.Leaks, l)
		}
	}
	return res
}

// historyBlobs lists the file versions every commit on every branch added,
// with their paths, from the commits' changes: only commits and trees are
// read, so nothing is fetched. Submodules and symbolic links are left out.
func historyBlobs(ctx context.Context, local localGit) ([]historyBlob, error) {
	out, err := local.output(ctx, "", "log", "--all", "--no-renames", "--raw", "--no-abbrev", "-m", "--root", "--format=", "-z")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var blobs []historyBlob
	// -z: ":<old mode> <new mode> <old id> <new id> <status>" NUL "<path>" NUL
	parts := bytes.Split(out, []byte{0})
	for i := 0; i+1 < len(parts); i++ {
		meta := strings.TrimSpace(string(parts[i]))
		if !strings.HasPrefix(meta, ":") {
			continue
		}
		f := strings.Fields(meta[1:])
		path := string(parts[i+1])
		i++
		if len(f) != 5 {
			continue
		}
		mode, id := f[1], f[3]
		if strings.Trim(id, "0") == "" || (mode != "100644" && mode != "100755") || seen[id] {
			continue
		}
		seen[id] = true
		blobs = append(blobs, historyBlob{id: id, path: path})
	}
	return blobs, nil
}

// readBlobs fetches the listed file versions that are not in the clone, by
// id, in batches, and hands each one's contents to scan, skipping large and
// binary ones (those count as read). It returns how many were read.
func readBlobs(ctx context.Context, run func(step, stdin string, args ...string) error, local localGit, dest string,
	todo []historyBlob, scan func(historyBlob, []byte)) (int, error) {
	read := 0
	for start := 0; start < len(todo); start += historyFetchBatch {
		batch := todo[start:min(start+historyFetchBatch, len(todo))]
		var ids strings.Builder
		for _, b := range batch {
			ids.WriteString(b.id + "\n")
		}
		// The ids come from the clone's own trees: 40 hex characters each,
		// so none can be read as an option.
		if err := run("history fetch", ids.String(), "-C", dest, "fetch", "--no-tags", "--no-write-fetch-head",
			"--recurse-submodules=no", "--filter=blob:none", "--stdin", "origin"); err != nil {
			return read, err
		}
		n, err := catBlobs(ctx, local, batch, scan)
		read += n
		if err != nil {
			return read, err
		}
	}
	return read, nil
}

// catBlobs reads the batch's file versions from the clone and hands each to
// scan; a missing one is skipped.
func catBlobs(ctx context.Context, local localGit, batch []historyBlob, scan func(historyBlob, []byte)) (int, error) {
	var in strings.Builder
	for _, b := range batch {
		in.WriteString(b.id + "\n")
	}
	cmd, stdout, err := local.stream(ctx, in.String(), "cat-file", "--batch")
	if err != nil {
		return 0, err
	}
	defer func() { _ = cmd.Wait() }()
	br := bufio.NewReaderSize(stdout, 1<<16)
	read := 0
	for _, b := range batch {
		hdr, err := br.ReadString('\n')
		if err != nil {
			return read, fmt.Errorf("reading old file versions: %w", err)
		}
		f := strings.Fields(hdr)
		if len(f) != 3 {
			continue // "<id> missing"
		}
		size, err := strconv.Atoi(f[2])
		if err != nil || size < 0 {
			return read, fmt.Errorf("reading old file versions: bad size %q", f[2])
		}
		if f[1] != "blob" || size > historyMaxBlobSize {
			if _, err := io.CopyN(io.Discard, br, int64(size)+1); err != nil {
				return read, err
			}
			read++
			continue
		}
		data := make([]byte, size+1) // the contents and a newline
		if _, err := io.ReadFull(br, data); err != nil {
			return read, err
		}
		read++
		data = data[:size]
		if len(data) == 0 || bytes.IndexByte(data[:min(len(data), 8<<10)], 0) >= 0 {
			continue // binary
		}
		scan(b, data)
	}
	return read, nil
}

// localGit runs git in the clone with no network: lazy fetching of missing
// objects is off, so only the fetch step (through gitRunner) reaches the
// server.
type localGit struct {
	s          *Scanner
	dest, home string
}

func (s *Scanner) localGit(dest, home string) localGit { return localGit{s: s, dest: dest, home: home} }

func (g localGit) cmd(ctx context.Context, stdin string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, g.s.gitBin(), append([]string{"-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
		"-c", "protocol.allow=never", "-C", g.dest}, args...)...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + g.home, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
		"GIT_NO_LAZY_FETCH=1"}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	limits.KillGroup(cmd)
	return cmd
}

// output runs git and returns its output.
func (g localGit) output(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	cmd := g.cmd(ctx, stdin, args...)
	stderr := &capBuffer{max: 4 << 10}
	cmd.Stderr = stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s failed: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// stream starts git and returns its output as it comes; the caller waits.
func (g localGit) stream(ctx context.Context, stdin string, args ...string) (*exec.Cmd, io.Reader, error) {
	cmd := g.cmd(ctx, stdin, args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return cmd, out, nil
}

// historyCachePath is where an earlier scan's reading of the repository's
// history is kept: one file per repository address, readable only by the
// server.
func (s *Scanner) historyCachePath(url string) string {
	sum := sha256.Sum256([]byte(NormalizeURL(url)))
	return filepath.Join(s.WorkDir, "leak-history", hex.EncodeToString(sum[:16])+".json")
}

func loadHistoryCache(path string) *historyCache {
	c := &historyCache{}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, c)
	}
	if c.Rules != leaks.RulesVersion() || c.Scanned == nil {
		// New rules read every old file version again.
		c = &historyCache{Rules: leaks.RulesVersion()}
	}
	if c.Scanned == nil {
		c.Scanned = map[string]bool{}
	}
	if c.Leaks == nil {
		c.Leaks = map[string][]model.Leak{}
	}
	return c
}

// saveHistoryCache writes the cache whole (a temporary file renamed into
// place), so two scans of one repository never leave a torn file. A failure
// only means the next scan reads more.
func saveHistoryCache(path string, c *historyCache) {
	data, err := json.Marshal(c)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return
	}
	if err := f.Close(); err != nil {
		return
	}
	_ = os.Rename(f.Name(), path)
}
