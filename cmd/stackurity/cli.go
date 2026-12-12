package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/stackurity/stackurity/internal/packs"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/package-url/packageurl-go"
	"github.com/spf13/cobra"

	"github.com/stackurity/stackurity/internal/agentfix"
	"github.com/stackurity/stackurity/internal/client"
	"github.com/stackurity/stackurity/internal/collect/apps"
	"github.com/stackurity/stackurity/internal/collect/confcheck"
	"github.com/stackurity/stackurity/internal/collect/docker"
	"github.com/stackurity/stackurity/internal/collect/gitremote"
	"github.com/stackurity/stackurity/internal/collect/gitrepo"
	"github.com/stackurity/stackurity/internal/collect/leaks"
	"github.com/stackurity/stackurity/internal/collect/lockfile"
	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/sbom"
)

// connection flags shared by commands that talk to a server.
type conn struct {
	server    string
	token     string
	tokenFile string
	// project is --project: an id or name, resolved by connect.
	project string
	// ci lets the command exchange a CI job's ID token for a collector
	// token when no token is set (stackurity scan; cioidc.go).
	ci bool
	// ciRepo is the repository the exchanged token may report.
	ciRepo string
	// getenv and httpc are os.Getenv and an HTTP client, replaced in tests.
	getenv func(string) string
	httpc  *http.Client
}

func (c *conn) flags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&c.server, "server", os.Getenv("STACKURITY_SERVER"), "server URL (env STACKURITY_SERVER)")
	cmd.Flags().StringVar(&c.tokenFile, "token-file", os.Getenv("STACKURITY_TOKEN_FILE"), "file containing the API token (env STACKURITY_TOKEN_FILE)")
	projectFlag(cmd, &c.project, projectHelp)
}

// noProjectOffline refuses an explicit --project on a run that writes to a
// file instead of the server (STACKURITY_PROJECT alone is ignored there).
func noProjectOffline(cmd *cobra.Command) error {
	if cmd.Flags().Changed("project") {
		return errors.New("--project applies to what is sent to the server; it cannot be combined with --output")
	}
	return nil
}

// client builds an API client. Tokens come from a file or STACKURITY_TOKEN,
// never from a flag, so they do not leak into shell history or ps output.
func (c *conn) client() (*client.Client, error) {
	return c.clientCtx(context.Background())
}

// clientCtx is client; a command that allows it (c.ci) exchanges a CI
// job's ID token when no token is set.
func (c *conn) clientCtx(ctx context.Context) (*client.Client, error) {
	if c.server == "" {
		return nil, errors.New("--server or STACKURITY_SERVER is required")
	}
	getenv := c.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	tok := getenv("STACKURITY_TOKEN")
	if c.tokenFile != "" {
		b, err := os.ReadFile(c.tokenFile)
		if err != nil {
			return nil, fmt.Errorf("read token file: %w", err)
		}
		tok = strings.TrimSpace(string(b))
	}
	if tok == "" && c.ci {
		hc := c.httpc
		if hc == nil {
			hc = &http.Client{Timeout: time.Minute}
		}
		id, err := detectCI(getenv, hc)
		if err != nil {
			return nil, err
		}
		got, err := ciExchange(ctx, c.server, id, getenv)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(os.Stderr, "using a CI token for %s from the %s ID token (expires %s)\n", got.RepositoryURL, id.provider, got.ExpiresAt.Format(time.RFC3339))
		c.ciRepo = got.RepositoryURL
		tok = got.Token
	}
	if tok == "" {
		return nil, errors.New("no token: set STACKURITY_TOKEN or --token-file")
	}
	cl, err := client.New(c.server, tok, version)
	if err == nil && c.httpc != nil {
		cl.HTTP = c.httpc
	}
	return cl, err
}

func readSecretInput(envKey, prompt string) (string, error) {
	if v := os.Getenv(envKey); v != "" {
		return v, nil
	}
	fmt.Fprint(os.Stderr, prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func printResult(r *client.IngestResult) {
	fmt.Printf("asset %d: %s stored (collection %d, %d removed)", r.AssetID, count(r.Observations, "observation", "observations"), r.CollectionID, r.Removed)
	if r.NewAsset {
		fmt.Print(", new asset")
	}
	fmt.Println()
	if r.ProjectID > 0 {
		if r.InProject != nil && !*r.InProject {
			fmt.Printf("warning: asset %d already existed and is not in project %d: a collector token adds only the assets it creates; an admin can add it under Assets > Projects\n", r.AssetID, r.ProjectID)
		} else {
			fmt.Printf("asset %d is in project %d\n", r.AssetID, r.ProjectID)
		}
	}
	if len(r.Conflict) > 0 {
		fmt.Printf("warning: identifiers match several assets %v; an admin should resolve the conflict\n", r.Conflict)
	}
	if r.VEX != nil {
		fmt.Printf("VEX in the SBOM: %s matched, %d not; %s %s for approval under Approvals\n",
			count(r.VEX.Matched, "statement", "statements"), r.VEX.Unmatched,
			count(r.VEX.Pending, "not_affected statement", "not_affected statements"), agree(r.VEX.Pending, "waits", "wait"))
	} else if r.VEXNote != "" {
		fmt.Println("note: " + r.VEXNote)
	}
}

// hostOptions configures the platform's host collector.
// hostCollectTimeout bounds one collection on a host: the package database,
// the runtimes and every application directory. Each tool has its own
// shorter limit; this one stops a walk of a huge or looping tree.
const hostCollectTimeout = 30 * time.Minute

type hostOptions struct {
	root         string
	runtimes     bool
	appDirs      []string
	discoverApps bool
	// packs returns the server's stack packs for one collection and a
	// function that unloads them; nil when there is no server to ask.
	packs func(ctx context.Context) ([]lockfile.Extension, func())
	// docker reads the images of the host's running containers (--docker);
	// nil when off. It keeps its readings between collections.
	docker *docker.Scanner
	// leaks scans application directories for keys and passwords
	// written in their files (off with --no-leaks).
	leaks bool
	// configChecks reads the host's AI agent hooks and SSH access for
	// risky settings (off with --no-config-checks).
	configChecks bool
}

// dockerWorkDir is where images are unpacked while they are read: TMPDIR
// when set, else /var/tmp, which is on disk where /tmp may be in memory.
func dockerWorkDir() string {
	if d := os.Getenv("TMPDIR"); d != "" {
		return d
	}
	if fi, err := os.Stat("/var/tmp"); err == nil && fi.IsDir() {
		return "/var/tmp"
	}
	return os.TempDir()
}

// remotePacks offers the server's stack packs to local scans: each is
// downloaded, checked against this build's keyring and loaded only when a file
// it reads is found. Failures only mean fewer file types are read.
func remotePacks(cl *client.Client) func(ctx context.Context) ([]lockfile.Extension, func()) {
	return func(ctx context.Context) ([]lockfile.Extension, func()) {
		keys, err := packs.DefaultKeyring()
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: stack packs not used: %v\n", err)
			return nil, func() {}
		}
		r := &packs.Remote{Keys: keys, Get: func(ctx context.Context, path string, w io.Writer) error {
			return cl.Do(ctx, "GET", path, nil, nil, w)
		}}
		exts, err := r.Extensions(ctx)
		if err != nil {
			var ae *client.APIError
			if !(errors.As(err, &ae) && ae.Status == 404) { // 404: an older server, or packs turned off
				fmt.Fprintf(os.Stderr, "warning: stack packs not used: %v\n", err)
			}
			return nil, func() {}
		}
		return exts, func() { r.Close(context.WithoutCancel(ctx)) }
	}
}

// serverTakes is what GET /meta says the server accepts from the agent.
type serverTakes struct {
	appList, hostImages, leaks, leakValueChecks, configFindings, attackTools, kernel, reachability bool
}

// forServer drops from the agent's batches what the server does not take:
// older servers refuse unknown fields, and the whole batch would fail.
func forServer(bs []*model.ObservationBatch, t serverTakes) []*model.ObservationBatch {
	for _, b := range bs {
		if !t.appList {
			b.Apps = nil
		}
		if !t.leaks {
			b.Leaks = nil
		}
		if !t.leakValueChecks {
			b.Leaks.StripLeakValueChecks()
		}
		if !t.configFindings {
			b.ConfigFindings = nil
		}
		if !t.attackTools {
			b.ConfigFindings.WithoutCategory(model.ConfigAttackTool)
		}
		if !t.kernel {
			b.ConfigFindings.WithoutCategory(model.ConfigKernel)
		}
		if !t.reachability {
			b.StripReachability()
		}
	}
	if !t.hostImages {
		// An older server would store image identities unscoped.
		kept := bs[:0]
		for _, b := range bs {
			if b.Collector.ID != docker.CollectorID {
				kept = append(kept, b)
			}
		}
		bs = kept
	}
	return bs
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func writeBatch(path string, b *model.ObservationBatch) error { return writeJSON(path, b) }

func writeJSON(path string, v any) error {
	var w io.Writer = os.Stdout
	if path != "-" {
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func agentCmd() *cobra.Command {
	var c conn
	var interval, actionInterval, checkInterval time.Duration
	var once, remediate, noRuntimes, discoverApps, noPacks, withDocker, noLeaks, noConfigChecks bool
	var root, envName, output, allowFile, dockerSocket string
	var dockerMaxMB int64
	var appDirs []string
	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Collect OS and package inventory from this Linux host or Mac and report it",
		Long: `Reads /etc/os-release and the dpkg, rpm or apk package database and sends
the result to the server. Without --remediate it never installs, removes or
changes software, and runs fine as an unprivileged user.

It also looks for runtimes and servers installed outside the package manager
(Node.js, Python, Go, Ruby, PHP, Redis, Valkey, MySQL, MariaDB, PostgreSQL,
MongoDB, nginx, HAProxy, Meilisearch) and reports their versions. To read a
version it runs the binary's --version flag, but only for binaries owned by
root or the agent's own user that no other user can modify, and never under a
--root other than /. Use --no-runtimes to turn this off.

On macOS it reads the version from SystemVersion.plist, applications'
Info.plist in /Applications and ~/Applications, Homebrew's Cellar and
Caskroom, runtimes and JDKs from their files, and global npm and pip
packages. It runs nothing but ioreg (for the hardware UUID), and reports what
its user may not read, such as other users' home directories, as coverage.
With --root, a Mac reads a Linux filesystem mounted there.

With --remediate (root required) the agent also applies upgrades the server
has approved for this host, but only for packages matching the local
allowlist file. Each change is dry-run first, applied through the package
manager, health-checked, and followed by a fresh inventory collection so the
server can verify it. Remediation needs a token bound to this host.

With --project (or STACKURITY_PROJECT) the hosts and applications the agent
reports for the first time are added to that project. The agent's collector
token must have been made for that project (an enrollment code or token with
a project); the server refuses another project, and an admin's token may
name any. An existing asset is not moved. Servers before 0.10 are refused
before anything is sent, since they would ignore the project.

Between collections the agent asks the server about once a minute whether
someone pressed Check again in the dashboard, and reports at once if so
(--check-interval, 0 turns it off). The question is a small GET with the
agent's own token; it never changes anything on the host.

With --docker (or STACKURITY_DOCKER=true) the agent also reads the images
of the host's running containers: it lists them through the Docker socket,
exports each distinct image (as docker save does) into a temporary
directory under TMPDIR or /var/tmp, and reads it with the same collectors
as the host. Nothing runs inside a container and no registry is contacted.
Each image is reported as its own asset linked to the host; an image is read
again only when its image ID changes or after 7 days. Images larger than
--docker-max-image-mb are skipped and reported as such. The agent's user
must be able to use the Docker socket, which is equivalent to root on the
host; see docs/install.md.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := &hostOptions{root: root, runtimes: !noRuntimes, appDirs: appDirs, discoverApps: discoverApps, leaks: !noLeaks,
				configChecks: !noConfigChecks}
			if withDocker {
				if runtime.GOOS == "windows" {
					return errors.New("--docker is only supported on Linux hosts")
				}
				if root != "/" {
					return errors.New("--docker reads the live host's containers; it cannot be combined with --root")
				}
				if dockerMaxMB <= 0 {
					return errors.New("--docker-max-image-mb must be positive")
				}
				opts.docker = &docker.Scanner{Engine: docker.NewEngine(dockerSocket), Version: version,
					WorkDir: dockerWorkDir(), MaxImageBytes: dockerMaxMB << 20}
			}
			hostCollect, err := hostCollector(opts)
			if err != nil {
				return err
			}
			collect := func(ctx context.Context) ([]*model.ObservationBatch, error) {
				bs, err := hostCollect(ctx)
				if err != nil {
					return nil, err
				}
				for _, b := range bs {
					b.Asset.Environment = envName
					if err := b.Validate(); err != nil {
						return nil, fmt.Errorf("%s batch for %s: %w", b.Collector.ID, b.Asset.Name, err)
					}
				}
				return bs, nil
			}
			if output != "" {
				if err := noProjectOffline(cmd); err != nil {
					return err
				}
				bs, err := collect(cmd.Context())
				if err != nil {
					return err
				}
				return writeJSON(output, bs)
			}
			cl, err := c.connect(cmd.Context(), true)
			if err != nil {
				return err
			}
			if !noPacks {
				opts.packs = remotePacks(cl)
			}
			var fixer *agentfix.Fixer
			if remediate {
				if runtime.GOOS != "linux" {
					return errors.New("--remediate is only supported on Linux hosts")
				}
				if root != "/" {
					return errors.New("--remediate only works on the live host (--root /)")
				}
				allow, err := agentfix.LoadAllowlist(allowFile)
				if err != nil {
					return fmt.Errorf("%w: %v", agentfix.ErrNoAllowlist, err)
				}
				if len(allow) == 0 {
					return agentfix.ErrNoAllowlist
				}
				fixer = agentfix.New(allow)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			// report sends every batch, the host's OS packages first, and
			// returns those for remediation. A failed application batch is
			// reported but does not fail the host's collection.
			// assetIDs are the assets the last report went to, which the
			// agent asks about when it polls for check-again requests.
			var assetIDs []int64
			// Servers before 0.14 refuse a batch with an app list (unknown
			// field); ask once what the server takes.
			var takes serverTakes
			if m, err := cl.Meta(ctx); err == nil {
				takes = serverTakes{appList: m.Has(client.FeatureAppList), hostImages: m.Has(client.FeatureHostImages),
					leaks: m.Has(client.FeatureLeaks), leakValueChecks: m.Has(client.FeatureLeakValueChecks), configFindings: m.Has(client.FeatureConfigFindings), attackTools: m.Has(client.FeatureConfigAttackTools), kernel: m.Has(client.FeatureConfigKernel),
					reachability: m.Has(client.FeatureReachability)}
			}
			if opts.docker != nil && !takes.hostImages {
				fmt.Fprintln(os.Stderr, "warning: the server does not take container images from the agent (Stackurity 0.14 or later is needed); --docker is ignored")
			}
			report := func() (*model.ObservationBatch, error) {
				bs, err := collect(ctx)
				if err != nil {
					return nil, err
				}
				bs = forServer(bs, takes)
				var ids []int64
				for i, b := range bs {
					r, err := cl.Ingest(ctx, b)
					if err != nil {
						if i == 0 {
							return nil, err
						}
						fmt.Fprintf(os.Stderr, "%s batch for %s failed: %v\n", b.Collector.ID, b.Asset.Name, err)
						continue
					}
					printResult(r)
					ids = append(ids, r.AssetID)
				}
				assetIDs = ids
				return bs[0], nil
			}
			remediateOnce := func(current *model.ObservationBatch) {
				if fixer == nil {
					return
				}
				acts, err := cl.AgentActions(ctx)
				if err != nil {
					fmt.Fprintln(os.Stderr, "fetch remediation actions:", err)
					return
				}
				if len(acts) == 0 {
					return
				}
				installed := map[string]string{}
				if current != nil {
					for _, o := range current.Observations {
						if pu, err := packageurl.FromString(o.Purl); err == nil {
							installed[pu.Name] = o.Version
							if o.Evidence["evr"] != "" {
								installed[pu.Name] = o.Evidence["evr"]
							}
						}
					}
				}
				fixer.Installed = func(pkg string) (string, bool) { v, ok := installed[pkg]; return v, ok }
				for _, a := range acts {
					fmt.Printf("remediation %d: %s %s -> %s via %s\n", a.ID, a.Package, a.FromVersion, a.ToVersion, a.Manager)
					rep := fixer.Apply(ctx, agentfix.Action{ID: a.ID, Kind: a.Kind, Package: a.Package, Manager: a.Manager,
						FromVersion: a.FromVersion, ToVersion: a.ToVersion, HealthUnits: a.HealthUnits})
					if rep.Phase == "failed" {
						fmt.Fprintf(os.Stderr, "remediation %d failed: %s\n", a.ID, rep.Error)
					}
					if err := cl.ReportAction(ctx, a.ID, rep); err != nil {
						fmt.Fprintln(os.Stderr, "report remediation result:", err)
					}
				}
				// Re-collect immediately so the server can verify the change.
				if _, err := report(); err != nil {
					fmt.Fprintln(os.Stderr, "post-change collection failed:", err)
				}
			}

			// Between collections the agent asks the server, about once a
			// minute, whether someone pressed Check again; if so it reports
			// at once. Servers older than 0.7 do not know the question, and
			// the agent then stops asking.
			poll := checkInterval > 0
			nextCollect, nextAction := time.Now(), time.Now()
			nextPoll := time.Now().Add(jitter(checkInterval))
			var last *model.ObservationBatch
			for {
				if !time.Now().Before(nextCollect) {
					b, err := report()
					if err != nil {
						fmt.Fprintln(os.Stderr, time.Now().Format(time.RFC3339), "collection failed:", err)
						if once {
							return err
						}
					} else {
						last = b
					}
					nextCollect = time.Now().Add(interval)
				}
				if !time.Now().Before(nextAction) {
					remediateOnce(last)
					nextAction = time.Now().Add(actionInterval)
				}
				if once {
					return nil
				}
				if poll && len(assetIDs) > 0 && !time.Now().Before(nextPoll) {
					due, every, err := cl.CheckDue(ctx, assetIDs)
					switch {
					case errors.Is(err, client.ErrNoCheckPolling):
						poll = false
					case err != nil:
						fmt.Fprintln(os.Stderr, time.Now().Format(time.RFC3339), "check-again poll failed:", err)
					case due:
						fmt.Println(time.Now().Format(time.RFC3339), "check again requested: reporting now")
						nextCollect = time.Now()
					}
					next := checkInterval
					if every >= 15*time.Second && every <= 10*time.Minute {
						next = every
					}
					nextPoll = time.Now().Add(jitter(next))
					if due {
						continue
					}
				}
				wake := agentWake(nextCollect, nextAction, nextPoll, fixer != nil, poll, len(assetIDs) > 0)
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(time.Until(wake)):
				}
			}
		},
	}
	c.flags(cmd)
	cmd.Flags().DurationVar(&interval, "interval", 6*time.Hour, "time between collections")
	cmd.Flags().BoolVar(&once, "once", false, "collect once and exit")
	cmd.Flags().StringVar(&root, "root", "/", "filesystem root to inspect (for containers or mounted images)")
	cmd.Flags().BoolVar(&noRuntimes, "no-runtimes", false, "skip detection of runtimes installed outside the package manager")
	cmd.Flags().BoolVar(&noPacks, "no-packs", false, "do not use the server's stack packs on application directories")
	cmd.Flags().BoolVar(&noLeaks, "no-leaks", os.Getenv("STACKURITY_NO_LEAKS") == "true",
		"do not look for keys and passwords written in application files (env STACKURITY_NO_LEAKS=true)")
	cmd.Flags().BoolVar(&noConfigChecks, "no-config-checks", os.Getenv("STACKURITY_NO_CONFIG_CHECKS") == "true",
		"do not check AI coding-agent hooks and SSH access for risky settings (env STACKURITY_NO_CONFIG_CHECKS=true)")
	cmd.Flags().StringSliceVar(&appDirs, "app-dir", splitList(os.Getenv("STACKURITY_APP_DIRS")),
		"directory of a deployed application to inventory (repeatable; env STACKURITY_APP_DIRS, comma-separated)")
	cmd.Flags().BoolVar(&discoverApps, "discover-apps", os.Getenv("STACKURITY_DISCOVER_APPS") == "true",
		"also look for applications under /srv, /var/www, /opt, /app and home directories")
	cmd.Flags().BoolVar(&withDocker, "docker", os.Getenv("STACKURITY_DOCKER") == "true",
		"also read the images of running Docker containers (env STACKURITY_DOCKER=true; needs access to the Docker socket)")
	dockerSock := os.Getenv("STACKURITY_DOCKER_SOCKET")
	if dockerSock == "" {
		dockerSock = docker.DefaultSocket
	}
	cmd.Flags().StringVar(&dockerSocket, "docker-socket", dockerSock, "Docker daemon socket for --docker (env STACKURITY_DOCKER_SOCKET)")
	cmd.Flags().Int64Var(&dockerMaxMB, "docker-max-image-mb", envInt64("STACKURITY_DOCKER_MAX_IMAGE_MB", docker.DefaultMaxImageBytes>>20),
		"skip images larger than this many MiB unpacked (env STACKURITY_DOCKER_MAX_IMAGE_MB)")
	cmd.Flags().StringVar(&envName, "environment", os.Getenv("STACKURITY_ENVIRONMENT"), "environment label, e.g. production")
	cmd.Flags().StringVarP(&output, "output", "o", "", "write the batch to a file (- for stdout) instead of sending it")
	cmd.Flags().BoolVar(&remediate, "remediate", false, "apply server-approved upgrades for allowlisted packages (needs root and a host-bound token)")
	cmd.Flags().StringVar(&allowFile, "allowlist", "/etc/stackurity/remediation-allow", "file of package patterns this host may upgrade")
	cmd.Flags().DurationVar(&actionInterval, "action-interval", 5*time.Minute, "how often to check for approved changes when --remediate is set")
	cmd.Flags().DurationVar(&checkInterval, "check-interval", 45*time.Second,
		"how often to ask the server whether someone pressed Check again (0 turns it off)")
	// Started by the Windows service control manager (the agent.ps1
	// installer registers the service), the agent reports to it and stops
	// when asked; anywhere else this runs the agent as it is.
	run := cmd.RunE
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return runAgent(cmd.Context(), func(ctx context.Context) error {
			cmd.SetContext(ctx)
			return run(cmd, args)
		})
	}
	return cmd
}

// envInt64 reads a positive integer from the environment, or def.
func envInt64(key string, def int64) int64 {
	if v, err := strconv.ParseInt(os.Getenv(key), 10, 64); err == nil && v > 0 {
		return v
	}
	return def
}

// agentWake is when the agent loop next has something to do: the next
// collection, the next remediation check when remediating, or the next
// check-again poll when polling and there are assets to ask about.
func agentWake(nextCollect, nextAction, nextPoll time.Time, remediating, polling, haveAssets bool) time.Time {
	wake := nextCollect
	if remediating && nextAction.Before(wake) {
		wake = nextAction
	}
	// Without assets the loop skips the poll and nextPoll stays in the
	// past; waking for it would spin.
	if polling && haveAssets && nextPoll.Before(wake) {
		wake = nextPoll
	}
	return wake
}

// jitter spreads polls from many agents: d plus up to a third of d.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	return d + time.Duration(rand.Int64N(int64(d)/3+1))
}

func scanCmd() *cobra.Command {
	c := conn{ci: true}
	var g gate
	var pol policyGate
	var name, envName, output, gitURL, failOnLeak string
	var noPacks, noLeaks, noConfigChecks bool
	cmd := &cobra.Command{
		Use:   "scan DIR",
		Short: "Scan a project directory's lockfiles and report them",
		Long: `Parses lockfiles as data: npm (package-lock.json, npm-shrinkwrap.json,
yarn.lock, pnpm-lock.yaml), Composer, Poetry, Pipfile.lock, requirements.txt,
go.mod, Gemfile.lock, NuGet packages.lock.json and pubspec.lock, plus what the
stack packs installed on the server read (for example Java or Cargo); packs
are downloaded, their signatures checked, and run here in a sandbox.
No package manager, script or build is run. Lockfiles the scanner does not
support yet are reported as unsupported coverage.

With --fail-on, --fail-on-priority or --fail-on-kev the command waits for the
server to evaluate the scan and exits with status 3 when an open finding meets
the threshold, so it can gate a CI pipeline. Findings that are suppressed or
risk-accepted on the server do not count.

With --policy=auto (the default) the command also checks the organisation's
policy gates once the server has evaluated the scan, when the server has
them and one applies to the repository: violations are printed under
"Policy gates"; those of policies in warn mode pass, and a violation of an
enforced policy exits with status 3. --policy=off skips the check.

With --project (an id or name; or STACKURITY_PROJECT) a new asset is added
to that project, and an admin's token also adds an existing one. A collector
token must have been made for that project (Integrations > API tokens, or the
first-run flow) and may name only it; a name needs a token that can read
projects, so give a collector token the id. The command checks that the
server supports this (0.10 or later) before it uploads anything.

The scan also looks for keys, tokens and passwords written in the project's
files (in a Git checkout, only the files Git tracks). They are printed here
with their value masked and sent without the value. --fail-on-leak exits with
status 3 when one has the given severity or higher; it needs no server. A line
containing "stackurity:allow" is not reported.

It also checks the project's GitHub Actions workflows (third-party actions
not pinned to a commit, especially where a job hands them an SSH key, cloud
credentials or a deploy token; pull_request_target jobs that check out the
pull request's code) and AI coding-agent hooks or MCP start commands checked
into it that download and run code. These are printed here and sent as
config findings; --no-config-checks turns them off.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := g.validate(); err != nil {
				return err
			}
			if err := pol.validate(); err != nil {
				return err
			}
			if failOnLeak != "" && (noLeaks || !leaks.ValidSeverity(failOnLeak)) {
				return errors.New("--fail-on-leak takes low, medium, high or critical, and cannot be combined with --no-leaks")
			}
			if g.enabled() && output != "" {
				return errors.New("--fail-on flags need the server's evaluation; they cannot be combined with --output")
			}
			if output != "" {
				if err := noProjectOffline(cmd); err != nil {
					return err
				}
			}
			dir, err := filepath.Abs(args[0])
			if err != nil {
				return err
			}
			if name == "" {
				name = filepath.Base(dir)
			}
			// The client is made (and --project resolved) before scanning,
			// so a wrong token or project fails fast.
			var cl *client.Client
			if output == "" {
				if cl, err = c.connect(cmd.Context(), true); err != nil {
					return err
				}
			}
			// A token a CI job exchanged reports only its repository.
			if gitURL == "" && c.ciRepo != "" {
				gitURL = c.ciRepo
			}
			asset := model.AssetRef{Kind: model.AssetRepository, Name: name, Environment: envName}
			// The checkout's origin remote (credentials dropped) is recorded
			// so that the application deployed from it can be linked to it.
			co := gitremote.Local(cmd.Context(), dir)
			switch {
			case gitURL != "":
				asset.Identifiers = []model.Identifier{{Scheme: "git-url", Value: gitrepo.NormalizeURL(gitURL)}}
			case co.Remote != "" && co.Root:
				// Found here rather than given: the name stays an identity
				// too, so a repository scanned before by name keeps its
				// asset and gains the remote. A directory inside the
				// checkout (one project of a monorepo) records the remote
				// as an attribute only, so its projects stay apart.
				asset.Identifiers = []model.Identifier{{Scheme: "name:repository", Value: name}, {Scheme: "git-url", Value: co.Remote}}
			default:
				asset.Identifiers = []model.Identifier{{Scheme: "name:repository", Value: name}}
			}
			asset.Attributes = map[string]string{}
			if gitURL != "" {
				co.Remote = gitrepo.NormalizeURL(gitURL)
			}
			if co.Remote != "" {
				asset.Attributes["git_url"] = co.Remote
			}
			if co.Commit != "" {
				asset.Attributes["git_commit"] = co.Commit
			}
			// Packs installed on the server read more file types; they run
			// here, so repository contents never leave this machine.
			var exts []lockfile.Extension
			if cl != nil && !noPacks {
				var done func()
				exts, done = remotePacks(cl)(cmd.Context())
				defer done()
			}
			b, err := lockfile.ScanDirWith(cmd.Context(), dir, asset, version, exts)
			if err != nil {
				return err
			}
			// Front-end libraries kept outside a package manager, as the
			// server's own scan of the repository reports them; files git
			// ignores (a build's output) are not the repository's.
			web, webCov, webMore := apps.RepoWebAssets(cmd.Context(), dir, b.Observations, lockfile.GitIgnored(cmd.Context(), dir))
			b.Observations = append(b.Observations, web...)
			b.Coverage = lockfile.MergeCoverage([]model.CoverageItem{webCov}, b.Coverage, webMore)
			// Registry packages the MCP servers configured in the repository
			// start (npx, uvx, pipx), as components of the repository.
			mcp, mcpCov := confcheck.RepoMCPPackages(cmd.Context(), dir)
			b.Observations = append(b.Observations, mcp...)
			b.Coverage = append(b.Coverage, mcpCov)
			if !noLeaks {
				b.Leaks = scanLeaks(cmd.Context(), dir)
			}
			if !noConfigChecks {
				b.ConfigFindings = confcheck.Repo(cmd.Context(), dir)
			}
			if err := b.Validate(); err != nil {
				return err
			}
			for _, cv := range b.Coverage {
				if cv.Status != "checked" {
					fmt.Fprintf(os.Stderr, "%s: %s %s\n", cv.Status, cv.Scope, cv.Reason)
				}
			}
			leakErr := printLeaks(os.Stderr, b.Leaks, failOnLeak)
			printConfigFindings(os.Stderr, b.ConfigFindings)
			if output != "" {
				if err := writeBatch(output, b); err != nil {
					return err
				}
				return leakErr
			}
			m, merr := cl.Meta(cmd.Context())
			if b.Leaks != nil && (merr != nil || !m.Has(client.FeatureLeaks)) {
				fmt.Fprintln(os.Stderr, "warning: the server does not take leaked keys (Stackurity 0.15 or later is needed); they are not sent")
				b.Leaks = nil
			}
			if merr != nil || !m.Has(client.FeatureLeakValueChecks) {
				b.Leaks.StripLeakValueChecks()
			}
			if merr != nil || !m.Has(client.FeatureReachability) {
				// Older servers refuse the field; the inventory is sent without it.
				b.StripReachability()
			}
			if b.ConfigFindings != nil {
				if m, err := cl.Meta(cmd.Context()); err != nil || !m.Has(client.FeatureConfigFindings) {
					fmt.Fprintln(os.Stderr, "warning: the server does not take config findings (Stackurity 0.21 or later is needed); they are not sent")
					b.ConfigFindings = nil
				} else {
					if !m.Has(client.FeatureConfigAttackTools) {
						b.ConfigFindings.WithoutCategory(model.ConfigAttackTool)
					}
					if !m.Has(client.FeatureConfigKernel) {
						b.ConfigFindings.WithoutCategory(model.ConfigKernel)
					}
				}
			}
			r, err := cl.Ingest(cmd.Context(), b)
			if err != nil {
				return err
			}
			printResult(r)
			// Policy gates: asked first which apply, so the command
			// waits for the evaluation only when one does.
			sp := &scanPolicy{cl: cl, warn: os.Stderr, req: client.PolicyCheckRequest{CollectionID: r.CollectionID,
				Source: "ci", Commit: co.Commit, Ref: ciRef(os.Getenv)}}
			if pol.enabled() {
				sp.prepare(cmd.Context())
			}
			if g.enabled() || sp.active {
				res, err := g.await(cmd.Context(), cl, r.CollectionID)
				if err != nil {
					var ee *exitError
					if g.enabled() || !errors.As(err, &ee) || ee.code != notReadyExitCode {
						return err
					}
					if err := sp.notReady(err); err != nil {
						return err
					}
					return leakErr
				}
				var gateErr, policyErr error
				if g.enabled() {
					gateErr = g.report(os.Stdout, res)
				}
				if sp.active {
					policyErr = sp.check(cmd.Context(), os.Stdout)
				}
				if gateErr != nil {
					return gateErr
				}
				if policyErr != nil {
					return policyErr
				}
			}
			return leakErr
		},
	}
	c.flags(cmd)
	g.flags(cmd)
	pol.flags(cmd)
	cmd.Flags().BoolVar(&noPacks, "no-packs", false, "do not download and run the stack packs installed on the server")
	cmd.Flags().BoolVar(&noLeaks, "no-leaks", false, "do not look for keys and passwords written in the project's files")
	cmd.Flags().BoolVar(&noConfigChecks, "no-config-checks", false,
		"do not check GitHub Actions workflows and AI agent hooks for risky settings")
	cmd.Flags().StringVar(&failOnLeak, "fail-on-leak", "", "exit 3 when a leaked key or password has this severity or higher (low, medium, high, critical)")
	cmd.Flags().StringVar(&name, "name", "", "asset name (default: directory name)")
	cmd.Flags().StringVar(&gitURL, "git-url", os.Getenv("STACKURITY_GIT_URL"), "repository URL; used as the asset identity so CI runs and server scans match")
	cmd.Flags().StringVar(&envName, "environment", "", "environment label")
	cmd.Flags().StringVarP(&output, "output", "o", "", "write the batch to a file (- for stdout) instead of sending it")
	return cmd
}

func sbomCmd() *cobra.Command {
	c := &cobra.Command{Use: "sbom", Short: "Import or export SBOMs (CycloneDX, SPDX)"}

	var ic conn
	var name, kind, envName string
	imp := &cobra.Command{
		Use:   "import FILE",
		Short: "Import a CycloneDX or SPDX JSON SBOM",
		Long: `Uploads a CycloneDX or SPDX JSON document; it is checked here first.

With --project (an id or name; or STACKURITY_PROJECT) the asset is added to
that project. That needs an admin's token, or a collector token made for that
project (which adds only an asset the upload creates). The command checks
that the server supports this (0.10 or later) before it uploads anything.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer f.Close()
			// Validate locally first for a clear error before uploading.
			if _, err := sbom.Import(f, nil, version); err != nil {
				return err
			}
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			cl, err := ic.connect(cmd.Context(), true)
			if err != nil {
				return err
			}
			r, err := cl.ImportSBOM(cmd.Context(), f, name, kind, envName)
			if err != nil {
				return err
			}
			printResult(r)
			return nil
		},
	}
	ic.flags(imp)
	imp.Flags().StringVar(&name, "asset-name", "", "attach to this asset instead of one derived from the document")
	imp.Flags().StringVar(&kind, "asset-kind", "application", "asset kind when --asset-name is set")
	imp.Flags().StringVar(&envName, "environment", "", "environment label")

	var ec conn
	var assetID int64
	var out string
	exp := &cobra.Command{
		Use:   "export",
		Short: "Export an asset's inventory as CycloneDX 1.6 JSON",
		Long: `Writes an asset's inventory as CycloneDX 1.6 JSON.

With --project (an id or name; or STACKURITY_PROJECT) the request is scoped to
that project: an asset outside it is not found.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, err := ec.connect(cmd.Context(), false)
			if err != nil {
				return err
			}
			var w io.Writer = os.Stdout
			if out != "-" {
				f, err := os.Create(out)
				if err != nil {
					return err
				}
				defer f.Close()
				w = f
			}
			return cl.Do(cmd.Context(), "GET", fmt.Sprintf("/api/v1/assets/%d/sbom", assetID), nil, nil, w)
		},
	}
	ec.flags(exp)
	exp.Flags().Int64Var(&assetID, "asset", 0, "asset id (required)")
	exp.Flags().StringVarP(&out, "output", "o", "-", "output file")
	_ = exp.MarkFlagRequired("asset")

	c.AddCommand(imp, exp)
	return c
}

func diagnosticsCmd() *cobra.Command {
	var c conn
	cmd := &cobra.Command{
		Use:   "diagnostics",
		Short: "Check connectivity, authentication and server version",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Println("client version:", version)
			if c.server == "" {
				return errors.New("--server or STACKURITY_SERVER is required")
			}
			anon, err := client.New(c.server, "", version)
			if err != nil {
				return err
			}
			var meta map[string]any
			if err := anon.Do(cmd.Context(), "GET", "/api/v1/meta", nil, nil, &meta); err != nil {
				return fmt.Errorf("server unreachable: %w", err)
			}
			fmt.Printf("server: %s version %v (setup required: %v)\n", c.server, meta["version"], meta["setup_required"])
			cl, err := c.client()
			if err != nil {
				fmt.Println("auth: skipped -", err)
				return nil
			}
			var me map[string]any
			if err := cl.Do(cmd.Context(), "GET", "/api/v1/auth/me", nil, nil, &me); err != nil {
				return fmt.Errorf("auth failed: %w", err)
			}
			fmt.Printf("auth: ok, role %v\n", me["role"])
			if strings.TrimSpace(c.project) != "" {
				id, name, err := resolveProject(cmd.Context(), cl, c.project)
				if err != nil {
					return fmt.Errorf("project: %w", err)
				}
				if name == "" {
					name = "name not readable with this token"
				}
				fmt.Printf("project: %d (%s)\n", id, name)
				if err := requireUploadProject(cmd.Context(), anon); err != nil {
					fmt.Println("uploads:", err)
				} else {
					fmt.Println("uploads: the server files uploads in the project")
				}
			}
			return nil
		},
	}
	c.flags(cmd)
	return cmd
}
