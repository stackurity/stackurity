package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/stackurity/stackurity/internal/cloudconnect"
	"github.com/stackurity/stackurity/internal/license"
	"github.com/stackurity/stackurity/internal/netguard"
	"github.com/stackurity/stackurity/internal/packs"
	"log/slog"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/stackurity/stackurity/internal/api"
	"github.com/stackurity/stackurity/internal/auth"
	"github.com/stackurity/stackurity/internal/awsconnect"
	"github.com/stackurity/stackurity/internal/collect/gitrepo"
	"github.com/stackurity/stackurity/internal/collect/image"
	"github.com/stackurity/stackurity/internal/collect/registry"
	"github.com/stackurity/stackurity/internal/db"
	"github.com/stackurity/stackurity/internal/demo"
	"github.com/stackurity/stackurity/internal/githubapp"
	"github.com/stackurity/stackurity/internal/gitlab"
	"github.com/stackurity/stackurity/internal/health"
	"github.com/stackurity/stackurity/internal/intel"
	"github.com/stackurity/stackurity/internal/metrics"
	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/notify"
	"github.com/stackurity/stackurity/internal/plugins"
	"github.com/stackurity/stackurity/internal/registrysync"
	"github.com/stackurity/stackurity/internal/secondcheck"
	"github.com/stackurity/stackurity/internal/secrets"
	"github.com/stackurity/stackurity/internal/store"
	"github.com/stackurity/stackurity/internal/tenant"
	"github.com/stackurity/stackurity/internal/threatnotice"
	"github.com/stackurity/stackurity/internal/updates"
	"github.com/stackurity/stackurity/internal/worker"
	"github.com/stackurity/stackurity/web"
)

func newLogger() *slog.Logger {
	var h slog.Handler
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	if os.Getenv("STACKURITY_LOG_LEVEL") == "debug" {
		opts.Level = slog.LevelDebug
	}
	if os.Getenv("STACKURITY_LOG_FORMAT") == "text" {
		h = slog.NewTextHandler(os.Stderr, opts)
	} else {
		h = slog.NewJSONHandler(os.Stderr, opts)
	}
	return slog.New(h)
}

func databaseURL() (string, error) {
	if u := os.Getenv("STACKURITY_DATABASE_URL"); u != "" {
		return u, nil
	}
	// Compose secrets: read the URL from a file.
	if f := os.Getenv("STACKURITY_DATABASE_URL_FILE"); f != "" {
		b, err := os.ReadFile(f)
		return strings.TrimSpace(string(b)), err
	}
	return "", errors.New("STACKURITY_DATABASE_URL is not set")
}

func openStore(ctx context.Context) (*store.Store, error) {
	url, err := databaseURL()
	if err != nil {
		return nil, err
	}
	pool, err := db.Open(ctx, url)
	if err != nil {
		return nil, err
	}
	// Every command that uses the database refuses one a newer version has
	// migrated: this version's code may not work with that schema.
	if err := db.CheckSchema(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	// Nor will any run behind a pooler that moves connections between
	// PostgreSQL sessions (transaction mode): the role and workspace scope
	// are set per connection, so isolation would not hold (#539, #540).
	if err := db.CheckSessionPinned(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	st := store.New(pool)
	st.StaleAfter = staleAfterSetting()
	return st, nil
}

// staleAfterSetting is how long an agent may stay silent before its server
// is stale (STACKURITY_STALE_AFTER, 48 hours by default).
func staleAfterSetting() time.Duration {
	if d, err := time.ParseDuration(os.Getenv("STACKURITY_STALE_AFTER")); err == nil && d > 0 {
		return d
	}
	return store.DefaultStaleAfter
}

func serverCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "server",
		Short: "Run the API, dashboard and background workers",
		RunE: func(cmd *cobra.Command, args []string) error {
			log := newLogger()
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			tm, err := parseTimings(os.Getenv("STACKURITY_TEST_TIMINGS"))
			if err != nil {
				return err
			}
			if tm != defaultTimings() {
				log.Warn("STACKURITY_TEST_TIMINGS is set: background timings are shortened for testing", "timings", fmt.Sprintf("%+v", tm))
			}
			st, err := openStore(ctx)
			if err != nil {
				return err
			}
			defer st.Pool.Close()
			st.JobLockTimeout = tm.JobLock
			// A batch with leaks or risky settings gets its second check as
			// soon as it is stored, on whichever replica takes the batch, so
			// the dispatcher reads its verdicts before alerting.
			rechecker := &secondcheck.Runner{Store: st, Log: log}
			st.AfterLeakScan = func(ctx context.Context, assetID int64) {
				if _, err := rechecker.Recheck(ctx, assetID); err != nil && ctx.Err() == nil {
					log.Warn("second check of leaks and settings after a scan failed; the periodic check retries", "asset", assetID, "err", err)
				}
			}
			if st.SessionIdle, err = sessionIdleTimeout(); err != nil {
				return err
			}
			applied, err := db.Migrate(ctx, st.Pool)
			if err != nil {
				return err
			}
			if len(applied) > 0 {
				log.Info("applied migrations", "migrations", applied)
			}
			// Reconnect as the application role a migration may have created.
			st.Pool.Reset()
			if err := checkIsolation(ctx, st, log); err != nil {
				return err
			}

			dataDir := env("STACKURITY_DATA_DIR", "/var/lib/stackurity")
			res := secrets.Resolver{AllowedDir: env("STACKURITY_SECRETS_DIR", "/run/secrets")}
			box, err := secrets.BoxFromEnv()
			switch {
			case errors.Is(err, secrets.ErrNoKey):
				log.Warn("stored secrets are disabled; workspaces can only use env: and file: secrets set by an instance admin", "fix", "set STACKURITY_SECRET_KEY")
			case err != nil:
				return err
			default:
				res.Stored = func(ctx context.Context, name string) (string, error) { return st.SecretValue(ctx, box, name) }
			}
			if err := netguard.FromEnv().Validate(); err != nil {
				return err
			}
			updateCfg, err := updates.ConfigFromEnv()
			if err != nil {
				return err
			}
			threatFeedCfg, err := threatnotice.FeedConfigFromEnv()
			if err != nil {
				return err
			}
			threatCopyTo, err := threatNoticeCopyTo(trustBadgeCloud, os.Getenv, log)
			if err != nil {
				return err
			}
			threatCatalogues := threatnotice.NewCatalogues(st)
			feedbackURL, err := api.FeedbackURLFromEnv()
			if err != nil {
				return err
			}
			feedbackQueue, err := feedbackQueueFromEnv(log)
			if err != nil {
				return err
			}
			trustBadge, err := trustBadgeFromEnv(trustBadgeCloud, os.Getenv)
			if err != nil {
				return err
			}
			holder, licFromEnv, err := loadLicence(ctx, st, log)
			if err != nil {
				return err
			}
			gate := &license.Gate{Licence: holder, Plan: license.CachedPlan(st.WorkspacePlan, 30*time.Second),
				Withheld: license.CachedWithheld(func(ctx context.Context) ([]license.Feature, error) {
					ws, _ := tenant.Workspace(ctx)
					no, err := st.NoEvidencePack(ctx, ws)
					if err != nil || !no {
						return nil, err
					}
					return license.EvidenceFeatures, nil
				}, 30*time.Second)}
			setPolicySteps(st, gate)
			keyReq, err := keyRequirement(ctx, st, holder, log)
			if err != nil {
				return err
			}
			keys, err := packs.DefaultKeyring()
			if err != nil {
				return err
			}
			packMgr := &packs.Manager{Store: st, Keys: keys, Log: log, Gate: gate}
			if err := packMgr.Reload(ctx); err != nil {
				return fmt.Errorf("load stack packs: %w", err)
			}

			setupToken := ""
			if n, err := st.CountUsers(ctx); err != nil {
				return err
			} else if n == 0 {
				setupToken = os.Getenv("STACKURITY_SETUP_TOKEN")
				if setupToken == "" {
					b := make([]byte, 16)
					_, _ = rand.Read(b)
					// Every replica must accept the same token, whichever
					// one the browser reaches: the first to start stores it.
					if setupToken, err = st.SharedSetupToken(tenant.System(ctx), hex.EncodeToString(b)); err != nil {
						return err
					}
				}
				// Printed to stderr directly so it is visible with `docker compose logs`.
				fmt.Fprintf(os.Stderr, "\n  No users yet. Open the dashboard and complete setup with this one-time token:\n\n      %s\n\n", setupToken)
			} else if err := st.ClearSetupToken(tenant.System(ctx)); err != nil {
				return err
			}

			cookieSecure := env("STACKURITY_COOKIE_SECURE", "true") != "false"
			listenAddr := env("STACKURITY_LISTEN", ":8080")
			insecureCookies := cookieRisk(cookieSecure, os.Getenv("STACKURITY_BASE_URL"), listenAddr)
			if insecureCookies != "" {
				log.Warn("session cookies are not marked Secure (STACKURITY_COOKIE_SECURE=false); never run like this in production",
					"reason", insecureCookies,
					"fix", "serve Stackurity over HTTPS and remove STACKURITY_COOKIE_SECURE; for a local evaluation only, set STACKURITY_BASE_URL=http://localhost:<port>")
			}
			schema := &db.SchemaGuard{}
			checker := &health.Checker{Store: st, FeedsEnabled: os.Getenv("STACKURITY_FEEDS") != "off",
				PlatformWorkspace: os.Getenv("STACKURITY_PLATFORM_WORKSPACE"), Schema: schema, InsecureCookies: insecureCookies,
				ClientErrors: clientErrorsOn()}
			if _, why, err := checker.PlatformTarget(ctx); err != nil {
				return err
			} else if why != "" {
				log.Warn("platform incidents are not raised; critical platform problems are logged instead", "reason", why,
					"fix", "set STACKURITY_PLATFORM_WORKSPACE to an active workspace id or slug")
			}
			allowHTTPHooks := os.Getenv("STACKURITY_ALLOW_HTTP_WEBHOOKS") == "true"
			dispatcher := &notify.Dispatcher{Store: st, Sender: notify.NewSender(allowHTTPHooks), Secrets: res, Log: log,
				BaseURL:  os.Getenv("STACKURITY_BASE_URL"),
				Escalate: func(ctx context.Context) bool { return gate.Has(ctx, license.Teams) },
				Platform: checker.PlatformIncidents, PlatformTarget: checker.PlatformTarget, Lease: tm.DeliveryLease}
			// Every email's header and footer link to this installation; an
			// edition may add its privacy and support pages (editionNotify).
			notify.SetEmailBrand(notify.EmailBrand{Home: dispatcher.BaseURL})
			var pluginRunner *plugins.Runner
			if dir := os.Getenv("STACKURITY_PLUGIN_DIR"); dir != "" {
				pluginRunner = &plugins.Runner{Dir: dir, WorkDir: filepath.Join(dataDir, "work"), Timeout: 15 * time.Minute}
			}
			// The server's identity towards customers' clouds (keyless
			// Google Cloud and Azure connections).
			cloud, err := cloudconnect.FromEnv()
			if err != nil {
				return err
			}
			proCfg, err := proConfig(log)
			if err != nil {
				return err
			}
			// The Stackurity Slack app ("Add to Slack"), when configured.
			if dispatcher.SlackApp, err = notify.SlackAppFromEnv(); err != nil {
				return err
			}
			if dispatcher.SlackApp != nil {
				base := strings.TrimRight(os.Getenv("STACKURITY_BASE_URL"), "/")
				log.Info("Slack app enabled (Add to Slack)", "redirect_url", base+"/integrations/slack/oauth/callback",
					"interactivity_url", base+"/api/v1/integrations/slack/actions", "events_url", base+"/api/v1/integrations/slack/events")
				if box == nil {
					log.Warn("Add to Slack needs stored secrets to keep the webhooks and tokens it gets", "fix", "set STACKURITY_SECRET_KEY")
				}
			}
			// Connect GitLab, when configured.
			glClient, err := gitlab.FromEnv()
			if err != nil {
				return err
			}
			if glClient != nil {
				base := strings.TrimRight(os.Getenv("STACKURITY_BASE_URL"), "/")
				log.Info("Connect GitLab enabled", "gitlab", glClient.Base, "callback_url", base+"/integrations/gitlab/callback")
				if box == nil {
					log.Warn("Connect GitLab needs stored secrets to keep its credential encrypted; it is off until then", "fix", "set STACKURITY_SECRET_KEY")
				}
				if !strings.HasPrefix(base, "https://") {
					log.Warn("Connect GitLab's callback and webhook URLs are on this server's https address", "fix", "set STACKURITY_BASE_URL")
				}
			}
			// The Stackurity PagerDuty app ("Connect PagerDuty"), when configured.
			if dispatcher.PagerDutyApp, err = notify.PagerDutyAppFromEnv(); err != nil {
				return err
			}
			if dispatcher.PagerDutyApp != nil {
				base := strings.TrimRight(os.Getenv("STACKURITY_BASE_URL"), "/")
				log.Info("PagerDuty app enabled (Connect PagerDuty)", "redirect_url", base+"/integrations/pagerduty/oauth/callback")
				if box == nil {
					log.Warn("Connect PagerDuty needs stored secrets to keep the routing keys it gets", "fix", "set STACKURITY_SECRET_KEY")
				}
			}
			// The Stackurity Teams app ("Add to Teams"), when configured.
			if dispatcher.TeamsApp, err = notify.TeamsAppFromEnv(); err != nil {
				return err
			}
			if dispatcher.TeamsApp != nil {
				base := strings.TrimRight(os.Getenv("STACKURITY_BASE_URL"), "/")
				log.Info("Teams app enabled (Add to Teams)", "messaging_endpoint", base+"/api/v1/integrations/teams/messages",
					"app_id", dispatcher.TeamsApp.AppID, "certificate", dispatcher.TeamsApp.Key != nil)
			}
			// Connect Jira (the Stackurity Atlassian app), when configured.
			// Its requests go through the notification sender's client, so
			// the network policy applies and redirects are not followed.
			if dispatcher.JiraApp, err = notify.JiraAppFromEnv(); err != nil {
				return err
			}
			if box != nil {
				dispatcher.Box = box
			}
			if dispatcher.JiraApp != nil {
				dispatcher.JiraApp.HTTP = dispatcher.Sender.HTTP
				base := strings.TrimRight(os.Getenv("STACKURITY_BASE_URL"), "/")
				log.Info("Connect Jira enabled (Atlassian OAuth 2.0)", "callback_url", base+"/integrations/jira/oauth/callback", "scopes", notify.JiraAppScopes)
				if box == nil || base == "" {
					log.Warn("Connect Jira needs STACKURITY_SECRET_KEY (to keep the tokens) and STACKURITY_BASE_URL (for the callback)")
				}
			}
			// The Stackurity GitHub App ("Install on GitHub"), when configured.
			ghApp, err := githubapp.FromEnv()
			if err != nil {
				return err
			}
			if ghApp != nil {
				base := strings.TrimRight(os.Getenv("STACKURITY_BASE_URL"), "/")
				log.Info("GitHub App enabled (Install on GitHub)", "app", ghApp.Slug, "github", ghApp.Web,
					"callback_url", base+"/integrations/github/callback", "webhook_url", base+"/api/v1/integrations/github/webhook")
				if base == "" {
					log.Warn("the GitHub App's callback and webhook URLs are on this server's address", "fix", "set STACKURITY_BASE_URL")
				}
			}
			// An edition may deliver email sent by Stackurity (hosted).
			if editionNotify != nil {
				if err := editionNotify(dispatcher, log); err != nil {
					return err
				}
			}
			challenge, err := envOrFile("STACKURITY_OPENAI_APPS_CHALLENGE")
			if err != nil {
				return err
			}
			// Website checks (docs/website-check.md): on unless turned off;
			// the public endpoint only with a key (the website's).
			siteChecksOff := os.Getenv("STACKURITY_SITE_CHECKS") == "off"
			siteCheckKey, err := envOrFile("STACKURITY_SITE_CHECK_PUBLIC_KEY")
			if err != nil {
				return err
			}
			if !siteChecksOff {
				intel.SiteCheckProducts = []string{"nginx", "php"}
			}
			trustedProxies, err := api.ParseTrustedProxies(os.Getenv("STACKURITY_TRUSTED_PROXIES"))
			if err != nil {
				return err
			}
			trustProxy := os.Getenv("STACKURITY_TRUST_PROXY") == "true"
			if !trustProxy && (os.Getenv("STACKURITY_TRUSTED_PROXIES") != "" || os.Getenv("STACKURITY_TRUSTED_PROXY_HEADER") != "") {
				log.Warn("STACKURITY_TRUSTED_PROXIES and STACKURITY_TRUSTED_PROXY_HEADER apply only with STACKURITY_TRUST_PROXY=true")
			}
			coverageGaps := intel.CachedCoverageGaps(st, nil, intel.GapReportTTL)
			awsClient, err := awsConnectFromEnv(ctx, log)
			if err != nil {
				return err
			}
			srv := &api.Server{
				OpenAIAppsChallenge: challenge,
				SiteChecksOff:       siteChecksOff, SiteCheckPublicKey: siteCheckKey,
				Pro:        proCfg,
				Dispatcher: dispatcher, AllowHTTPWebhooks: allowHTTPHooks, Plugins: pluginRunner, Cloud: cloud,
				Store: st, Log: log, Secrets: res, Version: version, SetupToken: setupToken,
				BaseURL: os.Getenv("STACKURITY_BASE_URL"), AgentDir: os.Getenv("STACKURITY_AGENT_DIR"),
				CIAudience:         strings.TrimSpace(os.Getenv("STACKURITY_CI_AUDIENCE")),
				CookieSecure:       cookieSecure,
				TrustProxy:         trustProxy,
				TrustedProxyHeader: strings.TrimSpace(os.Getenv("STACKURITY_TRUSTED_PROXY_HEADER")),
				TrustedProxies:     trustedProxies,
				Schema:             schema,
				UI:                 web.Dist(),
				SecretBox:          box,
				Packs:              packMgr,
				Licence:            holder, Gate: gate, LicenceFromEnv: licFromEnv, KeyRequirement: keyReq,
				Health: checker, UpdateCheck: updateCfg.Enabled, Threats: threatCatalogues,
				TrustBadge: trustBadge.On, TrustBadgePurge: trustBadge.Purge, TrustPageBase: trustBadge.PageBase,
				// Error reports stay in this database (docs/install.md#error-reports).
				ClientErrors:  clientErrorsOn(),
				CoverageGaps:  func(ctx context.Context) (any, error) { return coverageGaps(ctx) },
				FeedbackURL:   feedbackURL,
				FeedbackQueue: feedbackQueue,
				GitLab:        glClient,
				GitHubApp:     ghApp,
				AWS:           awsClient,
			}
			if srv.AccountMail, err = accountMailer(dispatcher, log); err != nil {
				return err
			}
			if srv.Breached, err = breachChecker(log); err != nil {
				return err
			}
			if srv.AccountMail != nil && srv.BaseURL == "" {
				log.Warn("password reset links are off: they need STACKURITY_BASE_URL (never the request's Host header)")
			}
			if srv.Ask, err = askEngine(ctx, st, log); err != nil {
				return err
			}
			if srv.Ask != nil {
				checker.AskGlobalCap = srv.Ask.Config.GlobalCapMicros
			}
			// Metrics have their own listener, off by default, so they are
			// never reachable on the public API port.
			metricsAddr := os.Getenv("STACKURITY_METRICS_ADDR")
			if metricsAddr != "" {
				if metricsAddr == listenAddr {
					return errors.New("STACKURITY_METRICS_ADDR must differ from STACKURITY_LISTEN: metrics are never served on the API port")
				}
				srv.HTTPMetrics = metrics.NewHTTP()
			}
			httpSrv := &http.Server{
				Addr:              listenAddr,
				Handler:           srv.Handler(),
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       5 * time.Minute,
				WriteTimeout:      5 * time.Minute,
				IdleTimeout:       2 * time.Minute,
			}

			w := worker.New(st, log)
			w.Lease, w.Tick, w.Poll = tm.TaskLease, tm.Tick, tm.Poll
			// Periodic tasks running at shutdown may finish within the same
			// deadline as the HTTP server, then they are cancelled.
			w.ShutdownGrace = shutdownTimeout
			if tm.JobLock > 0 {
				w.JobRenew = min(w.JobRenew, tm.JobLock/6)
			}
			// A job or task that makes the heap grow past this is named in a
			// warning, while it runs (docs/operations.md, "Memory").
			if w.HeapWarn, err = heapWarn(os.Getenv("STACKURITY_HEAP_WARN_MIB")); err != nil {
				return err
			}
			var glRunner *gitlab.Runner
			if glClient != nil && box != nil {
				glRunner = &gitlab.Runner{Store: st, Client: glClient, Box: box, Log: log, Packs: packMgr.Active,
					RedirectURL: strings.TrimRight(os.Getenv("STACKURITY_BASE_URL"), "/") + "/integrations/gitlab/callback"}
			}
			registerJobs(w, st, res, dataDir, log, pluginRunner, packMgr, cloud, ghApp, awsClient, glRunner)
			registerInactivePause(w, st, srv.AccountMail, srv.BaseURL, log)
			registerFeedbackRetention(w, st, feedbackQueue, log)
			registerTrustBadge(w, st, log, trustBadge)
			// Prioritise, correlate, plan and deliver notifications; none
			// for a read-only workspace.
			w.EveryCollectingWorkspace("alerts", tm.Alerts, dispatcher.Tick)
			w.EveryCollectingWorkspace("alert-digest", time.Hour, dispatcher.Digest)
			w.Every("platform-fallback", 10*time.Minute, dispatcher.PlatformFallback)
			registerPro(w, st, log, gate)
			// The release check sends nothing about this install (see
			// internal/updates); when it is off no request is made at all.
			updates.Register(ctx, w, st, log, updateCfg)
			// Threat notices (docs/threat-notices.md): the signed feed, off
			// with the release check, and each organisation's notices.
			threatnotice.RegisterFeed(ctx, w, st, log, threatFeedCfg)
			registerThreatNotices(w, &threatnotice.Notifier{Store: st, Catalogues: threatCatalogues, Dispatcher: dispatcher,
				Mail: srv.AccountMail, BaseURL: srv.BaseURL, Running: updates.Running(version), Cloud: trustBadgeCloud,
				CopyTo: threatCopyTo, Log: log})
			// The worker stops when a newer version migrates the database
			// under this server (watchSchema); the API keeps answering, but
			// /readyz fails so traffic moves to the new replicas.
			workCtx, stopWork := context.WithCancel(ctx)
			defer stopWork()
			done := make(chan struct{})
			go func() { w.Run(workCtx); close(done) }()
			go followReplicas(ctx, st, holder, licFromEnv, packMgr, log)
			if keyReq.Upgraded {
				go trackKeyGrace(ctx, st, keyReq, log)
			}
			go watchSchema(ctx, st, schema, tm.SchemaCheck, stopWork, log)

			errc := make(chan error, 2)
			go func() {
				log.Info("listening", "addr", httpSrv.Addr, "version", version)
				errc <- httpSrv.ListenAndServe()
			}()
			var metricsSrv *http.Server
			if metricsAddr != "" {
				mux := http.NewServeMux()
				mux.Handle("/metrics", &metrics.Handler{Store: st, Health: checker, HTTP: srv.HTTPMetrics, Log: log,
					Version: version, Edition: edition, Started: time.Now()})
				// Heap and goroutine profiles, on this private port only.
				metrics.Profiles(mux)
				metricsSrv = &http.Server{Addr: metricsAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second,
					ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
				go func() {
					log.Info("serving metrics", "addr", metricsAddr, "path", "/metrics", "profiles", "/debug/pprof/heap, /debug/pprof/goroutine")
					errc <- metricsSrv.ListenAndServe()
				}()
			}
			select {
			case err := <-errc:
				if !errors.Is(err, http.ErrServerClosed) {
					return err
				}
			case <-ctx.Done():
			}
			log.Info("shutting down")
			sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
			defer cancel()
			_ = httpSrv.Shutdown(sctx)
			if metricsSrv != nil {
				_ = metricsSrv.Shutdown(sctx)
			}
			<-done
			return nil
		},
	}
}

// editionAdminCommands are an edition's own "stackurity admin" commands.
// Their documentation is the edition's: annotate each with
// docsElsewhere so TestCLIDocumented does not look for it here.
var editionAdminCommands []func() *cobra.Command

// docsElsewhere marks a command documented outside this repository.
const docsElsewhere = "stackurity.dev/docs-elsewhere"

// editionNotify lets an edition built on the core configure notifications
// further (Stackurity Cloud sets the platform mail server for email sent by
// Stackurity, and its limits). Nil in the Community build.
var editionNotify func(d *notify.Dispatcher, log *slog.Logger) error

// shutdownTimeout is how long a stopping server lets requests and running
// periodic tasks finish.
const shutdownTimeout = 30 * time.Second

// loadLicence reads the licence from STACKURITY_LICENSE (or _FILE), which
// wins, or from the database. A licence that does not verify is ignored with
// a warning: Stackurity then runs as Community rather than not at all.
func loadLicence(ctx context.Context, st *store.Store, log *slog.Logger) (*license.Holder, bool, error) {
	h := &license.Holder{}
	key, from, err := licenceKeyFromEnv()
	if err != nil {
		return nil, false, err
	}
	fromEnv := from != ""
	if !fromEnv {
		if key, err = st.LicenseKey(ctx); err != nil {
			return nil, false, err
		}
	}
	if strings.TrimSpace(key) == "" {
		log.Info("no licence: running as Stackurity Community")
		return h, fromEnv, nil
	}
	l, err := license.Parse(key)
	if err != nil {
		log.Warn("licence ignored; running as Community", "err", err)
		return h, fromEnv, nil
	}
	h.Set(l)
	s := h.Status()
	log.Info("licence", "customer", l.Customer, "edition", l.Edition, "state", s.State, "expires", l.ExpiresAt.Format("2006-01-02"))
	return h, fromEnv, nil
}

// licenceKeyFromEnv reads the licence from STACKURITY_LICENSE_FILE, which
// wins, or STACKURITY_LICENSE. from names the variable it came from, or is
// empty when neither holds a key (the database's is used then).
func licenceKeyFromEnv() (key, from string, err error) {
	key, from = os.Getenv("STACKURITY_LICENSE"), "STACKURITY_LICENSE"
	if f := os.Getenv("STACKURITY_LICENSE_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", "", fmt.Errorf("read licence: %w", err)
		}
		key, from = string(b), "STACKURITY_LICENSE_FILE"
	}
	if strings.TrimSpace(key) == "" {
		return "", "", nil
	}
	return key, from, nil
}

// keyRequirement reads from when this server needs a key (a free Community
// key or a paid licence; migration 0094) and says so in the log. A hosted
// edition drops the requirement (its platform holds the licence).
func keyRequirement(ctx context.Context, st *store.Store, holder *license.Holder, log *slog.Logger) (*license.Requirement, error) {
	from, upgraded, observed, err := st.LicenseRequirement(ctx)
	if err != nil {
		return nil, err
	}
	q := &license.Requirement{From: from, Upgraded: upgraded, Licence: holder}
	q.SetObserved(observed)
	switch s := q.Status(); s.State {
	case license.KeyGraceTime:
		log.Warn("this server needs a free key: the dashboard and API keep working until the grace period ends",
			"grace_ends", s.GraceEnds.Format("2006-01-02"), "get_one", s.SignupURL,
			"fix", "enter it under Instance > Licence, or set STACKURITY_LICENSE or STACKURITY_LICENSE_FILE")
	case license.KeyRequired:
		log.Warn("this server needs a free key: the dashboard and API wait for it (agents and scans keep working)",
			"get_one", s.SignupURL, "fix", "enter it in the dashboard, or set STACKURITY_LICENSE or STACKURITY_LICENSE_FILE")
	}
	return q, nil
}

// keyGraceTick is how often a server adds its running time to the grace
// period's count (migration 0094); a longer gap counts as keyGraceMaxStep.
const (
	keyGraceTick    = 10 * time.Minute
	keyGraceMaxStep = 20 * time.Minute
)

// trackKeyGrace counts the time this server runs, which ends an upgrade's
// grace period together with its date (license.Requirement).
func trackKeyGrace(ctx context.Context, st *store.Store, q *license.Requirement, log *slog.Logger) {
	t := time.NewTicker(keyGraceTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		d, err := st.TickLicenseRequirement(ctx, keyGraceMaxStep)
		if err != nil {
			if ctx.Err() == nil {
				log.Warn("count running time for the key's grace period", "err", err)
			}
			continue
		}
		q.SetObserved(d)
	}
}

// followReplicas keeps state that another replica can change in step with
// the database: the licence (uploaded through any replica's dashboard) and
// the installed stack packs. Each replica checks every 30 seconds.
func followReplicas(ctx context.Context, st *store.Store, holder *license.Holder, licFromEnv bool, packMgr *packs.Manager, log *slog.Logger) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !licFromEnv {
			if err := refreshLicence(ctx, st, holder); err != nil && ctx.Err() == nil {
				log.Warn("refresh licence", "err", err)
			}
		}
		if err := packMgr.Refresh(ctx); err != nil && ctx.Err() == nil {
			log.Warn("refresh stack packs", "err", err)
		}
	}
}

// watchSchema checks every interval whether a newer version has migrated
// the database, which happens when an upgrade starts new replicas while this
// one still runs. Mixed versions are not supported, so once it has, the
// server stops its background work, fails /readyz and logs an error on every
// check until it is stopped.
func watchSchema(ctx context.Context, st *store.Store, g *db.SchemaGuard, every time.Duration, stopWork func(), log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := g.Check(tenant.System(ctx), st.Pool)
		switch {
		case errors.Is(err, db.ErrNewerSchema):
			stopWork()
			log.Error("database schema is newer than this server: background work stopped and /readyz fails; stop this replica",
				"err", err, "version", version)
		case err != nil && ctx.Err() == nil:
			log.Warn("check database schema version", "err", err)
		}
	}
}

// refreshLicence adopts the licence stored in the database if it differs
// from the one in effect. A key that does not verify means Community, as at
// start.
func refreshLicence(ctx context.Context, st *store.Store, h *license.Holder) error {
	key, err := st.LicenseKey(tenant.System(ctx))
	if err != nil {
		return err
	}
	var l *license.License
	if strings.TrimSpace(key) != "" {
		l, _ = license.Parse(key)
	}
	cur := h.License()
	if (cur == nil) == (l == nil) && (cur == nil || cur.ID == l.ID && cur.IssuedAt.Equal(l.IssuedAt) && cur.ExpiresAt.Equal(l.ExpiresAt)) {
		return nil
	}
	h.Set(l)
	return nil
}

// checkIsolation refuses to serve several workspaces when the database role
// ignores row-level security, and warns when only one exists.
func checkIsolation(ctx context.Context, st *store.Store, log *slog.Logger) error {
	err := db.CheckIsolation(ctx, st.Pool)
	if !errors.Is(err, db.ErrIsolationBypassed) {
		return err
	}
	ids, lerr := st.ActiveWorkspaceIDs(ctx)
	if lerr != nil {
		return lerr
	}
	if len(ids) > 1 {
		return err
	}
	log.Warn("workspace isolation is not enforced by the database", "reason", err)
	return nil
}

// imageScanFresh is how long a successful scan of an image reported by a
// plugin is reused. Running images are pinned to a digest, so their content
// cannot change; a rescan only picks up scanner improvements.
const imageScanFresh = 7 * 24 * time.Hour

func registerJobs(w *worker.Worker, st *store.Store, res secrets.Resolver, dataDir string, log *slog.Logger, pluginRunner *plugins.Runner, packMgr *packs.Manager, cloud *cloudconnect.Platform, ghApp *githubapp.App, awsClient *awsconnect.Client, glRunner *gitlab.Runner) {
	scanner := &gitrepo.Scanner{WorkDir: filepath.Join(dataDir, "work"), Version: version, Packs: packMgr.Active}
	if glRunner != nil {
		glRunner.Scanner = scanner
	}
	var ghRunner *githubapp.Runner
	if ghApp != nil {
		ghRunner = &githubapp.Runner{Store: st, App: ghApp, Scanner: scanner, Log: log, Packs: packMgr.Active}
	}
	imageScanner := &image.Scanner{Syft: env("STACKURITY_SYFT", "syft"), Version: version, WorkDir: filepath.Join(dataDir, "work")}

	w.Handle("integration.run", func(ctx context.Context, payload json.RawMessage) error {
		var p struct {
			IntegrationID int64 `json:"integration_id"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			return err
		}
		in, err := st.GetIntegration(ctx, p.IntegrationID)
		if errors.Is(err, store.ErrNotFound) {
			return nil // deleted since it was queued
		}
		if err != nil {
			return err
		}
		// Nothing is cloned, scanned or fetched for an integration the
		// organisation's plan leaves out (the Open Source plan); it resumes
		// when the plan includes it again.
		if perr := st.IntegrationInPlan(ctx, in); perr != nil {
			if errors.Is(perr, store.ErrNotInPlan) {
				_ = st.IntegrationResult(ctx, in.ID, 0, perr)
				return nil
			}
			return perr
		}
		// What it collects reports through this integration, on its schedule.
		ctx = store.WithReportSource(ctx, store.ReportSource{Source: store.SourceIntegration, IntegrationID: in.ID})
		if in.Kind == store.KindGitLab {
			// A project of a connected GitLab group: cloned with the
			// connection's sealed read-only credential, never a secret_ref.
			if glRunner == nil {
				_ = st.IntegrationResult(ctx, in.ID, 0, errors.New("Connect GitLab is not set up on this server (STACKURITY_GITLAB_CLIENT_ID, STACKURITY_GITLAB_CLIENT_SECRET, STACKURITY_SECRET_KEY)"))
				return nil
			}
			return glRunner.Run(ctx, in)
		}
		if in.Kind == store.KindGitHubApp {
			// A repository granted to the GitHub App: cloned with a
			// short-lived installation token, never a stored secret.
			if ghRunner == nil {
				_ = st.IntegrationResult(ctx, in.ID, 0, errors.New("the GitHub App is not set up on this server (STACKURITY_GITHUB_APP_ID, ...)"))
				return nil
			}
			return ghRunner.Run(ctx, in)
		}
		runErr := func() error {
			token, err := res.Resolve(ctx, in.SecretRef)
			if err != nil {
				return err
			}
			var b *model.ObservationBatch
			switch in.Kind {
			case api.KindGitRepository:
				var cfg gitrepo.Config
				if err := json.Unmarshal(in.Config, &cfg); err != nil {
					return err
				}
				b, err = scanner.Scan(ctx, cfg, token)
			case api.KindContainerImage:
				var cfg image.Config
				if err := json.Unmarshal(in.Config, &cfg); err != nil {
					return err
				}
				b, err = imageScanner.Scan(ctx, cfg, token)
			case api.KindContainerRegistry:
				var cfg registry.Config
				if err := json.Unmarshal(in.Config, &cfg); err != nil {
					return err
				}
				cfg, cr, err := registrysync.Credentials(ctx, st, res, cfg, in.SecretRef)
				if err != nil {
					return err
				}
				sum, err := registrysync.Run(ctx, st, in, cfg, cr, registrysync.Options{Version: version, Fresh: imageScanFresh})
				if err != nil {
					return err
				}
				log.Info("registry", "integration", in.ID, "repositories", sum.Repositories, "tracked", sum.Tracked, "new", sum.NewImages,
					"untracked", sum.Untracked, "removed", sum.Removed, "refused", sum.Refused, "queued", sum.Scans.Queued,
					"fresh", sum.Scans.Fresh, "deferred", sum.Scans.Limited, "problems", len(sum.Problems))
				// A registry has many assets: none is "the" integration's.
				return st.IntegrationResult(ctx, in.ID, 0, sum.Note())
			case api.KindPlugin:
				if pluginRunner == nil {
					return errors.New("plugins are disabled (STACKURITY_PLUGIN_DIR not set)")
				}
				var cfg api.PluginConfig
				if err := json.Unmarshal(in.Config, &cfg); err != nil {
					return err
				}
				// An AWS connection's integration gets a session of the
				// connection's role, assumed with the server's principal.
				cfg, creds, awsLinked, err := api.AWSPluginRun(ctx, st, awsClient, in.ID, cfg)
				if err != nil {
					return err
				}
				if !awsLinked {
					meta, err := pluginRunner.Metadata(ctx, cfg.Plugin)
					if err != nil {
						return err
					}
					// Without credentials the plugin would use the server's own,
					// unless it uses the server's workload identity, which names
					// the workspace (gcp-managed, azure-managed).
					platform := cloudconnect.UsesPlatform(cfg.Plugin, meta.Credentials)
					if token == "" && !platform && !netguard.AllowsPrivate(ctx) {
						return errors.New("plugins in this workspace need credentials (a stored secret)")
					}
					// The secret, if any, is a JSON object of the credentials
					// the plugin declares (e.g. {"bearer_token": "..."}).
					creds = map[string]string{}
					if token != "" {
						if err := json.Unmarshal([]byte(token), &creds); err != nil {
							return errors.New("plugin secrets must be a JSON object of credential names to values")
						}
					}
					ws, _ := tenant.Workspace(ctx)
					creds = cloud.ForPlugin(cfg.Plugin, meta.Credentials, creds, ws, time.Now())
				}
				batches, logs, err := pluginRunner.Collect(ctx, cfg.Plugin, cfg.Config, creds)
				if logs != "" {
					log.Info("plugin output", "plugin", cfg.Plugin, "stderr", truncateLog(logs))
				}
				if err != nil {
					return err
				}
				// At the monitored-asset limit new assets are left out; the
				// ones already monitored are still updated.
				results, refused, err := st.IngestAll(ctx, batches, 0)
				if err != nil {
					return err
				}
				var last int64
				for _, r := range results {
					if r != nil {
						last = r.AssetID
					}
				}
				// Images the plugin found running are read by the image
				// scanner, in the order the plugin gave (most important first).
				if n, stats, err := api.QueueReportedImages(ctx, st, batches, results, in.ID, cfg.ImageScanLimit()); err != nil {
					return err
				} else if n > 0 && cfg.ImageScanLimit() > 0 {
					log.Info("image scans", "plugin", cfg.Plugin, "images", n, "queued", stats.Queued,
						"fresh", stats.Fresh, "pending", stats.Pending, "deferred", stats.Limited)
				}
				if len(refused) > 0 {
					return st.IntegrationResult(ctx, in.ID, last, assetLimitNote(len(refused), len(batches)))
				}
				return st.IntegrationResult(ctx, in.ID, last, nil)
			default:
				return fmt.Errorf("unsupported integration kind %q", in.Kind)
			}
			if err != nil {
				return err
			}
			if err := b.Validate(); err != nil {
				return err
			}
			// The server's own scan: its not imported claims are trusted.
			r, err := st.Ingest(store.AsServerCollection(ctx), b, 0)
			if err != nil {
				return err
			}
			return st.IntegrationResult(ctx, in.ID, r.AssetID, nil)
		}()
		if runErr != nil {
			_ = st.IntegrationResult(context.WithoutCancel(ctx), in.ID, 0, runErr)
		}
		if errors.Is(runErr, store.ErrAssetLimit) || errors.Is(runErr, store.ErrReadOnly) {
			return nil // recorded on the integration; trying again cannot help
		}
		return runErr
	})

	// Images reported running by a plugin (Kubernetes) are read without
	// credentials, images of a connected registry with its own. A failure
	// is recorded as coverage on the image, so a registry that needs a
	// pull secret shows as not assessed, never clean.
	w.Handle("image.scan", func(ctx context.Context, payload json.RawMessage) error {
		var p store.ImageScan
		if err := json.Unmarshal(payload, &p); err != nil {
			return err
		}
		// The image reports through the integration that found it running.
		ctx = store.WithReportSource(ctx, store.ReportSource{Source: store.SourceIntegration, IntegrationID: p.IntegrationID})
		cfg := image.Config{Image: p.Image, Platform: p.Platform}
		// Images of a connected registry are read with its credentials;
		// others (running images a plugin found) without.
		secret, err := registrysync.ScanSecret(ctx, st, res, p, &cfg)
		var b *model.ObservationBatch
		if err == nil {
			b, err = imageScanner.Scan(ctx, cfg, secret)
		}
		if err == nil {
			err = b.Validate()
		}
		if err != nil {
			if ctx.Err() != nil {
				return err // shutting down or timed out: try again
			}
			fb := model.NewBatch(model.Collector{ID: store.ImageScanCollector, Version: version, Method: "scanner"}, model.AssetRef{
				Kind: model.AssetImage, Name: p.Image, Identifiers: []model.Identifier{{Scheme: "image-ref", Value: p.Image}},
			})
			msg := err.Error()
			if len(msg) > 1000 {
				msg = msg[:1000]
			}
			fb.Cover("image:"+p.Image, "failed", msg)
			_, ierr := st.Ingest(ctx, fb, 0)
			if errors.Is(ierr, store.ErrAssetLimit) || errors.Is(ierr, store.ErrReadOnly) {
				return nil
			}
			return ierr
		}
		_, err = st.Ingest(ctx, b, 0)
		if errors.Is(err, store.ErrAssetLimit) || errors.Is(err, store.ErrReadOnly) {
			return nil // no room for the image asset (deleted meanwhile), or nothing is collected now
		}
		return err
	})

	registerGitLab(w, st, glRunner)

	// The GitHub App: list an installation's repositories (after an
	// install, a webhook, or once a day), and keep listing them.
	w.Handle("github_app.sync", func(ctx context.Context, payload json.RawMessage) error {
		var p struct {
			InstallationID int64 `json:"installation_id"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			return err
		}
		if ghRunner == nil {
			return nil
		}
		return ghRunner.Sync(ctx, p.InstallationID)
	})
	if ghRunner != nil {
		w.EveryCollectingWorkspace("github-app-sync", time.Hour, func(ctx context.Context) error {
			ids, err := st.ActiveGitHubInstallations(ctx, githubapp.SyncEvery)
			if err != nil {
				return err
			}
			for _, id := range ids {
				if _, err := st.Enqueue(ctx, "github_app.sync", map[string]int64{"installation_id": id}, fmt.Sprintf("github-app-sync:%d", id), time.Time{}); err != nil {
					return err
				}
			}
			return nil
		})
	}

	registerIntel(w, st, dataDir, log)

	w.EveryCollectingWorkspace("enqueue-due-integrations", time.Minute, func(ctx context.Context) error {
		due, err := st.DueIntegrations(ctx)
		if err != nil {
			return err
		}
		for _, in := range due {
			key := fmt.Sprintf("integration:%d", in.ID)
			if _, err := st.Enqueue(ctx, "integration.run", map[string]int64{"integration_id": in.ID}, key, time.Time{}); err != nil {
				return err
			}
		}
		return nil
	})
	staleAfter := staleAfterSetting()
	// Check again: complete the checks whose fresh report has been
	// evaluated (all workspaces at once; the query reads open checks only).
	w.Every("complete-checks", 30*time.Second, func(ctx context.Context) error {
		n, err := st.CompleteChecks(ctx)
		if n > 0 {
			log.Info("checks completed", "count", n)
		}
		return err
	})
	// Policy gates: the day's violation counts per policy, opened and
	// closed since the last run (docs/policy-gates.md). Nothing is written
	// for an organisation without policies.
	w.EveryWorkspace("gate-policy-rollup", time.Hour, func(ctx context.Context) error {
		return st.RollupGatePolicies(ctx, time.Now().UTC())
	})
	w.EveryWorkspace("mark-stale-assets", 10*time.Minute, func(ctx context.Context) error {
		n, err := st.MarkStaleAssets(ctx, staleAfter)
		if n > 0 {
			log.Warn("assets marked stale", "count", n, "after", staleAfter)
		}
		return err
	})
	// The independent second check of high-impact findings runs as a job,
	// never inside the periodic tick: periodic tasks share a few slots, and
	// a long check must not hold one. The tick only asks
	// (bounded to a few seconds) whether anything is waiting and queues one
	// job per workspace; the job checks a batch of 500 findings.
	checker := &secondcheck.Runner{Store: st, Log: log}
	w.Handle("second.check", func(ctx context.Context, _ json.RawMessage) error {
		// Recording second checks writes rows an evaluation deletes and
		// rewrites: not while one runs.
		release, err := st.LockEvaluations(ctx)
		if errors.Is(err, store.ErrEvaluationBusy) {
			return worker.Defer(5*time.Second+mrand.N(10*time.Second), "an evaluation of this workspace is running")
		}
		if err != nil {
			return err
		}
		defer release()
		n, err := checker.Run(ctx)
		if n.Checked > 0 {
			log.Info("second check", "checked", n.Checked, "agreed", n.Agreed, "disagreed", n.Disagreed, "could_not_check", n.CouldNotCheck)
		}
		if err != nil {
			return err
		}
		// Leaked keys and risky settings: verdicts for those not checked
		// right after their scan was stored, or due again.
		rs, err := checker.Recheck(ctx, 0)
		if rs.Checked > 0 {
			log.Info("second check of leaks and settings", "checked", rs.Checked, "changed", rs.Added, "verdicts", rs.ByVerdict)
		}
		return err
	})
	w.EveryCollectingWorkspace("second-check", time.Minute, func(ctx context.Context) error {
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		waiting, err := st.SecondCheckWaiting(qctx)
		if err == nil && !waiting {
			waiting, err = st.RecheckWaiting(qctx)
		}
		if err != nil || !waiting {
			return err
		}
		_, err = st.Enqueue(ctx, "second.check", map[string]any{}, "second-check", time.Time{})
		return err
	})
	// Terminal sign-ins (docs/device-login.md): an approved request whose
	// tool never collected its token has that token revoked within minutes
	// of expiring, not only when the next request comes in.
	w.Every("device-sign-in-sweep", 5*time.Minute, st.SweepDeviceAuthorizations)
	w.Every("housekeeping", time.Hour, func(ctx context.Context) error {
		if err := st.PurgeExpiredSessions(ctx); err != nil {
			return err
		}
		// Evaluation and feed sync runs after 400 days (migration 0116).
		if _, err := st.PruneEvaluationRuns(ctx, 0); err != nil {
			return err
		}
		if _, err := st.PurgeRateLimits(ctx); err != nil {
			return err
		}
		// Unused assistant registrations, old codes and tokens.
		if err := st.PruneOAuth(ctx); err != nil {
			return err
		}
		// Ask Stackurity: conversations 30 days after they started,
		// abandoned spend holds, usage older than two years.
		if n, err := st.PurgeAsk(ctx); err != nil {
			return err
		} else if n > 0 {
			log.Info("assistant conversations deleted after 30 days", "count", n)
		}
		// Ask Stackurity feedback: conversations left after a failed answer,
		// snapshots after 90 days, feedback after a year.
		if _, err := st.DetectAskAbandoned(ctx); err != nil {
			return err
		}
		if snaps, rows, err := st.PurgeAskFeedback(ctx); err != nil {
			return err
		} else if snaps+rows > 0 {
			log.Info("assistant feedback purged", "snapshots", snaps, "rows", rows)
		}
		// Connect PagerDuty steps nobody finished, with their tokens.
		if err := st.PurgePagerDutyConnects(ctx); err != nil {
			return err
		}
		// Expired tokens of CI jobs (one per job).
		if _, err := st.PurgeCITokens(ctx); err != nil {
			return err
		}
		// Error reports after 90 days (docs/install.md#error-reports).
		if _, err := st.PurgeClientErrors(ctx); err != nil {
			return err
		}
		// Usage counts after 400 days (internal/store/usage.go).
		if _, err := st.PurgeUsageCounts(ctx); err != nil {
			return err
		}
		return st.PurgeJobs(ctx, 14*24*time.Hour)
	})
}

func migrateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "migrate",
		Short: "Apply database migrations and exit",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openStore(cmd.Context())
			if err != nil {
				return err
			}
			defer st.Pool.Close()
			applied, err := db.Migrate(cmd.Context(), st.Pool)
			if err != nil {
				return err
			}
			fmt.Printf("applied %d migration(s) %v\n", len(applied), applied)
			return nil
		},
	}
}

func adminCmd() *cobra.Command {
	c := &cobra.Command{Use: "admin", Short: "Administrative commands that talk to the database directly"}
	var workspace int64
	c.PersistentFlags().Int64Var(&workspace, "workspace", tenant.DefaultWorkspace, "workspace id the command acts in")
	// wctx scopes a command to the chosen workspace.
	wctx := func(cmd *cobra.Command) context.Context { return tenant.WithWorkspace(cmd.Context(), workspace) }

	var email, name, role string
	createUser := &cobra.Command{
		Use:   "create-user",
		Short: "Create a user (password read from STACKURITY_PASSWORD or stdin)",
		RunE: func(cmd *cobra.Command, args []string) error {
			pw, err := readSecretInput("STACKURITY_PASSWORD", "Password: ")
			if err != nil {
				return err
			}
			st, err := openStore(cmd.Context())
			if err != nil {
				return err
			}
			defer st.Pool.Close()
			if _, err := db.Migrate(cmd.Context(), st.Pool); err != nil {
				return err
			}
			st.Pool.Reset()
			u, err := st.CreateUser(wctx(cmd), email, name, auth.Role(role), pw)
			if err != nil {
				return err
			}
			_ = st.Audit(wctx(cmd), store.Actor{Type: "system", Name: "cli"}, "user.create", "user", fmt.Sprint(u.ID), map[string]any{"email": u.Email, "role": u.Role})
			fmt.Printf("created user %d (%s, %s)\n", u.ID, u.Email, u.Role)
			return nil
		},
	}
	createUser.Flags().StringVar(&email, "email", "", "email address (required)")
	createUser.Flags().StringVar(&name, "name", "", "display name")
	createUser.Flags().StringVar(&role, "role", "admin", "viewer, engineer, security or admin")
	_ = createUser.MarkFlagRequired("email")

	var tokName, tokRole string
	var ttl time.Duration
	createToken := &cobra.Command{
		Use:   "create-token",
		Short: "Create a collector token for agents and CI (printed once)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if auth.Role(tokRole) != auth.RoleCollector {
				return errors.New("only collector tokens can be created here; create user tokens in the dashboard")
			}
			st, err := openStore(cmd.Context())
			if err != nil {
				return err
			}
			defer st.Pool.Close()
			t, secret, err := st.CreateToken(wctx(cmd), tokName, auth.RoleCollector, nil, 0, ttl)
			if err != nil {
				return err
			}
			_ = st.Audit(wctx(cmd), store.Actor{Type: "system", Name: "cli"}, "token.create", "token", fmt.Sprint(t.ID), map[string]any{"name": t.Name, "role": t.Role})
			fmt.Println(secret)
			return nil
		},
	}
	createToken.Flags().StringVar(&tokName, "name", "", "token name (required)")
	createToken.Flags().StringVar(&tokRole, "role", "collector", "token role")
	createToken.Flags().DurationVar(&ttl, "ttl", 0, "expiry, e.g. 8760h (0 = never)")
	_ = createToken.MarkFlagRequired("name")

	var removeDemo bool
	loadDemo := &cobra.Command{
		Use:   "load-demo",
		Short: "Load a small labelled demo estate (a server, an application and two repositories) to try Stackurity",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openStore(cmd.Context())
			if err != nil {
				return err
			}
			defer st.Pool.Close()
			if removeDemo {
				n, err := demo.Remove(wctx(cmd), st)
				if err == nil {
					fmt.Printf("removed %d demo assets\n", n)
				}
				return err
			}
			ids, err := demo.Load(wctx(cmd), st)
			if err != nil {
				return err
			}
			fmt.Printf("loaded %d demo assets (names start with demo-). Findings appear once the vulnerability feeds have synced,\n"+
				"usually within a few minutes; see Integrations, Data sources for feed status. Remove them with: stackurity admin load-demo --remove\n", len(ids))
			return nil
		},
	}
	loadDemo.Flags().BoolVar(&removeDemo, "remove", false, "delete the demo assets instead")

	var wsName, wsSlug, wsAdmin, wsAdminName string
	createWorkspace := &cobra.Command{
		Use:   "create-workspace",
		Short: "Create a workspace for another organisation and its first admin",
		Long: "Creates a workspace. The admin is an existing account with that email, or a new account\n" +
			"whose password is read from STACKURITY_PASSWORD or stdin.",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openStore(cmd.Context())
			if err != nil {
				return err
			}
			defer st.Pool.Close()
			pw := ""
			if n, err := st.UserExists(cmd.Context(), wsAdmin); err != nil {
				return err
			} else if !n {
				if pw, err = readSecretInput("STACKURITY_PASSWORD", "Password for the new admin: "); err != nil {
					return err
				}
			}
			ws, u, err := st.CreateWorkspace(cmd.Context(), wsName, wsSlug, wsAdmin, wsAdminName, pw)
			if err != nil {
				return err
			}
			_ = st.Audit(tenant.WithWorkspace(cmd.Context(), ws.ID), store.Actor{Type: "system", Name: "cli"}, "workspace.create",
				"workspace", fmt.Sprint(ws.ID), map[string]any{"name": ws.Name, "admin": u.Email})
			fmt.Printf("created workspace %d (%s, slug %s) with admin %s\n", ws.ID, ws.Name, ws.Slug, u.Email)
			return nil
		},
	}
	createWorkspace.Flags().StringVar(&wsName, "name", "", "workspace name (required)")
	createWorkspace.Flags().StringVar(&wsSlug, "slug", "", "short id for URLs (default: from the name)")
	createWorkspace.Flags().StringVar(&wsAdmin, "admin-email", "", "email of the first admin (required)")
	createWorkspace.Flags().StringVar(&wsAdminName, "admin-name", "", "display name for a new admin account")
	_ = createWorkspace.MarkFlagRequired("name")
	_ = createWorkspace.MarkFlagRequired("admin-email")

	listWorkspaces := &cobra.Command{
		Use:   "list-workspaces",
		Short: "List workspaces with their members and assets",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openStore(cmd.Context())
			if err != nil {
				return err
			}
			defer st.Pool.Close()
			wss, err := st.ListWorkspaces(cmd.Context())
			if err != nil {
				return err
			}
			for _, w := range wss {
				state := "active"
				if w.DisabledAt != nil {
					state = "disabled"
				}
				fmt.Printf("%d\t%s\t%s\t%d members\t%d assets\t%s\n", w.ID, w.Slug, w.Name, w.MemberCount, w.AssetCount, state)
			}
			return nil
		},
	}

	var renameTo string
	renameWorkspace := &cobra.Command{
		Use:   "rename-workspace",
		Short: "Rename the workspace given by --workspace",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openStore(cmd.Context())
			if err != nil {
				return err
			}
			defer st.Pool.Close()
			if err := st.UpdateWorkspace(cmd.Context(), workspace, store.WorkspaceUpdate{Name: &renameTo}); err != nil {
				return err
			}
			fmt.Printf("workspace %d is now %q\n", workspace, renameTo)
			return nil
		},
	}
	renameWorkspace.Flags().StringVar(&renameTo, "name", "", "new name (required)")
	_ = renameWorkspace.MarkFlagRequired("name")

	setLicence := &cobra.Command{
		Use:   "set-license",
		Short: "Install a licence key or the free Community key (read from STACKURITY_LICENSE_KEY or stdin); restart the server to apply",
		RunE: func(cmd *cobra.Command, args []string) error {
			key, err := readSecretInput("STACKURITY_LICENSE_KEY", "Licence key: ")
			if err != nil {
				return err
			}
			l, err := license.Parse(key)
			if err != nil {
				return err
			}
			st, err := openStore(cmd.Context())
			if err != nil {
				return err
			}
			defer st.Pool.Close()
			if err := st.SaveLicenseKey(cmd.Context(), strings.TrimSpace(key), 0); err != nil {
				return err
			}
			_ = st.Audit(tenant.System(cmd.Context()), store.Actor{Type: "system", Name: "cli"}, "license.install", "license", l.ID,
				map[string]any{"customer": l.Customer, "edition": l.Edition, "expires_at": l.ExpiresAt})
			if l.Edition == license.Community {
				fmt.Printf("installed the free Community key for %s; restart the server to apply\n", l.Customer)
				return nil
			}
			fmt.Printf("installed %s licence for %s until %s; restart the server to apply\n", l.Edition, l.Customer, l.ExpiresAt.Format("2006-01-02"))
			return nil
		},
	}

	verifyAudit := &cobra.Command{
		Use:   "verify-audit",
		Short: "Verify the audit log's hash chains and report the first break of each (every workspace, or only --workspace; 0 is the platform's events)",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openStore(cmd.Context())
			if err != nil {
				return err
			}
			defer st.Pool.Close()
			var only *int64
			if cmd.Flags().Changed("workspace") {
				only = &workspace
			}
			chains, err := st.VerifyAudit(cmd.Context(), only)
			if err != nil {
				return err
			}
			return printAuditChains(cmd.OutOrStdout(), chains)
		},
	}

	var suppressEmail, suppressCategory string
	emailSuppress := &cobra.Command{
		Use:   "email-suppress",
		Short: "Unsubscribe an address from bulk email (product updates, vulnerability news) on its owner's request",
		RunE: func(cmd *cobra.Command, args []string) error {
			cats := []string{suppressCategory}
			if suppressCategory == "all" {
				cats = store.EmailCategories
			}
			st, err := openStore(cmd.Context())
			if err != nil {
				return err
			}
			defer st.Pool.Close()
			account, err := st.SuppressEmail(cmd.Context(), suppressEmail, cats, store.EmailSourceSupport)
			if err != nil {
				return err
			}
			_ = st.Audit(tenant.System(cmd.Context()), store.Actor{Type: "system", Name: "cli"}, "email.suppressed", "email", "",
				map[string]any{"categories": cats, "source": store.EmailSourceSupport, "account": account})
			who := "no account has this address; it is suppressed for when one does"
			if account {
				who = "the account with this address is unsubscribed"
			}
			fmt.Printf("suppressed %v: %s\n", cats, who)
			return nil
		},
	}
	emailSuppress.Flags().StringVar(&suppressEmail, "email", "", "the address (required)")
	emailSuppress.Flags().StringVar(&suppressCategory, "category", "all", "marketing, vulnerability_news or all")
	_ = emailSuppress.MarkFlagRequired("email")

	var resetEmail string
	resetMFACmd := &cobra.Command{
		Use:   "reset-mfa",
		Short: "Remove an account's second factors and end its sessions (an operator's way in for a locked-out sole admin); audited in each of its workspaces",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openStore(cmd.Context())
			if err != nil {
				return err
			}
			defer st.Pool.Close()
			return resetMFA(cmd.Context(), st, resetEmail, cmd.OutOrStdout())
		},
	}
	resetMFACmd.Flags().StringVar(&resetEmail, "email", "", "the account's email address (required)")
	_ = resetMFACmd.MarkFlagRequired("email")

	c.AddCommand(createUser, createToken, loadDemo, createWorkspace, listWorkspaces, renameWorkspace, setLicence, verifyAudit, emailSuppress, resetMFACmd)
	for _, f := range editionAdminCommands {
		c.AddCommand(f())
	}
	return c
}

// intelConfig reads feed locations from the environment so air-gapped
// installs can use mirrors (STACKURITY_OSV_URL etc.). Warnings are for the
// log at startup.
func intelConfig(dataDir string) (intel.Config, []string) {
	var warnings []string
	cfg := intel.DefaultConfig()
	cfg.OSVBaseURL = env("STACKURITY_OSV_URL", cfg.OSVBaseURL)
	cfg.KEVURL = env("STACKURITY_KEV_URL", cfg.KEVURL)
	cfg.EPSSURL = env("STACKURITY_EPSS_URL", cfg.EPSSURL)
	cfg.EndOfLifeURL = env("STACKURITY_ENDOFLIFE_URL", cfg.EndOfLifeURL)
	cfg.NpmRegistry = env("STACKURITY_NPM_REGISTRY", cfg.NpmRegistry)
	cfg.AmazonLinuxURL = env("STACKURITY_AMAZON_LINUX_URL", cfg.AmazonLinuxURL)
	cfg.OracleLinuxURL = env("STACKURITY_ORACLE_LINUX_URL", cfg.OracleLinuxURL)
	cfg.UbuntuNoticesURL = env("STACKURITY_UBUNTU_NOTICES_URL", cfg.UbuntuNoticesURL)
	cfg.PackagistURL = env("STACKURITY_PACKAGIST_URL", cfg.PackagistURL)
	cfg.PyPIURL = env("STACKURITY_PYPI_URL", cfg.PyPIURL)
	if w := intel.ResolveWordPressOrg(&cfg, os.Getenv("STACKURITY_WORDPRESS_ORG_URL"),
		os.Getenv("STACKURITY_WORDPRESS_PLUGINS_LIST_URL"), os.Getenv("STACKURITY_WORDPRESS_THEMES_LIST_URL")); w != "" {
		warnings = append(warnings, w)
	}
	cfg.GoProxyURL = env("STACKURITY_GOPROXY_URL", cfg.GoProxyURL)
	cfg.CratesIndexURL = env("STACKURITY_CRATES_INDEX_URL", cfg.CratesIndexURL)
	cfg.RubyGemsURL = env("STACKURITY_RUBYGEMS_URL", cfg.RubyGemsURL)
	cfg.NuGetURL = env("STACKURITY_NUGET_URL", cfg.NuGetURL)
	cfg.MavenURL = env("STACKURITY_MAVEN_URL", cfg.MavenURL)
	cfg.PubURL = env("STACKURITY_PUB_URL", cfg.PubURL)
	cfg.HexURL = env("STACKURITY_HEX_URL", cfg.HexURL)
	cfg.MSRCURL = env("STACKURITY_MSRC_URL", cfg.MSRCURL)
	if n, err := strconv.Atoi(os.Getenv("STACKURITY_MSRC_MONTHS")); err == nil && n > 0 && n <= 120 {
		cfg.MSRCMonths = n
	}
	// Windows programs of the curated catalogue (internal/winprograms).
	cfg.NVDURL = env("STACKURITY_NVD_URL", cfg.NVDURL)
	cfg.MozillaURL = env("STACKURITY_MOZILLA_ADVISORIES_URL", cfg.MozillaURL)
	if k := os.Getenv("STACKURITY_NVD_API_KEY"); k != "" {
		// NVD allows 50 requests in 30 seconds with a key, 5 without.
		cfg.NVDAPIKey, cfg.NVDDelay = k, 700*time.Millisecond
	}
	cfg.WorkDir = filepath.Join(dataDir, "work")
	// Registries ask automated clients to identify themselves.
	cfg.UserAgent = "stackurity/" + version + " (+https://github.com/stackurity/stackurity)"
	return cfg, warnings
}

// evalAfterSync is how long after a feed sync its re-evaluation starts, so
// the sync has recorded its success by then (see registerIntel).
const evalAfterSync = 30 * time.Second

func registerIntel(w *worker.Worker, st *store.Store, dataDir string, log *slog.Logger) {
	cfg, warnings := intelConfig(dataDir)
	for _, w := range warnings {
		log.Warn(w)
	}
	syncer := intel.NewSyncer(st, log, cfg)
	eval := &intel.Evaluator{Store: st}
	feedsOn := os.Getenv("STACKURITY_FEEDS") != "off"
	// Re-evaluation is queued before the feed's cursor moves on, so a crash
	// in between makes the retried sync queue it again rather than lose it.
	// It starts evalAfterSync later: the feed records its success only after
	// this returns, and an evaluation that starts first still sees the feed
	// as never synced (a new server's first Ubuntu sync then matched almost
	// nothing until the feed next changed).
	syncer.Changed = func(ctx context.Context, feed string, res *intel.SyncResult) error {
		ids, err := intel.ComponentsToEvaluate(ctx, st, feed, res)
		if err != nil || len(ids) == 0 {
			return err
		}
		log.Info("feed changed; re-evaluating", "feed", feed, "records", res.Changed, "components", len(ids))
		// Each workspace evaluates the changed components it has (none
		// that is read-only).
		wss, err := st.CollectingWorkspaceIDs(ctx)
		if err != nil {
			return err
		}
		for _, ws := range wss {
			if _, err := st.Enqueue(tenant.WithWorkspace(ctx, ws), "evaluate", map[string]any{"component_ids": ids, "feed": feed}, "", time.Now().Add(evalAfterSync)); err != nil {
				return err
			}
		}
		return nil
	}

	// A full archive (Ubuntu is about 750 MB) can take longer than the
	// default job timeout on a small server.
	w.HandleTimeout("feed.sync", 3*time.Hour, func(ctx context.Context, payload json.RawMessage) error {
		var p struct {
			Feed string `json:"feed"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			return err
		}
		if err := os.MkdirAll(cfg.WorkDir, 0o700); err != nil {
			return err
		}
		_, err := syncer.Sync(ctx, p.Feed)
		return err
	})

	w.Handle("evaluate", func(ctx context.Context, payload json.RawMessage) error {
		return evaluateJob(ctx, st, eval, log, payload)
	})
	// The scheduled check (docs/evaluation-runs.md): every 30 minutes, so
	// each clock hour has one, it confirms each workspace's vulnerability
	// sources were read on schedule and no re-evaluation is waiting.
	w.EveryCollectingWorkspace("evaluation-check", 30*time.Minute, func(ctx context.Context) error {
		_, err := st.CheckEvaluation(ctx)
		return err
	})

	if !feedsOn {
		log.Warn("STACKURITY_FEEDS=off: intelligence feeds will not be created or refreshed")
		return
	}
	enqueueDueFeeds := func(ctx context.Context) error {
		due, err := st.DueFeeds(ctx)
		if err != nil {
			return err
		}
		for _, f := range due {
			if _, err := st.Enqueue(ctx, "feed.sync", map[string]string{"feed": f.Name}, "feed:"+f.Name, time.Time{}); err != nil {
				return err
			}
		}
		return nil
	}
	// Periodic tasks run side by side, so enqueue-due-feeds may run before a
	// feed exists: ensure-feeds queues the feeds it finds due too, so that a
	// new feed (on first start, or for a new ecosystem) syncs at once rather
	// than a minute later. A feed's sync is queued once (keyed by feed).
	w.Every("ensure-feeds", time.Minute, func(ctx context.Context) error {
		if err := intel.EnsureFeeds(ctx, st); err != nil {
			return err
		}
		return enqueueDueFeeds(ctx)
	})
	w.Every("enqueue-due-feeds", time.Minute, enqueueDueFeeds)
	// Affected entries no advisory refers to any more (advisories changed or
	// withdrawn). It reads every package row once, so daily.
	// Ask Stackurity's model-call log: daily totals for each finished day,
	// detailed rows after 90 days, daily totals after two years.
	w.Every("ask-calls-rollup", 24*time.Hour, func(ctx context.Context) error {
		n, daily, err := st.RollUpAskAPICalls(ctx, time.Now())
		if err == nil && n+daily > 0 {
			log.Info("assistant call log pruned", "detailed_rows", n, "daily_rows", daily)
		}
		return err
	})
	w.Every("prune-affected-values", 24*time.Hour, func(ctx context.Context) error {
		n, err := st.PruneAffectedValues(ctx)
		if n > 0 {
			log.Info("pruned unreferenced advisory data", "values", n)
		}
		return err
	})
	// Lifecycle dates pass without any feed change, so evaluate everything
	// daily; not a read-only workspace, whose findings stay as they were.
	w.EveryCollectingWorkspace("daily-evaluation", 24*time.Hour, func(ctx context.Context) error {
		_, err := st.Enqueue(ctx, "evaluate", map[string]bool{"all": true}, "evaluate:all", time.Now().Add(10*time.Minute))
		return err
	})
}

func truncateLog(s string) string {
	if len(s) > 2000 {
		return s[:2000] + "…"
	}
	return s
}

// assetLimitNote is the integration result when the organisation's
// monitored-asset limit kept some of a plugin's assets out.
func assetLimitNote(refused, total int) error {
	return fmt.Errorf("%d of %d assets were not added because this organisation is at its monitored-asset limit; "+
		"the assets already monitored were updated. See Settings, Usage: %w", refused, total, store.ErrAssetLimit)
}

// heapWarn parses STACKURITY_HEAP_WARN_MIB: the heap growth, in MiB,
// during one job or periodic task above which a warning names it. Empty is
// the default (worker.DefaultHeapWarn), "off" turns the warning off.
func heapWarn(v string) (int64, error) {
	switch v = strings.TrimSpace(v); v {
	case "":
		return 0, nil
	case "off":
		return -1, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("STACKURITY_HEAP_WARN_MIB must be a positive number of MiB or off, not %q", v)
	}
	return n << 20, nil
}

// envOrFile reads NAME, or the file NAME_FILE names (which wins), trimmed.
func envOrFile(name string) (string, error) {
	v := os.Getenv(name)
	if f := os.Getenv(name + "_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", fmt.Errorf("read %s_FILE: %w", name, err)
		}
		v = string(b)
	}
	return strings.TrimSpace(v), nil
}

// evaluationLockWait is how long an evaluation job waits in line for its
// workspace's evaluation lock before it gives up and is deferred.
//
// The lock is held by another evaluation of the workspace or by the
// notification tick's upkeep. A steady tick holds it for about 2 s at
// 40,000 open findings and 7 s at 130,000 (measured on a laptop), so the
// wait covers it. A tick after a mass change (a first correlation, or a
// daily EPSS update that rewrites many priorities) can hold it for 15 to
// 50 s at 130,000; the evaluation is then deferred once and runs after it.
// The wait is kept short because it occupies one of the replica's job
// slots (2 by default): during one workspace's backlog of evaluations,
// each would otherwise idle a slot for as long as the one ahead of it.
const evaluationLockWait = 10 * time.Second

// lockForEvaluation takes the workspace's evaluation lock for an evaluation
// job, waiting in line up to wait. The dispatcher's tick holds the lock for
// its upkeep every Alerts interval and also waits in line for it. An
// evaluation that only tried the lock and, finding it held, retried 5 to 15
// seconds later could keep landing inside a tick and never run; the asset
// it was for is then never announced. Waiting in line, it gets the lock
// when the current holder releases it, ahead of the next tick. When another
// evaluation holds the lock longer than wait, the job is deferred.
func lockForEvaluation(ctx context.Context, st *store.Store, wait time.Duration) (func(), error) {
	release, err := st.LockEvaluationsWait(ctx, wait)
	if errors.Is(err, store.ErrEvaluationBusy) {
		return nil, worker.Defer(5*time.Second+mrand.N(10*time.Second), "another evaluation of this workspace is running")
	}
	return release, err
}

// registerGitLab lists connected GitLab groups' projects (after a connect, a
// webhook, or once a day), and revokes the setup tokens of connects that
// were never finished.
func registerGitLab(w *worker.Worker, st *store.Store, glRunner *gitlab.Runner) {
	w.Handle("gitlab.sync", func(ctx context.Context, payload json.RawMessage) error {
		var p struct {
			ConnectionID int64 `json:"connection_id"`
		}
		if err := json.Unmarshal(payload, &p); err != nil {
			return err
		}
		if glRunner == nil {
			return nil
		}
		return glRunner.Sync(ctx, p.ConnectionID)
	})
	if glRunner == nil {
		return
	}
	w.EveryCollectingWorkspace("gitlab-sync", time.Hour, func(ctx context.Context) error {
		ids, err := st.ActiveGitLabConnections(ctx, gitlab.SyncEvery)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := st.Enqueue(ctx, "gitlab.sync", map[string]int64{"connection_id": id}, fmt.Sprintf("gitlab-sync:%d", id), time.Time{}); err != nil {
				return err
			}
		}
		return nil
	})
	w.Every("gitlab-abandoned-setup", 5*time.Minute, func(ctx context.Context) error {
		tokens, err := st.TakeExpiredGitLabPicks(ctx, glRunner.Box)
		if err != nil {
			return err
		}
		for _, t := range tokens {
			_ = glRunner.Client.Revoke(ctx, t)
		}
		return nil
	})
}

// clientErrorsOn: error reports are kept unless STACKURITY_CLIENT_ERRORS=off
// (docs/install.md#error-reports). They never leave the installation.
func clientErrorsOn() bool {
	return !strings.EqualFold(strings.TrimSpace(os.Getenv("STACKURITY_CLIENT_ERRORS")), "off")
}

// registerInactivePause runs the plan's inactive pause (docs/asset-limits.md,
// "Plan limits") every hour: it warns the administrators of an
// organisation nobody has signed in to for a while, by email, and pauses
// it once warned twice. Organisations without the limit are not touched.
func registerInactivePause(w *worker.Worker, st *store.Store, mail notify.Mailer, base string, log *slog.Logger) {
	w.Every("inactive-pause", time.Hour, func(ctx context.Context) error {
		notices, err := st.SweepInactive(ctx, time.Now())
		if err != nil {
			return err
		}
		for _, n := range notices {
			log.Info("inactive organisation warned", "workspace", n.WorkspaceID, "pause_on", n.PauseOn, "last", n.Last)
			if mail == nil || len(n.Admins) == 0 {
				continue
			}
			if err := mail.SendMail(ctx, n.Admins, notify.InactivePauseEmail(base, n.Name, n.PauseOn, n.Last, time.Now())); err != nil {
				log.Error("inactive pause warning not sent", "workspace", n.WorkspaceID, "err", err)
			}
		}
		return nil
	})
}

// evaluateJob runs an "evaluate" job and records the run (migration 0116),
// a failed one too.
func evaluateJob(ctx context.Context, st *store.Store, eval *intel.Evaluator, log *slog.Logger, payload json.RawMessage) error {
	var p struct {
		AssetID      int64   `json:"asset_id"`
		ComponentIDs []int64 `json:"component_ids"`
		All          bool    `json:"all"`
		Feed         string  `json:"feed"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return err
	}
	// An evaluation always runs in one workspace. A job queued without one
	// would run in the worker's system scope and fail writing findings
	// (issue #539): an asset's job runs in the asset's workspace, any other
	// fails with a message that says why.
	if _, ok := tenant.Workspace(ctx); !ok {
		if p.AssetID == 0 {
			return errors.New("this evaluation job has no organisation, so it cannot run; the next scheduled evaluation covers its work")
		}
		ws, err := st.AssetWorkspace(ctx, p.AssetID)
		if err != nil {
			return fmt.Errorf("this evaluation job has no organisation and its asset %d was not found: %w", p.AssetID, err)
		}
		log.Warn("evaluation job queued without an organisation; running it in its asset's", "asset", p.AssetID, "workspace", ws)
		ctx = tenant.WithWorkspace(ctx, ws)
	}
	run := store.EvaluationRun{Trigger: store.RunFeedSync, StartedAt: time.Now()}
	switch {
	case p.All:
		run.Trigger = store.RunDaily
	case p.AssetID != 0:
		run.Trigger = store.RunIngest
	}
	err := evaluate(ctx, st, eval, log, p.AssetID, p.ComponentIDs, p.All, &run)
	// A deferral (another evaluation of the workspace holds the lock) is
	// not a run: the job runs again shortly and is recorded then.
	var deferred *worker.Deferred
	if errors.As(err, &deferred) {
		return err
	}
	run.OK, run.ErrorClass = err == nil, store.RunErrorClass(err)
	// The sources it used: the one that changed, or those the evaluated
	// software is checked against.
	rctx := context.WithoutCancel(ctx)
	if p.Feed != "" {
		if f, ferr := st.GetFeed(rctx, p.Feed); ferr == nil {
			run.Feeds = []store.RunFeed{{Name: f.Name, LastSuccess: f.LastSuccess}}
		}
	} else if feeds, ferr := st.RunFeeds(rctx, p.AssetID); ferr == nil {
		run.Feeds = feeds
	}
	if rerr := st.RecordEvaluationRun(rctx, run); rerr != nil {
		log.Warn("recording the evaluation run", "err", rerr)
	}
	return err
}

// evaluate runs one evaluation job: the components a feed sync changed, an
// asset after it reported, or everything (daily), and fills run's counts.
func evaluate(ctx context.Context, st *store.Store, eval *intel.Evaluator, log *slog.Logger, assetID int64, componentIDs []int64, all bool,
	run *store.EvaluationRun) error {
	var comps []int64
	if !all && assetID == 0 {
		comps = componentIDs
		if comps == nil {
			comps = []int64{}
		}
	}
	start, err := st.DBNow(ctx)
	if err != nil {
		return err
	}
	// The evaluation, and the priorities of what it found, run under the
	// workspace's evaluation lock: the dispatcher's upkeep of the same
	// findings waits for it rather than lock them in another order.
	release, err := lockForEvaluation(ctx, st, evaluationLockWait)
	if err != nil {
		return err
	}
	defer release()
	stats, err := eval.EvaluateLocked(ctx, comps, assetID)
	if err != nil {
		return err
	}
	run.AssetsEvaluated, run.FindingsOpened, run.FindingsClosed = stats.Assets, stats.Opened, stats.Resolved
	log.Info("evaluated", "asset", assetID, "components", len(componentIDs), "all", all,
		"rows", stats.Rows, "opened", stats.Opened, "resolved", stats.Resolved, "gaps", stats.Gaps)
	if comps != nil {
		return nil // a partial run says nothing about whole assets
	}
	// Score the findings before the asset counts as evaluated: a CI
	// gate reading the collection result must see real priorities.
	policy, err := st.RiskPolicy(ctx)
	if err != nil {
		return err
	}
	if _, err := st.PrioritizeAsset(ctx, policy, time.Now(), assetID); err != nil {
		return fmt.Errorf("prioritize: %w", err)
	}
	return st.MarkEvaluated(ctx, assetID, start)
}
