package api

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stackurity/stackurity/internal/store"
)

// Rate limits on the unauthenticated and credential-checking endpoints are
// counted in the database, so every replica behind a load balancer shares
// them (store.RateLimitHit). Each replica also keeps its own counts as a
// pre-check: once it alone has seen more than the limit in a window, the
// shared count is over it too, and the request is refused without a write.
//
// Every limit fails closed: if the database cannot count a hit the request
// is refused with 503. Each endpoint limited here needs the database to do
// its work anyway (password hashes, the enrollment code, the setup state,
// single sign-on state), so failing open would gain nothing.

// rateLimit is at most n hits per fixed window.
type rateLimit struct {
	n      int
	window time.Duration
}

var (
	// limitPerAddress applies to each client address on sign-in, setup,
	// password change, enrollment and the start of single sign-on.
	limitPerAddress = rateLimit{10, time.Minute}
	// limitPerAccount caps password changes by one signed-in user.
	limitPerAccount = rateLimit{20, 15 * time.Minute}
	// limitSupportMinute and limitSupportDay cap the Coverage page's
	// "Request support" per signed-in user.
	limitSupportMinute = rateLimit{10, time.Minute}
	// limitUsageCounts caps usage counts (POST /usage-counts) per signed-in
	// user: far above what a person browsing sends, low enough that one
	// session cannot inflate the counts or keep a daily row locked.
	limitUsageCounts = rateLimit{120, time.Minute}
	limitSupportDay  = rateLimit{50, 24 * time.Hour}
	// limitAccountFailures caps failed sign-ins on one account from all
	// addresses together. It is looser than the per-address backoff below,
	// which is what stops a single guesser; this one stops guessing spread
	// over many addresses. Only failures count, so signing in never adds to
	// it.
	limitAccountFailures = rateLimit{100, 15 * time.Minute}
	// limitSetupTotal caps setup attempts from all addresses together, in
	// case STACKURITY_SETUP_TOKEN was set to something guessable. It only
	// matters before the first admin exists.
	limitSetupTotal = rateLimit{100, time.Hour}
	// Enrollment (POST /enroll). Failed attempts per address are what stop
	// someone guessing codes (a code is 32 random bytes, so this is belt
	// and braces); successful ones do not count towards it, so a fleet
	// rollout from behind one NAT address is not held to ten hosts a
	// minute. All attempts per address are capped more loosely, and each
	// code may enroll at most limitEnrollPerCode hosts a minute, so a leaked
	// fleet code cannot be used up in a burst. Hosts that are told to wait
	// retry (stackurity enroll --wait).
	limitEnrollFailures   = rateLimit{10, time.Minute}
	limitEnrollPerAddress = rateLimit{120, time.Minute}
	limitEnrollPerCode    = rateLimit{60, time.Minute}
	// limitSSOFlow covers both steps of single sign-on (start and the
	// callback that exchanges the code), so about ten sign-ins a minute.
	limitSSOFlow = rateLimit{20, time.Minute}
	// limitPublicCVEs covers the public log of new CVEs, which the website
	// reads every few minutes; people and crawlers get the same allowance.
	limitPublicCVEs = rateLimit{60, time.Minute}
	// limitTrustBadge covers the trust badge image and trust data
	// (trust_badge.go). They sit behind the CDN, but images in READMEs
	// are fetched through shared proxies (GitHub's camo), so the allowance
	// is higher than for people.
	limitTrustBadge = rateLimit{120, time.Minute}
)

// limitHit is one counter a request hits: subject (an address, an email, a
// user id) in bucket, under lim.
type limitHit struct {
	bucket, subject string
	lim             rateLimit
}

type rateLimiter struct {
	store *store.Store
	log   *slog.Logger
	local *localLimiter
}

func newRateLimiter(st *store.Store, log *slog.Logger) *rateLimiter {
	return &rateLimiter{store: st, log: log, local: &localLimiter{hits: map[string]*localWindow{}}}
}

// check counts h and reports whether it is within its limit. An error means
// the shared count is unavailable; callers refuse the request.
func (l *rateLimiter) check(ctx context.Context, h limitHit) (bool, error) {
	if !l.local.allow(h.bucket+"\x00"+h.subject, h.lim) {
		return false, nil
	}
	n, err := l.store.RateLimitHit(ctx, h.bucket, h.subject, h.lim.window)
	if err != nil {
		return false, err
	}
	return n <= h.lim.n, nil
}

// allow checks a per-address limit keyed "bucket:address" and fails closed.
// It is used where a request context is not at hand (single sign-on in the
// licensed build); handlers here use Server.limited, which answers 503 rather
// than 429 when the database is down.
func (l *rateLimiter) allow(key string) bool {
	bucket, subject, _ := strings.Cut(key, ":")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ok, err := l.check(ctx, limitHit{bucket, subject, limitPerAddress})
	if err != nil {
		l.log.Error("rate limit unavailable; refusing the request", "bucket", bucket, "err", err)
		return false
	}
	return ok
}

// limited counts every hit and, when one is over its limit, answers 429 with
// msg and returns true. It answers 503 and returns true when the limits
// cannot be checked. Every hit is counted even after one is over, so each
// counter sees every attempt.
func (s *Server) limited(w http.ResponseWriter, r *http.Request, msg string, hits ...limitHit) bool {
	over := false
	var wait rateLimit
	for _, h := range hits {
		ok, err := s.limiter.check(r.Context(), h)
		if err != nil {
			s.Log.Error("rate limit unavailable; refusing the request", "bucket", h.bucket, "err", err)
			writeError(w, http.StatusServiceUnavailable, "unavailable", "the server cannot check rate limits right now; try again shortly")
			return true
		}
		if !ok {
			over = true
			if h.lim.window > wait.window {
				wait = h.lim
			}
		}
	}
	if over {
		setRetryAfter(w, wait)
		writeError(w, http.StatusTooManyRequests, "rate_limited", msg)
	}
	return over
}

// setRetryAfter tells a refused client when lim's current window ends (its
// windows are aligned to the Unix epoch, like the shared ones).
func setRetryAfter(w http.ResponseWriter, lim rateLimit) {
	win := lim.window.Milliseconds()
	if win <= 0 {
		return
	}
	now := time.Now().UnixMilli()
	left := win - now%win
	w.Header().Set("Retry-After", strconv.FormatInt((left+999)/1000, 10))
}

// limitAddress is middleware applying lim per client address.
func (s *Server) limitAddress(bucket string, lim rateLimit, msg string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.limited(w, r, msg, limitHit{bucket, addressKey(r), lim}) {
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// localLimiter is this replica's own count of the same fixed windows, used
// only to refuse early. Windows are aligned to the Unix epoch like the
// shared ones; a replica whose clock is off by a few seconds can refuse a
// hit a few seconds before the shared window ends, never let one through.
type localLimiter struct {
	mu   sync.Mutex
	hits map[string]*localWindow
}

type localWindow struct {
	start time.Time
	end   time.Time
	n     int
}

func (l *localLimiter) allow(key string, lim rateLimit) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.hits) > 10_000 {
		for k, v := range l.hits {
			if !now.Before(v.end) {
				delete(l.hits, k)
			}
		}
	}
	ms := now.UnixMilli()
	start := time.UnixMilli(ms - ms%lim.window.Milliseconds())
	w := l.hits[key]
	if w == nil || !w.start.Equal(start) {
		w = &localWindow{start: start, end: start.Add(lim.window)}
		l.hits[key] = w
	}
	w.n++
	return w.n <= lim.n
}

// Sign-in backoff. Failed sign-ins are counted per account and client
// address together (addressKey: the address, or an IPv6 /64), so someone
// guessing a password from their own address slows only themselves: the
// account's owner, signing in from elsewhere, is not held up. The first
// loginFreeFailures failures in a row cost nothing; after that each attempt
// waits loginBackoffBase, doubling with each further failure up to
// loginBackoffMax. A successful sign-in from that address clears its count;
// failures are otherwise forgotten loginFailureMemory after the last one.
// Accounts that do not exist are counted the same way, so the answers never
// say whether an account exists.
const (
	loginFreeFailures  = 5
	loginBackoffBase   = 30 * time.Second
	loginBackoffMax    = 15 * time.Minute
	loginFailureMemory = 24 * time.Hour
)

// loginBackoff is how long to wait after n failures in a row.
func loginBackoff(n int) time.Duration {
	if n < loginFreeFailures {
		return 0
	}
	d := loginBackoffBase
	for i := loginFreeFailures; i < n; i++ {
		d *= 2
		if d >= loginBackoffMax {
			return loginBackoffMax
		}
	}
	return d
}

// loginSubject is the account and address a sign-in backoff counts.
func loginSubject(account string, r *http.Request) string {
	return account + "\x00" + addressKey(r)
}

// loginWait is how long the account must wait before another sign-in from
// this address, or zero.
func (s *Server) loginWait(ctx context.Context, account, subject string) (time.Duration, error) {
	n, last, now, err := s.Store.Failures(ctx, "login-fail", subject, loginFailureMemory)
	if err != nil {
		return 0, err
	}
	var wait time.Duration
	if d := loginBackoff(n); d > 0 {
		wait = max(wait, last.Add(d).Sub(now))
	}
	total, err := s.Store.RateLimitCount(ctx, "login-account-fail", account, limitAccountFailures.window)
	if err != nil {
		return 0, err
	}
	if total >= limitAccountFailures.n && !s.knownAddress(ctx, subject) {
		win := limitAccountFailures.window.Milliseconds()
		end := time.UnixMilli(now.UnixMilli() - now.UnixMilli()%win + win)
		wait = max(wait, end.Sub(now))
	}
	return wait, nil
}

// loginFailed counts a failed sign-in and records in the audit log when it
// starts or lengthens a backoff, and when the account reaches its cap.
func (s *Server) loginFailed(r *http.Request, actor store.Actor, account, subject string) {
	ctx := r.Context()
	n, _, err := s.Store.RecordFailure(ctx, "login-fail", subject, loginFailureMemory)
	if err != nil {
		s.Log.Error("counting a failed sign-in", "err", err)
	} else if d := loginBackoff(n); d > 0 {
		s.Log.Info("sign-in backoff", "failures", n, "wait", d)
		_ = s.Store.Audit(ctx, actor, "auth.login_backoff", "user", "", map[string]any{"failures": n, "wait_seconds": int(d.Seconds())})
	}
	total, err := s.Store.RateLimitHit(ctx, "login-account-fail", account, limitAccountFailures.window)
	if err != nil {
		s.Log.Error("counting a failed sign-in", "err", err)
	} else if total == limitAccountFailures.n {
		s.Log.Warn("sign-in failures for one account reached the cap", "cap", limitAccountFailures.n, "window", limitAccountFailures.window)
		_ = s.Store.Audit(ctx, actor, "auth.login_locked", "user", "", map[string]any{"failures": total, "window_seconds": int(limitAccountFailures.window.Seconds())})
	}
}
