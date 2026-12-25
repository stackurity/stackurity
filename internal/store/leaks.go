package store

// Leaked keys: keys, tokens and passwords collectors found written in an
// asset's files (migration 0085). The value never reaches the server; a
// leak holds where it is, a fingerprint and a masked preview.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stackurity/stackurity/internal/collect/leaks"
	"github.com/stackurity/stackurity/internal/model"
	"github.com/stackurity/stackurity/internal/risk"
)

// Leak is one leaked key as stored.
type Leak struct {
	ID             int64      `json:"id"`
	AssetID        int64      `json:"asset_id"`
	AssetName      string     `json:"asset_name"`
	AssetKind      string     `json:"asset_kind"`
	CollectorID    string     `json:"collector_id"`
	Fingerprint    string     `json:"fingerprint"`
	Path           string     `json:"path"`
	Line           int        `json:"line"`
	Rule           string     `json:"rule"`
	Title          string     `json:"title"`
	Name           string     `json:"name"`
	Preview        string     `json:"preview"`
	Severity       string     `json:"severity"`
	Exposure       string     `json:"exposure"`
	Status         string     `json:"status"`
	Resolution     string     `json:"resolution"`
	ResolutionNote string     `json:"resolution_note"`
	ResolvedBy     *int64     `json:"resolved_by"`
	FirstSeen      time.Time  `json:"first_seen"`
	LastSeen       time.Time  `json:"last_seen"`
	ResolvedAt     *time.Time `json:"resolved_at"`
	// Who owns the rotation: a person and/or a team (POST /leaks/{id}/assign),
	// and, when nobody is assigned, the asset's owner team.
	AssigneeUserID *int64 `json:"assignee_user_id"`
	AssigneeEmail  string `json:"assignee_email"`
	AssigneeTeamID *int64 `json:"assignee_team_id"`
	AssigneeTeam   string `json:"assignee_team"`
	AssetOwnerTeam string `json:"asset_owner_team"`
	// DueAt is when the key should be rotated by (LeakDueDays), nil for low
	// leaks; Overdue says it is past and the key is not rotated, or was
	// found again after it was.
	DueAt   *time.Time `json:"due_at"`
	Overdue bool       `json:"overdue"`
	// "I've rotated it": when, by whom and a note. The leak stays open until
	// a complete scan no longer sees the key.
	RotatedAt     *time.Time `json:"rotated_at"`
	RotatedBy     *int64     `json:"rotated_by"`
	RotatedByName string     `json:"rotated_by_name"`
	RotationNote  string     `json:"rotation_note"`
	// State is what people see (LeakState*): needs_rotation, waiting_check,
	// still_found, verified_gone, removed_not_rotated or dismissed.
	State string `json:"state"`
	// ValueSignals are what the collector's value check read in the value
	// (placeholder, test_mode_key, checksum_invalid...), with the version
	// of its rules; empty from collectors before it.
	ValueChecker string   `json:"value_checker"`
	ValueSignals []string `json:"value_signals"`
	// The latest second check verdict, as SecondCheck.
	RecheckVerdict string     `json:"-"`
	RecheckReason  string     `json:"-"`
	RecheckChecker string     `json:"-"`
	RecheckAt      *time.Time `json:"-"`
	// Why says in one line why the leak has its severity and what to do,
	// from where the file is (LeakWhy).
	Why string `json:"why" db:"-"`
	// SecondCheck is the latest verdict of the independent second check
	// (confirmed, likely_false_positive, fixed, could_not_check), with its
	// reason; nil until it has run.
	SecondCheck *RecheckVerdict `json:"second_check" db:"-"`
}

// Reasons a leak is graded as it is. Every place a leak is shown (the
// dashboard, alerts, the API and MCP) takes its line from LeakWhy, so they
// say the same thing.
const (
	whyServed = "The web server may send this file to anyone who asks for it (e.g. /.env). " +
		"Rotate the key and move the file out of the document root."
	whyRepository = "Committed to the repository: everyone with access to it, and every clone, has the key. " +
		"Rotate it; deleting the file does not remove it from history."
	whyGitHistory = "Deleted from the repository's files, but still in an earlier version of one in its Git history: " +
		"everyone with access to the repository, and every clone, can still read the key. Rotate it. " +
		"Rewriting the history removes it from the repository, not from clones already made."
	whyImage = "Built into the container image: anyone who can pull the image has the key. " +
		"Rotate it and pass it to the container when it starts instead."
	whyWorldReadable = "In a configuration file every account on this server can read. " +
		"Restrict it to the application's user (chmod 640)."
	whyConfig = "Kept in the application's configuration file, where keys belong. " +
		"Listed so you know where this key lives when you rotate it."
	whyCode = "Written into the application's code, so it is in its repository too. Move it to configuration and rotate it."
	// whyAIConfig is an AI provider's key kept in a configuration file:
	// where it belongs, but graded medium rather than low (leaks.Grade).
	whyAIConfig = "An AI provider's key, kept in the application's configuration file where keys belong. " +
		"Graded medium, not low: stolen AI keys are resold and run up bills within hours. " +
		"Keep the file readable only by the application's user, set a spending limit with the provider, and rotate the key by its date."
)

// LeakWhy is the one-line reason for a leak's severity: what its exposure,
// the kind of asset and the file mean, and what to do. aiConfig is an AI
// provider's key in a configuration file (leaks.AIKeptInConfig).
func LeakWhy(assetKind, exposure, severity string, aiConfig bool) string {
	switch {
	case exposure == model.ExposureServed:
		return whyServed
	case exposure == model.ExposureGitHistory:
		return whyGitHistory
	case assetKind == string(model.AssetRepository):
		return whyRepository
	case assetKind == string(model.AssetImage) || assetKind == string(model.AssetWorkload):
		return whyImage
	// The agent grades a key in a configuration file low, or medium when
	// every account can read it; a key written into code keeps its own
	// severity, whatever the file's mode.
	case severity == "low":
		return whyConfig
	case severity == "medium" && exposure == model.ExposureWorldReadable:
		return whyWorldReadable
	case severity == "medium" && aiConfig:
		return whyAIConfig
	}
	return whyCode
}

func withWhy(ls []Leak) {
	for i := range ls {
		ls[i].fill()
	}
}

// fill sets what is derived from the stored columns.
func (l *Leak) fill() {
	l.Why = LeakWhy(l.AssetKind, l.Exposure, l.Severity, leaks.AIKeptInConfig(l.Rule, l.Name, l.Path))
	l.SecondCheck = latestVerdict(l.RecheckVerdict, l.RecheckReason, l.RecheckChecker, l.RecheckAt)
	if l.ValueSignals == nil {
		l.ValueSignals = []string{}
	}
}

// The states a leak is shown in. A rotated leak waits for a scan: a
// complete one that no longer sees the key verifies it gone; one that still
// sees it after the rotation shows it still found (the file still has it).
// A key a complete scan no longer sees that nobody marked rotated is
// removed_not_rotated: deleting a key from a file does not stop it working,
// so it is not shown as verified gone until someone says it was revoked.
const (
	LeakNeedsRotation     = "needs_rotation"
	LeakWaitingCheck      = "waiting_check"
	LeakStillFound        = "still_found"
	LeakVerifiedGone      = "verified_gone"
	LeakRemovedNotRotated = "removed_not_rotated"
	LeakDismissed         = "dismissed"
)

// LeakStatesText lists the values the state filter takes, for errors and
// API descriptions.
const LeakStatesText = "needs_rotation, waiting_check, still_found, verified_gone, removed_not_rotated, dismissed or overdue"

const leakStateSQL = `CASE WHEN l.resolution = 'dismissed' THEN 'dismissed'
	WHEN l.resolution = 'gone' AND l.rotated_at IS NULL THEN 'removed_not_rotated' WHEN l.resolution = 'gone' THEN 'verified_gone'
	WHEN l.rotated_at IS NULL THEN 'needs_rotation' WHEN l.last_seen > l.rotated_at THEN 'still_found' ELSE 'waiting_check' END`

// leakOverdueSQL: open, past its deadline, and not rotated (or found again
// after it was).
const leakOverdueSQL = `(l.status = 'open' AND l.due_at < now() AND (l.rotated_at IS NULL OR l.last_seen > l.rotated_at))`

const leakCols = `l.id, l.asset_id, a.name, a.kind, l.collector_id, l.fingerprint, l.path, l.line, l.rule, l.title, l.name,
	l.preview, l.severity, l.exposure, l.status, l.resolution, l.resolution_note, l.resolved_by, l.first_seen, l.last_seen, l.resolved_at,
	l.assignee_user_id, COALESCE(au.email, ''), l.assignee_team_id, COALESCE(ateam.name, ''), COALESCE(ot.name, ''),
	l.due_at, COALESCE(` + leakOverdueSQL + `, false), l.rotated_at, l.rotated_by, COALESCE(NULLIF(ru.name, ''), ru.email, ''), l.rotation_note,
	` + leakStateSQL + `, l.value_checker, l.value_signals, l.recheck_verdict, l.recheck_reason, l.recheck_checker, l.recheck_at`

const leakFrom = ` FROM leaks l JOIN assets a ON a.id = l.asset_id
	LEFT JOIN users au ON au.id = l.assignee_user_id LEFT JOIN teams ateam ON ateam.id = l.assignee_team_id
	LEFT JOIN teams ot ON ot.id = a.owner_team_id LEFT JOIN users ru ON ru.id = l.rotated_by`

// Default days to rotate a leaked key by severity, when the workspace has
// not set its own fix deadlines. Low leaks (keys kept in a configuration
// file, where they belong) have none.
var defaultLeakDueDays = map[string]int{"critical": 1, "high": 7, "medium": 30}

// LeakDueDays is how many days a leak of each severity has to be rotated:
// the risk policy's fix deadlines (critical P1, high P2, medium P3) when the
// workspace changed them from the defaults, otherwise 1, 7 and 30 days, as
// a leaked key is more urgent than most vulnerabilities. Low has none.
func LeakDueDays(p risk.Policy) map[string]int {
	def := risk.DefaultPolicy().SLA
	custom := false
	for _, pri := range []string{"P1", "P2", "P3"} {
		if p.SLA[pri].FixDays != def[pri].FixDays {
			custom = true
		}
	}
	if !custom {
		return defaultLeakDueDays
	}
	out := map[string]int{}
	for sev, pri := range map[string]string{"critical": "P1", "high": "P2", "medium": "P3"} {
		if d := p.SLA[pri].FixDays; d > 0 {
			out[sev] = d
		}
	}
	return out
}

// leakDueDaysTx reads the workspace's policy in the ingest transaction.
func leakDueDaysTx(ctx context.Context, tx pgx.Tx) (map[string]int, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, riskPolicyKey).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return defaultLeakDueDays, nil
	}
	if err != nil {
		return nil, err
	}
	p, err := decodeRiskPolicy(raw)
	if err != nil {
		return defaultLeakDueDays, nil
	}
	return LeakDueDays(p), nil
}

// historyRotatedNote is the resolution note of a leak in the Git history
// that was marked rotated. Every later scan still finds the old key there
// (only a rewrite removes it), so marking it rotated dismisses it, as a key
// already rotated is: no scan can verify it gone. No quotes: it is written
// into SQL.
const historyRotatedNote = "Rotated. The old key is still in the Git history, but no longer works."

// writeLeaks stores a batch's key scan: found leaks are added or seen
// again, and when the scan was complete the collector's open leaks on the
// asset it no longer saw are resolved as gone. A dismissed leak stays
// dismissed. found is the number of leaks in the batch; gone the number
// resolved.
func writeLeaks(ctx context.Context, tx pgx.Tx, assetID, collectionID int64, b *model.ObservationBatch) (found int, gone int64, err error) {
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE leaks_in (fingerprint text, path text, line int, rule text, title text,
		name text, preview text, severity text, exposure text, value_checker text, value_signals text[]) ON COMMIT DROP`); err != nil {
		return 0, 0, err
	}
	rows := make([][]any, 0, len(b.Leaks.Found))
	for _, l := range b.Leaks.Found {
		checker, signals := "", []string{}
		if l.ValueCheck != nil {
			checker = l.ValueCheck.Checker
			signals = append(signals, l.ValueCheck.Signals...)
		}
		rows = append(rows, []any{l.Fingerprint, l.Path, l.Line, l.Rule, l.Title, l.Name, l.Preview, l.Severity, l.Exposure, checker, signals})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"leaks_in"},
		[]string{"fingerprint", "path", "line", "rule", "title", "name", "preview", "severity", "exposure", "value_checker", "value_signals"},
		pgx.CopyFromRows(rows)); err != nil {
		return 0, 0, err
	}
	due, err := leakDueDaysTx(ctx, tx)
	if err != nil {
		return 0, 0, err
	}
	// The same value twice in one file is one leak: the first line wins,
	// and the most severe rule. Its deadline runs from when it was seen at
	// its severity: a new leak, one back after it was gone, or one raised
	// to a higher severity (the earlier deadline wins).
	if _, err := tx.Exec(ctx, `INSERT INTO leaks AS l (asset_id, collector_id, fingerprint, path, line, rule, title, name, preview,
			severity, exposure, value_checker, value_signals, first_seen, last_seen, last_collection_id, due_at)
		SELECT DISTINCT ON (fingerprint, path) $1, $2, fingerprint, path, line, rule, title, name, preview, severity, exposure,
		  value_checker, value_signals, $3, $3, $4,
		  $3::timestamptz + make_interval(days => NULLIF(CASE severity WHEN 'critical' THEN $5::int WHEN 'high' THEN $6::int
		    WHEN 'medium' THEN $7::int ELSE 0 END, 0))
		FROM leaks_in
		ORDER BY fingerprint, path, array_position(ARRAY['critical','high','medium','low'], severity), line
		ON CONFLICT (asset_id, collector_id, fingerprint, path) DO UPDATE SET
		  line = EXCLUDED.line, rule = EXCLUDED.rule, title = EXCLUDED.title, name = EXCLUDED.name, preview = EXCLUDED.preview,
		  severity = EXCLUDED.severity, exposure = EXCLUDED.exposure,
		  value_checker = EXCLUDED.value_checker, value_signals = EXCLUDED.value_signals,
		  due_at = CASE WHEN l.resolution = 'dismissed' THEN l.due_at WHEN l.resolution = 'gone' THEN EXCLUDED.due_at
		    ELSE LEAST(l.due_at, EXCLUDED.due_at) END,
		  last_seen = GREATEST(l.last_seen, EXCLUDED.last_seen), last_collection_id = EXCLUDED.last_collection_id,
		  status = CASE WHEN l.resolution = 'dismissed' THEN l.status
		    WHEN EXCLUDED.exposure = 'git_history' AND l.rotated_at IS NOT NULL THEN 'resolved' ELSE 'open' END,
		  resolution = CASE WHEN l.resolution = 'dismissed' THEN l.resolution
		    WHEN EXCLUDED.exposure = 'git_history' AND l.rotated_at IS NOT NULL THEN 'dismissed' ELSE '' END,
		  resolution_note = CASE WHEN l.resolution = 'dismissed' THEN l.resolution_note
		    WHEN EXCLUDED.exposure = 'git_history' AND l.rotated_at IS NOT NULL THEN '`+historyRotatedNote+`' ELSE '' END,
		  resolved_by = CASE WHEN l.resolution = 'dismissed' THEN l.resolved_by
		    WHEN EXCLUDED.exposure = 'git_history' AND l.rotated_at IS NOT NULL THEN l.rotated_by END,
		  resolved_at = CASE WHEN l.resolution = 'dismissed' THEN l.resolved_at
		    WHEN EXCLUDED.exposure = 'git_history' AND l.rotated_at IS NOT NULL THEN EXCLUDED.last_seen END`,
		assetID, b.Collector.ID, b.ObservedAt, collectionID, due["critical"], due["high"], due["medium"]); err != nil {
		return 0, 0, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO leak_scans (asset_id, collector_id, complete, reason, found, scanned_at,
		  history_checked, history_reason)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (asset_id, collector_id) DO UPDATE SET complete = EXCLUDED.complete, reason = EXCLUDED.reason,
		  found = EXCLUDED.found, scanned_at = EXCLUDED.scanned_at, history_checked = EXCLUDED.history_checked,
		  history_reason = EXCLUDED.history_reason`,
		assetID, b.Collector.ID, b.Leaks.Complete, b.Leaks.Reason, len(b.Leaks.Found), b.ObservedAt,
		b.Leaks.HistoryChecked, b.Leaks.HistoryReason); err != nil {
		return 0, 0, err
	}
	if b.Leaks.Complete {
		// A leak found only in the Git history is gone only when this scan
		// read the whole history too: one that did not (turned off, a
		// limit, a failed fetch) proves nothing about it.
		tag, err := tx.Exec(ctx, `UPDATE leaks SET status = 'resolved', resolution = 'gone', resolved_at = $3
			WHERE asset_id = $1 AND collector_id = $2 AND status = 'open' AND last_collection_id IS DISTINCT FROM $4
			  AND (exposure <> 'git_history' OR $5)`,
			assetID, b.Collector.ID, b.ObservedAt, collectionID, b.Leaks.HistoryChecked)
		if err != nil {
			return 0, 0, err
		}
		gone = tag.RowsAffected()
	}
	return len(b.Leaks.Found), gone, nil
}

// LeakFilter selects leaks. Status is open (the default), resolved or all;
// Severity is one severity or several, comma-separated. State is one of the
// LeakState values, or overdue, and implies its status. AssigneeUser and
// AssigneeTeam pick an owner; Unassigned leaks with neither.
type LeakFilter struct {
	AssetID      int64
	Status       string
	Severity     string
	State        string
	AssigneeUser int64
	AssigneeTeam int64
	Unassigned   bool
	// SecondCheck is one verdict or several, comma-separated, or
	// unchecked (VerdictUnchecked) for leaks not checked yet.
	SecondCheck string
	Page
}

func (f LeakFilter) where() (*where, error) {
	w := &where{}
	status := f.Status
	if f.State != "" && status == "" {
		status = "all"
	}
	switch status {
	case "", "open":
		w.add("l.status = ?", "open")
	case "resolved":
		w.add("l.status = ?", "resolved")
	case "all":
	default:
		return nil, fmt.Errorf("status must be open, resolved or all: %w", ErrInvalid)
	}
	switch f.State {
	case "":
	case "overdue":
		w.conds = append(w.conds, leakOverdueSQL)
	case LeakNeedsRotation, LeakWaitingCheck, LeakStillFound, LeakVerifiedGone, LeakRemovedNotRotated, LeakDismissed:
		w.add("("+leakStateSQL+") = ?", f.State)
	default:
		return nil, fmt.Errorf("state must be %s: %w", LeakStatesText, ErrInvalid)
	}
	if f.Severity != "" {
		w.add("l.severity = ANY(?)", strings.Split(f.Severity, ","))
	}
	if f.AssetID > 0 {
		w.add("l.asset_id = ?", f.AssetID)
	}
	if f.AssigneeUser > 0 {
		w.add("l.assignee_user_id = ?", f.AssigneeUser)
	}
	if f.AssigneeTeam > 0 {
		w.add("l.assignee_team_id = ?", f.AssigneeTeam)
	}
	if f.Unassigned {
		w.conds = append(w.conds, "l.assignee_user_id IS NULL AND l.assignee_team_id IS NULL")
	}
	if f.SecondCheck != "" {
		if err := ValidVerdictFilter(f.SecondCheck); err != nil {
			return nil, err
		}
		verdictCond(w, "l", f.SecondCheck)
	}
	return w, nil
}

// ListLeaks lists leaks, most severe first.
func (s *Store) ListLeaks(ctx context.Context, f LeakFilter) ([]Leak, int64, error) {
	w, err := f.where()
	if err != nil {
		return nil, 0, err
	}
	p := f.Page.norm()
	rows, err := s.Pool.Query(ctx, `SELECT `+leakCols+`, count(*) OVER ()`+leakFrom+w.sql()+
		fmt.Sprintf(` ORDER BY l.status DESC, array_position(ARRAY['critical','high','medium','low'], l.severity), l.first_seen DESC, l.id
		LIMIT %d OFFSET %d`, p.Limit, p.Offset), w.args...)
	if err != nil {
		return nil, 0, err
	}
	type counted struct {
		Leak
		Total int64
	}
	page, err := pgx.CollectRows(rows, pgx.RowToStructByPos[counted])
	if err != nil {
		return nil, 0, err
	}
	out := make([]Leak, len(page))
	var total int64
	for i, c := range page {
		out[i], total = c.Leak, c.Total
	}
	withWhy(out)
	return out, total, nil
}

// GetLeak returns one leak.
func (s *Store) GetLeak(ctx context.Context, id int64) (*Leak, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+leakCols+leakFrom+` WHERE l.id = $1`, id)
	if err != nil {
		return nil, err
	}
	l, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Leak])
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	l.fill()
	return &l, err
}

// LeakSummary counts leaks by what needs doing, for the summary strip,
// the Fixes page and the dashboard. Severity, when set, limits every count
// (critical,high for what needs action).
type LeakSummary struct {
	NeedsRotation  int64 `json:"needs_rotation"`
	StillFound     int64 `json:"still_found"`
	Overdue        int64 `json:"overdue"`
	WaitingCheck   int64 `json:"waiting_check"`
	VerifiedGone30 int64 `json:"verified_gone_30d"`
	// RemovedNotRotated30 left the file in the last 30 days without being
	// marked rotated: gone from the file, maybe still working.
	RemovedNotRotated30 int64 `json:"removed_not_rotated_30d"`
	Unassigned          int64 `json:"unassigned"`
	// LikelyFalsePositive counts open leaks the second check found likely
	// not to be real keys; they are in the counts above too.
	LikelyFalsePositive int64 `json:"likely_false_positive"`
}

// SummariseLeaks counts the leaks a filter's asset and severity select.
func (s *Store) SummariseLeaks(ctx context.Context, f LeakFilter) (LeakSummary, error) {
	w, err := LeakFilter{Status: "all", AssetID: f.AssetID, Severity: f.Severity}.where()
	if err != nil {
		return LeakSummary{}, err
	}
	var out LeakSummary
	err = s.Pool.QueryRow(ctx, `SELECT
		  count(*) FILTER (WHERE l.status = 'open' AND l.rotated_at IS NULL),
		  count(*) FILTER (WHERE l.status = 'open' AND l.last_seen > l.rotated_at),
		  count(*) FILTER (WHERE `+leakOverdueSQL+`),
		  count(*) FILTER (WHERE l.status = 'open' AND l.last_seen <= l.rotated_at),
		  count(*) FILTER (WHERE l.resolution = 'gone' AND l.rotated_at IS NOT NULL AND l.resolved_at > now() - interval '30 days'),
		  count(*) FILTER (WHERE l.resolution = 'gone' AND l.rotated_at IS NULL AND l.resolved_at > now() - interval '30 days'),
		  count(*) FILTER (WHERE l.status = 'open' AND l.assignee_user_id IS NULL AND l.assignee_team_id IS NULL),
		  count(*) FILTER (WHERE l.status = 'open' AND l.recheck_verdict = 'likely_false_positive')
		FROM leaks l JOIN assets a ON a.id = l.asset_id`+w.sql()+andMerged(w), w.args...).
		Scan(&out.NeedsRotation, &out.StillFound, &out.Overdue, &out.WaitingCheck, &out.VerifiedGone30, &out.RemovedNotRotated30, &out.Unassigned,
			&out.LikelyFalsePositive)
	return out, err
}

func andMerged(w *where) string {
	if len(w.conds) == 0 {
		return " WHERE a.merged_into IS NULL"
	}
	return " AND a.merged_into IS NULL"
}

// AssignLeak sets a leak's owner: a nil id leaves that part unchanged, 0
// clears it (as POST /findings/{id}/actions assign does).
func (s *Store) AssignLeak(ctx context.Context, id int64, user, team *int64) (*Leak, error) {
	if user == nil && team == nil {
		return nil, fmt.Errorf("user_id or team_id is required: %w", ErrInvalid)
	}
	tag, err := s.Pool.Exec(ctx, `UPDATE leaks SET
		assignee_user_id = CASE WHEN $2::bigint IS NULL THEN assignee_user_id WHEN $2 = 0 THEN NULL ELSE $2 END,
		assignee_team_id = CASE WHEN $3::bigint IS NULL THEN assignee_team_id WHEN $3 = 0 THEN NULL ELSE $3 END
		WHERE id = $1`, id, user, team)
	if err != nil {
		if isForeignKey(err) {
			return nil, fmt.Errorf("no such user or team: %w", ErrInvalid)
		}
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.GetLeak(ctx, id)
}

// MarkLeakRotated records "I've revoked it and issued a new one" on an open
// leak. It stays open: a complete scan that no longer sees the key resolves
// it as gone; one that still sees it shows it still found. A leak found only
// in the Git history is dismissed at once, with a note saying so: a scan will
// always see the old key there, so no scan can verify it gone.
//
// A leak already removed from its file without being marked rotated
// (removed_not_rotated) can be marked once too: it stays resolved and is
// then verified gone, since the scan already saw the file without it, and
// its second check runs again so its reason stops saying nobody did.
func (s *Store) MarkLeakRotated(ctx context.Context, id int64, userID *int64, note string) (*Leak, error) {
	tag, err := s.Pool.Exec(ctx, `UPDATE leaks SET rotated_at = now(), rotated_by = $2, rotation_note = $3,
		  status = CASE WHEN status = 'open' AND exposure = 'git_history' THEN 'resolved' ELSE status END,
		  resolution = CASE WHEN status = 'open' AND exposure = 'git_history' THEN 'dismissed' ELSE resolution END,
		  resolution_note = CASE WHEN status = 'open' AND exposure = 'git_history' THEN '`+historyRotatedNote+`' ELSE resolution_note END,
		  resolved_by = CASE WHEN status = 'open' AND exposure = 'git_history' THEN $2 ELSE resolved_by END,
		  resolved_at = CASE WHEN status = 'open' AND exposure = 'git_history' THEN now() ELSE resolved_at END,
		  recheck_at = CASE WHEN status = 'open' THEN recheck_at END
		WHERE id = $1 AND (status = 'open' OR (resolution = 'gone' AND rotated_at IS NULL))`, id, userID, note)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.GetLeak(ctx, id); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("only an open leak, or one removed from its file and not yet marked rotated, can be marked rotated: %w", ErrConflict)
	}
	return s.GetLeak(ctx, id)
}

// DismissLeak marks a leak dismissed (a test key kept on purpose, or one
// already rotated): it stays dismissed whatever later scans see.
func (s *Store) DismissLeak(ctx context.Context, id int64, userID *int64, note string) (*Leak, error) {
	tag, err := s.Pool.Exec(ctx, `UPDATE leaks SET status = 'resolved', resolution = 'dismissed', resolution_note = $2,
		resolved_by = $3, resolved_at = now() WHERE id = $1`, id, note, userID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.GetLeak(ctx, id)
}

// UndismissLeak opens a dismissed leak again. One resolved as gone stays
// resolved: only a scan can say it is back.
func (s *Store) UndismissLeak(ctx context.Context, id int64) (*Leak, error) {
	l, err := s.GetLeak(ctx, id)
	if err != nil {
		return nil, err
	}
	if l.Resolution != "dismissed" {
		return nil, fmt.Errorf("only a dismissed leak can be opened again: %w", ErrConflict)
	}
	if _, err := s.Pool.Exec(ctx, `UPDATE leaks SET status = 'open', resolution = '', resolution_note = '', resolved_by = NULL,
		resolved_at = NULL WHERE id = $1 AND resolution = 'dismissed'`, id); err != nil {
		return nil, err
	}
	return s.GetLeak(ctx, id)
}

// LeakAssets returns the assets of the given leaks, for role checks on
// project grants.
func (s *Store) LeakAssets(ctx context.Context, ids ...int64) ([]int64, error) {
	rows, err := s.Pool.Query(ctx, `SELECT DISTINCT asset_id FROM leaks WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

// leakValueSignalsSQL are the value check's signals that say a key is not
// real; a likely false positive with one of them raises no alert.
const leakValueSignalsSQL = `ARRAY['known_sample', 'placeholder', 'low_entropy', 'test_mode_key', 'checksum_invalid']::text[]`

// maxLeakDetail bounds the titles and files an incident's detail lists.
const maxLeakDetail = 10

// leakProblems is one incident per asset with open critical or high
// leaks. Medium and low leaks are listed, never alerted on.
//
// A leak the second check found likely not a real key because of its value
// (a published sample, a placeholder, a too-regular value, a test-mode key,
// a token whose checksum does not match: leakValueSignalsSQL) raises no
// alert unless the web server may send its file: it stays listed. One that
// is likely a false positive only because of its file (a test or docs
// file) still alerts: real keys end up there too. The check runs right
// after the batch is stored (Store.AfterLeakScan), before the dispatcher
// reads this.
func (s *Store) leakProblems(ctx context.Context) ([]SystemIncident, error) {
	rows, err := s.Pool.Query(ctx, `SELECT a.id, a.name, a.kind, a.owner_team_id, a.environment,
		  count(*), count(*) FILTER (WHERE l.severity = 'critical'), count(*) FILTER (WHERE l.exposure = 'served'),
		  array_agg(DISTINCT l.title), (array_agg(l.path || ':' || l.line ORDER BY
		    array_position(ARRAY['critical','high'], l.severity), l.path, l.line))[1:$1],
		  (array_agg(l.exposure ORDER BY l.exposure = 'served' DESC, array_position(ARRAY['critical','high'], l.severity)))[1],
		  (array_agg(l.severity ORDER BY l.exposure = 'served' DESC, array_position(ARRAY['critical','high'], l.severity)))[1]
		FROM leaks l JOIN assets a ON a.id = l.asset_id
		WHERE l.status = 'open' AND l.severity IN ('critical', 'high') AND a.merged_into IS NULL
		  AND (l.recheck_verdict <> 'likely_false_positive' OR l.exposure = 'served'
		    OR NOT l.value_signals && `+leakValueSignalsSQL+`)
		GROUP BY a.id ORDER BY a.id`, maxLeakDetail)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SystemIncident
	for rows.Next() {
		var id int64
		var name, kind, env string
		var team *int64
		var n, critical, served int
		var titles, files []string
		var exposure, severity string
		if err := rows.Scan(&id, &name, &kind, &team, &env, &n, &critical, &served, &titles, &files, &exposure, &severity); err != nil {
			return nil, err
		}
		sort.Strings(titles)
		if len(titles) > maxLeakDetail {
			titles = titles[:maxLeakDetail]
		}
		title := fmt.Sprintf("%d leaked keys on %s", n, name)
		if n == 1 {
			title = titles[0] + " leaked on " + name
		}
		pri := "P2"
		if critical > 0 {
			pri = "P1"
		}
		det := map[string]any{"asset_id": id, "asset_name": name, "asset_kind": kind, "count": n, "critical": critical,
			"served": served, "titles": titles, "files": files, "why": LeakWhy(kind, exposure, severity, false)}
		if env != "" {
			det["environments"] = []string{env}
		}
		out = append(out, SystemIncident{Kind: "leak", Key: fmt.Sprintf("asset:%d", id), OwnerTeamID: team, Title: title,
			Priority: pri, Detail: det})
	}
	return out, rows.Err()
}

// LeakScan is the last key scan one collector made of an asset.
type LeakScan struct {
	CollectorID string    `json:"collector_id"`
	Complete    bool      `json:"complete"`
	Reason      string    `json:"reason"`
	Found       int       `json:"found"`
	ScannedAt   time.Time `json:"scanned_at"`
	// HistoryChecked: the scan also read every earlier version of the
	// files (a repository's Git history); HistoryReason says why not.
	HistoryChecked bool   `json:"history_checked"`
	HistoryReason  string `json:"history_reason"`
}

// LeakScans returns the last key scan of an asset by each collector. None
// means the asset's files were never scanned for keys, which is not the
// same as no leaks.
func (s *Store) LeakScans(ctx context.Context, assetID int64) ([]LeakScan, error) {
	rows, err := s.Pool.Query(ctx, `SELECT collector_id, complete, reason, found, scanned_at, history_checked, history_reason FROM leak_scans
		WHERE asset_id = $1 ORDER BY collector_id`, assetID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[LeakScan])
}

// LeakScannedAssets counts the assets whose files a collector has scanned
// for keys. None means no list of leaks is empty because the files are
// clean: nothing has looked yet.
func (s *Store) LeakScannedAssets(ctx context.Context) (int64, error) {
	var n int64
	err := s.Pool.QueryRow(ctx, `SELECT count(DISTINCT ls.asset_id) FROM leak_scans ls JOIN assets a ON a.id = ls.asset_id
		WHERE a.merged_into IS NULL`).Scan(&n)
	return n, err
}
