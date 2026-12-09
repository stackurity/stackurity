package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// This file holds what grouped notifications (urgent alerts, summaries,
// overdue alerts, "connected" messages) read: counts of findings by asset,
// priority and fix, rather than one row per incident.

// ClaimSummary records that a route's summary covering up to `to` has been
// planned. It succeeds only if the route still has the last summary time
// the caller read, so two replicas never plan the same summary twice.
func (s *Store) ClaimSummary(ctx context.Context, routeID int64, prev, to time.Time) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `UPDATE routes SET last_summary_at = $3 WHERE id = $1 AND last_summary_at = $2`, routeID, prev, to)
	return err == nil && tag.RowsAffected() == 1, err
}

// ClaimWeeklySummary is ClaimSummary for the weekly summary.
func (s *Store) ClaimWeeklySummary(ctx context.Context, routeID int64, prev, to time.Time) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `UPDATE routes SET last_weekly_summary_at = $3 WHERE id = $1 AND last_weekly_summary_at = $2`, routeID, prev, to)
	return err == nil && tag.RowsAffected() == 1, err
}

// HeldForRoute returns the ids of a route's held deliveries, which its
// next summary takes in, and how many of them the organisation's email
// limits held (the rest, its hourly limit).
func (s *Store) HeldForRoute(ctx context.Context, routeID int64) (ids []int64, byQuota int, err error) {
	rows, err := s.Pool.Query(ctx, `SELECT id, held_by = 'email_quota' FROM deliveries WHERE route_id = $1 AND status = 'held' ORDER BY id`, routeID)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var quota bool
		if err := rows.Scan(&id, &quota); err != nil {
			return nil, 0, err
		}
		ids = append(ids, id)
		if quota {
			byQuota++
		}
	}
	return ids, byQuota, rows.Err()
}

// NewAsset is an asset notifications have not described yet.
type NewAsset struct {
	ID          int64
	Name        string
	Environment string
	OwnerTeamID *int64
	Packages    int
	// Issues is how many active issues its first scan found.
	Issues int
	// Ready: its first complete collection has been evaluated (or it has
	// waited six hours, so a collector that never sends a complete batch
	// does not silence the asset for ever).
	Ready bool
}

// UnannouncedAssets returns the assets whose first scan has not been
// announced. A selftest asset is never announced: its findings stay
// first-scan backlog (BacklogFinding) until it is deleted.
func (s *Store) UnannouncedAssets(ctx context.Context) ([]NewAsset, error) {
	rows, err := s.Pool.Query(ctx, `SELECT a.id, a.name, a.environment, a.owner_team_id,
		  (SELECT count(*) FROM inventory i WHERE i.asset_id = a.id AND i.removed_at IS NULL)::int,
		  (SELECT count(*) FROM findings f WHERE f.asset_id = a.id AND `+activeFinding+`)::int,
		  (a.evaluated_at IS NOT NULL
		    AND EXISTS (SELECT 1 FROM collections c WHERE c.asset_id = a.id AND c.complete AND c.received_at <= a.evaluated_at)
		    AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.dedupe_key = 'evaluate:asset:' || a.id AND j.done_at IS NULL AND j.failed_at IS NULL))
		  OR a.created_at < now() - interval '6 hours'
		FROM assets a WHERE a.announced_at IS NULL AND a.merged_into IS NULL AND NOT a.plan_excluded AND NOT `+selftestAsset+`
		ORDER BY a.name LIMIT 5000`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[NewAsset])
}

// MarkAssetsAnnounced records that notifications have described the assets.
func (s *Store) MarkAssetsAnnounced(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.Pool.Exec(ctx, `UPDATE assets SET announced_at = now() WHERE id = ANY($1) AND announced_at IS NULL`, ids)
	return err
}

// IssueCount is a number of findings that share an asset, kind, priority,
// SOS and known-exploited flags and fix (action plan group).
type IssueCount struct {
	IncidentID  int64 // only for IncidentIssues
	AssetID     int64
	AssetName   string
	Environment string
	OwnerTeamID *int64
	Kind        string
	Priority    string
	SOS         bool
	KEV         bool
	FixGroup    string
	FixTitle    string // for fixed issues: the fix they were closed by
	Count       int
	// Backlog: the findings are part of their asset's first-scan backlog
	// (see BacklogFinding), which raises no alert of its own.
	Backlog bool
}

// IssueSet selects the findings CountIssues counts.
type IssueSet int

const (
	// IssuesNew: active findings first seen in [from, to) on assets that
	// were already announced (an asset's first scan is not "new issues"),
	// whose issue the asset did not already have (see sameIssue), once per
	// issue: of an issue's new findings only the most urgent counts. One
	// kernel CVE matches every installed kernel's packages (8 Dec 2026: 416
	// new kernel CVEs read as 884 new issues on one host).
	IssuesNew IssueSet = iota
	// IssuesFixed: findings fixed in [from, to): resolved because the
	// installed version changed or the component was removed, whose issue
	// the asset no longer has, once per issue.
	IssuesFixed
	// IssuesOverdue: active findings past their fix deadline now.
	IssuesOverdue
	// IssuesNewlyOverdue: active findings whose fix deadline fell in [from, to).
	IssuesNewlyOverdue
	// IssuesAckOverdue: new findings past their acknowledgement deadline.
	IssuesAckOverdue
	// IssuesRegressed: findings that came back after a fix in [from, to).
	IssuesRegressed
	// IssuesNoLongerAffected: findings closed in [from, to) with no fix,
	// because their advisory was withdrawn or changed.
	IssuesNoLongerAffected
)

const activeFinding = `f.status = 'open' AND f.state IN ('new', 'acknowledged', 'in_progress')`

// sameIssue matches another finding p of finding f's issue on the same
// asset. "Same issue" is per asset and advisory key (kind and key, e.g. one
// CVE), not per package: p may be on any package or version. Summaries
// count issues an asset gained or lost, not findings: an upgrade, a
// distribution release upgrade (most packages change version, many change
// name) or a second installed kernel moves an issue to new findings without
// the asset gaining or losing it. Counting findings, two back-to-back
// release upgrades of one host once reported about three times the issues
// it really gained and five times those it lost.
//
// Only an active p counts (see activeDuplicate): an issue suppressed,
// accepted or marked a false positive on one package is not one the asset
// has, so it hides neither a real new finding of it nor its fix elsewhere.
const sameIssue = `p.asset_id = f.asset_id AND p.kind = f.kind AND p.key = f.key AND p.id <> f.id AND p.verification <> 'rejected'`

// activeDuplicate is true when finding p was active (new, acknowledged or
// in progress) at time t: the state before its first workflow change at or
// after t (finding_events records from_state on every state change, by
// people, ignore rules and expiries), or its current state when there is
// none. A false positive is rejected and risk accepted together, so the
// state covers it; sameIssue also skips a p rejected now, so a false
// positive undone within the period is not counted as active at its start
// (an approximation that can only count more issues as new, never fewer).
func activeDuplicate(t string) string {
	return `COALESCE((SELECT e.from_state FROM finding_events e WHERE e.finding_id = p.id AND e.from_state <> '' AND e.at >= ` + t + `
	  ORDER BY e.at, e.id LIMIT 1), p.state) IN ('new', 'acknowledged', 'in_progress')`
}

// BacklogFinding is true for a finding f (on asset a) that is part of its
// asset's first-scan backlog: what an asset connected since 0.9 reported
// before its "connected" message, while it is not announced yet or since.
// A quiet first scan sends no urgent alert, Jira issue, escalation or
// overdue reminder for it; it is described once, in the connected message.
// An issue that came back after the asset was announced is not backlog.
const BacklogFinding = `(a.quiet_backlog AND (a.announced_at IS NULL
	OR (f.first_seen <= a.announced_at AND (f.regressed_at IS NULL OR f.regressed_at <= a.announced_at))))`

// CountIssues counts findings in a set, grouped for summaries.
func (s *Store) CountIssues(ctx context.Context, set IssueSet, from, to time.Time) ([]IssueCount, error) {
	cond, fix, title := "", "f.fix_group", "''"
	switch set {
	case IssuesNew:
		// Issues that came back are counted as regressed, not as new.
		cond = activeFinding + ` AND f.first_seen >= $1 AND f.first_seen < $2 AND a.announced_at IS NOT NULL AND f.first_seen > a.announced_at
			AND (f.regressed_at IS NULL OR f.regressed_at < $1)
			AND NOT EXISTS (SELECT 1 FROM findings p WHERE ` + sameIssue + `
			  AND p.first_seen < $1 AND (p.resolved_at IS NULL OR p.resolved_at >= $1) AND ` + activeDuplicate("$1") + `)
			AND NOT EXISTS (SELECT 1 FROM findings p WHERE ` + sameIssue + ` AND p.status = 'open' AND p.state IN ('new', 'acknowledged', 'in_progress')
			  AND p.first_seen >= $1 AND p.first_seen < $2 AND (p.regressed_at IS NULL OR p.regressed_at < $1)
			  AND (p.priority < f.priority OR p.priority = f.priority AND p.id < f.id))`
	case IssuesFixed:
		// Not when the asset still has the issue, and once per issue: an
		// issue whose findings were closed more than once in the period (an
		// upgrade passing through an intermediate version or release) is
		// counted on the oldest of them.
		cond = `f.status = 'resolved' AND f.resolved_at >= $1 AND f.resolved_at < $2 AND f.resolution_kind IN ('remediated', 'removed')
			AND NOT EXISTS (SELECT 1 FROM findings p WHERE ` + sameIssue + ` AND p.status = 'open' AND p.first_seen < $2
			  AND p.state IN ('new', 'acknowledged', 'in_progress'))
			AND NOT EXISTS (SELECT 1 FROM findings p WHERE ` + sameIssue + ` AND p.id < f.id AND p.status = 'resolved'
			  AND p.resolved_at >= $1 AND p.resolved_at < $2 AND p.resolution_kind IN ('remediated', 'removed'))`
		fix, title = "f.resolved_fix_group", "f.resolved_fix_title"
	case IssuesNoLongerAffected:
		cond = `f.status = 'resolved' AND f.resolved_at >= $1 AND f.resolved_at < $2 AND f.resolution_kind IN ('advisory_withdrawn', 'advisory_changed')`
	case IssuesOverdue:
		cond = activeFinding + ` AND f.fix_due < $2 AND $1::timestamptz IS NOT NULL AND NOT ` + BacklogFinding
	case IssuesNewlyOverdue:
		cond = activeFinding + ` AND f.fix_due >= $1 AND f.fix_due < $2 AND NOT ` + BacklogFinding
	case IssuesAckOverdue:
		cond = `f.status = 'open' AND f.state = 'new' AND f.ack_due < $2 AND $1::timestamptz IS NOT NULL AND NOT ` + BacklogFinding
	case IssuesRegressed:
		cond = `f.regressed_at >= $1 AND f.regressed_at < $2`
	default:
		return nil, fmt.Errorf("unknown issue set %d", set)
	}
	rows, err := s.Pool.Query(ctx, `SELECT 0::bigint, a.id, a.name, a.environment, a.owner_team_id, f.kind, f.priority, f.sos,
		  COALESCE((f.evidence->>'known_exploited')::boolean, false), `+fix+`, `+title+`, count(*)::int, `+BacklogFinding+`
		FROM findings f JOIN assets a ON a.id = f.asset_id AND a.merged_into IS NULL AND NOT a.plan_excluded
		WHERE `+cond+`
		GROUP BY 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13`, from, to)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[IssueCount])
}

// IncidentIssues counts the active findings of incidents, per incident,
// for urgent alerts.
func (s *Store) IncidentIssues(ctx context.Context, incidentIDs []int64) ([]IssueCount, error) {
	rows, err := s.Pool.Query(ctx, `SELECT f.incident_id, a.id, a.name, a.environment, a.owner_team_id, f.kind, f.priority, f.sos,
		  COALESCE((f.evidence->>'known_exploited')::boolean, false), f.fix_group, '', count(*)::int, `+BacklogFinding+`
		FROM findings f JOIN assets a ON a.id = f.asset_id AND a.merged_into IS NULL AND NOT a.plan_excluded
		WHERE f.incident_id = ANY($1) AND `+activeFinding+`
		GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 13`, incidentIDs)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[IssueCount])
}

// FixInfo is what notifications say about an action plan group.
type FixInfo struct {
	ID           string
	AssetID      int64
	AssetName    string
	Environment  string
	OwnerTeamID  *int64
	Kind         string
	Title        string
	FindingCount int
	SOS          bool
	TopPriority  string
	SortOrder    int
}

const fixInfoCols = `g.id, g.asset_id, a.name, a.environment, a.owner_team_id, g.kind, COALESCE(g.data->>'title', ''),
	COALESCE((g.data->>'finding_count')::int, 0), COALESCE((g.data->>'sos')::boolean, false),
	COALESCE(g.data->>'top_priority', 'P4'), g.sort_order`

// FixInfos returns the action plan groups with the given ids.
func (s *Store) FixInfos(ctx context.Context, ids []string) (map[string]FixInfo, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+fixInfoCols+` FROM fix_groups g JOIN assets a ON a.id = g.asset_id WHERE g.id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[FixInfo])
	if err != nil {
		return nil, err
	}
	out := make(map[string]FixInfo, len(list))
	for _, f := range list {
		out[f.ID] = f
	}
	return out, nil
}

// OpenFixes returns the action plan's groups that are something to do (not
// "no fix yet"), most urgent first; assetIDs limits them to some assets.
func (s *Store) OpenFixes(ctx context.Context, assetIDs []int64) ([]FixInfo, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+fixInfoCols+` FROM fix_groups g JOIN assets a ON a.id = g.asset_id
		WHERE g.kind <> 'no_fix' AND NOT a.plan_excluded AND ($1::bigint[] IS NULL OR g.asset_id = ANY($1)) ORDER BY g.sort_order LIMIT 20000`, assetIDs)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[FixInfo])
}

// OpenSystemIncidents returns open problems with collection, feeds,
// coverage and the platform, and leaked keys, for summaries.
func (s *Store) OpenSystemIncidents(ctx context.Context) ([]Incident, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+incidentCols+` FROM incidents i LEFT JOIN teams t ON t.id = i.owner_team_id
		WHERE i.status = 'open' AND i.kind IN ('feed', 'collection', 'coverage', 'platform', 'leak', 'config', 'code') ORDER BY i.priority, i.created_at LIMIT 1000`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Incident])
}

// SetIncidentEscalations records escalation levels in bulk, on the
// incidents and their open findings.
func (s *Store) SetIncidentEscalations(ctx context.Context, levels map[int64]int) error {
	if len(levels) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(levels))
	lv := make([]int32, 0, len(levels))
	for id, l := range levels {
		ids, lv = append(ids, id), append(lv, int32(l))
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE incidents i SET escalation_level = x.level
			FROM unnest($1::bigint[], $2::int[]) AS x(id, level) WHERE i.id = x.id`, ids, lv); err != nil {
			return err
		}
		// A first-scan backlog is not escalated (see BacklogFinding).
		// Locked in id order before they change (see SyncFindings): this
		// runs while an evaluation may.
		_, err := tx.Exec(ctx, `WITH l AS (SELECT f.id FROM findings f JOIN assets a ON a.id = f.asset_id
			  WHERE f.incident_id = ANY($1) AND f.status = 'open' AND NOT `+BacklogFinding+`
			  ORDER BY f.id FOR NO KEY UPDATE OF f)
			UPDATE findings f SET escalation_level = GREATEST(f.escalation_level, x.level), escalated_at = now()
			FROM unnest($1::bigint[], $2::int[]) AS x(id, level), assets a, l
			WHERE l.id = f.id AND f.incident_id = x.id AND f.status = 'open' AND a.id = f.asset_id AND NOT `+BacklogFinding, ids, lv)
		return err
	})
}

// IncidentsByID returns incidents by id, in no particular order.
func (s *Store) IncidentsByID(ctx context.Context, ids []int64) ([]Incident, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+incidentCols+` FROM incidents i LEFT JOIN teams t ON t.id = i.owner_team_id WHERE i.id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Incident])
}

// AssetsAnnounced returns the assets first described in [from, to), for
// summaries; Ready is always true.
func (s *Store) AssetsAnnounced(ctx context.Context, from, to time.Time) ([]NewAsset, error) {
	rows, err := s.Pool.Query(ctx, `SELECT a.id, a.name, a.environment, a.owner_team_id,
		  (SELECT count(*) FROM inventory i WHERE i.asset_id = a.id AND i.removed_at IS NULL)::int,
		  (SELECT count(*) FROM findings f WHERE f.asset_id = a.id AND `+activeFinding+`)::int, true
		FROM assets a WHERE a.announced_at >= $1 AND a.announced_at < $2 AND a.merged_into IS NULL AND NOT a.plan_excluded ORDER BY a.name LIMIT 5000`, from, to)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[NewAsset])
}

// MarkIncidentsNotified is MarkIncidentNotified for many incidents, each
// at its current priority.
func (s *Store) MarkIncidentsNotified(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.Pool.Exec(ctx, `UPDATE incidents SET notified_priority = priority, notified_at = now() WHERE id = ANY($1)`, ids)
	return err
}

// MarkResolvedNotifiedAll is MarkResolvedNotified for many incidents.
func (s *Store) MarkResolvedNotifiedAll(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.Pool.Exec(ctx, `UPDATE incidents SET resolved_notified = true WHERE id = ANY($1)`, ids)
	return err
}
