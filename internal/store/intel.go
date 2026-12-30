package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/stackurity/stackurity/internal/lifecycle"
	"github.com/stackurity/stackurity/internal/osv"
)

type Feed struct {
	Name        string     `json:"name"`
	Kind        string     `json:"kind"`
	Enabled     bool       `json:"enabled"`
	Auto        bool       `json:"auto"`
	RefreshMin  int64      `json:"refresh_minutes"`
	StaleMin    int64      `json:"stale_after_minutes"`
	Cursor      string     `json:"cursor"`
	Records     int64      `json:"records"`
	LastAttempt *time.Time `json:"last_attempt"`
	LastSuccess *time.Time `json:"last_success"`
	LastError   string     `json:"last_error"`
	LastChanged int        `json:"last_changed"`
	Stale       bool       `json:"stale"`
	// Ecosystems lists the ecosystem strings a vulnerability feed has
	// advisories for; nil until it is known.
	Ecosystems []string `json:"ecosystems,omitempty"`
}

const feedCols = `name, kind, enabled, auto, (extract(epoch FROM refresh)/60)::bigint, (extract(epoch FROM stale_after)/60)::bigint,
	cursor, records, last_attempt, last_success, last_error, last_changed,
	(last_success IS NULL OR last_success < now() - stale_after), ecosystems`

func (s *Store) ListFeeds(ctx context.Context) ([]Feed, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+feedCols+` FROM feeds ORDER BY kind, name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Feed])
}

func (s *Store) GetFeed(ctx context.Context, name string) (*Feed, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+feedCols+` FROM feeds WHERE name = $1`, name)
	if err != nil {
		return nil, err
	}
	f, err := pgx.CollectExactlyOneRow(rows, pgx.RowToAddrOfStructByPos[Feed])
	return f, notFound(err)
}

// EnsureFeed creates a feed if missing; existing settings are kept.
func (s *Store) EnsureFeed(ctx context.Context, name, kind string, refresh, staleAfter time.Duration) error {
	_, err := s.Pool.Exec(ctx, `INSERT INTO feeds (name, kind, refresh, stale_after) VALUES ($1, $2, $3, $4)
		ON CONFLICT (name) DO NOTHING`, name, kind, refresh, staleAfter)
	return err
}

// RetuneFeed moves a feed from old default intervals to new ones. A feed
// whose intervals were changed by hand keeps them.
func (s *Store) RetuneFeed(ctx context.Context, name string, oldRefresh, oldStale, refresh, staleAfter time.Duration) error {
	_, err := s.Pool.Exec(ctx, `UPDATE feeds SET refresh = $4, stale_after = $5
		WHERE name = $1 AND refresh = $2 AND stale_after = $3`, name, oldRefresh, oldStale, refresh, staleAfter)
	return err
}

func (s *Store) SetFeedEnabled(ctx context.Context, name string, enabled bool) error {
	tag, err := s.Pool.Exec(ctx, `UPDATE feeds SET enabled = $2 WHERE name = $1`, name, enabled)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// DueFeeds returns enabled feeds whose refresh interval has elapsed since
// the last attempt.
func (s *Store) DueFeeds(ctx context.Context) ([]Feed, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+feedCols+` FROM feeds
		WHERE enabled AND (last_attempt IS NULL OR last_attempt + refresh <= now())`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Feed])
}

// FeedAttempt records the start of a sync. A previous attempt that recorded
// no outcome (neither success nor error) was cut short, by a crash or kill of
// the server running it; that is recorded as the feed's error, so the feed
// shows as failing until this attempt succeeds.
func (s *Store) FeedAttempt(ctx context.Context, name string) error {
	_, err := s.Pool.Exec(ctx, `UPDATE feeds SET last_attempt = now(),
		last_error = CASE WHEN last_attempt IS NOT NULL AND last_error = '' AND (last_success IS NULL OR last_success < last_attempt)
		  THEN 'the sync started ' || to_char(last_attempt AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') || ' UTC was interrupted before it finished'
		  ELSE last_error END
		WHERE name = $1`, name)
	return err
}

func (s *Store) FeedResult(ctx context.Context, name, cursor string, changed int, runErr error) error {
	if runErr != nil {
		msg := runErr.Error()
		if len(msg) > 2000 {
			msg = msg[:2000]
		}
		_, err := s.Pool.Exec(ctx, `UPDATE feeds SET last_error = $2 WHERE name = $1`, name, msg)
		return err
	}
	_, err := s.Pool.Exec(ctx, `UPDATE feeds SET last_success = now(), last_error = '', cursor = $2, last_changed = $3,
		records = CASE
		  WHEN name LIKE 'osv:%' THEN (SELECT count(*) FROM advisories WHERE feed = $1)
		  WHEN name LIKE 'msrc:%' THEN (SELECT count(*) FROM advisories WHERE feed = $1 AND withdrawn IS NULL)
		  WHEN name LIKE 'releases:%' THEN (SELECT count(*) FROM package_releases WHERE source = $1 AND last_error = '')
		  ELSE records END
		WHERE name = $1`, name, cursor, changed)
	return err
}

// FeedWarning records a problem a successful sync worked around as the
// feed's last error, after FeedResult has recorded the success.
func (s *Store) FeedWarning(ctx context.Context, name, msg string) error {
	_, err := s.Pool.Exec(ctx, `UPDATE feeds SET last_error = $2 WHERE name = $1`, name, truncateText("warning: "+msg, 2000))
	return err
}

// UpdateFeedEcosystems records the ecosystems a vulnerability feed covers.
// A full sync replaces the list; an incremental one adds to it, reading the
// stored advisories of the base ecosystem when nothing is known yet.
func (s *Store) UpdateFeedEcosystems(ctx context.Context, name, base string, seen []string, replace bool) error {
	if seen == nil {
		seen = []string{}
	}
	if replace {
		_, err := s.Pool.Exec(ctx, `UPDATE feeds SET ecosystems = (SELECT COALESCE(array_agg(DISTINCT e ORDER BY e), '{}') FROM unnest($2::text[]) e)
			WHERE name = $1`, name, seen)
		return err
	}
	_, err := s.Pool.Exec(ctx, `UPDATE feeds SET ecosystems = CASE
		  WHEN ecosystems IS NULL THEN (SELECT COALESCE(array_agg(DISTINCT e ORDER BY e), '{}') FROM (
		    SELECT ecosystem AS e FROM advisory_packages WHERE base_ecosystem = $3 UNION SELECT unnest($2::text[])) x)
		  ELSE (SELECT array_agg(DISTINCT e ORDER BY e) FROM unnest(ecosystems || $2::text[]) e) END
		WHERE name = $1`, name, seen, base)
	return err
}

func (s *Store) SetFeedRecords(ctx context.Context, name string, n int64) error {
	_, err := s.Pool.Exec(ctx, `UPDATE feeds SET records = $2 WHERE name = $1`, name, n)
	return err
}

func truncateText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// AdvisoryMatch is a candidate advisory for one package.
type AdvisoryMatch struct {
	ID             string
	GroupKey       string
	Aliases        []string
	Summary        string
	SeverityLevel  string
	SeverityScore  *float32
	Withdrawn      *time.Time
	KnownExploited bool
	Feed           string
	Ecosystem      string
	Affected       osv.Affected
	// Upstream is the record's OSV "upstream" ids: for an Ubuntu USN, the
	// UBUNTU-CVE records it fixes.
	Upstream []string
}

// affectedJoin and affectedColumn read a package row's affected entry: from
// affected_values, or for a row written by an earlier version, from the row.
const (
	affectedJoin   = `LEFT JOIN affected_values v ON v.hash = p.affected_hash`
	affectedColumn = `COALESCE(v.affected, p.affected)`
)

// AdvisoriesFor returns the affected entries for a package in a base
// ecosystem whose ecosystem osv.MatchEcosystem matches to target (every
// entry when target is ""). Entries for other releases are skipped before
// their ranges are decoded: an Ubuntu kernel package has some 70,000
// entries across every release and channel, a few hundred megabytes once
// decoded, of which one release's are wanted.
//
// The rows come in stored order, which is the order the index on
// (base_ecosystem, name) returned them in before entries were read from
// affected_values. The matcher keeps the first record it meets among equals
// (the deciding record, the order of matched_ranges), so a join plan must
// not reorder them: the same stored data gives the same evidence.
func (s *Store) AdvisoriesFor(ctx context.Context, base, name, target string) ([]AdvisoryMatch, error) {
	rows, err := s.Pool.Query(ctx, `SELECT a.id, a.group_key, a.aliases, a.summary, a.severity_level, a.severity_score,
		a.withdrawn, a.known_exploited, a.feed, p.ecosystem, `+affectedColumn+`, a.upstream
		FROM advisory_packages p JOIN advisories a ON a.id = p.advisory_id
		`+affectedJoin+`
		WHERE p.base_ecosystem = $1 AND p.name = $2
		ORDER BY p.ctid`, base, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdvisoryMatch
	for rows.Next() {
		var m AdvisoryMatch
		var aff []byte
		if err := rows.Scan(&m.ID, &m.GroupKey, &m.Aliases, &m.Summary, &m.SeverityLevel, &m.SeverityScore,
			&m.Withdrawn, &m.KnownExploited, &m.Feed, &m.Ecosystem, &aff, &m.Upstream); err != nil {
			return nil, err
		}
		if target != "" && !osv.MatchEcosystem(m.Ecosystem, target) {
			continue
		}
		if err := json.Unmarshal(aff, &m.Affected); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

type Advisory struct {
	ID             string          `json:"id"`
	Feed           string          `json:"feed"`
	GroupKey       string          `json:"group_key"`
	Aliases        []string        `json:"aliases"`
	Summary        string          `json:"summary"`
	SeverityLevel  string          `json:"severity"`
	SeverityScore  *float32        `json:"score"`
	SeverityVector string          `json:"vector"`
	SeveritySource string          `json:"severity_source"`
	Published      *time.Time      `json:"published"`
	Modified       time.Time       `json:"modified"`
	Withdrawn      *time.Time      `json:"withdrawn"`
	Refs           json.RawMessage `json:"references"`
	KnownExploited bool            `json:"known_exploited"`
	FetchedAt      time.Time       `json:"fetched_at"`
}

// AdvisoryGroup returns every advisory with the given group key or id.
func (s *Store) AdvisoryGroup(ctx context.Context, key string) ([]Advisory, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id, feed, group_key, aliases, summary, severity_level, severity_score, severity_vector,
		severity_source, published, modified, withdrawn, refs, known_exploited, fetched_at
		FROM advisories WHERE group_key = $1 OR id = $1 ORDER BY id`, key)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Advisory])
}

// ReplaceKnownExploited swaps in the latest KEV catalogue and refreshes the
// advisory flags.
func (s *Store) ReplaceKnownExploited(ctx context.Context, rows [][]any) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM known_exploited`); err != nil {
			return err
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"known_exploited"},
			[]string{"cve", "vendor", "product", "name", "added", "due_date", "ransomware", "short_description"}, pgx.CopyFromRows(rows)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cve_first_seen (cve, first_seen, source)
			SELECT cve, now(), 'kev' FROM known_exploited ON CONFLICT (cve) DO NOTHING`); err != nil {
			return err
		}
		// Only the advisories whose flag changes are written (and locked):
		// rewriting every row each time left as many dead rows behind.
		_, err := tx.Exec(ctx, `UPDATE advisories a SET known_exploited = NOT a.known_exploited
			WHERE a.known_exploited <> EXISTS (
			SELECT 1 FROM known_exploited k WHERE k.cve = a.group_key OR k.cve = ANY(a.aliases))`)
		return err
	})
}

// EvalRow is an inventory row prepared for evaluation.
type EvalRow struct {
	InventoryID int64
	AssetID     int64
	ComponentID int64
	PurlKey     string
	Type        string
	Purl        string
	Version     string
	Confidence  string
	Evidence    map[string]string
	AssetStale  bool
	// RunningKernel comes from the host agent ("" when unknown).
	RunningKernel string
	// Modules is the asset's enabled dnf module streams (attribute
	// dnf_modules, "container-tools:ol8 nodejs:18"); nil when not reported.
	Modules *string
}

// EvalRows returns current inventory rows, optionally limited to components
// or one asset.
func (s *Store) EvalRows(ctx context.Context, componentIDs []int64, assetID int64) ([]EvalRow, error) {
	w := &where{}
	// An asset the plan leaves out (plan_excluded) is not evaluated: its
	// findings stay as they were, and nothing new is matched or alerted on.
	w.conds = append(w.conds, "i.removed_at IS NULL", "a.merged_into IS NULL", "NOT a.plan_excluded")
	if componentIDs != nil {
		w.add("i.component_id = ANY(?)", componentIDs)
	}
	if assetID > 0 {
		w.add("i.asset_id = ?", assetID)
	}
	rows, err := s.Pool.Query(ctx, `SELECT i.id, i.asset_id, i.component_id, c.purl_key, c.type, i.purl, i.version, i.confidence,
		i.evidence, a.collection_status = 'stale', COALESCE(a.attributes->>'kernel_running', ''), a.attributes->>'dnf_modules'
		FROM inventory i JOIN components c ON c.id = i.component_id JOIN assets a ON a.id = i.asset_id`+w.sql()+` ORDER BY i.component_id`, w.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EvalRow
	for rows.Next() {
		var r EvalRow
		var ev []byte
		if err := rows.Scan(&r.InventoryID, &r.AssetID, &r.ComponentID, &r.PurlKey, &r.Type, &r.Purl, &r.Version, &r.Confidence, &ev, &r.AssetStale, &r.RunningKernel, &r.Modules); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(ev, &r.Evidence)
		out = append(out, r)
	}
	return out, rows.Err()
}

// AssetOperatingSystems maps each asset with a current operating system row
// to "<endoflife.date product>|<version>" ("ubuntu|22.04").
func (s *Store) AssetOperatingSystems(ctx context.Context) (map[int64]string, error) {
	rows, err := s.Pool.Query(ctx, `SELECT i.asset_id, c.name, i.version FROM inventory i JOIN components c ON c.id = i.component_id
		WHERE i.removed_at IS NULL AND c.type = 'generic' AND i.evidence->>'kind' = 'operating-system' ORDER BY i.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var name, v string
		if err := rows.Scan(&id, &name, &v); err != nil {
			return nil, err
		}
		if p := OSProducts[name]; p != "" {
			out[id] = p + "|" + v
		}
	}
	return out, rows.Err()
}

// OSProducts maps os-release IDs to endoflife.date product names.
var OSProducts = lifecycle.OSProducts

// ComponentsOfTypes returns ids of components with current inventory whose
// purl type is in types.
func (s *Store) ComponentsOfTypes(ctx context.Context, types []string) ([]int64, error) {
	rows, err := s.Pool.Query(ctx, `SELECT c.id FROM components c WHERE c.type = ANY($1)
		AND EXISTS (SELECT 1 FROM inventory i WHERE i.component_id = c.id AND i.removed_at IS NULL)`, types)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

// InventoryProfile summarises what is installed so feeds can be enabled for
// exactly the ecosystems in use.
type InventoryProfile struct {
	Types   map[string]int64 // purl type -> rows
	Distros map[string]int64 // "deb:debian-12" -> rows
}

func (s *Store) InventoryProfile(ctx context.Context) (*InventoryProfile, error) {
	p := &InventoryProfile{Types: map[string]int64{}, Distros: map[string]int64{}}
	rows, err := s.Pool.Query(ctx, `SELECT c.type, COALESCE(substring(i.purl from '[?&]distro=([^&#]+)'), ''), count(*)
		FROM inventory i JOIN components c ON c.id = i.component_id WHERE i.removed_at IS NULL GROUP BY 1, 2`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t, d string
		var n int64
		if err := rows.Scan(&t, &d, &n); err != nil {
			return nil, err
		}
		p.Types[t] += n
		if d != "" {
			p.Distros[t+":"+d] += n
		}
	}
	return p, rows.Err()
}

// FindingInput is the matcher's desired state for one finding.
type FindingInput struct {
	Kind         string
	Key          string
	InventoryID  int64
	AssetID      int64
	ComponentID  int64
	Verification string
	Severity     string
	Score        *float32
	Title        string
	FixedVersion string
	Sources      []string
	Evidence     map[string]any
}

// SyncFindings makes the open findings for the evaluated inventory rows of
// the given kinds exactly match want: new ones are opened, existing ones
// refreshed (and reopened if they were resolved), and the rest resolved.
func (s *Store) SyncFindings(ctx context.Context, kinds []string, inventoryIDs []int64, want []FindingInput) (opened, resolved int64, err error) {
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE want_findings (
			kind text, key text, inventory_id bigint, asset_id bigint, component_id bigint, verification text,
			severity text, score real, title text, fixed_version text, sources text[], evidence jsonb) ON COMMIT DROP`); err != nil {
			return err
		}
		rows := make([][]any, 0, len(want))
		for _, f := range want {
			ev, _ := json.Marshal(f.Evidence)
			rows = append(rows, []any{f.Kind, f.Key, f.InventoryID, f.AssetID, f.ComponentID, f.Verification, f.Severity,
				f.Score, clipRunes(f.Title, MaxFindingTitle), f.FixedVersion, f.Sources, ev})
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"want_findings"},
			[]string{"kind", "key", "inventory_id", "asset_id", "component_id", "verification", "severity", "score", "title",
				"fixed_version", "sources", "evidence"}, pgx.CopyFromRows(rows)); err != nil {
			return err
		}
		// A temporary table has no statistics until it is analysed (autovacuum
		// never sees it), and the statements below all join it.
		if _, err := tx.Exec(ctx, `ANALYZE want_findings (kind, key, inventory_id, asset_id, component_id)`); err != nil {
			return err
		}
		// Lock the findings this transaction may change, in id order, before
		// changing any: the upsert, the ignore rules and the resolutions
		// below would otherwise lock them in whatever order they find them
		// (the upsert in the matcher's order), and a writer of the same rows
		// that locks them in id order (the priority pass, workflow actions)
		// could deadlock with it. That is the wanted findings (the upsert),
		// and the open ones on the evaluated rows and assets (ignore rules,
		// resolutions); rows the upsert inserts are new. NO KEY UPDATE is
		// the lock those statements take anyway.
		if _, err := tx.Exec(ctx, `SELECT f.id FROM findings f WHERE f.id IN (
			  SELECT o.id FROM findings o JOIN want_findings w ON w.inventory_id = o.inventory_id AND w.kind = o.kind AND w.key = o.key
			  UNION ALL
			  SELECT o.id FROM findings o WHERE o.status = 'open'
			    AND (o.inventory_id = ANY($1) OR o.asset_id IN (SELECT asset_id FROM want_findings)))
			ORDER BY f.id FOR NO KEY UPDATE`, inventoryIDs); err != nil {
			return err
		}
		// Findings detected again after being resolved are recorded before
		// the upsert reopens them, with the resolution they had.
		if _, err := tx.Exec(ctx, `INSERT INTO finding_events (workspace_id, finding_id, actor_type, actor_name, action, note, detail)
			SELECT f.workspace_id, f.id, 'system', 'matcher', 'reopened', 'detected again after it was resolved',
			  jsonb_build_object('resolved_at', f.resolved_at, 'resolution', f.resolution, 'resolution_kind', f.resolution_kind)
			FROM findings f JOIN want_findings w ON w.inventory_id = f.inventory_id AND w.kind = f.kind AND w.key = f.key
			WHERE f.status = 'resolved'`); err != nil {
			return err
		}
		// A second check stands only for the match it checked: when the
		// matcher's claim changes, the check is dropped and runs again.
		if _, err := tx.Exec(ctx, `DELETE FROM second_checks s USING findings f, want_findings w
			WHERE s.finding_id = f.id AND w.inventory_id = f.inventory_id AND w.kind = f.kind AND w.key = f.key
			  AND s.basis <> `+matchBasis("w")); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO findings AS f (kind, key, inventory_id, asset_id, component_id, verification, severity,
			score, title, fixed_version, sources, evidence)
			SELECT kind, key, inventory_id, asset_id, component_id, verification, severity, score, title, fixed_version, sources, evidence
			FROM want_findings
			ON CONFLICT (inventory_id, kind, key) DO UPDATE SET
			  -- A finding a person marked a false positive keeps verification
			  -- 'rejected'; the matcher's own value waits in verification_before.
			  verification = CASE WHEN f.verification_before <> '' THEN f.verification ELSE EXCLUDED.verification END,
			  verification_before = CASE WHEN f.verification_before <> '' THEN EXCLUDED.verification ELSE '' END,
			  severity = EXCLUDED.severity, score = EXCLUDED.score,
			  title = EXCLUDED.title, fixed_version = EXCLUDED.fixed_version, sources = EXCLUDED.sources,
			  evidence = EXCLUDED.evidence, last_seen = now(),
			  -- Fixed (the component was upgraded or removed) and back: regressed.
			  -- Work in progress before the fix is back to new.
			  regressed_at = CASE WHEN f.status = 'resolved' AND `+fixedByInventory("f")+` THEN now() ELSE f.regressed_at END,
			  state = CASE WHEN f.status = 'resolved' AND `+fixedByInventory("f")+` AND f.state = 'in_progress' THEN 'new' ELSE f.state END,
			  status = 'open', resolved_at = NULL, resolution = '', resolution_kind = '', resolution_detail = '{}'
			WHERE f.status = 'resolved'
			  OR CASE WHEN f.verification_before <> '' THEN f.verification_before ELSE f.verification END IS DISTINCT FROM EXCLUDED.verification
			  OR f.severity IS DISTINCT FROM EXCLUDED.severity OR f.fixed_version IS DISTINCT FROM EXCLUDED.fixed_version
			  OR f.sources IS DISTINCT FROM EXCLUDED.sources OR f.evidence IS DISTINCT FROM EXCLUDED.evidence
			  OR f.last_seen < now() - interval '1 hour'`)
		if err != nil {
			return err
		}
		opened = tag.RowsAffected()
		if err := markRegressed(ctx, tx); err != nil {
			return err
		}
		if err := carryDueFrom(ctx, tx); err != nil {
			return err
		}
		if _, err := applyExceptions(ctx, tx, 0, "f.asset_id IN (SELECT DISTINCT asset_id FROM want_findings)"); err != nil {
			return err
		}
		// The rest closes. Their inventory rows are installed (they were just
		// evaluated), so nothing on the asset changed: the advisory was
		// withdrawn or changed, or the row could not be evaluated. Each gets
		// the specific reason (see resolution.go); none is remediation.
		tag, err = tx.Exec(ctx, `WITH g AS (SELECT f.id, x.kind, x.resolution, x.detail
			FROM findings f JOIN inventory i ON i.id = f.inventory_id JOIN components c ON c.id = f.component_id
			`+closedByIntel()+`
			WHERE f.status = 'open' AND f.kind = ANY($1) AND f.inventory_id = ANY($2)
			AND NOT EXISTS (SELECT 1 FROM want_findings w WHERE w.inventory_id = f.inventory_id AND w.kind = f.kind AND w.key = f.key)),
			r AS (UPDATE findings f SET status = 'resolved', resolved_at = now(),
			resolution_kind = g.kind, resolution = g.resolution, resolution_detail = g.detail
			FROM g WHERE f.id = g.id
			RETURNING f.workspace_id, f.id, f.resolution, f.resolution_kind, f.resolution_detail)
			`+resolvedEvents, kinds, inventoryIDs)
		if err != nil {
			return err
		}
		resolved = tag.RowsAffected()
		return nil
	})
	return opened, resolved, err
}

// ResolveRemovedFindings closes findings whose inventory row is gone, saying
// why: fixed by a remediation plan or upgraded to another version
// (remediated), upgraded to a version that is still affected (superseded:
// the issue continues as the open finding on the new version), removed, or
// disappeared (Stackurity lost sight of the asset, so nothing was verified).
// The detail is the proof: the version before (from_version) and after
// (version, to_inventory_id), and the collection that saw it (collection_id,
// method, checked_at).
func (s *Store) ResolveRemovedFindings(ctx context.Context) (int64, error) {
	// Locked in id order before they change (see SyncFindings).
	tag, err := s.Pool.Exec(ctx, `WITH l AS (SELECT f.id FROM findings f JOIN inventory i ON i.id = f.inventory_id
		  WHERE f.status = 'open' AND i.removed_at IS NOT NULL ORDER BY f.id FOR NO KEY UPDATE OF f),
		g AS (SELECT f.id, ra.plan_id, ra.to_version, cur.version AS current, cur.id AS current_id, p.id AS successor,
		    fi.version AS from_version, pc.id AS collection_id, pc.method, pc.observed_at AS checked_at,
		    COALESCE(pc.absence_unverified, false) AS unverified
		  FROM l JOIN findings f ON f.id = l.id JOIN inventory fi ON fi.id = f.inventory_id
		  -- The collection that removed the row: it was written at the
		  -- removal time (Ingest, removeGone and the integration and
		  -- registry paths all use one time for both).
		  LEFT JOIN LATERAL (SELECT c.id, c.method, c.observed_at, c.absence_unverified FROM collections c
		    WHERE c.asset_id = f.asset_id AND c.observed_at = fi.removed_at
		    -- Only a complete (or absence-proving) collection removes rows.
		    ORDER BY (c.complete OR c.proves_absence) DESC, c.id DESC LIMIT 1) pc ON true
		  LEFT JOIN LATERAL (SELECT ra.plan_id, ra.to_version FROM remediation_actions ra
		    WHERE ra.inventory_id = f.inventory_id AND ra.status = 'verified' ORDER BY ra.verified_at DESC LIMIT 1) ra ON true
		  LEFT JOIN LATERAL (SELECT cur.id, cur.version FROM inventory cur
		    WHERE cur.asset_id = f.asset_id AND cur.component_id = f.component_id AND cur.removed_at IS NULL
		    ORDER BY cur.last_seen DESC LIMIT 1) cur ON true
		  -- The same issue open on the version now installed at the same
		  -- location: the upgrade left it affected.
		  LEFT JOIN LATERAL (SELECT p.id FROM findings p JOIN inventory pi ON pi.id = p.inventory_id AND pi.removed_at IS NULL
		    JOIN inventory fi ON fi.id = f.inventory_id AND fi.location = pi.location
		    WHERE `+twin+` AND p.status = 'open' ORDER BY p.id LIMIT 1) p ON true),
		r AS (UPDATE findings f SET status = 'resolved', resolved_at = now(),
		resolution_kind = CASE WHEN g.successor IS NOT NULL THEN 'superseded'
		  WHEN g.plan_id IS NOT NULL OR g.current IS NOT NULL THEN 'remediated'
		  WHEN g.unverified THEN 'disappeared' ELSE 'removed' END,
		resolution = CASE
		  WHEN g.successor IS NOT NULL THEN 'upgraded to ' || COALESCE(g.current, g.to_version, 'another version') ||
		    ', which is still affected (finding #' || g.successor || ')'
		  WHEN g.plan_id IS NOT NULL THEN 'fixed by remediation plan #' || g.plan_id || ' (upgraded to ' || g.to_version || ')'
		  WHEN g.current IS NOT NULL THEN 'upgraded to ' || g.current
		  WHEN g.unverified THEN 'disappeared: Stackurity can no longer see this asset, so the fix was not verified'
		  ELSE 'component no longer installed' END,
		resolution_detail = jsonb_strip_nulls(jsonb_build_object('plan_id', g.plan_id,
		  'version', COALESCE(g.current, g.to_version), 'successor', g.successor,
		  'from_version', g.from_version, 'to_inventory_id', g.current_id,
		  'collection_id', g.collection_id, 'method', g.method, 'checked_at', g.checked_at))
		FROM g WHERE g.id = f.id AND f.status = 'open'
		RETURNING f.workspace_id, f.id, f.resolution, f.resolution_kind, f.resolution_detail)
		`+resolvedEvents)
	return tag.RowsAffected(), err
}

// resolvedEvents records one 'resolved' event per row of r, the findings an
// UPDATE ... RETURNING workspace_id, id, resolution, resolution_kind,
// resolution_detail just resolved. The detail carries the kind and its facts.
const resolvedEvents = `INSERT INTO finding_events (workspace_id, finding_id, actor_type, actor_name, action, note, detail)
	SELECT workspace_id, id, 'system', 'matcher', 'resolved', resolution,
	  jsonb_build_object('resolution_kind', resolution_kind) || resolution_detail FROM r`

// Row coverage states (inventory.coverage). See docs/compatibility.md,
// "Coverage states".
const (
	CoverageAwaiting     = "awaiting"      // inventoried, not evaluated yet
	CoverageEvaluated    = "evaluated"     // matched against a vulnerability feed
	CoverageUnsupported  = "unsupported"   // no vulnerability source exists for it
	CoverageNotEvaluated = "not_evaluated" // a source exists but could not be used
)

// RowCoverage is the outcome of evaluating one inventory row.
type RowCoverage struct {
	InventoryID int64
	State       string // CoverageEvaluated, CoverageUnsupported or CoverageNotEvaluated
	Reason      string // why it was not evaluated, or how an evaluated row is reported
	Feed        string // the vulnerability feed it was matched against
	// FeedCursor and FeedLastSuccess are that feed's cursor and last
	// successful sync as the evaluation read them, at its start
	// (inventory_evaluations; the trust badge compares them with the feed's
	// latest refresh). FeedRead is false when the caller did not record
	// them: the feed's current values are stored instead.
	FeedCursor      string
	FeedLastSuccess *time.Time
	FeedRead        bool
	// Lifecycle is the upstream end-of-life note for a distribution
	// package (see intel.distroLifecycle); nil when there is none.
	Lifecycle map[string]any
}

// SetCoverage records how each evaluated inventory row was covered. It runs
// in the caller's workspace: a row's coverage is a property of that row
// (its version, its release, its workspace), never of the shared component.
func (s *Store) SetCoverage(ctx context.Context, rows []RowCoverage) error {
	const batch = 5000
	for i := 0; i < len(rows); i += batch {
		end := min(i+batch, len(rows))
		ids := make([]int64, 0, end-i)
		states := make([]string, 0, end-i)
		reasons := make([]string, 0, end-i)
		feeds := make([]string, 0, end-i)
		notes := make([]*string, 0, end-i)
		for _, r := range rows[i:end] {
			ids = append(ids, r.InventoryID)
			states = append(states, r.State)
			reasons = append(reasons, r.Reason)
			feeds = append(feeds, r.Feed)
			var note *string
			if r.Lifecycle != nil {
				b, _ := json.Marshal(r.Lifecycle)
				n := string(b)
				note = &n
			}
			notes = append(notes, note)
		}
		cursors := make([]string, 0, end-i)
		synced := make([]*time.Time, 0, end-i)
		read := make([]bool, 0, end-i)
		for _, r := range rows[i:end] {
			cursors = append(cursors, r.FeedCursor)
			synced = append(synced, r.FeedLastSuccess)
			read = append(read, r.FeedRead)
		}
		// One statement: the row's coverage and its evaluation per source
		// change together. A row matched against another source than before
		// loses the old source's evaluation, so it never looks evaluated
		// against two sources when it was matched against one.
		if _, err := s.Pool.Exec(ctx, `WITH u AS (
			  SELECT * FROM unnest($1::bigint[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::timestamptz[], $8::bool[])
			    AS u(id, state, reason, feed, note, cursor, synced, read)),
			upd AS (
			  UPDATE inventory i SET coverage = u.state, coverage_reason = u.reason,
			    coverage_feed = u.feed, lifecycle_note = u.note::jsonb, evaluated_at = now()
			  FROM u WHERE i.id = u.id
			  RETURNING i.id, i.workspace_id, u.state, u.feed, u.cursor, u.synced, u.read),
			gone AS (
			  DELETE FROM inventory_evaluations e USING upd
			  WHERE e.inventory_id = upd.id AND (upd.state <> 'evaluated' OR e.feed <> upd.feed))
			INSERT INTO inventory_evaluations (inventory_id, feed, workspace_id, evaluated_at, feed_cursor, feed_last_success)
			SELECT upd.id, upd.feed, upd.workspace_id, now(),
			  CASE WHEN upd.read THEN upd.cursor ELSE COALESCE(f.cursor, '') END,
			  CASE WHEN upd.read THEN upd.synced ELSE f.last_success END
			FROM upd LEFT JOIN feeds f ON f.name = upd.feed
			WHERE upd.state = 'evaluated' AND upd.feed <> ''
			ON CONFLICT (inventory_id, feed) DO UPDATE SET evaluated_at = EXCLUDED.evaluated_at,
			  feed_cursor = EXCLUDED.feed_cursor, feed_last_success = EXCLUDED.feed_last_success`,
			ids, states, reasons, feeds, notes, cursors, synced, read); err != nil {
			return err
		}
	}
	return nil
}

// CarryForwardEvaluations moves the rows evaluated against a feed's
// previous refresh (prev, its last successful sync before this one) to its
// current refresh, except rows of the components the sync re-evaluates
// (reevaluated). The sync changed nothing those rows were matched on, so
// they stand evaluated against the new refresh; evaluated_at stays when
// the matcher last ran. Rows behind an older refresh (their re-evaluation
// is still queued) are not touched. Returns the rows moved.
func (s *Store) CarryForwardEvaluations(ctx context.Context, feed string, prev time.Time, reevaluated []int64) (int64, error) {
	if reevaluated == nil {
		reevaluated = []int64{}
	}
	var n int64
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		return asSystem(ctx, tx, func() error {
			tag, err := tx.Exec(ctx, `UPDATE inventory_evaluations e
				SET feed_cursor = f.cursor, feed_last_success = f.last_success
				FROM feeds f, inventory i
				WHERE f.name = $1 AND e.feed = $1 AND e.feed_last_success = $2 AND f.last_success > $2
				  AND i.id = e.inventory_id AND NOT (i.component_id = ANY($3::bigint[]))`, feed, prev, reevaluated)
			n = tag.RowsAffected()
			return err
		})
	})
	return n, err
}

// --- releases and lifecycle

type Release struct {
	ComponentID     int64             `json:"component_id"`
	Latest          string            `json:"latest"`
	LatestStable    string            `json:"latest_stable"`
	LatestPublished *time.Time        `json:"latest_published"`
	VersionDates    map[string]string `json:"version_dates,omitempty"`
	Yanked          map[string]string `json:"yanked,omitempty"` // withdrawn version -> reason
	// StableVersions lists every stable, non-withdrawn version the registry
	// publishes (empty for data stored before it was recorded).
	StableVersions []string  `json:"stable_versions,omitempty"`
	Deprecated     string    `json:"deprecated"`
	Source         string    `json:"source"`
	SourceURL      string    `json:"source_url"`
	CheckedAt      time.Time `json:"checked_at"`
	LastError      string    `json:"last_error"`
}

func (s *Store) UpsertRelease(ctx context.Context, r Release) error {
	vd, yk := jsonMap(r.VersionDates), jsonMap(r.Yanked)
	// Release data is shared by every workspace that has the component.
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		return asSystem(ctx, tx, func() error { return upsertRelease(ctx, tx, r, vd, yk) })
	})
}

// emptyIfNil keeps NOT NULL array columns from receiving NULL.
func emptyIfNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func jsonMap(m map[string]string) []byte {
	if m == nil {
		return []byte("{}")
	}
	b, _ := json.Marshal(m)
	return b
}

func upsertRelease(ctx context.Context, tx pgx.Tx, r Release, vd, yk []byte) error {
	_, err := tx.Exec(ctx, `INSERT INTO package_releases (component_id, latest, latest_stable, latest_published, version_dates,
		deprecated, source, source_url, checked_at, last_error, yanked, stable_versions) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (component_id) DO UPDATE SET
		  latest = CASE WHEN EXCLUDED.last_error = '' THEN EXCLUDED.latest ELSE package_releases.latest END,
		  latest_stable = CASE WHEN EXCLUDED.last_error = '' THEN EXCLUDED.latest_stable ELSE package_releases.latest_stable END,
		  latest_published = CASE WHEN EXCLUDED.last_error = '' THEN EXCLUDED.latest_published ELSE package_releases.latest_published END,
		  version_dates = CASE WHEN EXCLUDED.last_error = '' THEN EXCLUDED.version_dates ELSE package_releases.version_dates END,
		  deprecated = CASE WHEN EXCLUDED.last_error = '' THEN EXCLUDED.deprecated ELSE package_releases.deprecated END,
		  yanked = CASE WHEN EXCLUDED.last_error = '' THEN EXCLUDED.yanked ELSE package_releases.yanked END,
		  stable_versions = CASE WHEN EXCLUDED.last_error = '' THEN EXCLUDED.stable_versions ELSE package_releases.stable_versions END,
		  source = EXCLUDED.source, source_url = EXCLUDED.source_url, checked_at = EXCLUDED.checked_at, last_error = EXCLUDED.last_error`,
		r.ComponentID, r.Latest, r.LatestStable, r.LatestPublished, vd, r.Deprecated, r.Source, r.SourceURL, r.CheckedAt, r.LastError, yk,
		emptyIfNil(r.StableVersions))
	return err
}

func (s *Store) GetRelease(ctx context.Context, componentID int64) (*Release, error) {
	m, err := s.ReleasesFor(ctx, []int64{componentID})
	if err != nil {
		return nil, err
	}
	r, ok := m[componentID]
	if !ok {
		return nil, ErrNotFound
	}
	return r, nil
}

// ReleasesFor returns stored release data for the given components, keyed
// by component id; components without data are absent.
func (s *Store) ReleasesFor(ctx context.Context, componentIDs []int64) (map[int64]*Release, error) {
	rows, err := s.Pool.Query(ctx, `SELECT component_id, latest, latest_stable, latest_published, version_dates, deprecated, source,
		source_url, checked_at, last_error, yanked, stable_versions FROM package_releases WHERE component_id = ANY($1)`, componentIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]*Release{}
	for rows.Next() {
		var r Release
		var vd, yk []byte
		if err := rows.Scan(&r.ComponentID, &r.Latest, &r.LatestStable, &r.LatestPublished, &vd, &r.Deprecated, &r.Source,
			&r.SourceURL, &r.CheckedAt, &r.LastError, &yk, &r.StableVersions); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(vd, &r.VersionDates)
		_ = json.Unmarshal(yk, &r.Yanked)
		out[r.ComponentID] = &r
	}
	return out, rows.Err()
}

// ReleaseCandidates returns components of the given purl types whose
// release data is missing or older than maxAge.
type ReleaseCandidate struct {
	ComponentID int64
	Type        string
	Namespace   string
	Name        string
	Purl        string // one inventory purl as collected, before purl case normalisation
	// Names are the names the installed copies give themselves (a
	// WordPress plugin's header), for a registry that checks them
	// (ReleaseCandidatesIn); nil otherwise.
	Names []string
}

func (s *Store) ReleaseCandidates(ctx context.Context, types []string, maxAge time.Duration, limit int) ([]ReleaseCandidate, error) {
	rows, err := s.Pool.Query(ctx, `SELECT c.id, c.type, c.namespace, c.name,
		  COALESCE((SELECT i.purl FROM inventory i WHERE i.component_id = c.id AND i.removed_at IS NULL LIMIT 1), ''), NULL::text[]
		FROM components c
		LEFT JOIN package_releases r ON r.component_id = c.id
		WHERE c.type = ANY($1)
		  AND EXISTS (SELECT 1 FROM inventory i WHERE i.component_id = c.id AND i.removed_at IS NULL)
		  AND (r.checked_at IS NULL OR r.checked_at < now() - make_interval(secs => $2))
		ORDER BY r.checked_at NULLS FIRST, c.id LIMIT $3`, types, maxAge.Seconds(), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ReleaseCandidate])
}

// ReleaseCandidatesIn is ReleaseCandidates for components of one purl type
// in the given namespaces (pkg:generic/wordpress-plugin/...), with the
// names their installed copies give themselves. Copies the collector
// marked as not from the registry (evidence wordpress_org "no": updated
// from elsewhere, must-use) are left out, and a component with no other
// copy is not a candidate.
func (s *Store) ReleaseCandidatesIn(ctx context.Context, typ string, namespaces []string, maxAge time.Duration, limit int) ([]ReleaseCandidate, error) {
	rows, err := s.Pool.Query(ctx, `SELECT c.id, c.type, c.namespace, c.name, min(i.purl),
		  array_agg(DISTINCT i.evidence->>'name') FILTER (WHERE COALESCE(i.evidence->>'name', '') <> '')
		FROM components c
		JOIN inventory i ON i.component_id = c.id AND i.removed_at IS NULL AND COALESCE(i.evidence->>'wordpress_org', '') <> 'no'
		LEFT JOIN package_releases r ON r.component_id = c.id
		WHERE c.type = $1 AND c.namespace = ANY($2)
		  AND (r.checked_at IS NULL OR r.checked_at < now() - make_interval(secs => $3))
		GROUP BY c.id, r.checked_at
		ORDER BY r.checked_at NULLS FIRST, c.id LIMIT $4`, typ, namespaces, maxAge.Seconds(), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ReleaseCandidate])
}

// HasComponentsIn reports whether anything installed is a component of
// purl type typ in one of the namespaces.
func (s *Store) HasComponentsIn(ctx context.Context, typ string, namespaces []string) (bool, error) {
	var ok bool
	err := s.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM components c WHERE c.type = $1 AND c.namespace = ANY($2)
		AND EXISTS (SELECT 1 FROM inventory i WHERE i.component_id = c.id AND i.removed_at IS NULL))`, typ, namespaces).Scan(&ok)
	return ok, err
}

type LifecycleCycle struct {
	Product      string     `json:"product"`
	ProductLabel string     `json:"product_label"`
	Cycle        string     `json:"cycle"`
	Label        string     `json:"label"`
	ReleaseDate  *time.Time `json:"release_date"`
	LTS          bool       `json:"lts"`
	SupportUntil *time.Time `json:"support_until"`
	EOLUntil     *time.Time `json:"eol_until"`
	IsEOL        bool       `json:"is_eol"`
	Latest       string     `json:"latest"`
	LatestDate   *time.Time `json:"latest_date"`
	Link         string     `json:"link"`
}

// ReplaceLifecycle stores the full endoflife.date catalogue.
func (s *Store) ReplaceLifecycle(ctx context.Context, products [][]any, cycles [][]any) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM lifecycle_products`); err != nil {
			return err
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"lifecycle_products"}, []string{"product", "label", "purls", "link"}, pgx.CopyFromRows(products)); err != nil {
			return err
		}
		_, err := tx.CopyFrom(ctx, pgx.Identifier{"lifecycle_cycles"},
			[]string{"product", "cycle", "label", "release_date", "lts", "support_until", "eol_until", "is_eol", "latest", "latest_date"},
			pgx.CopyFromRows(cycles))
		return err
	})
}

// LifecycleCycles returns cycles for a product, newest first.
func (s *Store) LifecycleCycles(ctx context.Context, product string) ([]LifecycleCycle, error) {
	rows, err := s.Pool.Query(ctx, `SELECT c.product, p.label, c.cycle, c.label, c.release_date, c.lts, c.support_until, c.eol_until,
		c.is_eol, c.latest, c.latest_date, p.link
		FROM lifecycle_cycles c JOIN lifecycle_products p ON p.product = c.product WHERE c.product = $1
		ORDER BY c.release_date DESC NULLS LAST`, product)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[LifecycleCycle])
}

// LifecycleProductNames returns every known endoflife.date product id.
func (s *Store) LifecycleProductNames(ctx context.Context) (map[string]bool, error) {
	rows, err := s.Pool.Query(ctx, `SELECT product FROM lifecycle_products`)
	if err != nil {
		return nil, err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m, err
}

// LifecycleProductsByPurl maps versionless purls to product names.
func (s *Store) LifecycleProductsByPurl(ctx context.Context) (map[string]string, error) {
	rows, err := s.Pool.Query(ctx, `SELECT product, unnest(purls) FROM lifecycle_products`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]string{}
	for rows.Next() {
		var prod, purl string
		if err := rows.Scan(&prod, &purl); err != nil {
			return nil, err
		}
		m[strings.ToLower(purl)] = prod
	}
	return m, rows.Err()
}

// --- findings queries

// BehindRule is the match rule ("match"."rule" in a finding's evidence) of
// a vulnerability finding for a version behind its release line's latest
// release (WordPress core, internal/intel/behind.go). It names no advisory:
// code that reads one (VEX, sources, resolutions, summaries) checks
// IsBehind or notBehind.
const BehindRule = "behind_latest_release"

// notBehind is the SQL condition for a finding f that is not a behind
// finding.
const notBehind = `COALESCE(f.evidence->'match'->>'rule', '') <> '` + BehindRule + `'`

// IsBehind reports whether a finding's evidence (JSON) is a behind finding.
func IsBehind(evidence []byte) bool {
	var ev struct {
		Match struct {
			Rule string `json:"rule"`
		} `json:"match"`
	}
	return json.Unmarshal(evidence, &ev) == nil && ev.Match.Rule == BehindRule
}

type Finding struct {
	ID             int64           `json:"id"`
	Kind           string          `json:"kind"`
	Key            string          `json:"key"`
	InventoryID    int64           `json:"inventory_id"`
	AssetID        int64           `json:"asset_id"`
	AssetName      string          `json:"asset_name"`
	AssetKind      string          `json:"asset_kind"`
	Environment    string          `json:"environment"`
	ComponentID    int64           `json:"component_id"`
	ComponentName  string          `json:"component_name"`
	ComponentType  string          `json:"component_type"`
	Version        string          `json:"version"`
	Location       string          `json:"location"`
	Direct         *bool           `json:"direct"`
	Status         string          `json:"status"`
	Verification   string          `json:"verification"`
	Severity       string          `json:"severity"`
	Score          *float32        `json:"score"`
	Title          string          `json:"title"`
	FixedVersion   string          `json:"fixed_version"`
	Sources        []string        `json:"sources"`
	Evidence       json.RawMessage `json:"evidence"`
	FirstSeen      time.Time       `json:"first_seen"`
	LastSeen       time.Time       `json:"last_seen"`
	ResolvedAt     *time.Time      `json:"resolved_at"`
	Resolution     string          `json:"resolution"`
	KnownExploited bool            `json:"known_exploited"`
	// Workflow (Stage 3)
	State           string          `json:"state"`
	Priority        string          `json:"priority"`
	PriorityScore   float32         `json:"priority_score"`
	PriorityFactors json.RawMessage `json:"priority_factors"`
	SOS             bool            `json:"sos"`
	SOSRule         string          `json:"sos_rule"`
	AssigneeUserID  *int64          `json:"assignee_user_id"`
	AssigneeEmail   string          `json:"assignee_email"`
	AssigneeTeamID  *int64          `json:"assignee_team_id"`
	AssigneeTeam    string          `json:"assignee_team"`
	AckDue          *time.Time      `json:"ack_due"`
	FixDue          *time.Time      `json:"fix_due"`
	AcknowledgedAt  *time.Time      `json:"acknowledged_at"`
	SuppressedUntil *time.Time      `json:"suppressed_until"`
	StateReason     string          `json:"state_reason"`
	Mitigation      string          `json:"mitigation"`
	EscalationLevel int             `json:"escalation_level"`
	IncidentID      *int64          `json:"incident_id"`
	Overdue         bool            `json:"overdue"`
	FixGroup        string          `json:"fix_group"`
	// PriorityPolicy is the version of the risk policy that produced
	// Priority, PriorityScore, PriorityFactors and SOS.
	PriorityPolicy string `json:"priority_policy_version"`
	// RegressedAt is when the issue last came back after it was fixed.
	RegressedAt *time.Time `json:"regressed_at"`
	// UntilFix: snoozed or ignored until a free fixed version exists.
	UntilFix bool `json:"until_fix"`
	// IgnoreReason: accepted_risk, false_positive, mitigated or no_fix.
	IgnoreReason string `json:"ignore_reason"`
	// ExceptionID is the ignore rule that set or last set the state.
	ExceptionID *int64 `json:"exception_id"`
	// DisplayState is the state the dashboard shows: new, to_do,
	// in_progress, fixed, regressed, snoozed or accepted.
	DisplayState string `json:"display_state"`
	// SecondCheck is the result of the independent second check (agreed,
	// disagreed, could_not_check; "" when none), and SecondCheckReason what
	// it found. A disagreement never changes verification, priority or SOS:
	// it asks a person to look.
	SecondCheck       string `json:"second_check"`
	SecondCheckReason string `json:"second_check_reason"`

	// ResolutionKind is why it closed (see resolution.go): remediated,
	// removed, superseded, advisory_withdrawn, advisory_changed,
	// not_evaluated or other; "" while open. ResolutionDetail holds the
	// facts (advisories, source, withdrawn_at, version, plan_id, successor).
	ResolutionKind   string          `json:"resolution_kind"`
	ResolutionDetail json.RawMessage `json:"resolution_detail"`

	// EPSS is FIRST's probability (0 to 1) that the finding's CVE is
	// exploited in the next 30 days, EPSSPercentile its rank among all
	// scored CVEs, from model EPSSModel scored on EPSSDate. All nil when the
	// finding has no CVE or the CVE has no score. The current score is shown;
	// whether it counts towards priority is in priority_factors.
	EPSS           *float32   `json:"epss"`
	EPSSPercentile *float32   `json:"epss_percentile"`
	EPSSDate       *time.Time `json:"epss_date"`
	EPSSModel      *string    `json:"epss_model_version"`
	// EPSSCVE is the CVE the score is FIRST's for: the highest-scored of the
	// finding's CVEs (its key and the CVEs its advisories list as aliases or
	// upstream ids), as chosen at the last prioritisation (chooseEPSS). It
	// differs from Key when the advisory covers several CVEs.
	EPSSCVE *string `json:"epss_cve"`
	// AsOf is the date of the only scan of an asset no further report is
	// expected of (scanned once): the finding is true as of then. Null for
	// assets that report regularly.
	AsOf *time.Time `json:"as_of"`
	// Reachability is whether the package is reached on the asset, from its
	// inventory row (model.Reach*: unknown, reachable, not_imported,
	// not_running), and ReachabilityEvidence the collector's evidence lines.
	// Unknown means not assessed, never "safe".
	Reachability         string   `json:"reachability"`
	ReachabilityEvidence []string `json:"reachability_evidence"`

	// VEX is the latest imported VEX statement about this component version
	// and vulnerability (null when none): informational for affected, fixed
	// and under_investigation; for not_affected, whether it was approved and
	// ignores the finding (applied).
	VEX *FindingVEX `json:"vex" db:"-"`
}

// displayState maps stored status and state to the seven states shown to
// people. Regressed shows until someone starts work on the issue.
const displayState = `CASE WHEN f.status = 'resolved' THEN 'fixed'
	WHEN f.state = 'suppressed' THEN 'snoozed'
	WHEN f.state = 'risk_accepted' THEN 'accepted'
	WHEN f.regressed_at IS NOT NULL AND f.state IN ('new', 'acknowledged') THEN 'regressed'
	WHEN f.state = 'in_progress' THEN 'in_progress'
	WHEN f.state = 'acknowledged' THEN 'to_do'
	ELSE 'new' END`

type FindingFilter struct {
	Kind         string
	Status       string // default open
	Severity     []string
	Verification string
	AssetID      int64
	AssetIDs     []int64 // any of these assets
	ComponentID  int64
	Environment  string
	Search       string
	// Key is one advisory id, or several separated by commas (a threat
	// notice's CVEs).
	Key       string
	Exploited bool
	// EPSSMin keeps vulnerability findings whose EPSS (EPSSCVE's) is at
	// least this probability (0 to 1); 0 means no filter.
	EPSSMin float64
	// Reachability keeps findings whose package has one of these statuses
	// (model.ReachUnknown …); empty means no filter. A paid filter: the API
	// checks the plan (license.Reachability).
	Reachability []string
	State        string // new, acknowledged, in_progress, suppressed, risk_accepted, active (= not suppressed/accepted), regressed
	Priority     []string
	SOS          bool
	AssigneeUser int64
	AssigneeTeam int64
	// AssigneeMine keeps findings assigned to this user or to a team they
	// are a member of (My work).
	AssigneeMine int64
	Unassigned   bool
	FixGroup     string
	IncidentID   int64
	Overdue      bool
	// DueBefore keeps active findings whose fix-by date is before it
	// (the Dashboard's "due today": overdue and due by the end of today).
	DueBefore *time.Time
	// DueAfter keeps active findings due at or after it.
	DueAfter *time.Time
	// OnTime keeps active findings that are not past their fix-by date
	// (overdue=false).
	OnTime bool
	// ResolvedWithinDays keeps findings resolved in the last N days.
	ResolvedWithinDays int
	// NewWithinDays keeps findings first seen in the last N days.
	NewWithinDays int
	// ByAsset sorts by asset name first, for a list grouped by asset.
	ByAsset bool
	// SecondCheck keeps findings whose current second check has this
	// result (agreed, disagreed, could_not_check).
	SecondCheck string
	// ResolutionKind keeps resolved findings closed for one of these
	// reasons (see resolution.go).
	ResolutionKind []string
	Page
}

const findingCols = `f.id, f.kind, f.key, f.inventory_id, f.asset_id, a.name, a.kind, a.environment, f.component_id,
	CASE WHEN c.namespace = '' THEN c.name ELSE c.namespace || '/' || c.name END, c.type, i.version, i.location, i.direct,
	f.status, f.verification, f.severity, f.score, f.title, f.fixed_version, f.sources, f.evidence, f.first_seen, f.last_seen,
	f.resolved_at, f.resolution, COALESCE((f.evidence->>'known_exploited')::boolean, false),
	f.state, f.priority, f.priority_score, f.priority_factors, f.sos, f.sos_rule, f.assignee_user_id, COALESCE(au.email, ''),
	f.assignee_team_id, COALESCE(ateam.name, ''), f.ack_due, f.fix_due, f.acknowledged_at, f.suppressed_until, f.state_reason,
	f.mitigation, f.escalation_level, f.incident_id,
	COALESCE(f.status = 'open' AND f.state IN ('new', 'acknowledged', 'in_progress') AND f.fix_due < now(), false), f.fix_group,
	f.priority_policy, f.regressed_at, f.until_fix, f.ignore_reason, f.exception_id, ` + displayState + `,
	COALESCE(sc.result, ''), COALESCE(sc.reason, ''), f.resolution_kind, f.resolution_detail,
	ep.score, ep.percentile, ep.score_date, ep.model_version, ep.cve,
	CASE WHEN ` + oneOffSQL + ` THEN a.last_seen END, i.reachability, i.reachability_evidence`

var findingFrom = ` FROM findings f JOIN assets a ON a.id = f.asset_id AND a.merged_into IS NULL
	JOIN components c ON c.id = f.component_id JOIN inventory i ON i.id = f.inventory_id
	LEFT JOIN users au ON au.id = f.assignee_user_id LEFT JOIN teams ateam ON ateam.id = f.assignee_team_id
	LEFT JOIN second_checks sc ON sc.finding_id = f.id
	LEFT JOIN epss_scores ep ON f.kind = 'vulnerability' AND ep.cve = ` + findingEPSSCVE

// findingOrder is the order of a findings list: SOS, priority, known
// exploited, most severe and highest scored first, then newest.
const findingOrder = `f.sos DESC, f.priority, COALESCE((f.evidence->>'known_exploited')::boolean, false) DESC,
		  CASE f.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'unknown' THEN 1 ELSE 0 END DESC,
		  f.score DESC NULLS LAST, f.first_seen DESC, f.id`

// findingQuery is the FROM and WHERE of a findings list with its filters:
// the count reads countFrom+countWhere, the list findingFrom+listWhere.
type findingQuery struct {
	args                             []any
	countFrom, countWhere, listWhere string
}

// findingConditions builds the conditions every findings list shares
// (ListFindings, ListFindingsByAsset), so the grouped list filters alike.
func (s *Store) findingConditions(ctx context.Context, f FindingFilter) (findingQuery, error) {
	w := &where{}
	status := f.Status
	if status == "" {
		status = "open"
	}
	if status != "all" {
		w.add("f.status = ?", status)
	}
	// The plan's history window: resolved issues older than it are not
	// shown (kept, and shown again on a plan without the window).
	since, err := s.historySince(ctx)
	if err != nil {
		return findingQuery{}, err
	}
	if since != nil {
		w.add("(f.status <> 'resolved' OR f.resolved_at >= ?)", *since)
	}
	if f.Kind != "" {
		w.add("f.kind = ?", f.Kind)
	}
	if len(f.Severity) > 0 {
		w.add("f.severity = ANY(?)", f.Severity)
	}
	if f.Verification != "" {
		w.add("f.verification = ?", f.Verification)
	}
	if f.AssetID > 0 {
		w.add("f.asset_id = ?", f.AssetID)
	}
	if f.AssetIDs != nil {
		w.add("f.asset_id = ANY(?)", f.AssetIDs)
	}
	if f.ComponentID > 0 {
		w.add("f.component_id = ?", f.ComponentID)
	}
	if f.Environment != "" {
		w.add("a.environment = ?", f.Environment)
	}
	if keys := splitKeys(f.Key); len(keys) == 1 {
		w.add("f.key = ?", keys[0])
	} else if len(keys) > 1 {
		w.add("f.key = ANY(?)", keys)
	}
	if f.Exploited {
		w.conds = append(w.conds, "(f.evidence->>'known_exploited')::boolean")
	}
	if len(f.Reachability) > 0 {
		// The count's FROM has no inventory join, so both test it by key.
		w.add("EXISTS (SELECT 1 FROM inventory ir WHERE ir.id = f.inventory_id AND ir.reachability = ANY(?))", f.Reachability)
	}
	switch f.State {
	case "":
	case "active":
		w.conds = append(w.conds, "f.state IN ('new', 'acknowledged', 'in_progress')")
	case "regressed":
		w.conds = append(w.conds, "f.regressed_at IS NOT NULL AND f.state IN ('new', 'acknowledged')")
	default:
		w.add("f.state = ?", f.State)
	}
	if len(f.Priority) > 0 {
		w.add("f.priority = ANY(?)", f.Priority)
	}
	if f.SOS {
		w.conds = append(w.conds, "f.sos")
	}
	if f.AssigneeUser > 0 {
		w.add("f.assignee_user_id = ?", f.AssigneeUser)
	}
	if f.FixGroup != "" {
		// Several groups, comma-separated: one fix shown for all its places.
		w.add("f.fix_group = ANY(?)", strings.Split(f.FixGroup, ","))
	}
	if f.Unassigned {
		w.conds = append(w.conds, "f.assignee_user_id IS NULL AND f.assignee_team_id IS NULL")
	}
	if f.AssigneeTeam > 0 {
		w.add("f.assignee_team_id = ?", f.AssigneeTeam)
	}
	if f.AssigneeMine > 0 {
		w.add(mineSQL, f.AssigneeMine)
	}
	if f.IncidentID > 0 {
		w.add("f.incident_id = ?", f.IncidentID)
	}
	if f.Overdue {
		w.conds = append(w.conds, "f.state IN ('new', 'acknowledged', 'in_progress') AND f.fix_due < now()")
	}
	if f.OnTime {
		w.conds = append(w.conds, "f.state IN ('new', 'acknowledged', 'in_progress') AND (f.fix_due IS NULL OR f.fix_due >= now())")
	}
	if f.DueAfter != nil {
		w.add("f.state IN ('new', 'acknowledged', 'in_progress') AND f.fix_due >= ?", *f.DueAfter)
	}
	if f.DueBefore != nil {
		w.add("f.state IN ('new', 'acknowledged', 'in_progress') AND f.fix_due < ?", *f.DueBefore)
	}
	if f.SecondCheck != "" {
		w.add("EXISTS (SELECT 1 FROM second_checks sc WHERE sc.finding_id = f.id AND sc.result = ?)", f.SecondCheck)
	}
	if f.NewWithinDays > 0 {
		w.add("f.first_seen > now() - make_interval(days => ?)", f.NewWithinDays)
	}
	if len(f.ResolutionKind) > 0 {
		w.add("f.resolution_kind = ANY(?)", f.ResolutionKind)
	}
	if f.ResolvedWithinDays > 0 {
		w.add("f.resolved_at > now() - make_interval(days => ?)", f.ResolvedWithinDays)
	}
	if f.Search != "" {
		w.add("(c.name ILIKE ? OR f.key ILIKE ? OR f.title ILIKE ? OR a.name ILIKE ?)", likeEscape(f.Search))
	}
	// The count joins only what the conditions read: a finding's inventory row
	// and component always exist in its own workspace, and the assignee joins
	// are for display. Without them the count of open findings is an
	// index-only scan of findings_open_cover.
	countFrom := ` FROM findings f JOIN assets a ON a.id = f.asset_id AND a.merged_into IS NULL`
	if f.Search != "" {
		countFrom += ` JOIN components c ON c.id = f.component_id`
	}
	countWhere, listWhere := w.sql(), w.sql()
	if f.EPSSMin > 0 {
		// The count tests EXISTS; the list filters its own EPSS join
		// (findingFrom), as the planner otherwise joins every open finding
		// before testing the condition. Both read the score of the CVE in
		// use (epss_cve, else the key) by primary key, as they read the
		// key's before; forms that start from the CVEs at or above the
		// minimum were slower at 130,000 findings.
		w.args = append(w.args, f.EPSSMin)
		n := len(w.args)
		countWhere = andWhere(countWhere, fmt.Sprintf("f.kind = 'vulnerability' AND EXISTS (SELECT 1 FROM epss_scores e WHERE e.cve = "+findingEPSSCVE+" AND e.score >= $%d::real)", n))
		listWhere = andWhere(listWhere, fmt.Sprintf("ep.score >= $%d::real", n))
	}
	return findingQuery{args: w.args, countFrom: countFrom, countWhere: countWhere, listWhere: listWhere}, nil
}

func (s *Store) ListFindings(ctx context.Context, f FindingFilter) ([]Finding, int64, error) {
	fq, err := s.findingConditions(ctx, f)
	if err != nil {
		return nil, 0, err
	}
	countFrom, countWhere, listWhere, args := fq.countFrom, fq.countWhere, fq.listWhere, fq.args
	var total int64
	if err := s.Pool.QueryRow(ctx, `SELECT count(*)`+countFrom+countWhere, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	p := f.Page.norm()
	// Keep this order in step with the findings_open_order index (migration
	// 0029), which serves the first pages without sorting.
	order := ""
	switch {
	case f.ByAsset:
		order = "a.name, a.id, "
	case f.Search != "":
		// A text search usually matches few rows spread through the whole
		// order. Walking findings_open_order until 50 match read every open
		// finding (over 10 s on 130,000); sorting the matches is faster.
		// This leading key sorts like f.sos DESC but does not match the
		// index, so the planner filters first.
		order = "CASE WHEN f.sos THEN 0 ELSE 1 END, "
	}
	rows, err := s.Pool.Query(ctx, `SELECT `+findingCols+findingFrom+listWhere+fmt.Sprintf(`
		ORDER BY %s`+findingOrder+` LIMIT %d OFFSET %d`, order, p.Limit, p.Offset), args...)
	if err != nil {
		return nil, 0, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Finding])
	if err != nil {
		return nil, 0, err
	}
	ptrs := make([]*Finding, len(out))
	for i := range out {
		ptrs[i] = &out[i]
	}
	return out, total, s.fillFindingVEX(ctx, ptrs)
}

// andWhere adds a condition to a WHERE clause built by where.sql.
func andWhere(clause, cond string) string {
	if clause == "" {
		return " WHERE " + cond
	}
	return clause + " AND " + cond
}

func (s *Store) GetFinding(ctx context.Context, id int64) (*Finding, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+findingCols+findingFrom+` WHERE f.id = $1`, id)
	if err != nil {
		return nil, err
	}
	f, err := pgx.CollectExactlyOneRow(rows, pgx.RowToAddrOfStructByPos[Finding])
	if err != nil {
		return nil, notFound(err)
	}
	return f, s.fillFindingVEX(ctx, []*Finding{f})
}

type FindingSummary struct {
	BySeverity     map[string]int64 `json:"by_severity"`
	ByKind         map[string]int64 `json:"by_kind"`
	ByVerification map[string]int64 `json:"by_verification"`
	KnownExploited int64            `json:"known_exploited"`
	FixAvailable   int64            `json:"fix_available"`
	AffectedAssets int64            `json:"affected_assets"`
	EvaluationGaps int64            `json:"evaluation_gaps"`
	StaleFeeds     int64            `json:"stale_feeds"`
	ByPriority     map[string]int64 `json:"by_priority"`
	ByState        map[string]int64 `json:"by_state"`
	SOS            int64            `json:"sos"`
	Overdue        int64            `json:"overdue"`
	Unassigned     int64            `json:"unassigned"`
	// Resolved7d counts findings resolved in the last 7 days.
	Resolved7d int64 `json:"resolved_7d"`
	// Regressed counts open findings that came back after they were
	// fixed and nobody has started on yet.
	Regressed int64 `json:"regressed"`
	// UntilFix counts snoozed or accepted findings waiting for a fix.
	UntilFix int64 `json:"until_fix"`
	// SecondCheckDisagreed counts open findings the independent second
	// check disagreed with: a person should review them.
	SecondCheckDisagreed int64 `json:"second_check_disagreed"`
}

func (s *Store) SummarizeFindings(ctx context.Context) (*FindingSummary, error) {
	sum := &FindingSummary{BySeverity: map[string]int64{}, ByKind: map[string]int64{}, ByVerification: map[string]int64{},
		ByPriority: map[string]int64{}, ByState: map[string]int64{}}
	// One pass over the open findings, answered from findings_open_cover
	// without reading the wide table rows.
	rows, err := s.Pool.Query(ctx, `SELECT f.priority, f.state, f.kind, f.severity, f.verification, count(*),
		count(*) FILTER (WHERE f.sos),
		count(*) FILTER (WHERE f.fix_due < now()),
		count(*) FILTER (WHERE f.assignee_user_id IS NULL AND f.assignee_team_id IS NULL)
		FROM findings f JOIN assets a ON a.id = f.asset_id AND a.merged_into IS NULL
		WHERE f.status = 'open' GROUP BY 1, 2, 3, 4, 5`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var pr, st, k, sev, ver string
		var n, sos, overdue, unassigned int64
		if err := rows.Scan(&pr, &st, &k, &sev, &ver, &n, &sos, &overdue, &unassigned); err != nil {
			rows.Close()
			return nil, err
		}
		sum.ByState[st] += n
		sum.ByKind[k] += n
		sum.BySeverity[sev] += n
		sum.ByVerification[ver] += n
		if st == "new" || st == "acknowledged" || st == "in_progress" {
			sum.ByPriority[pr] += n
			sum.SOS += sos
			sum.Overdue += overdue
			sum.Unassigned += unassigned
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	err = s.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM findings f JOIN assets a ON a.id = f.asset_id AND a.merged_into IS NULL
		  WHERE f.status = 'open' AND (f.evidence->>'known_exploited')::boolean),
		(SELECT count(*) FROM findings f JOIN assets a ON a.id = f.asset_id AND a.merged_into IS NULL
		  WHERE f.status = 'open' AND f.fixed_version <> ''),
		(SELECT count(*) FROM assets a WHERE a.merged_into IS NULL
		  AND EXISTS (SELECT 1 FROM findings f WHERE f.asset_id = a.id AND f.status = 'open')),
		(SELECT count(DISTINCT i.component_id) FROM inventory i JOIN assets a ON a.id = i.asset_id AND a.merged_into IS NULL
		  WHERE i.removed_at IS NULL AND i.coverage IN ('unsupported', 'not_evaluated')),
		(SELECT count(*) FROM feeds WHERE enabled AND (last_success IS NULL OR last_success < now() - stale_after)),
		(SELECT count(*) FROM findings f JOIN assets a ON a.id = f.asset_id AND a.merged_into IS NULL
		  WHERE f.status = 'resolved' AND f.resolved_at > now() - interval '7 days'),
		(SELECT count(*) FROM findings f JOIN assets a ON a.id = f.asset_id AND a.merged_into IS NULL
		  WHERE f.status = 'open' AND f.regressed_at IS NOT NULL AND f.state IN ('new', 'acknowledged')),
		(SELECT count(*) FROM findings f JOIN assets a ON a.id = f.asset_id AND a.merged_into IS NULL
		  WHERE f.status = 'open' AND f.until_fix AND f.state IN ('suppressed', 'risk_accepted')),
		(SELECT count(*) FROM second_checks s JOIN findings f ON f.id = s.finding_id JOIN assets a ON a.id = f.asset_id AND a.merged_into IS NULL
		  WHERE s.result = 'disagreed' AND f.status = 'open')`).
		Scan(&sum.KnownExploited, &sum.FixAvailable, &sum.AffectedAssets, &sum.EvaluationGaps, &sum.StaleFeeds, &sum.Resolved7d,
			&sum.Regressed, &sum.UntilFix, &sum.SecondCheckDisagreed)
	return sum, err
}

type EvaluationGap struct {
	ComponentID int64     `json:"component_id"`
	PurlKey     string    `json:"purl_key"`
	Reason      string    `json:"reason"`
	AssetCount  int64     `json:"asset_count"`
	UpdatedAt   time.Time `json:"updated_at"`
	// Coverage is "unsupported" when no source exists, "not_evaluated" when
	// one exists but could not be used (e.g. an unparseable version).
	Coverage string `json:"coverage"`
}

// ListEvaluationGaps lists components with at least one current inventory
// row that vulnerability intelligence did not cover, one entry per component
// and reason.
func (s *Store) ListEvaluationGaps(ctx context.Context, p Page) ([]EvaluationGap, int64, error) {
	from := ` FROM inventory i JOIN components c ON c.id = i.component_id JOIN assets a ON a.id = i.asset_id
		WHERE i.removed_at IS NULL AND a.merged_into IS NULL AND i.coverage IN ('unsupported', 'not_evaluated')`
	var total int64
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM (SELECT DISTINCT i.component_id, i.coverage_reason`+from+`) x`).Scan(&total); err != nil {
		return nil, 0, err
	}
	p = p.norm()
	rows, err := s.Pool.Query(ctx, `SELECT i.component_id, c.purl_key, i.coverage_reason, count(DISTINCT i.asset_id),
		COALESCE(max(i.evaluated_at), now()), max(i.coverage)`+from+`
		GROUP BY i.component_id, c.purl_key, i.coverage_reason`+
		fmt.Sprintf(` ORDER BY 3, 2 LIMIT %d OFFSET %d`, p.Limit, p.Offset))
	if err != nil {
		return nil, 0, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[EvaluationGap])
	return out, total, err
}

// splitKeys reads FindingFilter.Key: advisory ids separated by commas,
// blanks dropped.
func splitKeys(s string) []string {
	var out []string
	for _, k := range strings.Split(s, ",") {
		if k = strings.TrimSpace(k); k != "" {
			out = append(out, k)
		}
	}
	return out
}

// MaxFindingTitle caps a finding's title in characters, as migration 0131
// does for titles stored before: the search indexes hold titles, and an
// index entry is limited to about 2.7 kB.
const MaxFindingTitle = 500

// clipRunes cuts s to at most n characters (PostgreSQL's left(s, n)).
func clipRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}
