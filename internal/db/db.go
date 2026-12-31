// Package db opens the PostgreSQL pool and applies embedded migrations.
package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/stackurity/stackurity/internal/tenant"
)

//go:embed migrations/*.sql
var migrations embed.FS

// migrationLock is an arbitrary constant for pg_advisory_lock so concurrent
// server starts do not race.
const migrationLock = 726_354_100

func Open(ctx context.Context, url string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	cfg.MaxConns = 20
	Configure(cfg)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var pool *pgxpool.Pool
	// Postgres may still be starting under Compose; retry briefly.
	for {
		pool, err = pgxpool.NewWithConfig(ctx, cfg)
		if err == nil {
			if err = pool.Ping(ctx); err == nil {
				return pool, nil
			}
			pool.Close()
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("connect to database: %w", err)
		case <-time.After(time.Second):
		}
	}
}

// appRole is the role the application switches to on every connection so
// that row-level security applies even when it logs in as a superuser.
const appRole = "stackurity_app"

// Configure installs the hooks that enforce workspace isolation: every new
// connection switches to the application role, and every connection handed
// out carries the scope of the context that asked for it.
func Configure(cfg *pgxpool.Config) {
	var mu sync.Mutex
	current := map[*pgx.Conn]string{}
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		// Row-level security adds its conditions to every table a statement
		// touches, so the planner's estimate often passes the point where
		// PostgreSQL compiles the statement (jit) and it compiles hundreds of
		// functions: about 3 s, every time, for statements that then run in
		// milliseconds.
		if _, err := c.Exec(ctx, `SET jit = off`); err != nil {
			return err
		}
		var member bool
		err := c.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)
			AND pg_has_role(current_user, (SELECT oid FROM pg_roles WHERE rolname = $1), 'MEMBER')`, appRole).Scan(&member)
		if err != nil || !member {
			return err // before migration 0010, or a managed database: FORCE RLS applies to the owner
		}
		_, err = c.Exec(ctx, "SET ROLE "+appRole)
		return err
	}
	cfg.PrepareConn = func(ctx context.Context, c *pgx.Conn) (bool, error) {
		scope, ws, member, project := tenant.AllSettings(ctx)
		want := scope + "/" + ws + "/" + member + "/" + project
		mu.Lock()
		have, ok := current[c]
		mu.Unlock()
		if ok && have == want {
			return true, nil
		}
		// stackurity.member and stackurity.project narrow a workspace scope
		// to some of its assets (migration 0032). All four are set together,
		// so a connection never keeps a previous caller's narrowing.
		if _, err := c.Exec(ctx, `SELECT set_config('stackurity.scope', $1, false), set_config('stackurity.workspace_id', $2, false),
			set_config('stackurity.member', $3, false), set_config('stackurity.project', $4, false)`, scope, ws, member, project); err != nil {
			return false, err
		}
		mu.Lock()
		current[c] = want
		mu.Unlock()
		return true, nil
	}
	cfg.BeforeClose = func(c *pgx.Conn) {
		mu.Lock()
		delete(current, c)
		mu.Unlock()
	}
}

// ErrIsolationBypassed means the database role ignores row-level security.
var ErrIsolationBypassed = errors.New("the database role bypasses row-level security (superuser or BYPASSRLS); " +
	"workspaces would not be isolated. Let the migration create the stackurity_app role, or connect as a role without these attributes")

// CheckIsolation returns ErrIsolationBypassed when row-level security would not
// apply to the application's connections.
func CheckIsolation(ctx context.Context, pool *pgxpool.Pool) error {
	var bypass bool
	err := pool.QueryRow(ctx, `SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&bypass)
	if err != nil {
		return err
	}
	if bypass {
		return ErrIsolationBypassed
	}
	return nil
}

// Migrate applies pending migrations in filename order, each in its own
// transaction. It returns the names applied. Migrations run as the login role
// (the table owner), not the application role, on a connection that is
// discarded afterwards; call pool.Reset so that existing connections pick up
// roles a migration created.
func Migrate(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	pc, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn := pc.Hijack()
	defer conn.Close(context.Background())
	if _, err := conn.Exec(ctx, `RESET ROLE`); err != nil {
		return nil, err
	}
	if err := takeMigrationLock(ctx, conn); err != nil {
		return nil, err
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, migrationLock)

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return nil, err
	}
	names, err := appliedMigrations(ctx, conn)
	if err != nil {
		return nil, err
	}
	// A database a newer version migrated is left exactly as it is: this
	// version's code may not work with that schema, and migrations are not
	// reversed. The way back is the backup taken before the upgrade.
	if err := newerSchema(names); err != nil {
		return nil, err
	}
	applied := map[string]bool{}
	for _, n := range names {
		applied[n] = true
	}
	var done []string
	for _, name := range Known() {
		if applied[name] {
			continue
		}
		sql, err := migrationSQL(name)
		if err != nil {
			return done, err
		}
		err = applyMigration(ctx, conn, name, sql)
		if err != nil {
			return done, fmt.Errorf("migration %s: %w", name, err)
		}
		done = append(done, name)
	}
	// Roles live in the cluster, not the database, so pg_dump does not carry
	// them: after a restore into a new server the role and its grants must
	// be created again, or the application would run without row-level
	// security. This repeats migration 0010's step on every start.
	if _, err := conn.Exec(ctx, ensureAppRole); err != nil {
		return done, fmt.Errorf("ensure %s role: %w", appRole, err)
	}
	// ensureAppRole grants every table: take back what the application
	// must never do to append-only history, and restore the purge role.
	if _, err := conn.Exec(ctx, ensureAppendOnly); err != nil {
		return done, fmt.Errorf("ensure append-only grants: %w", err)
	}
	if _, err := conn.Exec(ctx, ensureRunRecords); err != nil {
		return done, fmt.Errorf("ensure run record grants: %w", err)
	}
	return done, nil
}

// migrationAttempts is how many times a migration is tried when it loses a
// lock conflict.
const migrationAttempts = 5

// applyMigration runs one migration and records it, in one transaction.
//
// A replica of the previous version may still be running while a new one
// migrates (a rolling upgrade, or the release check's mixed-version step).
// Its queries lock tables in their own order, so a migration that alters
// two tables can deadlock with it, or wait past its lock_timeout. Postgres
// then rolls the migration's whole transaction back, so it is tried again
// after a short pause. Any other error is returned at once.
func applyMigration(ctx context.Context, conn *pgx.Conn, name, sql string) error {
	if strings.HasPrefix(sql, NoTransaction) {
		return applyNoTransaction(ctx, conn, name, sql)
	}
	var err error
	for attempt := 1; ; attempt++ {
		err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, sql); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ($1)`, name)
			return err
		})
		if err == nil || !lockConflict(err) || attempt == migrationAttempts {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Duration(attempt) * time.Second):
		}
	}
}

// lockConflict reports whether err is a deadlock (40P01) or a lock wait
// that ran past lock_timeout (55P03).
func lockConflict(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "40P01" || pgErr.Code == "55P03")
}

// ensureRunRecords keeps evaluation and feed sync runs (migration 0116)
// unchangeable by the application role after ensureAppRole's blanket
// grants: it inserts and reads them, and deletes them only when they are
// past retention. It does nothing before migration 0116 or where roles
// cannot be managed.
const ensureRunRecords = `DO $$
BEGIN
    IF to_regclass(format('%I.evaluation_runs', current_schema())) IS NULL THEN
        RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'stackurity_app') THEN
        REVOKE UPDATE, TRUNCATE ON evaluation_runs, feed_sync_runs FROM stackurity_app;
    END IF;
END $$`

// ensureAppendOnly keeps the trust badge's status history and purge log
// append-only for the application role (migration 0103) after
// ensureAppRole's blanket grants, and gives the purge role (stackurity_purge)
// its only right back after a restore: running the purge function. It does
// nothing before migration 0103 or where roles cannot be managed.
const ensureAppendOnly = `DO $$
BEGIN
    IF to_regclass(format('%I.trust_badge_status', current_schema())) IS NULL THEN
        RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'stackurity_app') THEN
        REVOKE ALL ON trust_badge_status, trust_badge_purges FROM stackurity_app;
        GRANT SELECT, INSERT ON trust_badge_status TO stackurity_app;
        GRANT SELECT ON trust_badge_purges TO stackurity_app;
        REVOKE EXECUTE ON FUNCTION trust_badge_status_purge(interval, text) FROM stackurity_app;
    END IF;
    REVOKE EXECUTE ON FUNCTION trust_badge_status_purge(interval, text) FROM PUBLIC;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'stackurity_purge') THEN
        BEGIN
            CREATE ROLE stackurity_purge NOLOGIN NOSUPERUSER NOBYPASSRLS;
        EXCEPTION
            WHEN duplicate_object OR unique_violation THEN NULL;
            WHEN insufficient_privilege THEN RETURN;
        END;
    END IF;
    IF NOT pg_has_role(current_user, 'stackurity_purge', 'MEMBER') THEN
        BEGIN
            EXECUTE format('GRANT stackurity_purge TO %I', current_user);
        EXCEPTION WHEN insufficient_privilege THEN RETURN;
        END;
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO stackurity_purge', current_schema());
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.trust_badge_status_purge(interval, text) TO stackurity_purge', current_schema());
END $$`

// ensureAppRole creates the application role and grants it access to every
// table, sequence and function. Where the login role may not create roles
// (managed databases) it does nothing, and FORCE ROW LEVEL SECURITY applies
// to the table owner instead.
const ensureAppRole = `DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'stackurity_app') THEN
        BEGIN
            CREATE ROLE stackurity_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
        EXCEPTION
            WHEN duplicate_object OR unique_violation THEN NULL;
            WHEN insufficient_privilege THEN RETURN;
        END;
    END IF;
    IF NOT pg_has_role(current_user, 'stackurity_app', 'MEMBER') THEN
        BEGIN
            EXECUTE format('GRANT stackurity_app TO %I', current_user);
        EXCEPTION WHEN insufficient_privilege THEN RETURN;
        END;
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO stackurity_app', current_schema());
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %I TO stackurity_app', current_schema());
    EXECUTE format('GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA %I TO stackurity_app', current_schema());
    EXECUTE format('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %I TO stackurity_app', current_schema());
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO stackurity_app', current_schema());
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO stackurity_app', current_schema());
END $$`

// NoTransaction, as a migration's first line, runs its statements one by
// one outside a transaction: for CREATE INDEX CONCURRENTLY (which cannot
// run in one) on a table too large to lock while an index is built. Each
// statement must be safe to run again (IF NOT EXISTS), since a failure
// leaves the ones before it done; the migration is recorded once all have
// run. An index a failed concurrent build left invalid is dropped
// (concurrently) and built again. Statements are separated by a line that
// ends in ";"; "--" comment lines are dropped.
const NoTransaction = "-- stackurity:no-transaction"

var concurrentIndex = regexp.MustCompile(`(?is)^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s`)

func noTransactionStatements(sql string) []string {
	var out []string
	var cur strings.Builder
	for _, line := range strings.Split(sql, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "--") {
			continue
		}
		cur.WriteString(line)
		cur.WriteString("\n")
		if strings.HasSuffix(t, ";") {
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		}
	}
	if strings.TrimSpace(cur.String()) != "" {
		out = append(out, strings.TrimSpace(cur.String()))
	}
	return out
}

func applyNoTransaction(ctx context.Context, conn *pgx.Conn, name, sql string) error {
	for _, stmt := range noTransactionStatements(sql) {
		if m := concurrentIndex.FindStringSubmatch(stmt); m != nil {
			var invalid bool
			err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
				WHERE c.relname = $1 AND c.relnamespace = current_schema()::regnamespace AND NOT i.indisvalid)`, m[1]).Scan(&invalid)
			if err != nil {
				return err
			}
			if invalid {
				if _, err := conn.Exec(ctx, `DROP INDEX CONCURRENTLY IF EXISTS `+pgx.Identifier{m[1]}.Sanitize()); err != nil {
					return err
				}
			}
		}
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	_, err := conn.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ($1)`, name)
	return err
}

// takeMigrationLock waits for the migration lock by trying it, not with a
// blocking pg_advisory_lock: a session blocked in that call holds a
// snapshot for as long as it waits, and CREATE INDEX CONCURRENTLY (a
// NoTransaction migration, run by the lock's holder) waits for every older
// snapshot in the database, so the two would deadlock. Between tries this
// session holds none.
func takeMigrationLock(ctx context.Context, conn *pgx.Conn) error {
	for wait := 50 * time.Millisecond; ; wait = min(wait*2, time.Second) {
		var ok bool
		if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, migrationLock).Scan(&ok); err != nil {
			return err
		}
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}
