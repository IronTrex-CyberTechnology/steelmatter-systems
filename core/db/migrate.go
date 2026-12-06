package db

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// migrationLockKey serialises concurrent migrators on one database.
const migrationLockKey int64 = 0x53544d4d // "STMM"

// Migration is one embedded SQL file named NNNN_description.sql.
//
// A migration's identity is its Slug (the description, without the number)
// and its Checksum. The number orders migrations inside one build; it is not
// identity. Lines of releases that were built in parallel gave the same
// migration different numbers and different migrations the same number, so
// a ledger is always read by slug and checksum (see reconcile).
type Migration struct {
	Version  int
	Name     string
	Slug     string
	SQL      string
	Checksum string
}

// slugOf is the identity part of a migration file or ledger name:
// "0040_m1_host_sessions.sql" and "0032_m1_host_sessions.sql" are both
// "m1_host_sessions".
func slugOf(name string) string {
	_, rest, ok := strings.Cut(name, "_")
	if !ok {
		return name
	}
	return strings.TrimSuffix(rest, ".sql")
}

// predecessor is a ledger row an earlier line wrote for a migration that
// this build carries under another slug or with other bytes. It is accepted
// only with the exact checksum that line recorded.
type predecessor struct {
	Slug     string // the embedded migration the row stands for
	Checksum string // the checksum the earlier line recorded
	// CompletedBy is the embedded migration that supplies what the earlier
	// file lacked, when it was a prefix of the embedded one and not the same
	// statements.
	CompletedBy string
	Why         string
}

// predecessors lists them by the name in the ledger.
var predecessors = map[string]predecessor{
	// The R0 development line numbered the KEY_RETIRED release reason 0008
	// and never carried worker backoff. Its statements are those of
	// 0009_release_reason_key_retired.sql; only the comment differs
	// (TestPredecessorsAreTheSameStatements).
	"0008_release_key_retired.sql": {Slug: "release_reason_key_retired", Checksum: "8004c589fc845285f1e2a26a8fcc6ac367dc5bc0d220f9a0944d04a12c0c972b",
		Why: "R0 development line: the same statements as 0009_release_reason_key_retired.sql"},
}

// Migrations returns the embedded migrations in version order.
func Migrations() ([]Migration, error) {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return nil, err
	}
	var out []Migration
	seen := map[int]string{}
	slugs := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		prefix, _, ok := strings.Cut(name, "_")
		if !ok || !strings.HasSuffix(name, ".sql") {
			return nil, fmt.Errorf("migration %q must be named NNNN_description.sql", name)
		}
		v, err := strconv.Atoi(prefix)
		if err != nil || v < 1 {
			return nil, fmt.Errorf("migration %q has invalid version", name)
		}
		if prev, dup := seen[v]; dup {
			return nil, fmt.Errorf("migrations %q and %q share version %d", prev, name, v)
		}
		seen[v] = name
		if prev, dup := slugs[slugOf(name)]; dup {
			return nil, fmt.Errorf("migrations %q and %q are the same migration under two numbers", prev, name)
		}
		slugs[slugOf(name)] = name
		body, err := fs.ReadFile(migrationFS, "migrations/"+name)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(body)
		out = append(out, Migration{Version: v, Name: name, Slug: slugOf(name), SQL: string(body), Checksum: hex.EncodeToString(sum[:])})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	sequence := out
	// The enforcement source edition contains the base schema through 31
	// plus the runtime migrations listed below. Recognise the complete
	// edition by name; any other inventory uses the ordinary gap check.
	publicTail := []string{
		"0047_m1_final_charge_settlement.sql",
		"0048_m1_handoff_time.sql",
		"0049_m1_recovery_holds.sql",
		"0051_m1_qualification_envelope.sql",
		"0056_m1_dispatch_list_index.sql",
	}
	if len(out) == 29+len(publicTail) && out[28].Name == "0031_m2_authority_boundaries.sql" {
		matches := true
		for i, name := range publicTail {
			if out[29+i].Name != name {
				matches = false
				break
			}
		}
		if matches {
			sequence = out[:29]
		}
	}
	// The developer-preview edition is the same inventory without the two
	// migrations of a module it does not carry (27 and 31).
	if len(out) == 27+len(publicTail) && out[26].Name == "0028_m1_admission_fences.sql" {
		matches := true
		for i, name := range publicTail {
			if out[27+i].Name != name {
				matches = false
				break
			}
		}
		if matches {
			sequence = out[:27]
		}
	}
	if err := checkMigrationSequence(sequence); err != nil {
		return nil, err
	}
	return out, nil
}

// allocated is the one numbering every line of releases shares for the
// versions that were built in parallel. A build carries the migrations of
// the modules it contains and omits the others; it never reuses a number
// allocated to another migration.
//
// The numbers from 32 on are allocated in allocation.go.
var allocated = map[int]string{
	27: "0027_m2_access_ops.sql",
	29: "0029_m3_assurance.sql", 30: "0030_m4_risk.sql", 31: "0031_m2_authority_boundaries.sql",
	47: "0047_m1_final_charge_settlement.sql",
	// On this line 0020 stays r1_approval_config_order, as published, and the
	// dispatch list index takes 56; other lines carry the two the other way
	// round. Ledgers are read by slug and checksum, so both are the same history.
	56: "0056_m1_dispatch_list_index.sql",
}

// Versions 32 to 53 are held by builds that carry further modules. A build
// may omit any of them; one it carries must have its allocated name.
const moduleRangeFrom, moduleRangeTo = 32, 53

// Versions 1 to 26 and 28 are in every build. Version 27 and every version
// from 29 on is either absent (another module's) or carries exactly its
// allocated name.
func checkMigrationSequence(migrations []Migration) error {
	next := 1
	for _, m := range migrations {
		for next < m.Version && (allocated[next] != "" || (next >= moduleRangeFrom && next <= moduleRangeTo)) {
			next++
		}
		if m.Version != next {
			return fmt.Errorf("migration %s has version %d; expected %d", m.Name, m.Version, next)
		}
		if name := allocated[next]; name != "" && name != m.Name {
			return fmt.Errorf("migration %d is allocated to %s, found %s", next, name, m.Name)
		}
		if m.Version > 28 && allocated[m.Version] == "" {
			return fmt.Errorf("migration %s uses version %d, which is not allocated: add it to the allocation table", m.Name, m.Version)
		}
		next++
	}
	return nil
}

// stampSlug is the migration that creates steelmatter.schema_ledger.
const stampSlug = "m1_schema_ledger_stamp"

// LedgerRow is one row of steelmatter_meta.migrations as it was recorded.
type LedgerRow struct {
	Version  int    `json:"version"`
	Name     string `json:"name"`
	Checksum string `json:"checksum"`
}

// ErrUnknownLedger: the database's migration history is not one this build
// can continue. Nothing is changed.
var ErrUnknownLedger = errors.New("the database's migration ledger is not known to this release")

// Reconciliation is a ledger read against the embedded migrations.
type Reconciliation struct {
	// Applied maps the slug of an embedded migration to the row that records it.
	Applied map[string]LedgerRow
	// Renumbered are rows recorded under another number or name than this
	// build's (legacy name -> embedded name). They are valid and are kept.
	Renumbered map[string]string
	// Unknown are rows for migrations this build does not embed: another
	// module's, a newer release's, or another line's.
	Unknown []string
	// Modified are rows whose checksum is not the embedded migration's.
	Modified []string
	// Pending are embedded migrations with no row, in version order.
	Pending []Migration
}

// reconcile matches ledger rows to embedded migrations by slug and
// checksum. The version a row carries is not used.
func reconcile(migs []Migration, rows []LedgerRow) Reconciliation {
	bySlug := map[string]Migration{}
	for _, m := range migs {
		bySlug[m.Slug] = m
	}
	r := Reconciliation{Applied: map[string]LedgerRow{}, Renumbered: map[string]string{}}
	recorded := map[string]bool{} // slugs the ledger has a row for, valid or not
	for _, row := range rows {
		slug, sum := slugOf(row.Name), row.Checksum
		if p, ok := predecessors[row.Name]; ok {
			switch m, embedded := bySlug[p.Slug]; {
			case row.Checksum == p.Checksum:
				slug, sum = p.Slug, m.Checksum
			case embedded && slug == p.Slug && row.Checksum == m.Checksum:
				// The same name, recorded with the embedded bytes: an ordinary row.
			default:
				r.Modified = append(r.Modified, row.Name)
				recorded[p.Slug] = true
				continue
			}
		}
		m, ok := bySlug[slug]
		switch {
		case !ok:
			r.Unknown = append(r.Unknown, row.Name)
		case sum != m.Checksum:
			r.Modified = append(r.Modified, row.Name)
			recorded[slug] = true
		default:
			recorded[slug] = true
			if prev, dup := r.Applied[slug]; dup && prev.Name != row.Name {
				// The same migration recorded twice under two names: only a
				// ledger written by something other than a migrator has that.
				r.Unknown = append(r.Unknown, row.Name+" (also recorded as "+prev.Name+")")
				continue
			}
			r.Applied[slug] = row
			if row.Name != m.Name {
				r.Renumbered[row.Name] = m.Name
			}
		}
	}
	for _, m := range migs {
		if !recorded[m.Slug] {
			r.Pending = append(r.Pending, m)
		}
	}
	sort.Strings(r.Unknown)
	sort.Strings(r.Modified)
	return r
}

// Fingerprint identifies a set of applied migrations by slug and checksum,
// whatever numbers a ledger recorded them under.
func Fingerprint(migs []Migration) string {
	lines := make([]string, 0, len(migs))
	for _, m := range migs {
		lines = append(lines, m.Slug+":"+m.Checksum)
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// ExpectedFingerprint is the fingerprint of a database that has applied
// exactly the migrations this build embeds.
func ExpectedFingerprint() (string, int, error) {
	migs, err := Migrations()
	if err != nil {
		return "", 0, err
	}
	return Fingerprint(migs), len(migs), nil
}

// Querier is the read the start-up check needs.
type stampReader interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// CheckLedgerStamp is the service's start-up check, run as the runtime
// role: the database must have applied exactly the migrations this build
// embeds. It refuses a database that was never stamped (migrated by a
// release before the stamp, or not migrated), one that is behind, and one
// that another release or another line migrated further.
func CheckLedgerStamp(ctx context.Context, q stampReader) error {
	migs, err := Migrations()
	if err != nil {
		return err
	}
	stamps := false
	for _, m := range migs {
		stamps = stamps || m.Slug == stampSlug
	}
	if !stamps {
		return nil // a build without the stamp migration has nothing to compare
	}
	want, n := Fingerprint(migs), len(migs)
	var got string
	var have int
	err = q.QueryRow(ctx, `SELECT fingerprint, migrations FROM steelmatter.schema_ledger`).Scan(&got, &have)
	if err != nil {
		return fmt.Errorf("the database carries no ledger stamp this release can read (%w): run `steelmatter migrate` (config/install migrate) with this release before serving", err)
	}
	if got != want {
		return fmt.Errorf("%w: the database has applied %d migrations with fingerprint %s; this release embeds %d with fingerprint %s. "+
			"Run `steelmatter schema` as the owner to see the difference; serve only with the release that matches the database", ErrUnknownLedger, have, got[:12], n, want[:12])
	}
	return nil
}

// Migrate applies pending migrations in one transaction. It must run as the
// database administrator (object owner), never as the executor or observer.
// An applied migration whose file content changed is an error: history is
// append-only.
func Migrate(ctx context.Context, conn *pgx.Conn) (applied []string, err error) {
	return MigrateUpTo(ctx, conn, 0)
}

// afterEach is a test hook, called after each migration is applied inside
// the migration transaction.
var afterEach func(Migration) error

// MigrateUpTo applies pending migrations with version <= upTo (0 = all). It
// exists so tests can reproduce a database migrated before a later fix.
//
// Everything happens in one transaction under one advisory lock: a second
// migrator waits and then finds nothing to do; an interrupted run leaves the
// database and the ledger exactly as they were. Rows the ledger already
// holds are never rewritten, whatever numbers they carry. A ledger with a
// row this build does not know, or a changed checksum, is refused before
// anything is applied (ErrUnknownLedger).
func MigrateUpTo(ctx context.Context, conn *pgx.Conn, upTo int) (applied []string, err error) {
	migs, err := Migrations()
	if err != nil {
		return nil, err
	}
	if err := EnsureGroupRoles(ctx, conn); err != nil {
		return nil, err
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback(ctx)
		}
	}()
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationLockKey); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `
		CREATE SCHEMA IF NOT EXISTS steelmatter_meta;
		REVOKE ALL ON SCHEMA steelmatter_meta FROM PUBLIC;
		CREATE TABLE IF NOT EXISTS steelmatter_meta.migrations (
			version    integer NOT NULL,
			name       text PRIMARY KEY,
			checksum   text NOT NULL,
			applied_at timestamptz NOT NULL DEFAULT now()
		)`); err != nil {
		return nil, fmt.Errorf("create migration table: %w", err)
	}
	rows, err := readLedger(ctx, tx)
	if err != nil {
		return nil, err
	}
	rec := reconcile(migs, rows)
	if len(rec.Unknown)+len(rec.Modified) > 0 {
		return nil, fmt.Errorf("%w: unknown migrations %v, modified migrations %v; nothing was changed", ErrUnknownLedger, rec.Unknown, rec.Modified)
	}
	// A ledger created by an earlier release is keyed by version. Two lines
	// used one number for different migrations, so the key becomes the name.
	// No row changes.
	if _, err = tx.Exec(ctx, `DO $$
		DECLARE keyed_by text;
		BEGIN
			SELECT string_agg(a.attname, ',') INTO keyed_by FROM pg_constraint c
				JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
				WHERE c.conrelid = 'steelmatter_meta.migrations'::regclass AND c.contype = 'p';
			IF keyed_by = 'version' THEN
				ALTER TABLE steelmatter_meta.migrations DROP CONSTRAINT migrations_pkey;
				ALTER TABLE steelmatter_meta.migrations ADD CONSTRAINT migrations_pkey PRIMARY KEY (name);
			END IF;
		END $$`); err != nil {
		return nil, fmt.Errorf("key the migration ledger by name: %w", err)
	}
	for _, m := range rec.Pending {
		if upTo > 0 && m.Version > upTo {
			break
		}
		if _, err = tx.Exec(ctx, m.SQL); err != nil {
			return nil, fmt.Errorf("apply %s: %w", m.Name, err)
		}
		if _, err = tx.Exec(ctx, `INSERT INTO steelmatter_meta.migrations (version, name, checksum) VALUES ($1, $2, $3)`,
			m.Version, m.Name, m.Checksum); err != nil {
			return nil, err
		}
		applied = append(applied, m.Name)
		rec.Applied[m.Slug] = LedgerRow{Version: m.Version, Name: m.Name, Checksum: m.Checksum}
		if afterEach != nil {
			if err = afterEach(m); err != nil {
				return nil, err
			}
		}
	}
	// Stamp what the database has applied, for the service's start-up check.
	if _, stamped := rec.Applied[stampSlug]; stamped {
		var have []Migration
		for _, m := range migs {
			if _, ok := rec.Applied[m.Slug]; ok {
				have = append(have, m)
			}
		}
		if _, err = tx.Exec(ctx, `INSERT INTO steelmatter.schema_ledger (singleton, fingerprint, migrations) VALUES (true, $1, $2)
			ON CONFLICT (singleton) DO UPDATE SET fingerprint = EXCLUDED.fingerprint, migrations = EXCLUDED.migrations, stamped_at = clock_timestamp()
			WHERE steelmatter.schema_ledger.fingerprint <> EXCLUDED.fingerprint`, Fingerprint(have), len(have)); err != nil {
			return nil, fmt.Errorf("stamp the ledger: %w", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return applied, nil
}

type ledgerQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func readLedger(ctx context.Context, q ledgerQuerier) ([]LedgerRow, error) {
	rows, err := q.Query(ctx, `SELECT version, name, checksum FROM steelmatter_meta.migrations ORDER BY version, name`)
	if err != nil {
		return nil, fmt.Errorf("read applied migrations: %w", err)
	}
	defer rows.Close()
	var out []LedgerRow
	for rows.Next() {
		var r LedgerRow
		if err := rows.Scan(&r.Version, &r.Name, &r.Checksum); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SchemaStatus compares the migrations a database has applied with the ones
// this binary embeds.
type SchemaStatus struct {
	// Applied are the migrations recorded in the database, in version order.
	Applied []AppliedMigration `json:"applied"`
	// Pending are embedded migrations the database has not applied: run
	// migrate before serving with this binary.
	Pending []string `json:"pending"`
	// Unknown are applied migrations this binary does not embed: the
	// database was migrated by a newer release or by another line.
	Unknown []string `json:"unknown"`
	// Modified are applied migrations whose recorded checksum differs from
	// the embedded migration of the same name.
	Modified []string `json:"modified"`
	// Renumbered are applied migrations recorded under an earlier number or
	// name (recorded name -> this release's name). They are valid; the rows
	// are kept as they were recorded.
	Renumbered map[string]string `json:"renumbered"`
}

// AppliedMigration is one row of steelmatter_meta.migrations.
type AppliedMigration = LedgerRow

// Status reads the applied migrations (as the database owner; the runtime
// roles cannot read steelmatter_meta) and compares them with the embedded
// set. It changes nothing.
func Status(ctx context.Context, conn *pgx.Conn) (*SchemaStatus, error) {
	migs, err := Migrations()
	if err != nil {
		return nil, err
	}
	rows, err := readLedger(ctx, conn)
	if err != nil {
		return nil, err
	}
	rec := reconcile(migs, rows)
	st := &SchemaStatus{Applied: rows, Pending: []string{}, Unknown: rec.Unknown, Modified: rec.Modified, Renumbered: rec.Renumbered}
	if st.Applied == nil {
		st.Applied = []AppliedMigration{}
	}
	if st.Unknown == nil {
		st.Unknown = []string{}
	}
	if st.Modified == nil {
		st.Modified = []string{}
	}
	for _, m := range rec.Pending {
		st.Pending = append(st.Pending, m.Name)
	}
	return st, nil
}

// SetAfterEachForTest installs a function called after each migration is
// applied, inside the migration transaction. Upgrade rehearsals use it to
// interrupt a run at a known point; nil removes it.
func SetAfterEachForTest(f func(Migration) error) { afterEach = f }
