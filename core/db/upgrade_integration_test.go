//go:build integration

package db_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/db"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/dbtest"
)

// approvalOrderChecksum is the SHA-256 of 0020_r1_approval_config_order.sql
// as public main d6f730e applied it.
const approvalOrderChecksum = "ebfd32ef2be6c6f4c588f0805f008f3057a3a3e0430adca4a2a29938a5551413"

// approvalOrderTriggers are the triggers that migration creates.
var approvalOrderTriggers = []string{
	"approval_policies.approval_policies_order",
	"approval_policies.approval_policies_order_truncate",
	"approver_entitlements.approver_entitlements_order",
	"approver_entitlements.approver_entitlements_order_truncate",
	"principals.principals_approval_order",
	"principals.principals_approval_order_truncate",
}

type ledgerRow struct {
	Version   int
	Name      string
	Checksum  string
	AppliedAt time.Time
}

func ledger(t *testing.T, conn *pgx.Conn) []ledgerRow {
	t.Helper()
	rows, err := conn.Query(context.Background(), `SELECT version, name, checksum, applied_at FROM steelmatter_meta.migrations ORDER BY version, name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []ledgerRow
	for rows.Next() {
		var r ledgerRow
		if err := rows.Scan(&r.Version, &r.Name, &r.Checksum, &r.AppliedAt); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// requireApprovalOrdering checks, on one database, that the approval-ordering
// migration took effect exactly once and that it orders a configuration
// change against a transaction holding the engine's shared lock.
func requireApprovalOrdering(t *testing.T, adminURL string) {
	t.Helper()
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)

	var functions int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = 'steelmatter' AND p.proname = 'order_approval_config_change'`).Scan(&functions); err != nil {
		t.Fatal(err)
	}
	if functions != 1 {
		t.Fatalf("steelmatter.order_approval_config_change exists %d times; want 1", functions)
	}
	rows, err := admin.Query(ctx, `SELECT c.relname || '.' || t.tgname FROM pg_trigger t
		JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_proc p ON p.oid = t.tgfoid JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE NOT t.tgisinternal AND n.nspname = 'steelmatter' AND p.proname = 'order_approval_config_change' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	triggers, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(triggers, approvalOrderTriggers) {
		t.Fatalf("approval-ordering triggers = %v; want each of %v once", triggers, approvalOrderTriggers)
	}
	var recorded int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM steelmatter_meta.migrations WHERE checksum = $1`, approvalOrderChecksum).Scan(&recorded); err != nil {
		t.Fatal(err)
	}
	if recorded != 1 {
		t.Fatalf("the ledger records the approval-ordering migration %d times; want 1", recorded)
	}

	// An admission holds the shared lock (engine: shareApprovalConfig).
	reader, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close(ctx)
	admission, err := reader.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admission.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('steelmatter.approval_config', 0))`); err != nil {
		t.Fatal(err)
	}
	changes := []string{
		`DELETE FROM steelmatter.approval_policies`,
		`DELETE FROM steelmatter.approver_entitlements`,
		`UPDATE steelmatter.principals SET enabled = enabled`,
	}
	for _, change := range changes {
		tx, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '300ms'`); err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, change)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			t.Fatalf("%q did not wait for the open admission: %v", change, err)
		}
		_ = tx.Rollback(ctx)
	}
	if err := admission.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, change := range changes {
		if _, err := admin.Exec(ctx, `SET lock_timeout = '5s'`); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, change); err != nil {
			t.Fatalf("%q after the admission committed: %v", change, err)
		}
	}
}

// A fresh installation has the approval ordering exactly once.
func TestFreshInstallHasApprovalOrderingOnce(t *testing.T) {
	h := dbtest.New(t)
	requireApprovalOrdering(t, h.DB.AdminURL)
}

// A database created by public main d6f730e is upgraded by this build: its
// ledger is recognised, every row it recorded is kept as it was recorded,
// the approval-ordering migration is not applied a second time, and the
// ordering works afterwards.
//
// The database is rebuilt from the recorded ledger of that release
// (testdata/public-main-d6f730e.json): each migration is applied from this
// build's bytes with the published checksum and recorded under the published
// number and name, in the ledger table as that release created it.
// scripts/test-upgrade repeats the check with the binary built from d6f730e.
func TestUpgradeFromPublicMainD6f730e(t *testing.T) {
	adminURL := os.Getenv(dbtest.EnvAdminURL)
	if adminURL == "" {
		t.Skipf("%s is not set; real PostgreSQL is required", dbtest.EnvAdminURL)
	}
	raw, err := os.ReadFile("testdata/public-main-d6f730e.json")
	if err != nil {
		t.Fatal(err)
	}
	var published struct {
		Migrations []struct {
			Version int    `json:"version"`
			Name    string `json:"name"`
			SHA256  string `json:"sha256"`
		} `json:"migrations"`
	}
	if err := json.Unmarshal(raw, &published); err != nil {
		t.Fatal(err)
	}
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	byChecksum := map[string]db.Migration{}
	for _, m := range migs {
		byChecksum[m.Checksum] = m
	}

	ctx := context.Background()
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	name := "sm_upgrade_" + hex.EncodeToString(suffix)
	cluster, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer cluster.Close(ctx)
	if _, err := cluster.Exec(ctx, `CREATE DATABASE `+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c, err := pgx.Connect(context.Background(), adminURL)
		if err != nil {
			t.Errorf("drop %s: %v", name, err)
			return
		}
		defer c.Close(context.Background())
		if _, err := c.Exec(context.Background(), `DROP DATABASE IF EXISTS `+pgx.Identifier{name}.Sanitize()+` WITH (FORCE)`); err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
	})
	u, err := url.Parse(adminURL)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)

	// The database as public main d6f730e leaves it.
	if err := db.EnsureGroupRoles(ctx, conn); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `
		CREATE SCHEMA steelmatter_meta;
		REVOKE ALL ON SCHEMA steelmatter_meta FROM PUBLIC;
		CREATE TABLE steelmatter_meta.migrations (
			version    integer PRIMARY KEY,
			name       text NOT NULL,
			checksum   text NOT NULL,
			applied_at timestamptz NOT NULL DEFAULT now()
		)`); err != nil {
		t.Fatal(err)
	}
	for _, p := range published.Migrations {
		m, ok := byChecksum[p.SHA256]
		if !ok {
			t.Fatalf("%s (public main d6f730e, sha256 %s) is not in this build", p.Name, p.SHA256)
		}
		if _, err := conn.Exec(ctx, m.SQL); err != nil {
			t.Fatalf("apply %s as public main did: %v", p.Name, err)
		}
		if _, err := conn.Exec(ctx, `INSERT INTO steelmatter_meta.migrations (version, name, checksum, applied_at) VALUES ($1, $2, $3, $4)`,
			p.Version, p.Name, p.SHA256, time.Date(2026, 11, 29, 12, 0, p.Version, 0, time.UTC)); err != nil {
			t.Fatal(err)
		}
	}
	before := ledger(t, conn)

	applied, err := db.Migrate(ctx, conn)
	if err != nil {
		t.Fatalf("this build refuses a database created by public main d6f730e: %v", err)
	}
	for _, a := range applied {
		for _, p := range published.Migrations {
			if strings.TrimLeft(a, "0123456789") == strings.TrimLeft(p.Name, "0123456789") {
				t.Fatalf("the upgrade applied %s; public main had applied it as %s", a, p.Name)
			}
		}
	}
	after := ledger(t, conn)
	kept := map[string]ledgerRow{}
	for _, r := range after {
		kept[r.Name] = r
	}
	for _, r := range before {
		if got, ok := kept[r.Name]; !ok || got.Version != r.Version || got.Checksum != r.Checksum || !got.AppliedAt.Equal(r.AppliedAt) {
			t.Fatalf("ledger row %+v was not kept as recorded: %+v", r, got)
		}
	}
	if want := len(before) + len(applied); len(after) != want {
		t.Fatalf("ledger has %d rows after the upgrade; want %d recorded + %d applied", len(after), len(before), len(applied))
	}

	again, err := db.Migrate(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("a second upgrade applied %v; want none", again)
	}
	if got := ledger(t, conn); fmt.Sprint(got) != fmt.Sprint(after) {
		t.Fatalf("a second upgrade changed the ledger:\n%v\n%v", after, got)
	}
	requireApprovalOrdering(t, u.String())
}
