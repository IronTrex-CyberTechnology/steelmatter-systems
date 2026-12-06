//go:build integration && failpoints

package integration

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector/stub"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/failpoint"
)

// Ported from the public line (pull request 20 there, commit 7cdd2fe) with
// the migration it tests: 0020_r1_approval_config_order on the public line,
// 0056_r1_approval_config_order here, the same bytes.

// waitAdvisoryWaiter blocks until some backend in the test database waits on
// an advisory lock. Ordering comes from the database state, not from sleeps.
func (e *env) waitAdvisoryWaiter() {
	e.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if e.count(`SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
			WHERE a.datname = $1 AND l.locktype = 'advisory' AND NOT l.granted`, e.h.DB.Name) > 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.t.Fatal("no transaction ever waited on the approval configuration lock")
}

// permitFor evaluates an open instruction and returns its permit.
func (e *env) permitFor(m, id string) permitted {
	e.t.Helper()
	st, body := e.evaluate("agent-a", id, 1)
	requireStatus(e.t, "issue permit", st, body, 201, "")
	permit := body["permit"].(map[string]any)
	return permitted{mandate: m, instruction: id, action: body["action"].(map[string]any), jws: body["permit_jws"].(string),
		permitID: permit["permit_id"].(string), operation: permit["operation_id"].(string)}
}

// Approval configuration is written by a database administrator on its own
// connection. Migration r1_approval_config_order orders those writes against admission: a change
// that commits before a dispatch commits governs that dispatch, and a
// dispatch that already passed its approval check commits before the change
// can. Both orders are forced with barriers on two real connections.
func TestR1ApprovalConfigOrdering(t *testing.T) {
	const approver = `'approver-a'`
	changes := []struct {
		name     string
		approved bool   // permits are issued on an approval by approver-a
		policy   int64  // threshold before the change; 0 = no policy row yet
		change   string // the administrator's statement
		code     string
	}{
		{"stricter threshold", false, sixLakh,
			fmt.Sprintf(`UPDATE steelmatter.approval_policies SET approval_above_minor = %d WHERE tenant_id = '%s'`, approvalAbove, tenant),
			engine.DenyApprovalRequired},
		{"first policy row", false, 0,
			fmt.Sprintf(`INSERT INTO steelmatter.approval_policies (tenant_id, approval_above_minor) VALUES ('%s', %d)`, tenant, approvalAbove),
			engine.DenyApprovalRequired},
		{"approver entitlement disabled", true, approvalAbove,
			`UPDATE steelmatter.approver_entitlements SET enabled = false WHERE approver_principal = ` + approver, engine.DenyApprovalStale},
		{"approver entitlement deleted", true, approvalAbove,
			`DELETE FROM steelmatter.approver_entitlements WHERE approver_principal = ` + approver, engine.DenyApprovalStale},
		{"approver principal disabled", true, approvalAbove,
			`UPDATE steelmatter.principals SET enabled = false WHERE principal_id = ` + approver, engine.DenyApprovalStale},
	}
	ctx := context.Background()

	// Ordering needs no new privilege: the runtime role takes the lock but
	// still cannot change any of the configuration it orders against.
	t.Run("runtime role cannot change configuration", func(t *testing.T) {
		e := newR1Env(t)
		e.approvalPolicy()
		for _, sql := range []string{
			`UPDATE steelmatter.approval_policies SET approval_above_minor = 9007199254740991`,
			`DELETE FROM steelmatter.approval_policies`,
			`INSERT INTO steelmatter.approval_policies (tenant_id, approval_above_minor) VALUES ('other-org', 1)`,
			`SELECT approval_above_minor FROM steelmatter.approval_policies FOR SHARE`,
			`UPDATE steelmatter.approver_entitlements SET enabled = true`,
			`INSERT INTO steelmatter.approver_entitlements (tenant_id, approver_principal) VALUES ('` + tenant + `', 'agent-a')`,
			`DELETE FROM steelmatter.approver_entitlements`,
			`UPDATE steelmatter.principals SET enabled = true`,
		} {
			_, err := e.h.Executor.Exec(ctx, sql)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatalf("executor ran %q: %v", sql, err)
			}
		}
	})

	for _, c := range changes {
		// setup returns two permits that are valid under the old configuration.
		setup := func(t *testing.T) (*env, *stub.Stub, permitted, permitted) {
			e := newR1Env(t)
			e.addPrincipal("approver-a", "OPERATOR")
			e.admin(`INSERT INTO steelmatter.approver_entitlements (tenant_id, approver_principal) VALUES ($1, 'approver-a')`, tenant)
			if c.policy != 0 {
				e.admin(`INSERT INTO steelmatter.approval_policies (tenant_id, approval_above_minor) VALUES ($1, $2)`, tenant, c.policy)
			}
			var ps [2]permitted
			for i := range ps {
				m, id, digest := e.openInstruction(fmt.Sprintf("po-order-%d", i))
				if c.approved {
					st, body := e.approve("approver-a", id, 1, digest, true)
					requireStatus(t, "approve", st, body, 201, "")
				}
				ps[i] = e.permitFor(m, id)
			}
			return e, e.eng.Connector.(*stub.Stub), ps[0], ps[1]
		}
		refused := func(t *testing.T, e *env, dest *stub.Stub, p permitted, creates int, r result) {
			t.Helper()
			requireStatus(t, "dispatch after the change", r.status, r.body, 403, c.code)
			if n := e.count(`SELECT count(*) FROM steelmatter.dispatches WHERE instruction_id = $1`, p.instruction); n != 0 {
				t.Fatalf("%d dispatches admitted", n)
			}
			if n := e.count(`SELECT count(*) FROM steelmatter.outbox WHERE aggregate_id = $1`, p.operation); n != 0 {
				t.Fatalf("%d outbox events", n)
			}
			if dest.Creates() != creates {
				t.Fatalf("destination creates %d, want %d", dest.Creates(), creates)
			}
			requireBuckets(t, "permit still reserved", e.buckets(p.mandate), r1Reserved)
			if s, _ := e.issuanceStatus(p.permitID); s != "ACTIVE" {
				t.Fatalf("refused permit is %s", s)
			}
		}
		post := func(e *env, p permitted) func() (int, map[string]any) {
			return func() (int, map[string]any) { return e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p)) }
		}

		// The change is made first and is still uncommitted when the dispatch
		// reaches its approval check. The dispatch waits for it and is refused.
		t.Run(c.name+"/change commits first", func(t *testing.T) {
			e, dest, p, _ := setup(t)
			tx, err := e.h.Admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, c.change); err != nil {
				t.Fatal(err)
			}
			attempt := async(post(e, p))
			e.waitAdvisoryWaiter()
			select {
			case r := <-attempt:
				t.Fatalf("dispatch finished before the change committed: %d %v", r.status, r.body)
			default:
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			refused(t, e, dest, p, 0, <-attempt)
			if dest.Head() != 0 {
				t.Fatalf("destination head %d", dest.Head())
			}
		})

		// The dispatch passed its approval check and is not yet committed when
		// the change arrives. The change waits; the dispatch commits once; the
		// change then governs the next admission.
		t.Run(c.name+"/dispatch commits first", func(t *testing.T) {
			e, dest, p, next := setup(t)
			checked, commit := pauseAt(t, failpoint.DispatchBeforeCommit)
			attempt := async(post(e, p))
			wait(t, checked)
			changed := make(chan error, 1)
			go func() {
				_, err := e.h.Admin.Exec(ctx, c.change)
				changed <- err
			}()
			e.waitAdvisoryWaiter()
			select {
			case err := <-changed:
				t.Fatalf("change committed while a checked dispatch was uncommitted: %v", err)
			default:
			}
			commit()
			d := <-attempt
			requireStatus(t, "dispatch wins", d.status, d.body, 201, "")
			if err := <-changed; err != nil {
				t.Fatalf("change after dispatch: %v", err)
			}
			st, body := post(e, p)()
			requireStatus(t, "identical repeat", st, body, 200, "")
			if n := e.count(`SELECT count(*) FROM steelmatter.dispatches WHERE instruction_id = $1`, p.instruction); n != 1 {
				t.Fatalf("%d dispatches for the admitted action", n)
			}
			requireBuckets(t, "admitted amount held", e.buckets(p.mandate), r1Unresolved)
			requireExecution(t, "settle", e.settle(p.operation, dest), engine.DispatchCommitted)
			if dest.Creates() != 1 {
				t.Fatalf("destination creates %d, want 1", dest.Creates())
			}
			st, body = post(e, next)()
			refused(t, e, dest, next, 1, result{st, body})
		})
	}
}
