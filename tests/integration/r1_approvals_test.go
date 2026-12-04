//go:build integration && failpoints

package integration

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector/stub"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/failpoint"
)

// T17-T19: exact-action human approval (R1 decision 9, migration 0017).
// Policy: actions above ₹5,00,000 need an approval; approver-a is entitled.

const approvalAbove = int64(50_000_000)

func (e *env) approvalPolicy() {
	e.t.Helper()
	e.admin(`INSERT INTO steelmatter.approval_policies (tenant_id, approval_above_minor) VALUES ($1, $2)`, tenant, approvalAbove)
	e.addPrincipal("approver-a", "OPERATOR")
	e.admin(`INSERT INTO steelmatter.approver_entitlements (tenant_id, approver_principal) VALUES ($1, 'approver-a')`, tenant)
}

// openInstruction creates an instruction on a fresh mandate, unevaluated.
func (e *env) openInstruction(record string) (mandate, instruction, digest string) {
	e.t.Helper()
	m := e.mandate(mandateOpts{})
	e.assign(m, "agent-a")
	inst := e.instruction(record, m)
	return m, inst["instruction_id"].(string), inst["action_digest"].(string)
}

func (e *env) approve(who, instruction string, rev int64, digest string, approved bool) (int, map[string]any) {
	e.t.Helper()
	return e.call("POST", "/v1/instructions/"+instruction+"/approvals", who,
		map[string]any{"action_revision": rev, "action_digest": digest, "approved": approved})
}

func requireDeny(t *testing.T, what string, st int, body map[string]any, reason string) {
	t.Helper()
	if st != 200 || body["decision"] != "DENY" || body["reason"] != reason {
		t.Fatalf("%s: status %d %v, want DENY %s", what, st, body, reason)
	}
}

// T17: an approval binds the exact action, supplier and mandate. Approving
// an old digest is refused; an approval given before the action, supplier or
// mandate changed is stale, and a fresh decision is required.
func TestT17ApprovalDriftIsRejected(t *testing.T) {
	e := newR1Env(t)
	e.approvalPolicy()

	m, id, digest := e.openInstruction("po-t17-1")
	st, body := e.evaluate("agent-a", id, 1)
	requireDeny(t, "without approval", st, body, engine.DenyApprovalRequired)
	requireBuckets(t, "nothing reserved", e.buckets(m), buckets{Available: limit})
	st, body = e.approve("approver-a", id, 1, fmt.Sprintf("%064d", 0), true)
	requireStatus(t, "approve another digest", st, body, 409, "ACTION_CHANGED")
	st, body = e.approve("approver-a", id, 1, digest, true)
	requireStatus(t, "approve", st, body, 201, "")
	if body["decision"] != engine.ApprovalApproved || body["approver_id"] != "approver-a" {
		t.Fatalf("approval %v", body)
	}
	st, body = e.evaluate("agent-a", id, 1)
	requireStatus(t, "evaluate approved", st, body, 201, "")

	// The action changes after approval: the new revision needs its own.
	_, id2, digest2 := e.openInstruction("po-t17-2")
	st, body = e.approve("approver-a", id2, 1, digest2, true)
	requireStatus(t, "approve rev 1", st, body, 201, "")
	st, body = e.call("POST", "/v1/instructions/"+id2+"/revisions", "issuer-a", map[string]any{"amendment_id": "amd-t17", "expected_action_revision": 1,
		"proposed_action": instructionBody("po-t17-2", "", line("item-a", 3, 19_000_000))["proposed_action"]})
	requireStatus(t, "amend", st, body, 201, "")
	st, body = e.evaluate("agent-a", id2, 2)
	requireDeny(t, "changed action", st, body, engine.DenyApprovalRequired)
	st, body = e.approve("approver-a", id2, 1, digest2, true)
	requireStatus(t, "approve the old revision", st, body, 409, "REVISION_STALE")

	// The mandate changes after approval (a new control epoch).
	m3, id3, digest3 := e.openInstruction("po-t17-3")
	st, body = e.approve("approver-a", id3, 1, digest3, true)
	requireStatus(t, "approve", st, body, 201, "")
	e.adminBypass(`UPDATE steelmatter.mandates SET control_epoch = control_epoch + 1 WHERE mandate_id = $1`, m3)
	st, body = e.evaluate("agent-a", id3, 1)
	requireDeny(t, "mandate changed", st, body, engine.DenyApprovalStale)
	requireBuckets(t, "nothing reserved", e.buckets(m3), buckets{Available: limit})

	// The supplier changes after approval: the old authorisation is stale;
	// after the amendment the new action needs a fresh approval.
	_, id4, digest4 := e.openInstruction("po-t17-4")
	st, body = e.approve("approver-a", id4, 1, digest4, true)
	requireStatus(t, "approve", st, body, 201, "")
	e.admin(`UPDATE target.suppliers SET revision = revision + 1 WHERE tenant_id = $1 AND supplier_id = 'supplier-a'`, tenant)
	st, body = e.evaluate("agent-a", id4, 1)
	requireStatus(t, "supplier changed", st, body, 409, "SUPPLIER_REVISION_STALE")
	st, body = e.call("POST", "/v1/instructions/"+id4+"/revisions", "issuer-a", map[string]any{"amendment_id": "amd-t17-4", "expected_action_revision": 1,
		"proposed_action": instructionBody("po-t17-4", "")["proposed_action"]})
	requireStatus(t, "amend for the new supplier revision", st, body, 201, "")
	st, body = e.evaluate("agent-a", id4, 2)
	requireDeny(t, "after the supplier change", st, body, engine.DenyApprovalRequired)

	// Actions at or below the threshold need no approval.
	m5 := e.mandate(mandateOpts{})
	e.assign(m5, "agent-a")
	small := e.instruction("po-t17-5", m5, line("item-a", 1, approvalAbove))
	st, body = e.evaluate("agent-a", small["instruction_id"].(string), 1)
	requireStatus(t, "below the threshold", st, body, 201, "")
}

// T18: the requestor cannot approve their own action, and an approver whose
// rights were removed no longer counts: no permit until a fresh decision.
func TestT18ApproverAuthority(t *testing.T) {
	e := newR1Env(t)
	e.approvalPolicy()
	m, id, digest := e.openInstruction("po-t18-1")
	for _, who := range []string{"issuer-a", "agent-a", "owner-a"} {
		st, body := e.approve(who, id, 1, digest, true)
		requireStatus(t, who+" approves", st, body, 403, "FORBIDDEN")
	}
	// A principal that is both the issuer and an entitled approver is still
	// refused (separation of duties, checked in the engine as well).
	e.admin(`INSERT INTO steelmatter.approver_entitlements (tenant_id, approver_principal) VALUES ($1, 'issuer-a')`, tenant)
	_, err := e.eng.RecordApproval(context.Background(), auth.Principal{ID: "issuer-a", Tenant: tenant, Kind: auth.Operator},
		engine.ApprovalRequest{InstructionID: id, ActionRevision: 1, ActionDigest: digest, Approve: true})
	requireFault(t, "issuer approves", err, "FORBIDDEN", "separation of duties")
	if e.count(`SELECT count(*) FROM steelmatter.approvals`) != 0 {
		t.Fatal("a refused approval was recorded")
	}

	st, body := e.approve("approver-a", id, 1, digest, true)
	requireStatus(t, "approve", st, body, 201, "")
	e.admin(`UPDATE steelmatter.approver_entitlements SET enabled = false WHERE approver_principal = 'approver-a'`)
	st, body = e.evaluate("agent-a", id, 1)
	requireDeny(t, "approver rights removed", st, body, engine.DenyApprovalStale)
	requireBuckets(t, "no permit", e.buckets(m), buckets{Available: limit})
	st, body = e.approve("approver-a", id, 1, digest, true)
	requireStatus(t, "approve without rights", st, body, 403, "FORBIDDEN")
	e.admin(`UPDATE steelmatter.approver_entitlements SET enabled = true WHERE approver_principal = 'approver-a'`)
	e.admin(`UPDATE steelmatter.principals SET enabled = false WHERE principal_id = 'approver-a'`)
	st, body = e.evaluate("agent-a", id, 1)
	requireDeny(t, "approver disabled", st, body, engine.DenyApprovalStale)
	e.admin(`UPDATE steelmatter.principals SET enabled = true WHERE principal_id = 'approver-a'`)

	// The latest decision counts: a rejection after an approval stops it.
	st, body = e.approve("approver-a", id, 1, digest, false)
	requireStatus(t, "reject", st, body, 201, "")
	st, body = e.evaluate("agent-a", id, 1)
	requireDeny(t, "rejected", st, body, engine.DenyApprovalRequired)
	st, body = e.approve("approver-a", id, 1, digest, true)
	requireStatus(t, "approve again", st, body, 201, "")
	st, body = e.evaluate("agent-a", id, 1)
	requireStatus(t, "fresh approval", st, body, 201, "")

	// Approvals are evidence: no role rewrites or deletes them.
	if _, err := e.h.Admin.Exec(context.Background(), `UPDATE steelmatter.approvals SET decision = 'APPROVED'`); err == nil {
		t.Fatal("an approval was rewritten")
	}
	if _, err := e.h.Admin.Exec(context.Background(), `DELETE FROM steelmatter.approvals`); err == nil {
		t.Fatal("an approval was deleted")
	}
}

// T19: two approved actions complete together with room for only one. The
// approvals reserve nothing; exactly one permit is issued, and the other is
// denied for capacity.
func TestT19ApprovalCapacityRace(t *testing.T) {
	e := newR1Env(t)
	e.approvalPolicy()
	m := e.mandate(mandateOpts{})
	e.assign(m, "agent-a")
	var ids []string
	for _, rec := range []string{"po-t19-1", "po-t19-2"} {
		inst := e.instruction(rec, m)
		id := inst["instruction_id"].(string)
		st, body := e.approve("approver-a", id, 1, inst["action_digest"].(string), true)
		requireStatus(t, "approve "+rec, st, body, 201, "")
		ids = append(ids, id)
	}
	requireBuckets(t, "approvals grant no capacity", e.buckets(m), buckets{Available: limit})
	var wg sync.WaitGroup
	type res struct {
		st   int
		body map[string]any
	}
	out := make([]res, len(ids))
	for i, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, body := e.evaluate("agent-a", id, 1)
			out[i] = res{st, body}
		}()
	}
	wg.Wait()
	issued, denied := 0, 0
	for _, r := range out {
		switch {
		case r.st == 201:
			issued++
		case r.st == 200 && r.body["reason"] == "CAPACITY_EXHAUSTED":
			denied++
		default:
			t.Fatalf("unexpected evaluation %d %v", r.st, r.body)
		}
	}
	if issued != 1 || denied != 1 {
		t.Fatalf("issued %d, denied %d", issued, denied)
	}
	requireBuckets(t, "one reservation", e.buckets(m), buckets{Available: limit - sixLakh, Reserved: sixLakh})
}

// Simulation gives the same answer as evaluation for approvals (T30 parity).
func TestT17SimulationNeedsApprovalToo(t *testing.T) {
	e := newR1Env(t)
	e.approvalPolicy()
	_, id, digest := e.openInstruction("po-t17-sim")
	st, body := e.call("POST", "/v1/actions/simulate", "operator-a", map[string]any{"instruction_id": id, "action_revision": 1})
	requireDeny(t, "simulate without approval", st, body, engine.DenyApprovalRequired)
	st, body = e.approve("approver-a", id, 1, digest, true)
	requireStatus(t, "approve", st, body, 201, "")
	st, body = e.call("POST", "/v1/actions/simulate", "operator-a", map[string]any{"instruction_id": id, "action_revision": 1})
	if st != 200 || body["decision"] != "PERMIT_WOULD_ISSUE" {
		t.Fatalf("simulate approved: %d %v", st, body)
	}
}

// Both calls use the public API. Pause dispatch while it owns the admission
// locks so a concurrent withdrawal really waits on the same instruction.
func TestR1ApprovalAtDispatch(t *testing.T) {
	e := newR1Env(t)
	e.approvalPolicy()
	dest := e.eng.Connector.(*stub.Stub)
	// A refused dispatch records no intent and the destination sees no write.
	nothingSent := func(what string, p permitted) {
		t.Helper()
		if n := e.count(`SELECT count(*) FROM steelmatter.dispatches WHERE instruction_id = $1`, p.instruction); n != 0 {
			t.Fatalf("%s: %d dispatches recorded", what, n)
		}
		if n := e.count(`SELECT count(*) FROM steelmatter.outbox WHERE event_type = 'operation.dispatched' AND aggregate_id = $1`, p.operation); n != 0 {
			t.Fatalf("%s: %d dispatched events", what, n)
		}
		if dest.Creates() != 0 || dest.Head() != 0 {
			t.Fatalf("%s: destination has %d creates, head %d", what, dest.Creates(), dest.Head())
		}
	}

	// The threshold changes after the permit: the action was below it when
	// the permit was issued and needs an approval by the time it is dispatched.
	e.admin(`UPDATE steelmatter.approval_policies SET approval_above_minor = $2 WHERE tenant_id = $1`, tenant, sixLakh)
	tm, tid, tdigest := e.openInstruction("po-threshold-after-permit")
	st, body := e.evaluate("agent-a", tid, 1)
	requireStatus(t, "permit below threshold", st, body, 201, "")
	tpermit := body["permit"].(map[string]any)
	tp := permitted{mandate: tm, instruction: tid, action: body["action"].(map[string]any), jws: body["permit_jws"].(string),
		permitID: tpermit["permit_id"].(string), operation: tpermit["operation_id"].(string)}
	e.admin(`UPDATE steelmatter.approval_policies SET approval_above_minor = $2 WHERE tenant_id = $1`, tenant, approvalAbove)
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(tp))
	requireStatus(t, "threshold lowered", st, body, 403, engine.DenyApprovalRequired)
	nothingSent("threshold lowered", tp)
	requireBuckets(t, "threshold permit still reserved", e.buckets(tm), r1Reserved)
	if s, _ := e.issuanceStatus(tp.permitID); s != "ACTIVE" {
		t.Fatalf("refused permit is %s", s)
	}
	st, body = e.approve("approver-a", tid, 1, tdigest, true)
	requireStatus(t, "approve under new threshold", st, body, 201, "")
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(tp))
	requireStatus(t, "sufficient approval dispatches", st, body, 201, "")
	requireBuckets(t, "threshold dispatch held", e.buckets(tm), r1Unresolved)

	m, id, digest := e.openInstruction("po-withdraw-after-permit")
	st, body = e.approve("approver-a", id, 1, digest, true)
	requireStatus(t, "approve", st, body, 201, "")
	st, body = e.evaluate("agent-a", id, 1)
	requireStatus(t, "issue permit", st, body, 201, "")
	permit := body["permit"].(map[string]any)
	p := permitted{mandate: m, instruction: id, action: body["action"].(map[string]any), jws: body["permit_jws"].(string),
		permitID: permit["permit_id"].(string), operation: permit["operation_id"].(string)}

	recorded, commitWithdrawal := pauseAt(t, failpoint.ApprovalBeforeCommit)
	reject := async(func() (int, map[string]any) { return e.approve("approver-a", id, 1, digest, false) })
	wait(t, recorded)
	attempt := async(func() (int, map[string]any) {
		return e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	})
	e.waitLockWaiter()
	commitWithdrawal()
	rejected, refused := <-reject, <-attempt
	requireStatus(t, "withdraw", rejected.status, rejected.body, 201, "")
	requireStatus(t, "withdrawal wins", refused.status, refused.body, 403, engine.DenyApprovalRequired)
	nothingSent("withdrawn approval", p)
	requireBuckets(t, "permit still reserved", e.buckets(m), r1Reserved)
	st, body = e.approve("approver-a", id, 1, digest, true)
	requireStatus(t, "fresh approval", st, body, 201, "")
	e.admin(`UPDATE steelmatter.approver_entitlements SET enabled = false WHERE approver_principal = 'approver-a'`)
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "approver lost rights", st, body, 403, engine.DenyApprovalStale)
	nothingSent("approver lost rights", p)
	requireBuckets(t, "permit reserved after stale approval", e.buckets(m), r1Reserved)
	e.admin(`UPDATE steelmatter.approver_entitlements SET enabled = true WHERE approver_principal = 'approver-a'`)

	held, release := pauseAt(t, failpoint.AdmissionAfterLocks)
	dispatch := async(func() (int, map[string]any) {
		return e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	})
	wait(t, held)
	withdraw := async(func() (int, map[string]any) { return e.approve("approver-a", id, 1, digest, false) })
	e.waitLockWaiter()
	release()
	d, w := <-dispatch, <-withdraw
	requireStatus(t, "dispatch wins", d.status, d.body, 201, "")
	requireStatus(t, "late withdrawal", w.status, w.body, 409, "ALREADY_COMMITTED")
	requireBuckets(t, "in-flight exposure", e.buckets(m), r1Unresolved)

	// The admitted dispatch reaches the destination exactly once.
	requireExecution(t, "settle", e.settle(p.operation, dest), engine.DispatchCommitted)
	if dest.Creates() != 1 {
		t.Fatalf("destination creates %d, want 1", dest.Creates())
	}
}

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
// connection. Migration 0020 orders those writes against admission: a change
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
