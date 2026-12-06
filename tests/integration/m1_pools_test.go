//go:build integration && failpoints

package integration

import (
	"fmt"
	"testing"
	"time"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
)

// Module 1 build §5D: typed resource pools (M1-T08 competing reservations
// across mandates, M1-T09 capacity decrease below exposure, M1-T14 exposure
// retained under uncertainty, and the non-monetary test profile "one active
// restart per service"). The mandate buckets stay the monetary source; a
// pool adds a further finite dimension with its own release policy.

func (e *env) pool(who string, body map[string]any) (int, map[string]any) {
	e.t.Helper()
	return e.call("POST", "/v1/pools", who, body)
}

func (e *env) poolView(poolID string) map[string]any {
	e.t.Helper()
	st, body := e.call("GET", "/v1/pools/"+poolID, "observer-a", nil)
	requireStatus(e.t, "read pool "+poolID, st, body, 200, "")
	return body
}

func requirePool(t *testing.T, what string, v map[string]any, held, consumed, available int64) {
	t.Helper()
	if fmt.Sprint(v["held"]) != fmt.Sprint(held) || fmt.Sprint(v["consumed"]) != fmt.Sprint(consumed) || fmt.Sprint(v["available"]) != fmt.Sprint(available) {
		t.Fatalf("%s: pool held %v consumed %v available %v; want %d %d %d", what, v["held"], v["consumed"], v["available"], held, consumed, available)
	}
}

func (e *env) evaluated(record, mandate string, amount int64) (permitted, int, map[string]any) {
	e.t.Helper()
	inst := e.instruction(record, mandate, line("item-a", 1, amount))
	st, body := e.evaluate("agent-a", inst["instruction_id"].(string), 1)
	if st != 201 {
		return permitted{mandate: mandate, instruction: inst["instruction_id"].(string)}, st, body
	}
	permit := body["permit"].(map[string]any)
	return permitted{mandate: mandate, instruction: inst["instruction_id"].(string), action: body["action"].(map[string]any),
		jws: body["permit_jws"].(string), permitID: permit["permit_id"].(string), operation: permit["operation_id"].(string)}, st, body
}

// TestM1SlotPoolOneActiveRestartPerService: a SLOTS pool with one slot. Two
// eligible requests contend; the second is refused while the first holds
// the slot, a lost outcome keeps the slot unavailable, and only a proven end
// (committed or fenced) releases it. A pre-admission expiry releases too.
func TestM1SlotPoolOneActiveRestartPerService(t *testing.T) {
	e := newEnv(t, envOpts{permitTTL: 2 * time.Second})
	a := withAnchor(t, e)
	m := e.mandate(mandateOpts{})
	e.assign(m, "agent-a")
	st, body := e.pool("operator-a", map[string]any{"pool_id": "restart-svc", "kind": "SLOTS", "unit": "slot", "capacity": 1, "bindings": []map[string]any{{"mandate_id": m}}})
	requireStatus(t, "operator defines a pool", st, body, 403, "FORBIDDEN")
	st, body = e.pool("owner-a", map[string]any{"pool_id": "restart-svc", "kind": "SLOTS", "unit": "INR", "capacity": 1, "bindings": []map[string]any{{"mandate_id": m}}})
	requireStatus(t, "slots in a currency", st, body, 400, "SCHEMA_VIOLATION")
	st, body = e.pool("owner-a", map[string]any{"pool_id": "restart-svc", "kind": "SLOTS", "unit": "slot", "capacity": 1, "bindings": []map[string]any{{"mandate_id": m}}})
	requireStatus(t, "slot pool", st, body, 201, "")
	st, body = e.pool("owner-a", map[string]any{"pool_id": "restart-svc", "kind": "SLOTS", "unit": "slot", "capacity": 1, "bindings": []map[string]any{{"mandate_id": m}}})
	requireStatus(t, "same definition repeats", st, body, 200, "")
	st, body = e.pool("owner-a", map[string]any{"pool_id": "restart-svc", "kind": "SLOTS", "unit": "slot", "capacity": 2, "bindings": []map[string]any{{"mandate_id": m}}})
	requireStatus(t, "other definition conflicts", st, body, 409, engine.CodePoolRequestConflict)
	requirePool(t, "empty", e.poolView("restart-svc"), 0, 0, 1)

	east, st, body := e.evaluated("restart-east", m, 1_000)
	requireStatus(t, "east takes the slot", st, body, 201, "")
	requirePool(t, "east holds", e.poolView("restart-svc"), 1, 0, 0)
	west, st, body := e.evaluated("restart-west", m, 1_000)
	requireDeny(t, "west refused while east holds the slot", st, body, "CAPACITY_EXHAUSTED")
	requireMessageContains(t, "west refused", body, "restart-svc")
	requireBuckets(t, "west reserved nothing on the mandate either", e.buckets(m), buckets{Available: limit - 1_000, Reserved: 1_000})

	// East is dispatched and its reply is lost: the slot stays held.
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(east))
	requireStatus(t, "dispatch east", st, body, 201, "")
	a.s.DropNextReplies(east.operation, 1)
	st, body = e.call("POST", "/v1/dispatches/"+east.operation+"/settle", "operator-a", nil)
	requireStatus(t, "settle east", st, body, 200, "")
	if body["execution"] != engine.DispatchUnresolved {
		t.Fatalf("lost reply %v", body)
	}
	requirePool(t, "slot held under uncertainty", e.poolView("restart-svc"), 1, 0, 0)
	_, st, body = e.evaluated("restart-west-2", m, 1_000)
	requireDeny(t, "west still refused", st, body, "CAPACITY_EXHAUSTED")

	// The outcome is established: the slot is released once.
	st, body = e.call("POST", "/v1/dispatches/"+east.operation+"/settle", "operator-a", nil)
	requireStatus(t, "settle east again", st, body, 200, "")
	if body["execution"] != engine.DispatchCommitted {
		t.Fatalf("established %v", body)
	}
	requirePool(t, "slot released on the proven end", e.poolView("restart-svc"), 0, 0, 1)
	if n := e.count(`SELECT count(*) FROM steelmatter.resource_events WHERE pool_id = 'restart-svc' AND kind = 'RELEASE'`); n != 1 {
		t.Fatalf("release events %d", n)
	}
	st, body = e.evaluate("agent-a", west.instruction, 1)
	requireStatus(t, "west takes the slot", st, body, 201, "")
	westPermit := body["permit"].(map[string]any)["permit_id"].(string)
	requirePool(t, "west holds", e.poolView("restart-svc"), 1, 0, 0)

	// West's permit expires before admission: cleanup releases the slot.
	e.waitExpired(westPermit)
	if _, err := e.eng.CleanupExpired(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.issuanceStatus(westPermit); s != "RELEASED" {
		t.Fatalf("west permit %s", s)
	}
	requirePool(t, "slot released with the expired permit", e.poolView("restart-svc"), 0, 0, 1)
	a.verify()
}

// TestM1CapacityPoolSharedAcrossMandatesAndAdjustments (M1-T08, M1-T09): a
// CAPACITY pool shared by two mandates admits only what fits, holds through
// uncertainty, consumes once on the settled effect, releases on a fence, and
// refuses a capacity decrease below exposure while allowing governed,
// idempotent adjustments.
func TestM1CapacityPoolSharedAcrossMandatesAndAdjustments(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	m1 := e.mandate(mandateOpts{})
	m2 := e.mandate(mandateOpts{})
	e.assign(m1, "agent-a")
	e.assign(m2, "agent-a")
	st, body := e.pool("owner-a", map[string]any{"pool_id": "ai-spend", "kind": "CAPACITY", "unit": "credits", "capacity": 1_000_000, "bindings": []map[string]any{{"mandate_id": m1}}})
	requireStatus(t, "unknown economic unit is refused", st, body, 422, "UNSUPPORTED_CURRENCY")
	st, body = e.pool("owner-a", map[string]any{"pool_id": "ai-spend", "kind": "CAPACITY", "unit": "INR", "capacity": 1_000_000,
		"bindings": []map[string]any{{"mandate_id": m1}, {"mandate_id": m2}}})
	requireStatus(t, "shared capacity pool (INR 10,000)", st, body, 201, "")

	first, st, body := e.evaluated("ai-req-1", m1, 600_000)
	requireStatus(t, "first reserves 6,000", st, body, 201, "")
	requirePool(t, "after first", e.poolView("ai-spend"), 600_000, 0, 400_000)
	_, st, body = e.evaluated("ai-req-2", m2, 500_000)
	requireDeny(t, "second cannot start", st, body, "CAPACITY_EXHAUSTED")
	requireBuckets(t, "second reserved nothing on its own mandate", e.buckets(m2), buckets{Available: limit})
	third, st, body := e.evaluated("ai-req-3", m2, 400_000)
	requireStatus(t, "third fits exactly", st, body, 201, "")
	requirePool(t, "full", e.poolView("ai-spend"), 1_000_000, 0, 0)

	// A decrease below exposure is refused; the holds stay.
	st, body = e.call("POST", "/v1/pools/ai-spend/adjustments", "owner-a", map[string]any{"adjustment_id": "adj-1", "expected_revision": 1, "delta": -100_000,
		"reason": "budget cut", "evidence_ref": "finance://memo/1"})
	requireStatus(t, "decrease below exposure", st, body, 409, engine.CodeCapacityBelowExposure)
	requirePool(t, "holds preserved", e.poolView("ai-spend"), 1_000_000, 0, 0)
	st, body = e.call("POST", "/v1/pools/ai-spend/adjustments", "owner-a", map[string]any{"adjustment_id": "adj-2", "expected_revision": 2, "delta": 200_000,
		"reason": "top-up", "evidence_ref": "finance://memo/2"})
	requireStatus(t, "stale revision", st, body, 409, "REVISION_STALE")
	st, body = e.call("POST", "/v1/pools/ai-spend/adjustments", "owner-a", map[string]any{"adjustment_id": "adj-2", "expected_revision": 1, "delta": 200_000,
		"reason": "top-up", "evidence_ref": "finance://memo/2"})
	requireStatus(t, "increase", st, body, 201, "")
	if fmt.Sprint(body["revision"]) != "2" || fmt.Sprint(body["available"]) != "200000" {
		t.Fatalf("after increase %v", body)
	}
	st, body = e.call("POST", "/v1/pools/ai-spend/adjustments", "owner-a", map[string]any{"adjustment_id": "adj-2", "expected_revision": 1, "delta": 200_000,
		"reason": "top-up", "evidence_ref": "finance://memo/2"})
	requireStatus(t, "same adjustment repeats", st, body, 200, "")
	if fmt.Sprint(body["revision"]) != "2" {
		t.Fatalf("repeat applied again %v", body)
	}
	st, body = e.call("POST", "/v1/pools/ai-spend/adjustments", "owner-a", map[string]any{"adjustment_id": "adj-2", "expected_revision": 2, "delta": 1,
		"reason": "other", "evidence_ref": "x"})
	requireStatus(t, "adjustment id reused", st, body, 409, engine.CodePoolRequestConflict)
	st, body = e.call("POST", "/v1/pools/ai-spend/adjustments", "operator-a", map[string]any{"adjustment_id": "adj-3", "expected_revision": 2, "delta": 1,
		"reason": "other", "evidence_ref": "x"})
	requireStatus(t, "operator adjusts", st, body, 403, "FORBIDDEN")

	// First: lost reply keeps the hold; verified final charge consumes once.
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(first))
	requireStatus(t, "dispatch first", st, body, 201, "")
	a.s.DropNextReplies(first.operation, 1)
	st, body = e.call("POST", "/v1/dispatches/"+first.operation+"/settle", "operator-a", nil)
	requireStatus(t, "settle first (lost)", st, body, 200, "")
	requirePool(t, "timeout retains the hold", e.poolView("ai-spend"), 1_000_000, 0, 200_000)
	st, body = e.call("POST", "/v1/dispatches/"+first.operation+"/settle", "operator-a", nil)
	requireStatus(t, "settle first (established)", st, body, 200, "")
	if body["execution"] != engine.DispatchCommitted {
		t.Fatalf("first %v", body)
	}
	requirePool(t, "consumed once", e.poolView("ai-spend"), 400_000, 600_000, 200_000)
	st, body = e.call("POST", "/v1/dispatches/"+first.operation+"/settle", "operator-a", nil)
	requireStatus(t, "settle first again", st, body, 200, "")
	requirePool(t, "no second consumption", e.poolView("ai-spend"), 400_000, 600_000, 200_000)

	// Third: revoked before admission, its hold is released; the mandate's
	// own revocation releases the pool hold with the reservation.
	st, body = e.call("POST", "/v1/mandates/"+m2+"/revoke", "owner-a", nil)
	requireStatus(t, "revoke m2", st, body, 200, "")
	requirePool(t, "released with the reservation", e.poolView("ai-spend"), 0, 600_000, 600_000)
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(third))
	requireStatus(t, "third cannot dispatch", st, body, 403, "AUTHORITY_REVOKED")
	// Decreasing to exactly the consumed exposure is allowed; below it is not.
	st, body = e.call("POST", "/v1/pools/ai-spend/adjustments", "owner-a", map[string]any{"adjustment_id": "adj-4", "expected_revision": 2, "delta": -600_000,
		"reason": "right-size", "evidence_ref": "finance://memo/3"})
	requireStatus(t, "decrease to exposure", st, body, 201, "")
	requirePool(t, "no headroom", e.poolView("ai-spend"), 0, 600_000, 0)
	a.verify()
}

// TestM1WindowPoolCountsAdmissionsAndNeverRefunds: a WINDOW pool of two
// admissions per hour counts on the admission event; a third admission is
// refused with nothing consumed, and a fenced outcome does not refund.
func TestM1WindowPoolCountsAdmissionsAndNeverRefunds(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	m := e.mandate(mandateOpts{})
	e.assign(m, "agent-a")
	st, body := e.pool("owner-a", map[string]any{"pool_id": "restarts-per-hour", "kind": "WINDOW", "unit": "count", "capacity": 2, "window_seconds": 3600,
		"bindings": []map[string]any{{"mandate_id": m}}})
	requireStatus(t, "window pool", st, body, 201, "")
	var ops []permitted
	for i := 1; i <= 3; i++ {
		p, st, body := e.evaluated(fmt.Sprintf("win-%d", i), m, 1_000)
		requireStatus(t, fmt.Sprintf("evaluate %d", i), st, body, 201, "")
		ops = append(ops, p)
	}
	requirePool(t, "nothing counted before admission", e.poolView("restarts-per-hour"), 0, 0, 2)
	for i := 0; i < 2; i++ {
		st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(ops[i]))
		requireStatus(t, fmt.Sprintf("dispatch %d", i+1), st, body, 201, "")
	}
	requirePool(t, "two counted", e.poolView("restarts-per-hour"), 2, 0, 0)
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(ops[2]))
	requireStatus(t, "third admission refused", st, body, 403, "CAPACITY_EXHAUSTED")
	requireBuckets(t, "third stays reserved, nothing consumed", e.buckets(m), buckets{Available: limit - 3_000, Reserved: 1_000, Unresolved: 2_000})
	if n := e.count(`SELECT count(*) FROM steelmatter.dispatches`); n != 2 {
		t.Fatalf("dispatches %d", n)
	}
	// The first admission's send fails without creating anything; lookup
	// then fences it (no effect proven): the count stands.
	a.s.FailNextCalls(ops[0].operation, 1)
	st, body = e.call("POST", "/v1/dispatches/"+ops[0].operation+"/settle", "operator-a", nil)
	requireStatus(t, "settle fails", st, body, 200, "")
	if body["execution"] != engine.DispatchUnresolved {
		t.Fatalf("failed send %v", body)
	}
	st, body = e.call("POST", "/v1/dispatches/"+ops[0].operation+"/settle", "operator-a", nil)
	requireStatus(t, "settle again", st, body, 200, "")
	if body["execution"] != engine.DispatchFenced {
		t.Fatalf("fence %v", body)
	}
	requirePool(t, "a later failure does not erase a counted admission", e.poolView("restarts-per-hour"), 2, 0, 0)
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(ops[2]))
	requireStatus(t, "third still refused", st, body, 403, "CAPACITY_EXHAUSTED")
	a.verify()
}

func TestM1RestoreReinstatesDelegationAndOriginalPoolUse(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	m := e.mandate(mandateOpts{})
	e.assign(m, "agent-a")
	st, body := e.createGrant("owner-a", m, e.grantBody("restore-lineage", 50_000, []string{"agent-a"}, []string{"supplier-a"}))
	requireStatus(t, "grant", st, body, 201, "")
	grant := body["grant_id"].(string)
	beforePools := e.snapshotEngine()
	bindings := []map[string]any{{"mandate_id": m, "grant_id": grant}}
	st, body = e.pool("owner-a", map[string]any{"pool_id": "child-budget", "kind": "CAPACITY", "unit": "INR", "capacity": 50_000, "bindings": bindings})
	requireStatus(t, "child budget", st, body, 201, "")
	st, body = e.pool("owner-a", map[string]any{"pool_id": "child-window", "kind": "WINDOW", "unit": "count", "capacity": 1, "window_seconds": 3600, "bindings": bindings})
	requireStatus(t, "child window", st, body, 201, "")
	beforeInstruction := e.snapshotEngine()
	st, body = e.instructionUnder("restore-delegated", m, grant, 5_000)
	requireStatus(t, "instruction", st, body, 201, "")
	id := body["instruction_id"].(string)
	st, body = e.evaluate("agent-a", id, 1)
	requireStatus(t, "evaluate", st, body, 201, "")
	pm := body["permit"].(map[string]any)
	op := pm["operation_id"].(string)
	p := permitted{mandate: m, instruction: id, action: body["action"].(map[string]any), jws: body["permit_jws"].(string), permitID: pm["permit_id"].(string), operation: op}
	beforeDispatch := e.snapshotEngine()
	mustDispatch(t, e, p)
	if r := e.settle(op, a.s); r.Execution != engine.DispatchCommitted {
		t.Fatalf("initial settle %+v", r)
	}
	var countedAt time.Time
	if err := e.h.Admin.QueryRow(t.Context(), `SELECT effective_at FROM steelmatter.resource_events WHERE op_ref = $1 AND kind = 'COUNT'`, op).Scan(&countedAt); err != nil {
		t.Fatal(err)
	}
	for _, snap := range []string{beforeDispatch, beforeInstruction} {
		e.restoreEngine(snap)
		a.check()
		rec := a.reconcile()
		if len(rec.Problems) > 0 || len(rec.Recreated) != 1 || e.dispatchStatus(op) != engine.DispatchCommitted {
			t.Fatalf("restore: %+v", rec)
		}
		if e.count(`SELECT count(*) FROM steelmatter.operation_grants WHERE op_ref = $1 AND grant_id = $2`, op, grant) != 1 {
			t.Fatal("restore lost delegated authority")
		}
		if e.count(`SELECT count(*) FROM steelmatter.resource_events WHERE op_ref = $1 AND kind = 'COUNT' AND effective_at = $2`, op, countedAt) != 1 {
			t.Fatal("restore lost or moved the original admission count")
		}
		requirePool(t, "rebuilt budget", e.poolView("child-budget"), 0, 5_000, 45_000)
		requirePool(t, "rebuilt window", e.poolView("child-window"), 1, 0, 0)
		if report := a.gate(); !report.Resumed {
			t.Fatalf("proven restore stayed closed: %+v", report)
		}
	}

	e.restoreEngine(beforePools)
	a.check()
	rec := a.reconcile()
	if len(rec.Problems) == 0 || len(rec.Recreated) != 0 || a.gate().Resumed || a.writes().Enabled {
		t.Fatalf("unproven pool exposure allowed writes: %+v", rec)
	}
	requireBuckets(t, "failed rebuild rolled back", e.buckets(m), buckets{Available: limit})
	if a.s.Creates() != 1 {
		t.Fatalf("restores made %d destination writes", a.s.Creates())
	}
}
