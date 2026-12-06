//go:build integration

package integration

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/actionkind"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector/stub"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
)

// The acceptance cases the engineering build listed as partial or open
// after R1: M1-T15 (duplicate destination rows), M1-T21 (projection rebuild
// and meter), M1-T22 (a destination change withdraws the coverage claim),
// M1-T23 (offboarding with unresolved work) and M1-T09 (arithmetic
// boundaries and unsupported units for each profile, tax fields included).

func operator(id string) auth.Principal {
	return auth.Principal{ID: id, Tenant: tenant, Kind: auth.Operator}
}

// M1-T15: the destination holds more than one row for an op_ref. No row is
// selected as success: the operation is MISMATCH with every row preserved,
// the exposure stays, readback is MISMATCH with every row recorded, and the
// detail view shows the whole conflict.
func TestM1DuplicateDestinationRowsAreAConflict(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	ctx := context.Background()
	p := e.permitted()
	mustDispatch(t, e, p)
	a.s.DropNextReplies(p.operation, 1)
	requireExecution(t, "lost reply", e.settle(p.operation, a.s), engine.DispatchUnresolved)
	// A second order appears at the destination carrying the same op_ref
	// (an adversarial or broken destination); it even has the same
	// material values as the first.
	if !a.s.AddDuplicateOrder(p.operation, nil) {
		t.Fatal("no committed order to duplicate")
	}
	requireExecution(t, "two rows", e.settle(p.operation, a.s), engine.DispatchMismatch)
	requireBuckets(t, "exposure retained", e.buckets(p.mandate), r1Unresolved)
	st, d := e.detail("operator-a", p.operation)
	requireStatus(t, "detail", st, d, 200, "")
	c, _ := d["conflict"].(map[string]any)
	if c == nil || c["reason"] != engine.ConflictReasonDuplicateRows || len(c["rows"].([]any)) != 2 {
		t.Fatalf("conflict %v", d["conflict"])
	}
	ids := map[string]bool{}
	for _, r := range c["rows"].([]any) {
		ids[r.(map[string]any)["id"].(string)] = true
	}
	if len(ids) != 2 {
		t.Fatalf("rows not preserved distinctly: %v", c["rows"])
	}
	if d["destination_facts"] != nil {
		t.Fatal("a conflict was recorded as confirmed facts")
	}
	requireExecution(t, "stays a conflict", e.settle(p.operation, a.s), engine.DispatchMismatch)
	if a.s.Creates() != 1 {
		t.Fatalf("creates %d", a.s.Creates())
	}

	// A committed operation whose destination later grows a second row:
	// readback is MISMATCH, the operation is flagged, every row is kept.
	q := e.permittedIn(tenant, "owner-a", "issuer-a", "agent-a", "po-dup-2")
	mustDispatch(t, e, q)
	requireExecution(t, "commit", e.settle(q.operation, a.s), engine.DispatchCommitted)
	if _, err := e.eng.SignPendingExecutions(ctx); err != nil {
		t.Fatal(err)
	}
	a.s.AddDuplicateOrder(q.operation, func(o *connector.Order) { o.AmountMinor++ })
	if n, err := e.eng.ObserveUnobserved(ctx); err != nil || n != 1 {
		t.Fatalf("observe %d %v", n, err)
	}
	if o := e.latestR1Observation(q.operation); o.Status != "MISMATCH" {
		t.Fatalf("observation %s", o.Status)
	}
	st, d = e.detail("operator-a", q.operation)
	requireStatus(t, "detail after readback", st, d, 200, "")
	c, _ = d["conflict"].(map[string]any)
	if d["flag"] != engine.FlagOrderChangedAtDestination || c == nil || c["reason"] != engine.ConflictReasonDuplicateRows || len(c["rows"].([]any)) != 2 {
		t.Fatalf("flag %v conflict %v", d["flag"], d["conflict"])
	}
	requireBuckets(t, "committed exposure stays", e.buckets(q.mandate), r1Committed)
	requireBuckets(t, "conflicted exposure stays", e.buckets(p.mandate), r1Unresolved)
	a.verify()
}

func (e *env) latestR1Observation(op string) *contract.Observation {
	e.t.Helper()
	var jws string
	if err := e.h.Admin.QueryRow(context.Background(), `SELECT observation_jws FROM steelmatter.r1_observations WHERE operation_id = $1 ORDER BY recorded_at DESC LIMIT 1`, op).Scan(&jws); err != nil {
		e.t.Fatal(err)
	}
	v, verr := contract.Verify(jws, contract.KindObservation, e.eng.Trust)
	if verr != nil {
		e.t.Fatal(verr)
	}
	return v.Value.(*contract.Observation)
}

// M1-T21: a committed event replayed after the projection update failed is
// counted once; the projection is rebuilt from the records; the meter
// compares both and reports drift when the projection is wrong.
func TestM1UsageProjectionReplayRebuildAndMeter(t *testing.T) {
	e := newR1Env(t)
	ctx := context.Background()
	sink := engine.UsageSink{E: e.eng}
	// One synthetic admission and one dispatched, settled operation.
	p := e.committed()
	q := e.permittedIn(tenant, "owner-a", "issuer-a", "agent-a", "po-meter-2")
	mustDispatch(t, e, q)
	requireExecution(t, "settle", e.settle(q.operation, e.eng.Connector), engine.DispatchCommitted)
	_ = p
	if _, err := e.eng.DispatchOutbox(ctx, sink); err != nil {
		t.Fatal(err)
	}
	m, err := e.eng.Meter(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{engine.MeasureOperationsCommitted: 2, engine.MeasureOperationsDispatched: 1}
	check := func(what string, m *engine.MeterReport, status string) {
		t.Helper()
		if m.Status != status || m.Undelivered != 0 {
			t.Fatalf("%s: %+v", what, m)
		}
		for _, l := range m.Lines {
			if l.Authoritative != want[l.Measure] || (status == "CONSISTENT" && l.Projected != want[l.Measure]) {
				t.Fatalf("%s: line %+v", what, l)
			}
		}
	}
	check("after delivery", m, "CONSISTENT")

	// Replay: every delivered event is delivered again (as after a crash
	// between delivery and marking, T15). Receipts count the redelivery;
	// the projection does not.
	rows, err := e.h.Admin.Query(ctx, `SELECT event_id, tenant_id, event_type, aggregate_id, aggregate_seq, payload FROM steelmatter.outbox`)
	if err != nil {
		t.Fatal(err)
	}
	var events []engine.Event
	for rows.Next() {
		var ev engine.Event
		if err := rows.Scan(&ev.EventID, &ev.Tenant, &ev.Type, &ev.AggregateID, &ev.AggregateSeq, &ev.Payload); err != nil {
			t.Fatal(err)
		}
		events = append(events, ev)
	}
	rows.Close()
	for _, ev := range events {
		if err := sink.Deliver(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.count(`SELECT count(*) FROM steelmatter.event_receipts WHERE deliveries = 2`); n != len(events) {
		t.Fatalf("%d of %d receipts counted the replay", n, len(events))
	}
	m, _ = e.eng.Meter(ctx)
	check("after replay", m, "CONSISTENT")

	// A wrong projection (a failed or partial update) is drift the meter
	// reports; the rebuild from the records restores it.
	e.admin(`UPDATE steelmatter.usage_projection SET count = count + 5 WHERE measure = $1`, engine.MeasureOperationsCommitted)
	e.admin(`DELETE FROM steelmatter.usage_projection WHERE measure = $1`, engine.MeasureOperationsDispatched)
	m, _ = e.eng.Meter(ctx)
	if m.Status != "DRIFT" {
		t.Fatalf("drift not reported: %+v", m)
	}
	drift := map[string]int64{}
	for _, l := range m.Lines {
		drift[l.Measure] = l.Drift
	}
	if drift[engine.MeasureOperationsCommitted] != 5 || drift[engine.MeasureOperationsDispatched] != -1 {
		t.Fatalf("drift %v", drift)
	}
	if n, err := e.eng.RebuildUsageProjection(ctx); err != nil || n != 2 {
		t.Fatalf("rebuild %d %v", n, err)
	}
	m, _ = e.eng.Meter(ctx)
	check("after rebuild", m, "CONSISTENT")
	// A replay after the rebuild still counts nothing twice.
	for _, ev := range events {
		if err := sink.Deliver(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	m, _ = e.eng.Meter(ctx)
	check("replay after rebuild", m, "CONSISTENT")
	// No duplicate settlement or dispatch happened along the way.
	if e.count(`SELECT count(*) FROM steelmatter.dispatches`) != 1 || e.count(`SELECT count(*) FROM steelmatter.operations`) != 1 {
		t.Fatal("records changed")
	}
}

// M1-T22: the coverage claim is recorded against the destination's
// fingerprint. A changed add-on version, privilege set or writer topology
// withdraws it: the status names the change and the affected tests, and
// new dispatches are refused until a new qualification is recorded after
// the rerun.
func TestM1QualificationChangeWithdrawsClaim(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	ctx := context.Background()
	s := a.s
	if st, err := e.eng.Qualification(ctx); err != nil || st.Status != engine.QualificationUnqualified {
		t.Fatalf("before any record: %+v %v", st, err)
	}
	if _, err := e.eng.RecordQualification(ctx, auth.Principal{ID: "owner-a", Tenant: tenant, Kind: auth.Owner}, "run-1"); err == nil {
		t.Fatal("an owner recorded a qualification")
	}
	rec, err := e.eng.RecordQualification(ctx, operator("operator-a"), "ci-run-42355348839@0a2ad38")
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := e.eng.Qualification(ctx); st.Status != engine.QualificationQualified || st.Recorded.QualificationID != rec.QualificationID {
		t.Fatalf("after record: %+v", st)
	}
	p := e.permitted()
	mustDispatch(t, e, p)
	requireExecution(t, "settle", e.settle(p.operation, s), engine.DispatchCommitted)

	// The add-on is upgraded and the executor identity gains a privilege.
	f, _ := s.Fingerprint(ctx)
	f.AddOns["stub"] = "2"
	f.Privileges = append(f.Privileges, "executor:purchase.order.write")
	s.SetFingerprint(f)
	st, err := e.eng.Qualification(ctx)
	if err != nil || st.Status != engine.QualificationWithdrawn || len(st.Changes) != 2 {
		t.Fatalf("after the change: %+v %v", st, err)
	}
	changed := map[string]bool{}
	for _, c := range st.Changes {
		changed[c.Field] = true
		if len(c.AffectedTests) == 0 {
			t.Fatalf("no affected tests for %s", c.Field)
		}
	}
	if !changed["add_ons"] || !changed["privileges"] || changed["topology"] {
		t.Fatalf("changes %v", changed)
	}
	q := e.permittedIn(tenant, "owner-a", "issuer-a", "agent-a", "po-qual-2")
	_, derr := e.dispatch("agent-a", q)
	requireFault(t, "dispatch under a withdrawn claim", derr, "ADAPTER_UNSUPPORTED", "QUALIFICATION_WITHDRAWN")
	if e.count(`SELECT count(*) FROM steelmatter.dispatches`) != 1 {
		t.Fatal("a dispatch was recorded under a withdrawn claim")
	}
	// The earlier dispatch is still settled and readable; its state does
	// not change with the claim.
	if e.dispatchStatus(p.operation) != engine.DispatchCommitted {
		t.Fatal("the committed operation changed")
	}
	// After the affected tests rerun, a new record carries the claim forward.
	if _, err := e.eng.RecordQualification(ctx, operator("operator-a"), "ci-run-after-upgrade"); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.eng.Qualification(ctx); st.Status != engine.QualificationQualified {
		t.Fatalf("after re-qualification: %+v", st)
	}
	mustDispatch(t, e, q)
	// The record is append-only: both qualifications stay inspectable.
	if e.count(`SELECT count(*) FROM steelmatter.qualifications`) != 2 {
		t.Fatal("qualification history lost")
	}
	if _, err := e.h.Admin.Exec(ctx, `DELETE FROM steelmatter.qualifications`); err == nil {
		t.Fatal("qualifications were deletable")
	}
	a.verify()
}

// M1-T23: the route is retired while an attempted order is unresolved.
// New writes stop at once; the record names the recovery owner, the
// read-only identities that keep readback, the unresolved exposure with
// its retained proof and the route to resolution; settlement continues by
// observation only and the exposure is resolved under the owner without a
// second order.
func TestM1OffboardingRehearsal(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	ctx := context.Background()
	s := a.s
	p := e.permitted()
	mustDispatch(t, e, p)
	s.DropNextReplies(p.operation, 1)
	requireExecution(t, "lost reply", e.settle(p.operation, s), engine.DispatchUnresolved)
	unsent := e.permittedIn(tenant, "owner-a", "issuer-a", "agent-a", "po-off-2")
	mustDispatch(t, e, unsent)                                                   // recorded, never sent
	third := e.permittedIn(tenant, "owner-a", "issuer-a", "agent-a", "po-off-4") // permitted, not yet dispatched
	e.addPrincipal("repairReviewer", "OPERATOR")

	if _, _, err := e.eng.Offboard(ctx, operator("operator-a"), engine.OffboardRequest{RecoveryOwner: "agent-a", Reason: "x"}); err == nil {
		t.Fatal("an actor became the recovery owner")
	}
	report, created, err := e.eng.Offboard(ctx, operator("operator-a"), engine.OffboardRequest{RecoveryOwner: "repairReviewer", Reason: "destination retired after the Q4 migration"})
	if err != nil || !created {
		t.Fatalf("offboard: %+v %v", report, err)
	}
	if report.RecoveryOwner != "repairReviewer" || report.RetiredBy != "operator-a" || len(report.Unresolved) != 2 || report.UnresolvedMinor != 2*sixLakh ||
		!has(report.ReadOnlyIdentities, "observer-a") || report.SettlementMode == "" {
		t.Fatalf("report %+v", report)
	}
	byOp := map[string]engine.UnresolvedExposure{}
	for _, u := range report.Unresolved {
		byOp[u.OpRef] = u
	}
	if u := byOp[p.operation]; u.Execution != engine.DispatchUnresolved || !u.Proof.AnchorIntent || u.Proof.AnchorRecords < 2 || !u.Proof.DispatchRecorded || u.ResolutionRoute == "" || u.Kind != actionkind.PurchaseOrderIssue {
		t.Fatalf("unresolved %+v", u)
	}
	if u := byOp[unsent.operation]; u.Execution != engine.DispatchPending || !u.Proof.AnchorIntent {
		t.Fatalf("unsent %+v", u)
	}

	// New writes stop: instruction, amendment, permit, admission, dispatch.
	m := e.mandate(mandateOpts{})
	e.assign(m, "agent-a")
	st, body := e.call("POST", "/v1/instructions", "issuer-a", instructionBody("po-off-3", m))
	requireStatus(t, "instruction after retirement", st, body, 403, "FORBIDDEN")
	requireMessageContains(t, "instruction after retirement", body, "ROUTE_RETIRED")
	st, body = e.evaluate("agent-a", third.instruction, 1)
	requireStatus(t, "permit after retirement", st, body, 403, "FORBIDDEN")
	_, derr := e.dispatch("agent-a", third)
	requireFault(t, "dispatch after retirement", derr, "FORBIDDEN", "ROUTE_RETIRED")
	st, body = e.admit("agent-a", third.action, third.jws)
	requireStatus(t, "synthetic admission after retirement", st, body, 403, "FORBIDDEN")
	if _, err := e.dispatch("agent-a", unsent); err != nil {
		t.Fatalf("an identical repeat of a recorded dispatch must still answer: %v", err)
	}
	if e.count(`SELECT count(*) FROM steelmatter.dispatches`) != 2 {
		t.Fatal("a new dispatch was recorded after retirement")
	}
	again, created, err := e.eng.Offboard(ctx, operator("operator-a"), engine.OffboardRequest{RecoveryOwner: "operator-a", Reason: "again"})
	if err != nil || created || again.RecoveryOwner != "repairReviewer" {
		t.Fatalf("second retirement: %+v %v %v", again, created, err)
	}

	// Settlement continues by observation: the lost reply resolves by
	// lookup (the order exists), the unsent one is never created and never
	// fenced here; it stays with the owner.
	requireExecution(t, "resolved by lookup", e.settle(p.operation, s), engine.DispatchCommitted)
	requireExecution(t, "never created", e.settle(unsent.operation, s), engine.DispatchPending)
	if s.Creates() != 1 || s.StateOf(unsent.operation) != stub.Absent {
		t.Fatalf("writes after retirement: creates %d state %q", s.Creates(), s.StateOf(unsent.operation))
	}
	status, err := e.eng.OffboardingStatus(ctx, auth.Principal{ID: "observer-a", Tenant: tenant, Kind: auth.Observer})
	if err != nil || status == nil || status.Resolved != 1 || len(status.Unresolved) != 1 || status.Unresolved[0].OpRef != unsent.operation {
		t.Fatalf("status %+v %v", status, err)
	}
	if _, err := e.eng.OffboardingStatus(ctx, auth.Principal{ID: "agent-a", Tenant: tenant, Kind: auth.Actor}); err == nil {
		t.Fatal("an actor read the offboarding record")
	}
	if _, err := e.h.Admin.Exec(ctx, `DELETE FROM steelmatter.route_retirements`); err == nil {
		t.Fatal("the retirement record was deletable")
	}
	a.verify()
}

// M1-T09: arithmetic boundaries and unsupported units for each profile,
// tax fields included. Every refusal preserves existing exposure.
func TestM1BoundariesAndUnits(t *testing.T) {
	e := newR1Env(t)
	s := taxedDestination(e)
	m := e.mandate(mandateOpts{})
	e.assign(m, "agent-a")
	// Pools: unsupported units and out-of-range capacities for each kind.
	for name, body := range map[string]map[string]any{
		"capacity in credits":  {"pool_id": "p1", "kind": "CAPACITY", "unit": "credits", "capacity": 10, "bindings": []map[string]any{{"mandate_id": m}}},
		"slots in INR":         {"pool_id": "p2", "kind": "SLOTS", "unit": "INR", "capacity": 1, "bindings": []map[string]any{{"mandate_id": m}}},
		"window without size":  {"pool_id": "p3", "kind": "WINDOW", "unit": "count", "capacity": 1, "bindings": []map[string]any{{"mandate_id": m}}},
		"window over a year":   {"pool_id": "p4", "kind": "WINDOW", "unit": "count", "capacity": 1, "window_seconds": 31536001, "bindings": []map[string]any{{"mandate_id": m}}},
		"capacity beyond 2^53": {"pool_id": "p6", "kind": "CAPACITY", "unit": "INR", "capacity": 9007199254740992, "bindings": []map[string]any{{"mandate_id": m}}},
		"unknown kind":         {"pool_id": "p7", "kind": "TOKENS", "unit": "token", "capacity": 1, "bindings": []map[string]any{{"mandate_id": m}}},
	} {
		st, out := e.pool("owner-a", body)
		if st != 400 && st != 422 {
			t.Fatalf("%s: %d %v", name, st, out)
		}
	}
	if e.count(`SELECT count(*) FROM steelmatter.resource_pools`) != 0 {
		t.Fatal("a refused pool was created")
	}
	// A zero-capacity pool is a defined deficit policy: it admits nothing.
	mz := e.mandate(mandateOpts{})
	e.assign(mz, "agent-a")
	st, body := e.pool("owner-a", map[string]any{"pool_id": "p5", "kind": "SLOTS", "unit": "slot", "capacity": 0, "bindings": []map[string]any{{"mandate_id": mz}}})
	requireStatus(t, "zero-capacity pool", st, body, 201, "")
	zi := e.instruction("po-b-0", mz)
	st, body = e.evaluate("agent-a", zi["instruction_id"].(string), 1)
	requireDeny(t, "zero slots admit nothing", st, body, "CAPACITY_EXHAUSTED")
	requireBuckets(t, "nothing reserved under a zero pool", e.buckets(mz), buckets{Available: limit})
	st, body = e.pool("owner-a", map[string]any{"pool_id": "cap", "kind": "CAPACITY", "unit": "INR", "capacity": 9007199254740991, "bindings": []map[string]any{{"mandate_id": m}}})
	requireStatus(t, "maximum capacity", st, body, 201, "")
	st, body = e.call("POST", "/v1/pools/cap/adjustments", "owner-a", map[string]any{"adjustment_id": "adj-over", "expected_revision": 1, "delta": 1, "reason": "x", "evidence_ref": "x"})
	requireStatus(t, "adjustment overflow", st, body, 400, "NUMBER_OUT_OF_RANGE")
	st, body = e.call("POST", "/v1/pools/cap/adjustments", "owner-a", map[string]any{"adjustment_id": "adj-neg", "expected_revision": 1, "delta": -9007199254740992, "reason": "x", "evidence_ref": "x"})
	if st != 400 && st != 409 {
		t.Fatalf("delta below -2^53: %d %v", st, body)
	}

	// Tax fields: overflow, negatives, an unknown tax at the destination,
	// unsorted taxes normalised, and a total the mandate cannot hold.
	st, body = e.call("POST", "/v1/instructions", "issuer-a", taxedInstruction("po-b-1", m, i64(9007199254740991), taxedLine("gst-18")))
	requireStatus(t, "tax overflow", st, body, 400, "ARITHMETIC_OVERFLOW")
	st, body = e.call("POST", "/v1/instructions", "issuer-a", taxedInstruction("po-b-2", m, i64(-1), taxedLine("gst-18")))
	requireStatus(t, "negative tax", st, body, 400, "SCHEMA_VIOLATION")
	itemB := line("item-b", 3, 20_000_000) // no configured taxes at the destination
	itemB["tax_ids"] = []string{"gst-18", "cess-1"}
	st, body = e.call("POST", "/v1/instructions", "issuer-a", taxedInstruction("po-b-3", m, i64(gst18), itemB))
	requireStatus(t, "two taxes, unsorted on input", st, body, 201, "")
	l := body["action"].(map[string]any)["lines"].([]any)[0].(map[string]any)
	if fmt.Sprint(l["tax_ids"]) != "[cess-1 gst-18]" {
		t.Fatalf("tax_ids not normalised: %v", l["tax_ids"])
	}
	// cess-1 is unknown at the destination: refused out of scope before any
	// create, exposure released, nothing created.
	taxedID := body["instruction_id"].(string)
	st, body = e.evaluate("agent-a", taxedID, 1)
	requireStatus(t, "evaluate", st, body, 201, "")
	permit := body["permit"].(map[string]any)
	p := permitted{mandate: m, instruction: taxedID, action: body["action"].(map[string]any), jws: body["permit_jws"].(string),
		permitID: permit["permit_id"].(string), operation: permit["operation_id"].(string)}
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "unknown tax at readiness", st, body, 422, "ADAPTER_UNSUPPORTED")
	requireMessageContains(t, "unknown tax at readiness", body, connector.ReasonMappingMissing)
	if e.count(`SELECT count(*) FROM steelmatter.dispatches`) != 0 || s.Creates() != 0 {
		t.Fatal("a refused readiness dispatched or created")
	}
	// A taxed total above the allowance is refused at evaluation with
	// nothing reserved.
	big := taxedInstruction("po-b-4", m, i64(gst18), taxedLine("gst-18"))
	big["proposed_action"].(map[string]any)["lines"] = []map[string]any{func() map[string]any {
		ln := taxedLine("gst-18")
		ln["quantity"] = 5 // 5 x 20,000,000 = 100,000,000 untaxed; with tax it exceeds the limit
		return ln
	}()}
	big["proposed_action"].(map[string]any)["tax_minor"] = int64(18_000_000)
	st, body = e.call("POST", "/v1/instructions", "issuer-a", big)
	requireStatus(t, "large taxed instruction", st, body, 201, "")
	st, body = e.evaluate("agent-a", body["instruction_id"].(string), 1)
	requireDeny(t, "taxed total above the allowance", st, body, "CAPACITY_EXHAUSTED")
	// Only the earlier taxed permit (60,000,000 + 10,800,000) stays reserved.
	requireBuckets(t, "nothing new reserved", e.buckets(m), buckets{Available: limit - 70_800_000, Reserved: 70_800_000})

	// The restart profile: out-of-range and ill-typed inputs are refused
	// before anything is authorised (the kind enabled, the service known).
	e.eng.Cfg.Kinds = []string{actionkind.ServiceRestart}
	st, body = e.call("POST", "/v1/mandates", "owner-a", map[string]any{
		"actor_ids": []string{"agent-a"}, "audience": audience, "supplier_ids": []string{restartService},
		"delivery_ids": []string{"east"}, "currency": "INR", "limit_minor": limit, "expires_at": stamp(time.Hour)})
	requireStatus(t, "restart mandate", st, body, 201, "")
	restartMandate := body["mandate"].(map[string]any)["mandate_id"].(string)
	e.assign(restartMandate, "agent-a")
	e.admin(`INSERT INTO target.suppliers (tenant_id, supplier_id, revision, status) VALUES ($1, 'api', 1, 'ACTIVE')`, tenant)
	for name, c := range map[string]struct {
		patch  func(map[string]any)
		status int
		code   string
	}{
		"window not a timestamp": {func(r map[string]any) { r["window_from"] = "yesterday" }, 400, "INVALID_TIMESTAMP"},
		"window reversed":        {func(r map[string]any) { r["window_until"] = r["window_from"] }, 400, "INVALID_TIME_RANGE"},
		"precondition not bool":  {func(r map[string]any) { r["require_other_region_serving"] = "yes" }, 400, "SCHEMA_VIOLATION"},
		"region not identifier":  {func(r map[string]any) { r["region"] = "east west" }, 400, "SCHEMA_VIOLATION"},
	} {
		body := restartBody("rst-b-"+strings.ReplaceAll(name, " ", "-"), restartMandate, "east", false)
		c.patch(body["restart"].(map[string]any))
		st, out := e.call("POST", "/v1/instructions", "issuer-a", body)
		requireStatus(t, name, st, out, c.status, c.code)
	}
	if e.count(`SELECT count(*) FROM steelmatter.instructions`) != 3 {
		t.Fatalf("instructions %d", e.count(`SELECT count(*) FROM steelmatter.instructions`))
	}
	_ = time.Now
}
