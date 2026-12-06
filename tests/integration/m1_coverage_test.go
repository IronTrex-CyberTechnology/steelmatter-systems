//go:build integration && failpoints

package integration

import (
	"context"
	"testing"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/anchor"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/failpoint"
)

// Coverage the engineering build's qualification matrix names as missing on
// the pinned candidate: the W6 cut inside outcome recording, and M1-T03 /
// M1-T15 readback differences in every material field, including a supplier
// substitution that preserves the total.

// TestM1W6OutcomeRecordingIsOneTransaction: an interruption after the
// dispatch status update and the bucket move but before commit rolls both
// back; the anchor outcome appended before the cut survives and is
// inspected independently; the next settle records the outcome once.
func TestM1W6OutcomeRecordingIsOneTransaction(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	p := e.permitted()
	mustDispatch(t, e, p)
	requireBuckets(t, "dispatched", e.buckets(p.mandate), r1Unresolved)

	failpoint.Set(failpoint.SettleBeforeRecordCommit, func(context.Context) error { return failpoint.ErrInjected })
	t.Cleanup(failpoint.Clear)
	if _, err := e.eng.Settle(context.Background(), tenant, p.operation, a.s); err == nil {
		t.Fatal("settle succeeded through the injected cut")
	}
	// Both the status and the move rolled back together.
	d, err := e.eng.GetDispatch(context.Background(), tenant, p.operation)
	if err != nil || d.Execution != engine.DispatchPending {
		t.Fatalf("after the cut: %+v %v", d, err)
	}
	requireBuckets(t, "nothing moved", e.buckets(p.mandate), r1Unresolved)
	if n := e.count(`SELECT count(*) FROM steelmatter.outbox WHERE event_type = 'operation.committed'`); n != 0 {
		t.Fatalf("outbox events %d", n)
	}
	// The order exists at the destination and the anchor's outcome survived
	// the engine rollback: independent history, not engine truth.
	if a.s.Creates() != 1 {
		t.Fatalf("creates %d", a.s.Creates())
	}
	if n := a.count(anchor.Outcome); n < 1 {
		t.Fatalf("anchor outcomes %d", n)
	}
	failpoint.Clear()
	r := e.settle(p.operation, a.s)
	requireExecution(t, "settle after the cut", r, engine.DispatchCommitted)
	requireBuckets(t, "committed once", e.buckets(p.mandate), r1Committed)
	if a.s.Creates() != 1 {
		t.Fatalf("a second order was created: %d", a.s.Creates())
	}
	r = e.settle(p.operation, a.s)
	requireExecution(t, "repeat", r, engine.DispatchCommitted)
	requireBuckets(t, "no second movement", e.buckets(p.mandate), r1Committed)
	a.verify()
}

// TestM1MaterialReadbackDifferencesAreMismatch (M1-T03, M1-T15): after a
// lost reply, a destination order whose supplier, delivery, currency, line
// quantity, unit price, unit or tax differs from the authorised action is a
// MISMATCH with the exposure retained, even when the total is unchanged.
// A readback that matches exactly commits.
func TestM1MaterialReadbackDifferencesAreMismatch(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	cases := []struct {
		name string
		edit func(o *connector.Order)
	}{
		{"supplier substitution at the same total", func(o *connector.Order) { o.SupplierRef = "supplier-b" }},
		{"supplier revision", func(o *connector.Order) { o.SupplierRevision++ }},
		{"delivery", func(o *connector.Order) { o.DeliveryRef = "warehouse-b" }},
		{"delivery revision", func(o *connector.Order) { o.DeliveryRevision++ }},
		{"currency", func(o *connector.Order) { o.Currency = "USD" }},
		{"quantity and price at the same total", func(o *connector.Order) {
			o.Lines[0].Quantity, o.Lines[0].UnitPriceMinor = o.Lines[0].Quantity*2, o.Lines[0].UnitPriceMinor/2
		}},
		{"unit", func(o *connector.Order) { o.Lines[0].UnitRef = "dozen" }},
		{"tax added", func(o *connector.Order) { o.Lines[0].TaxRefs = []string{"gst-18"} }},
		{"line added", func(o *connector.Order) {
			o.Lines = append(o.Lines, connector.Line{ItemRef: "item-b", Quantity: 1, UnitPriceMinor: 0})
		}},
		{"state not confirmed", func(o *connector.Order) { o.State = "draft" }},
	}
	for i, c := range cases {
		m := e.mandate(mandateOpts{})
		e.assign(m, "agent-a")
		p := e.permittedFor(m, "po-readback-"+string(rune('a'+i)))
		mustDispatch(t, e, p)
		a.s.DropNextReplies(p.operation, 1)
		requireExecution(t, c.name+": lost reply", e.settle(p.operation, a.s), engine.DispatchUnresolved)
		if !a.s.EditOrder(p.operation, c.edit) {
			t.Fatalf("%s: edit", c.name)
		}
		requireExecution(t, c.name, e.settle(p.operation, a.s), engine.DispatchMismatch)
		requireBuckets(t, c.name+": exposure retained", e.buckets(m), r1Unresolved)
		st, body := e.detail("operator-a", p.operation)
		requireStatus(t, c.name+": detail", st, body, 200, "")
		if body["exposure"].(map[string]any)["state"] != engine.ReservationHeld || body["reconciliation"].(map[string]any)["case"] != engine.ReconciliationPending {
			t.Fatalf("%s: detail %v", c.name, body)
		}
	}
	// The control: an untouched order after a lost reply commits.
	m := e.mandate(mandateOpts{})
	e.assign(m, "agent-a")
	p := e.permittedFor(m, "po-readback-control")
	mustDispatch(t, e, p)
	a.s.DropNextReplies(p.operation, 1)
	requireExecution(t, "control lost reply", e.settle(p.operation, a.s), engine.DispatchUnresolved)
	requireExecution(t, "control", e.settle(p.operation, a.s), engine.DispatchCommitted)
	requireBuckets(t, "control committed", e.buckets(m), r1Committed)
	a.verify()
}
