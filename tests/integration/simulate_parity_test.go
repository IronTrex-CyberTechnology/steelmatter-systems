//go:build integration && failpoints

package integration

import (
	"context"
	"testing"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/failpoint"
)

// Simulation answers what evaluate would do now (document 03). Its capacity
// answer must account for an issuance evaluate would complete (unsigned,
// in window) or release (expired, unused), and it must create nothing.
func TestSimulateMatchesEvaluateForLiveIssuances(t *testing.T) {
	t.Run("unsigned issuance in window", func(t *testing.T) {
		e := newEnv(t)
		m := e.mandate(mandateOpts{})
		e.assign(m, "agent-a")
		id := e.instruction("po-request-001", m)["instruction_id"].(string)
		failpoint.Set(failpoint.EvaluateAfterReserve, func(context.Context) error { return errDBDropped })
		st, body := e.evaluate("agent-a", id, 1)
		failpoint.Clear()
		requireStatus(t, "interrupted evaluate", st, body, 503, "SERVICE_UNAVAILABLE")
		requireLedger(t, e.ledger(m), ledger{Available: 40_000_000, Reserved: sixLakh})

		before := e.snapshot(m)
		st, body = e.simulate("operator-a", id, 1)
		requireStatus(t, "simulate", st, body, 200, "")
		if body["decision"] != "PERMIT_WOULD_ISSUE" {
			t.Fatalf("simulate %v; evaluate would complete the unsigned issuance", body)
		}
		if e.snapshot(m) != before {
			t.Fatal("simulation changed state")
		}
		st, body = e.evaluate("agent-a", id, 1)
		requireStatus(t, "evaluate", st, body, 201, "")
	})

	t.Run("expired unused permit", func(t *testing.T) {
		e := newEnv(t)
		p := e.permitted()
		// Age the issued permit past its expiry (same 5-minute lifetime).
		e.adminBypass(`UPDATE steelmatter.issuances SET issued_at = issued_at - interval '10 minutes', expires_at = expires_at - interval '10 minutes'
			WHERE permit_id = $1`, p.permitID)
		requireLedger(t, e.ledger(p.mandate), ledger{Available: 40_000_000, Reserved: sixLakh})

		before := e.snapshot(p.mandate)
		st, body := e.simulate("operator-a", p.instruction, 1)
		requireStatus(t, "simulate", st, body, 200, "")
		if body["decision"] != "PERMIT_WOULD_ISSUE" {
			t.Fatalf("simulate %v; evaluate would release the expired permit and issue", body)
		}
		if e.snapshot(p.mandate) != before {
			t.Fatal("simulation changed state")
		}
		st, body = e.evaluate("agent-a", p.instruction, 1)
		requireStatus(t, "evaluate", st, body, 201, "")
		requireLedger(t, e.ledger(p.mandate), ledger{Available: 40_000_000, Reserved: sixLakh})
	})
}

func TestM1SimulateDelegationAndResourcePools(t *testing.T) {
	e := newEnv(t)
	m := e.mandate(mandateOpts{})
	e.assign(m, "agent-a")
	st, body := e.createGrant("owner-a", m, e.grantBody("small-grant", 5_000, []string{"agent-a"}, []string{"supplier-a"}))
	requireStatus(t, "grant", st, body, 201, "")
	st, body = e.instructionUnder("exceeds-grant", m, body["grant_id"].(string), 6_000)
	requireStatus(t, "instruction", st, body, 201, "")
	id := body["instruction_id"].(string)
	st, body = e.simulate("operator-a", id, 1)
	if st != 200 || body["decision"] != "DENY" || body["reason"] != "CEILING_EXCEEDED" {
		t.Errorf("simulation ignored delegated ceiling: %d %v", st, body)
	}
	st, body = e.evaluate("agent-a", id, 1)
	requireDeny(t, "delegated ceiling", st, body, "CEILING_EXCEEDED")

	st, body = e.pool("owner-a", map[string]any{"pool_id": "one-slot", "kind": "SLOTS", "unit": "slot", "capacity": 1, "bindings": []map[string]any{{"mandate_id": m}}})
	requireStatus(t, "slot pool", st, body, 201, "")
	first, st, body := e.evaluated("owns-slot", m, 5_000)
	requireStatus(t, "first holds the slot", st, body, 201, "")
	waiting := e.instruction("waiting-for-slot", m, line("item-a", 1, 5_000))["instruction_id"].(string)
	st, body = e.simulate("operator-a", waiting, 1)
	if st != 200 || body["decision"] != "DENY" || body["reason"] != "CAPACITY_EXHAUSTED" {
		t.Errorf("simulation ignored a full pool: %d %v", st, body)
	}
	st, body = e.evaluate("agent-a", waiting, 1)
	requireDeny(t, "full pool", st, body, "CAPACITY_EXHAUSTED")

	// Only the expiring permit owns this slot. Replacing it must succeed
	// in one call, without counting another operation's holds as available.
	e.adminBypass(`UPDATE steelmatter.issuances SET issued_at = issued_at - interval '10 minutes', expires_at = expires_at - interval '10 minutes' WHERE permit_id = $1`, first.permitID)
	st, body = e.simulate("operator-a", first.instruction, 1)
	if st != 200 || body["decision"] != "PERMIT_WOULD_ISSUE" {
		t.Fatalf("simulate renewal: %d %v", st, body)
	}
	requirePool(t, "simulation preserved hold", e.poolView("one-slot"), 1, 0, 0)
	st, body = e.evaluate("agent-a", first.instruction, 1)
	requireStatus(t, "renew in one call", st, body, 201, "")
	requirePool(t, "one replacement hold", e.poolView("one-slot"), 1, 0, 0)
}
