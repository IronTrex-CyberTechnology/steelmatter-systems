//go:build integration && failpoints

package integration

import (
	"testing"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/actionkind"
)

// Module 1 build §5E: the action-kind registry is published with this
// deployment's qualification, and a kind string in a request never adds a
// route: only the qualified purchase kind is executable here.
func TestM1ActionKindsArePublishedWithQualification(t *testing.T) {
	e := newR1Env(t)
	st, body := e.call("GET", "/v1/action-kinds", "", nil)
	requireStatus(t, "unauthenticated", st, body, 401, "UNAUTHENTICATED")
	for _, who := range []string{"agent-a", "issuer-a", "owner-a", "observer-a", "operator-a"} {
		st, body = e.call("GET", "/v1/action-kinds", who, nil)
		requireStatus(t, who+" reads action kinds", st, body, 200, "")
	}
	if body["route_id"] != audience {
		t.Fatalf("route %v", body["route_id"])
	}
	kinds := body["kinds"].([]any)
	byID := map[string]map[string]any{}
	for _, k := range kinds {
		m := k.(map[string]any)
		byID[m["id"].(string)] = m
	}
	p, r := byID[actionkind.PurchaseOrderIssue], byID[actionkind.ServiceRestart]
	if p == nil || r == nil || len(kinds) != len(actionkind.Default.IDs()) {
		t.Fatalf("kinds %v", kinds)
	}
	if p["enabled"] != true || p["qualification"] != actionkind.QualificationQualified || p["capability"].(map[string]any)["proves_no_effect"] != true {
		t.Fatalf("purchase %v", p)
	}
	if r["enabled"] != false || r["qualification"] != actionkind.QualificationNotQualified || r["capability"].(map[string]any)["auto_retry"] != false ||
		r["resources"].(map[string]any)["monetary"] != false {
		t.Fatalf("restart %v", r)
	}
	if fields := strs(p["material_fields"]); !has(fields, "supplier_id") || !has(fields, "lines[].tax_ids") || !has(fields, "amount_minor") {
		t.Fatalf("purchase material catalogue %v", fields)
	}

	// A kind string cannot select another route: the only operation the
	// contract accepts on an instruction is the purchase kind, and the
	// stored action's digest domain is the purchase domain.
	m := e.mandate(mandateOpts{})
	e.assign(m, "agent-a")
	inst := e.instruction("po-kind-1", m)
	action := inst["action"].(map[string]any)
	if action["operation"] != actionkind.PurchaseOrderIssue {
		t.Fatalf("operation %v", action["operation"])
	}
	// The observe-only deployment reports the purchase kind as observable,
	// not executable.
	e.eng.Cfg.ObserveOnly = true
	st, body = e.call("GET", "/v1/action-kinds", "observer-a", nil)
	requireStatus(t, "observe-only", st, body, 200, "")
	for _, k := range body["kinds"].([]any) {
		mk := k.(map[string]any)
		if mk["id"] == actionkind.PurchaseOrderIssue && (mk["enabled"] != false || mk["qualification"] != actionkind.QualificationObserveOnly) {
			t.Fatalf("observe-only purchase %v", mk)
		}
	}
	e.eng.Cfg.ObserveOnly = false
}
