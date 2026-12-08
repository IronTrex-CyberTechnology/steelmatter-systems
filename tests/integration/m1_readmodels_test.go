//go:build integration && failpoints

package integration

import (
	"context"
	"fmt"
	"testing"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
)

// Module 1 build §5A: the read projections Module 2 consumes. Each view is a
// projection over authoritative records; these tests check scope (tenant,
// role, no existence oracle), the derived states and the advertised actions
// against the persisted facts, and that a view never changes state.

func strs(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		out = append(out, x.(string))
	}
	return out
}

func has(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func (e *env) review(who, instruction string) (int, map[string]any) {
	e.t.Helper()
	return e.call("GET", "/v1/instructions/"+instruction+"/review", who, nil)
}

func approvalState(body map[string]any) string {
	a, _ := body["approval"].(map[string]any)
	s, _ := a["state"].(string)
	return s
}

// TestM1ReviewProjectionScopeAndStates: who may read the review view, what
// it shows at each approval state, and which actions it advertises.
func TestM1ReviewProjectionScopeAndStates(t *testing.T) {
	e := newR1Env(t)
	e.approvalPolicy()
	m, id, digest := e.openInstruction("po-review-1") // INR 6,00,000, above the threshold

	// Scope: an entitled approver reads the full view; an observer can
	// never review; an operator without approval rights, a second issuer
	// without entitlement and another actor get the absent answer.
	st, body := e.review("approver-a", id)
	requireStatus(t, "approver reads review", st, body, 200, "")
	if body["source_system"] != source || body["source_record_id"] != "po-review-1" || body["status"] != "OPEN" || body["execution"] != "NOT_ADMITTED" {
		t.Fatalf("review %v", body)
	}
	material := body["material"].(map[string]any)
	if material["supplier_id"] != "supplier-a" || material["delivery_id"] != "warehouse-a" || fmt.Sprint(material["amount_minor"]) != fmt.Sprint(sixLakh) {
		t.Fatalf("material %v", material)
	}
	if approvalState(body) != engine.ApprovalPending || body["approval"].(map[string]any)["required"] != true {
		t.Fatalf("approval %v", body["approval"])
	}
	if acts := strs(body["permitted_actions"]); !has(acts, engine.ActionApprove) || !has(acts, engine.ActionReject) || has(acts, engine.ActionWithdraw) {
		t.Fatalf("approver actions %v", acts)
	}
	if body["reservation"].(map[string]any)["state"] != engine.ReservationNone {
		t.Fatalf("reservation %v", body["reservation"])
	}
	st, body = e.review("observer-a", id)
	requireStatus(t, "observer cannot review", st, body, 403, "FORBIDDEN")
	for _, who := range []string{"operator-a", "issuer-b", "agent-b", "owner-x", "issuer-x"} {
		st, body = e.review(who, id)
		requireStatus(t, who+" is outside scope", st, body, 404, "NOT_FOUND")
		requireSameAsAbsent(t, e, who+" review", who, body, "/v1/instructions/inst-does-not-exist/review")
	}
	// The issuer may amend; the actor sees no source fields and cannot
	// evaluate while the approval is pending; the mandate owner reads.
	st, body = e.review("issuer-a", id)
	requireStatus(t, "issuer reads review", st, body, 200, "")
	if acts := strs(body["permitted_actions"]); !has(acts, engine.ActionAmend) || has(acts, engine.ActionApprove) {
		t.Fatalf("issuer actions %v", acts)
	}
	st, body = e.review("agent-a", id)
	requireStatus(t, "actor reads review", st, body, 200, "")
	if _, leaked := body["source_system"]; leaked {
		t.Fatal("actor view discloses the source system")
	}
	if acts := strs(body["permitted_actions"]); len(acts) != 0 {
		t.Fatalf("actor actions while approval pending %v", acts)
	}
	st, body = e.review("owner-a", id)
	requireStatus(t, "mandate owner reads review", st, body, 200, "")
	if acts := strs(body["permitted_actions"]); len(acts) != 0 {
		t.Fatalf("owner without approval rights advertises %v", acts)
	}

	// Rejected, then approved: the latest decision and its binding show.
	st, body = e.approve("approver-a", id, 1, digest, false)
	requireStatus(t, "reject", st, body, 201, "")
	st, body = e.review("approver-a", id)
	requireStatus(t, "review after rejection", st, body, 200, "")
	if approvalState(body) != engine.ApprovalRejected || body["latest_decision"].(map[string]any)["decision"] != engine.ApprovalRejected {
		t.Fatalf("after rejection %v %v", body["approval"], body["latest_decision"])
	}
	st, body = e.approve("approver-a", id, 1, digest, true)
	requireStatus(t, "approve", st, body, 201, "")
	st, body = e.review("approver-a", id)
	requireStatus(t, "review after approval", st, body, 200, "")
	d := body["latest_decision"].(map[string]any)
	if approvalState(body) != engine.ApprovalApproved || d["decision"] != engine.ApprovalApproved || d["approver_id"] != "approver-a" || d["action_digest"] != digest {
		t.Fatalf("after approval %v %v", body["approval"], d)
	}
	if acts := strs(body["permitted_actions"]); !has(acts, engine.ActionWithdraw) || has(acts, engine.ActionApprove) {
		t.Fatalf("approver actions after approval %v", acts)
	}
	st, body = e.review("agent-a", id)
	requireStatus(t, "actor after approval", st, body, 200, "")
	if acts := strs(body["permitted_actions"]); !has(acts, engine.ActionEvaluate) {
		t.Fatalf("actor actions after approval %v", acts)
	}

	// Evaluation holds a reservation; the view shows this instruction's own
	// allocation, not the mandate total.
	st, body = e.evaluate("agent-a", id, 1)
	requireStatus(t, "evaluate", st, body, 201, "")
	st, body = e.review("approver-a", id)
	requireStatus(t, "review after evaluate", st, body, 200, "")
	res := body["reservation"].(map[string]any)
	if res["state"] != engine.ReservationHeld || fmt.Sprint(res["amount_minor"]) != fmt.Sprint(sixLakh) || res["unit"] != "INR" {
		t.Fatalf("reservation %v", res)
	}

	// The mandate changes under the approval: the view says STALE, as
	// evaluation would deny, and no approve action is hidden behind it.
	e.adminBypass(`UPDATE steelmatter.mandates SET control_epoch = control_epoch + 1 WHERE mandate_id = $1`, m)
	st, body = e.review("approver-a", id)
	requireStatus(t, "review after mandate change", st, body, 200, "")
	if approvalState(body) != engine.ApprovalStale {
		t.Fatalf("stale approval shown as %v", body["approval"])
	}
	if acts := strs(body["permitted_actions"]); !has(acts, engine.ActionApprove) {
		t.Fatalf("a fresh approval must be offered: %v", acts)
	}
	// A view never changes state.
	if n := e.count(`SELECT count(*) FROM steelmatter.approvals`); n != 2 {
		t.Fatalf("approvals %d", n)
	}
	requireBuckets(t, "reservation untouched by reads", e.buckets(m), r1Reserved)
}

func (e *env) detail(who, op string) (int, map[string]any) {
	e.t.Helper()
	return e.call("GET", "/v1/dispatches/"+op+"/detail", who, nil)
}

func (e *env) list(who, query string) (int, map[string]any) {
	e.t.Helper()
	return e.call("GET", "/v1/dispatches"+query, who, nil)
}

func items(body map[string]any) []string {
	arr, _ := body["items"].([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		out = append(out, x.(map[string]any)["op_ref"].(string))
	}
	return out
}

// TestM1DispatchDetailAndList: the investigation view distinguishes queued,
// admission committed, attempt observed and outcome established; shows this
// operation's exposure; lists repairs from the anchor; and the list pages
// stably within one tenant and filter set.
func TestM1DispatchDetailAndList(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	e.httpOperators()
	p := e.permitted()

	st, body := e.detail("observer-a", p.operation)
	requireStatus(t, "detail before dispatch", st, body, 404, "NOT_FOUND")
	st, body = e.review("owner-a", p.instruction)
	requireStatus(t, "owner review before dispatch", st, body, 200, "")
	if body["execution"] != "NOT_ADMITTED" || body["reservation"].(map[string]any)["state"] != engine.ReservationHeld {
		t.Fatalf("review before dispatch %v", body)
	}

	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "dispatch", st, body, 201, "")
	st, body = e.detail("agent-a", p.operation)
	requireStatus(t, "actor reads detail", st, body, 403, "FORBIDDEN")
	st, body = e.detail("observer-a", p.operation)
	requireStatus(t, "observer reads detail", st, body, 200, "")
	exp := body["exposure"].(map[string]any)
	if body["execution"] != engine.DispatchPending || exp["state"] != engine.ReservationHeld || fmt.Sprint(exp["amount_minor"]) != fmt.Sprint(sixLakh) || exp["unit"] != "INR" {
		t.Fatalf("pending detail %v", body)
	}
	if body["reconciliation"].(map[string]any)["case"] != engine.ReconciliationNotNeeded || body["source_record_id"] != "po-request-001" || body["admitted_at"] == nil {
		t.Fatalf("pending detail %v", body)
	}
	if omitted := strs(body["omitted_evidence"]); !has(omitted, "execution_jws") || !has(omitted, "observation") || has(omitted, "anchor_unavailable") {
		t.Fatalf("omitted evidence %v", omitted)
	}
	if cmds := strs(body["permitted_commands"]); len(cmds) != 0 {
		t.Fatalf("observer gets commands %v", cmds)
	}
	st, body = e.detail("repairPreparer", p.operation)
	requireStatus(t, "operator reads detail", st, body, 200, "")
	if cmds := strs(body["permitted_commands"]); len(cmds) != 1 || cmds[0] != engine.CommandSettle {
		t.Fatalf("operator commands %v", cmds)
	}
	st, body = e.review("owner-a", p.instruction)
	requireStatus(t, "owner review after dispatch", st, body, 200, "")
	if body["execution"] != engine.DispatchPending || body["status"] != "COMMITTED" || body["reservation"].(map[string]any)["state"] != engine.ReservationConsumed {
		t.Fatalf("review after dispatch %v", body)
	}

	// Outcome established: exposure consumed, destination facts shown.
	st, body = e.call("POST", "/v1/dispatches/"+p.operation+"/settle", "repairPreparer", nil)
	requireStatus(t, "settle", st, body, 200, "")
	st, body = e.detail("observer-a", p.operation)
	requireStatus(t, "committed detail", st, body, 200, "")
	if body["execution"] != engine.DispatchCommitted || body["exposure"].(map[string]any)["state"] != engine.ReservationConsumed || body["destination_order"] == nil ||
		body["destination_facts"] == nil || body["settled_at"] == nil {
		t.Fatalf("committed detail %v", body)
	}
	if cmds := strs(body["permitted_commands"]); len(cmds) != 0 {
		t.Fatalf("committed commands %v", cmds)
	}

	// A lost reply: the attempt is observed, the outcome is not, and the
	// exposure stays held with the case pending.
	m2 := e.mandate(mandateOpts{})
	e.assign(m2, "agent-a")
	q := e.permittedFor(m2, "po-request-002")
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(q))
	requireStatus(t, "dispatch q", st, body, 201, "")
	a.s.DropNextReplies(q.operation, 1)
	st, body = e.call("POST", "/v1/dispatches/"+q.operation+"/settle", "repairPreparer", nil)
	requireStatus(t, "settle q", st, body, 200, "")
	if body["execution"] != engine.DispatchUnresolved {
		t.Fatalf("lost reply: %v", body)
	}
	st, body = e.detail("repairPreparer", q.operation)
	requireStatus(t, "unresolved detail", st, body, 200, "")
	if body["execution"] != engine.DispatchUnresolved || body["exposure"].(map[string]any)["state"] != engine.ReservationHeld ||
		body["reconciliation"].(map[string]any)["case"] != engine.ReconciliationPending || fmt.Sprint(body["attempts"]) != "1" {
		t.Fatalf("unresolved detail %v", body)
	}
	if cmds := strs(body["permitted_commands"]); len(cmds) != 1 || cmds[0] != engine.CommandSettle {
		t.Fatalf("unresolved commands %v", cmds)
	}
	requireBuckets(t, "q held", e.buckets(q.mandate), r1Unresolved)

	// A committed order edited at the destination afterwards: later drift
	// opens a new case and the exposure stays consumed.
	if !a.s.EditOrder(p.operation, func(o *connector.Order) { o.Lines[0].UnitPriceMinor++; o.AmountMinor += o.Lines[0].Quantity }) {
		t.Fatal("edit order")
	}
	if _, err := e.eng.CheckRestore(context.Background(), a.s); err != nil {
		t.Fatal(err)
	}
	st, body = e.detail("repairPreparer", p.operation)
	requireStatus(t, "drifted detail", st, body, 200, "")
	if body["flag"] != "ORDER_CHANGED_AT_DESTINATION" || body["exposure"].(map[string]any)["state"] != engine.ReservationConsumed ||
		body["reconciliation"].(map[string]any)["case"] != engine.ReconciliationPending {
		t.Fatalf("drifted detail %v", body)
	}
	if cmds := strs(body["permitted_commands"]); len(cmds) != 1 || cmds[0] != engine.CommandRecordFinding {
		t.Fatalf("drifted commands %v", cmds)
	}
	st, body = e.call("POST", "/v1/dispatches/"+p.operation+"/findings", "repairPreparer", map[string]any{"finding": "order edited by a buyer", "evidence_ref": "odoo://po/1"})
	requireStatus(t, "finding", st, body, 201, "")
	st, body = e.detail("repairPreparer", p.operation)
	requireStatus(t, "detail after finding", st, body, 200, "")
	rec := body["reconciliation"].(map[string]any)
	if rec["case"] != engine.ReconciliationInvestigating || fmt.Sprint(rec["findings"]) != "1" {
		t.Fatalf("after finding %v", rec)
	}
	requireBuckets(t, "p stays committed", e.buckets(p.mandate), r1Committed)

	// The list: stable order, bounded pages, bound cursors, closed query.
	st, body = e.list("agent-a", "")
	requireStatus(t, "actor lists", st, body, 403, "FORBIDDEN")
	st, body = e.list("observer-a", "")
	requireStatus(t, "list", st, body, 200, "")
	all := items(body)
	if len(all) != 2 || !has(all, p.operation) || !has(all, q.operation) || body["next_cursor"] != nil {
		t.Fatalf("list %v", body)
	}
	// The order is (created_at, op_ref) descending: a later second first,
	// and within one second the greater op_ref; the pages reproduce it.
	first, second := body["items"].([]any)[0].(map[string]any), body["items"].([]any)[1].(map[string]any)
	if c0, c1 := first["created_at"].(string), second["created_at"].(string); c0 < c1 || (c0 == c1 && all[0] < all[1]) {
		t.Fatalf("list order is not (created_at, op_ref) descending: %v at %s, %s", all, c0, c1)
	}
	st, body = e.list("observer-a", "?limit=1")
	requireStatus(t, "page 1", st, body, 200, "")
	cursor, _ := body["next_cursor"].(string)
	if got := items(body); len(got) != 1 || got[0] != all[0] || cursor == "" {
		t.Fatalf("page 1 %v", body)
	}
	st, body = e.list("observer-a", "?limit=1&cursor="+cursor)
	requireStatus(t, "page 2", st, body, 200, "")
	if got := items(body); len(got) != 1 || got[0] != all[1] || body["next_cursor"] != nil {
		t.Fatalf("page 2 %v", body)
	}
	st, body = e.list("observer-a", "?limit=1&execution=COMMITTED&cursor="+cursor)
	requireStatus(t, "cursor with another filter", st, body, 400, "SCHEMA_VIOLATION")
	st, body = e.list("observer-a", "?cursor=abc.def")
	requireStatus(t, "forged cursor", st, body, 400, "SCHEMA_VIOLATION")
	st, body = e.list("observer-a", "?execution=UNRESOLVED")
	requireStatus(t, "filter unresolved", st, body, 200, "")
	if got := items(body); len(got) != 1 || got[0] != q.operation {
		t.Fatalf("filter %v", body)
	}
	st, body = e.list("observer-a", "?execution=DONE")
	requireStatus(t, "unknown execution", st, body, 400, "SCHEMA_VIOLATION")
	st, body = e.list("observer-a", "?limit=0")
	requireStatus(t, "limit 0", st, body, 400, "SCHEMA_VIOLATION")
	st, body = e.list("observer-a", "?limit=101")
	requireStatus(t, "limit 101", st, body, 400, "SCHEMA_VIOLATION")
	st, body = e.list("observer-a", "?tenant_id=other-org")
	requireStatus(t, "closed query", st, body, 400, "UNKNOWN_FIELD")

	// Another tenant's observer sees nothing of this tenant.
	token, hash, err := auth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	e.admin(`INSERT INTO steelmatter.principals (principal_id, tenant_id, kind, token_sha256) VALUES ('observer-x', 'other-org', 'OBSERVER', $1)`, hash)
	e.tokens["observer-x"] = token
	st, body = e.list("observer-x", "")
	requireStatus(t, "foreign observer lists", st, body, 200, "")
	if got := items(body); len(got) != 0 {
		t.Fatalf("foreign tenant sees %v", got)
	}
	st, body = e.detail("observer-x", p.operation)
	requireStatus(t, "foreign observer detail", st, body, 404, "NOT_FOUND")
	a.verify()
}
