//go:build integration && failpoints

package integration

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/failpoint"
)

// Module 1 build §5C: delegated authority narrowed under the root mandate
// (M1-T01 delegated scopes, M1-T02 ancestor revoke and child expiry, M1-T08
// sibling competition on one root). A grant never duplicates allowance; a
// child only narrows; a revoked ancestor stops every descendant before any
// send; previously attempted work stays inspectable.

func stamp(d time.Duration) string { return time.Now().UTC().Add(d).Format("2006-01-02T15:04:05Z") }

// grantWindows holds one default validity end per test environment. Every
// grant body of a test ends at the same second, so a child built a moment
// after its parent can never ask for a window one second wider than the
// parent's when the two calls straddle a second boundary.
var grantWindows sync.Map

func (e *env) grantBody(requestID string, ceiling int64, actors, suppliers []string) map[string]any {
	until, _ := grantWindows.LoadOrStore(e, stamp(30*time.Minute))
	return map[string]any{"request_id": requestID, "actor_ids": actors, "supplier_ids": suppliers, "delivery_ids": []string{"warehouse-a"},
		"ceiling_minor": ceiling, "valid_until": until}
}

func (e *env) createGrant(who, mandate string, body map[string]any) (int, map[string]any) {
	e.t.Helper()
	return e.call("POST", "/v1/mandates/"+mandate+"/grants", who, body)
}

// instructionUnder creates an instruction under a grant for agent-a.
func (e *env) instructionUnder(record, mandate, grant string, amount int64) (int, map[string]any) {
	e.t.Helper()
	body := instructionBody(record, mandate, line("item-a", 1, amount))
	body["grant_id"] = grant
	return e.call("POST", "/v1/instructions", "issuer-a", body)
}

func TestM1GrantsNarrowAndNeverWiden(t *testing.T) {
	e := newR1Env(t)
	m := e.mandate(mandateOpts{limit: limit, actors: []string{"agent-a", "agent-b"}, suppliers: []string{"supplier-a", "supplier-b"}})
	e.assign(m, "agent-a")

	st, body := e.createGrant("operator-a", m, e.grantBody("g-1", 50_000_000, []string{"agent-a"}, []string{"supplier-a"}))
	requireStatus(t, "operator delegates", st, body, 403, "FORBIDDEN")
	st, body = e.createGrant("owner-x", m, e.grantBody("g-1", 50_000_000, []string{"agent-a"}, []string{"supplier-a"}))
	requireStatus(t, "foreign owner", st, body, 404, "NOT_FOUND")
	st, body = e.createGrant("owner-a", m, e.grantBody("g-wide", 50_000_000, []string{"agent-a", "agent-z"}, []string{"supplier-a"}))
	requireStatus(t, "actor outside the mandate", st, body, 422, engine.CodeGrantScopeExceeds)
	st, body = e.createGrant("owner-a", m, e.grantBody("g-wide", limit+1, []string{"agent-a"}, []string{"supplier-a"}))
	requireStatus(t, "ceiling above the mandate", st, body, 422, engine.CodeGrantScopeExceeds)
	wide := e.grantBody("g-wide", 50_000_000, []string{"agent-a"}, []string{"supplier-a"})
	wide["valid_until"] = stamp(2 * time.Hour) // the mandate expires in one hour
	st, body = e.createGrant("owner-a", m, wide)
	requireStatus(t, "window outside the mandate", st, body, 422, engine.CodeGrantScopeExceeds)

	st, body = e.createGrant("owner-a", m, e.grantBody("g-1", 50_000_000, []string{"agent-a"}, []string{"supplier-a"}))
	requireStatus(t, "first-level grant", st, body, 201, "")
	g1 := body["grant_id"].(string)
	if fmt.Sprint(body["depth"]) != "1" || body["status"] != "ACTIVE" || fmt.Sprint(body["revision"]) != "1" {
		t.Fatalf("grant %v", body)
	}
	st, body = e.createGrant("owner-a", m, e.grantBody("g-1", 50_000_000, []string{"agent-a"}, []string{"supplier-a"}))
	requireStatus(t, "identical repeat", st, body, 200, "")
	if body["grant_id"] != g1 {
		t.Fatalf("repeat created another grant %v", body)
	}
	st, body = e.createGrant("owner-a", m, e.grantBody("g-1", 40_000_000, []string{"agent-a"}, []string{"supplier-a"}))
	requireStatus(t, "request_id reused for another request", st, body, 409, engine.CodeGrantRequestConflict)

	// A child under g-1: it may only narrow.
	child := e.grantBody("g-2", 60_000_000, []string{"agent-a"}, []string{"supplier-a"})
	child["parent_grant_id"], child["expected_parent_revision"] = g1, 1
	st, body = e.createGrant("owner-a", m, child)
	requireStatus(t, "child ceiling above the parent", st, body, 422, engine.CodeGrantScopeExceeds)
	child["ceiling_minor"] = 30_000_000
	child["supplier_ids"] = []string{"supplier-b"}
	st, body = e.createGrant("owner-a", m, child)
	requireStatus(t, "child supplier outside the parent", st, body, 422, engine.CodeGrantScopeExceeds)
	child["supplier_ids"] = []string{"supplier-a"}
	child["expected_parent_revision"] = 2
	st, body = e.createGrant("owner-a", m, child)
	requireStatus(t, "stale parent revision", st, body, 409, "REVISION_STALE")
	child["expected_parent_revision"] = 1
	st, body = e.createGrant("owner-a", m, child)
	requireStatus(t, "child", st, body, 201, "")
	g2 := body["grant_id"].(string)
	if fmt.Sprint(body["depth"]) != "2" || body["parent_grant_id"] != g1 {
		t.Fatalf("child %v", body)
	}
	st, body = e.call("GET", "/v1/grants/"+g2, "observer-a", nil)
	requireStatus(t, "observer reads lineage", st, body, 200, "")
	eff := body["effective"].(map[string]any)
	if fmt.Sprint(eff["ceiling_minor"]) != "30000000" || eff["live"] != true || len(body["lineage"].([]any)) != 2 {
		t.Fatalf("effective %v", body)
	}
	st, body = e.call("GET", "/v1/grants/"+g2, "agent-a", nil)
	requireStatus(t, "actor reads lineage", st, body, 403, "FORBIDDEN")
	st, body = e.call("GET", "/v1/grants/"+g2, "owner-x", nil)
	requireStatus(t, "foreign owner reads lineage", st, body, 404, "NOT_FOUND")

	// Instructions under the child: outside the lineage is refused at
	// creation; inside it, the ceiling is checked at evaluation.
	st, body = e.instructionUnder("po-g-1", m, "grant-does-not-exist", 10_000_000)
	requireStatus(t, "unknown grant", st, body, 404, "NOT_FOUND")
	other := instructionBody("po-g-2", m, line("item-a", 1, 10_000_000))
	other["grant_id"] = g2
	other["proposed_action"].(map[string]any)["supplier_id"] = "supplier-b"
	st, body = e.call("POST", "/v1/instructions", "issuer-a", other)
	requireStatus(t, "supplier outside the lineage is recorded", st, body, 201, "")
	st, body = e.evaluate("agent-a", body["instruction_id"].(string), 1)
	requireDeny(t, "supplier outside the lineage is denied", st, body, "SUPPLIER_NOT_PERMITTED")
	e.assign(m, "agent-b")
	e.admin(`UPDATE steelmatter.workflow_assignments SET enabled = false WHERE actor_id = 'agent-a' AND mandate_id = $1`, m)
	st, body = e.instructionUnder("po-g-2b", m, g2, 10_000_000)
	requireStatus(t, "assigned actor outside the lineage", st, body, 422, "ACTOR_ASSIGNMENT_INVALID")
	e.admin(`UPDATE steelmatter.workflow_assignments SET enabled = (actor_id = 'agent-a') WHERE mandate_id = $1`, m)
	st, body = e.instructionUnder("po-g-3", m, g2, 40_000_000)
	requireStatus(t, "instruction above the ceiling is created", st, body, 201, "")
	if body["grant_id"] != g2 {
		t.Fatalf("instruction %v", body)
	}
	over := body["instruction_id"].(string)
	st, body = e.evaluate("agent-a", over, 1)
	requireDeny(t, "above the child's ceiling", st, body, engine.DenyCeilingExceeded)
	requireBuckets(t, "nothing reserved", e.buckets(m), buckets{Available: limit})
	st, body = e.instructionUnder("po-g-4", m, g2, 30_000_000)
	requireStatus(t, "instruction at the ceiling", st, body, 201, "")
	at := body["instruction_id"].(string)
	st, body = e.evaluate("agent-a", at, 1)
	requireStatus(t, "evaluate at the ceiling", st, body, 201, "")
	if n := e.count(`SELECT count(*) FROM steelmatter.operation_grants WHERE grant_id = $1`, g2); n != 1 {
		t.Fatalf("operation grants %d", n)
	}
	// The reservation drew on the mandate, never on a duplicated allowance.
	requireBuckets(t, "reserved on the root", e.buckets(m), buckets{Available: limit - 30_000_000, Reserved: 30_000_000})
	st, body = e.review("owner-a", at)
	requireStatus(t, "review under a grant", st, body, 200, "")
}

// TestM1AncestorRevokeStopsDescendantsBeforeSend (M1-T02): revoking the
// parent releases the child's unused reservation, refuses the child's
// evaluation and admission, and leaves an already dispatched operation
// inspectable and settled by lookup only (never sent).
func TestM1AncestorRevokeStopsDescendantsBeforeSend(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	m := e.mandate(mandateOpts{})
	e.assign(m, "agent-a")
	st, body := e.createGrant("owner-a", m, e.grantBody("g-1", 80_000_000, []string{"agent-a"}, []string{"supplier-a"}))
	requireStatus(t, "parent", st, body, 201, "")
	g1 := body["grant_id"].(string)
	child := e.grantBody("g-2", 60_000_000, []string{"agent-a"}, []string{"supplier-a"})
	child["parent_grant_id"], child["expected_parent_revision"] = g1, 1
	st, body = e.createGrant("owner-a", m, child)
	requireStatus(t, "child", st, body, 201, "")
	g2 := body["grant_id"].(string)

	// One operation dispatched under the child, one only reserved.
	st, body = e.instructionUnder("po-r-1", m, g2, 60_000_000)
	requireStatus(t, "instruction 1", st, body, 201, "")
	id1 := body["instruction_id"].(string)
	st, body = e.evaluate("agent-a", id1, 1)
	requireStatus(t, "evaluate 1", st, body, 201, "")
	permit := body["permit"].(map[string]any)
	p := permitted{mandate: m, instruction: id1, action: body["action"].(map[string]any), jws: body["permit_jws"].(string),
		permitID: permit["permit_id"].(string), operation: permit["operation_id"].(string)}
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "dispatch 1", st, body, 201, "")
	st, body = e.instructionUnder("po-r-2", m, g2, 20_000_000)
	requireStatus(t, "instruction 2", st, body, 201, "")
	id2 := body["instruction_id"].(string)
	st, body = e.evaluate("agent-a", id2, 1)
	requireStatus(t, "evaluate 2", st, body, 201, "")
	permit2 := body["permit"].(map[string]any)
	q := permitted{mandate: m, instruction: id2, action: body["action"].(map[string]any), jws: body["permit_jws"].(string),
		permitID: permit2["permit_id"].(string), operation: permit2["operation_id"].(string)}
	requireBuckets(t, "before revoke", e.buckets(m), buckets{Available: limit - 80_000_000, Reserved: 20_000_000, Unresolved: 60_000_000})

	// Revoke the parent: the child is revoked with it.
	st, body = e.call("POST", "/v1/grants/"+g1+"/revoke", "operator-a", nil)
	requireStatus(t, "operator revokes", st, body, 403, "FORBIDDEN")
	st, body = e.call("POST", "/v1/grants/"+g1+"/revoke", "owner-a", nil)
	requireStatus(t, "revoke parent", st, body, 200, "")
	if ids := strs(body["revoked_grant_ids"]); len(ids) != 2 || !has(ids, g1) || !has(ids, g2) {
		t.Fatalf("revoked %v", body)
	}
	if fmt.Sprint(body["released_minor"]) != "20000000" || len(strs(body["in_flight"])) != 1 || strs(body["in_flight"])[0] != p.operation {
		t.Fatalf("revoke view %v", body)
	}
	// At the revocation, the unused reservation is released and the
	// attempted work is still held; the worker then settles the attempted
	// operation by lookup and fence only.
	if b := body["buckets"].(map[string]any); fmt.Sprint(b["available_minor"]) != fmt.Sprint(limit-60_000_000) || fmt.Sprint(b["unresolved_minor"]) != "60000000" {
		t.Fatalf("buckets at revocation %v", b)
	}
	e.waitFor("in-flight work settled by lookup only", func() bool { return e.buckets(m) == buckets{Available: limit} })
	st, body = e.call("POST", "/v1/grants/"+g1+"/revoke", "owner-a", nil)
	requireStatus(t, "repeat revoke", st, body, 200, "")
	if fmt.Sprint(body["released_minor"]) != "0" || len(strs(body["revoked_grant_ids"])) != 0 {
		t.Fatalf("repeat revoke released again %v", body)
	}
	st, body = e.call("GET", "/v1/grants/"+g2, "owner-a", nil)
	requireStatus(t, "child lineage after revoke", st, body, 200, "")
	if eff := body["effective"].(map[string]any); eff["live"] != false {
		t.Fatalf("child still live %v", eff)
	}

	// Nothing new under the lineage: the released permit cannot dispatch,
	// a fresh evaluation is denied, and the dispatched operation is settled
	// by lookup only: it is never sent, its exposure stays held, and it
	// remains inspectable.
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(q))
	requireStatus(t, "dispatch under a revoked lineage", st, body, 403, "AUTHORITY_REVOKED")
	st, body = e.evaluate("agent-a", id2, 1)
	requireDeny(t, "evaluate under a revoked lineage", st, body, "AUTHORITY_REVOKED")
	st, body = e.call("POST", "/v1/dispatches/"+p.operation+"/settle", "operator-a", nil)
	requireStatus(t, "settle after revoke", st, body, 200, "")
	if body["execution"] != engine.DispatchFenced || a.s.Creates() != 0 {
		t.Fatalf("settle after revoke: %v, creates %d", body, a.s.Creates())
	}
	requireBuckets(t, "fenced released the held amount once", e.buckets(m), buckets{Available: limit})
	st, body = e.detail("operator-a", p.operation)
	requireStatus(t, "attempted work stays inspectable", st, body, 200, "")
	a.verify()
}

// TestM1ExpiredChildAndSiblingCompetition (M1-T02 child expiry, M1-T08 with
// distinct children on one root): an expired child admits nothing; two
// children compete for the same root capacity and only one wins.
func TestM1ExpiredChildAndSiblingCompetition(t *testing.T) {
	e := newR1Env(t)
	m := e.mandate(mandateOpts{limit: 80_000_000})
	e.assign(m, "agent-a")
	short := e.grantBody("g-short", 80_000_000, []string{"agent-a"}, []string{"supplier-a"})
	short["valid_until"] = stamp(2 * time.Second)
	st, body := e.createGrant("owner-a", m, short)
	requireStatus(t, "short grant", st, body, 201, "")
	gs := body["grant_id"].(string)
	st, body = e.instructionUnder("po-x-1", m, gs, 10_000_000)
	requireStatus(t, "instruction under the short grant", st, body, 201, "")
	ids := body["instruction_id"].(string)
	e.waitFor("grant expiry", func() bool {
		return e.count(`SELECT count(*) FROM steelmatter.grant_revisions WHERE grant_id = $1 AND valid_until <= clock_timestamp()`, gs) == 1
	})
	st, body = e.evaluate("agent-a", ids, 1)
	requireDeny(t, "expired child", st, body, "MANDATE_EXPIRED")
	requireMessageContains(t, "expired child", body, "has expired")

	// Two siblings, each allowed up to the whole root, compete for it.
	var siblings []string
	for _, id := range []string{"g-a", "g-b"} {
		st, body = e.createGrant("owner-a", m, e.grantBody(id, 80_000_000, []string{"agent-a"}, []string{"supplier-a"}))
		requireStatus(t, id, st, body, 201, "")
		siblings = append(siblings, body["grant_id"].(string))
	}
	st, body = e.instructionUnder("po-s-1", m, siblings[0], 60_000_000)
	requireStatus(t, "sibling a instruction", st, body, 201, "")
	ia := body["instruction_id"].(string)
	st, body = e.instructionUnder("po-s-2", m, siblings[1], 60_000_000)
	requireStatus(t, "sibling b instruction", st, body, 201, "")
	ib := body["instruction_id"].(string)
	st, body = e.evaluate("agent-a", ia, 1)
	requireStatus(t, "sibling a reserves", st, body, 201, "")
	st, body = e.evaluate("agent-a", ib, 1)
	requireDeny(t, "sibling b exceeds the shared root", st, body, "CAPACITY_EXHAUSTED")
	requireBuckets(t, "one reservation on the root", e.buckets(m), buckets{Available: 20_000_000, Reserved: 60_000_000})
}

func TestM1DelegatedPermitExpiryAtIssueAndConsumption(t *testing.T) {
	e := newEnv(t)
	m := e.mandate(mandateOpts{})
	e.assign(m, "agent-a")
	g := e.grantBody("short-delegation", 50_000, []string{"agent-a"}, []string{"supplier-a"})
	g["valid_until"] = stamp(time.Minute)
	st, body := e.createGrant("owner-a", m, g)
	requireStatus(t, "grant", st, body, 201, "")
	id := body["grant_id"].(string)
	st, body = e.instructionUnder("delegated-expiry", m, id, 5_000)
	requireStatus(t, "instruction", st, body, 201, "")
	st, body = e.evaluate("agent-a", body["instruction_id"].(string), 1)
	requireStatus(t, "issue", st, body, 201, "")
	if got := body["permit"].(map[string]any)["expires_at"]; got != g["valid_until"] {
		t.Errorf("permit expires at %v, effective grant expires at %v", got, g["valid_until"])
	}

	// Model an already-issued legacy permit whose signed expiry is later
	// than the grant. Expire the grant during admission, after its first read.
	e.adminBypass(`UPDATE steelmatter.grant_revisions SET valid_until = date_trunc('second', clock_timestamp()) + interval '3 seconds' WHERE grant_id = $1`, id)
	failpoint.Set(failpoint.AdmissionAfterTargetInsert, func(context.Context) error {
		e.waitFor("grant expires before consumption", func() bool {
			return e.count(`SELECT count(*) FROM steelmatter.grant_revisions WHERE grant_id = $1 AND valid_until <= clock_timestamp()`, id) == 1
		})
		return nil
	})
	t.Cleanup(failpoint.Clear)
	st, body = e.admit("agent-a", body["action"], body["permit_jws"].(string))
	if st < 400 {
		t.Errorf("expired delegation admitted: HTTP %d %v", st, body)
	}
	requireBuckets(t, "failed admission rolls back", e.buckets(m), buckets{Available: limit - 5_000, Reserved: 5_000})
	if e.count(`SELECT count(*) FROM target.purchase_orders`) != 0 {
		t.Fatal("target order survived expired grant")
	}
}
