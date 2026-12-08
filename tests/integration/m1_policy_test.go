//go:build integration && failpoints

package integration

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/failpoint"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/policy"
)

// Module 1 build §5B: versioned policy decisions and Module 4 assessment
// binding (M1-T04, and the bound-review extension of M1-T05). The route is
// the deployment's audience. A favourable assessment never widens authority;
// every unusable mandatory input denies with a typed reason; an approval
// satisfies a review obligation only when bound to the facts shown.

func (e *env) policyAdmin(id string) {
	e.t.Helper()
	e.addPrincipal(id, "OPERATOR")
	e.admin(`INSERT INTO steelmatter.policy_administrators (tenant_id, principal) VALUES ($1, $2)`, tenant, id)
}

func (e *env) assessor(id string) {
	e.t.Helper()
	e.addPrincipal(id, "ASSESSOR")
}

func (e *env) publish(who string, expected int64, rules map[string]any) (int, map[string]any) {
	e.t.Helper()
	return e.call("POST", "/v1/policies", who, map[string]any{"route_id": audience, "expected_revision": expected, "rules": rules})
}

func disabledRules() map[string]any {
	return map[string]any{"version": 1, "intelligence": "DISABLED", "default": "ALLOW"}
}

func requiredRules() map[string]any {
	return map[string]any{"version": 1, "intelligence": "REQUIRED", "profile_version": "purchasing-risk-1", "required_checks": []string{"sanctions", "domain"},
		"max_age_seconds": 3600, "default": "ALLOW", "rules": []map[string]any{
			{"id": "sanctioned", "when": map[string]any{"check_failed": "sanctions"}, "outcome": "DENY"},
			{"id": "domain-mismatch", "when": map[string]any{"reason_code": "DOMAIN_MISMATCH"}, "outcome": "REQUIRE_APPROVAL", "obligation": "INDEPENDENT_REVIEW"},
		}}
}

type assessmentOpts struct {
	id, digest, context, profile, mode, run string
	observed, expires                       time.Time
	checks                                  map[string]any
}

func (e *env) assess(who, instruction string, rev int64, o assessmentOpts) (int, map[string]any) {
	e.t.Helper()
	if o.profile == "" {
		o.profile = "purchasing-risk-1"
	}
	if o.mode == "" {
		o.mode = policy.ModeEnforce
	}
	if o.run == "" {
		o.run = policy.RunComplete
	}
	if o.observed.IsZero() {
		o.observed = time.Now().UTC().Add(-time.Minute)
	}
	if o.expires.IsZero() {
		o.expires = o.observed.Add(time.Hour)
	}
	if o.checks == nil {
		o.checks = map[string]any{"sanctions": map[string]any{"status": "PASS"}, "domain": map[string]any{"status": "PASS"}}
	}
	// The wire form is an array of named results (a closed schema).
	var checks []map[string]any
	for _, name := range []string{"sanctions", "domain"} {
		if c, ok := o.checks[name].(map[string]any); ok {
			row := map[string]any{"name": name, "status": c["status"]}
			if rc, ok := c["reason_codes"]; ok {
				row["reason_codes"] = rc
			}
			checks = append(checks, row)
		}
	}
	return e.call("POST", "/v1/assessments", who, map[string]any{
		"assessment_id": o.id, "instruction_id": instruction, "action_revision": rev, "action_digest": o.digest, "route_id": audience,
		"context_digest": o.context, "profile_version": o.profile, "mode": o.mode, "run_status": o.run,
		"observed_at": o.observed.Format("2006-01-02T15:04:05Z"), "expires_at": o.expires.Format("2006-01-02T15:04:05Z"), "checks": checks})
}

// subject reads the action digest and context digest the assessor must bind to.
func (e *env) subject(instruction string) (digest, context string) {
	e.t.Helper()
	st, body := e.review("risk-svc", instruction)
	requireStatus(e.t, "assessor reads the subject", st, body, 200, "")
	if _, leaked := body["source_system"]; leaked {
		e.t.Fatal("assessor view discloses the source system")
	}
	pol, _ := body["policy"].(map[string]any)
	return body["action_digest"].(string), pol["context_digest"].(string)
}

func requireMessageContains(t *testing.T, what string, body map[string]any, want string) {
	t.Helper()
	msg, _ := body["message"].(string)
	if !strings.Contains(msg, want) {
		t.Fatalf("%s: message %q lacks %q", what, msg, want)
	}
}

// TestM1PolicyPublicationIsGovernedAndVersioned: publication needs an
// entitled administrator and the expected revision; revisions are immutable
// and audited; the read view and the decision name the version in force.
func TestM1PolicyPublicationIsGovernedAndVersioned(t *testing.T) {
	e := newR1Env(t)
	e.policyAdmin("policy-admin")
	e.assessor("risk-svc")

	st, body := e.publish("operator-a", 0, disabledRules())
	requireStatus(t, "operator without rights", st, body, 403, "FORBIDDEN")
	st, body = e.call("POST", "/v1/policies", "policy-admin", map[string]any{"route_id": "other-route", "expected_revision": 0, "rules": disabledRules()})
	requireStatus(t, "route not served", st, body, 422, "ADAPTER_UNSUPPORTED")
	st, body = e.publish("policy-admin", 0, map[string]any{"version": 1, "intelligence": "REQUIRED", "default": "ALLOW"})
	requireStatus(t, "rules that name no checks", st, body, 400, "SCHEMA_VIOLATION")
	st, body = e.call("GET", "/v1/policies/"+audience, "observer-a", nil)
	requireStatus(t, "no active policy", st, body, 404, "NOT_FOUND")

	st, body = e.publish("policy-admin", 0, disabledRules())
	requireStatus(t, "first publication", st, body, 201, "")
	if fmt.Sprint(body["revision"]) != "1" || body["active"] != true || body["issued_by"] != "policy-admin" {
		t.Fatalf("published %v", body)
	}
	digest1 := body["rules_digest"].(string)
	st, body = e.publish("policy-admin", 0, disabledRules())
	requireStatus(t, "repeat of the publication", st, body, 200, "")
	if fmt.Sprint(body["revision"]) != "1" {
		t.Fatalf("repeat %v", body)
	}
	st, body = e.publish("policy-admin", 0, requiredRules())
	requireStatus(t, "stale expectation", st, body, 409, "REVISION_STALE")
	st, body = e.publish("policy-admin", 1, requiredRules())
	requireStatus(t, "second revision", st, body, 201, "")
	if fmt.Sprint(body["revision"]) != "2" || fmt.Sprint(body["previous_revision"]) != "1" || body["rules_digest"] == digest1 {
		t.Fatalf("revision 2 %v", body)
	}
	st, body = e.call("GET", "/v1/policies/"+audience, "risk-svc", nil)
	requireStatus(t, "assessor reads the active policy", st, body, 200, "")
	if fmt.Sprint(body["revision"]) != "2" {
		t.Fatalf("active %v", body)
	}
	st, body = e.call("GET", "/v1/policies/"+audience, "agent-a", nil)
	requireStatus(t, "actor reads policy", st, body, 403, "FORBIDDEN")
	// History is append-only for every role, administrators included.
	if _, err := e.h.Admin.Exec(t.Context(), `UPDATE steelmatter.policy_versions SET rules = '{}' WHERE revision = 1`); err == nil {
		t.Fatal("a stored policy revision was changed")
	}
	if n := e.count(`SELECT count(*) FROM steelmatter.policy_audit`); n != 2 {
		t.Fatalf("audit rows %d", n)
	}
}

// TestM1AssessmentBindingAndFallbacks (M1-T04): wrong digest, wrong tenant,
// shadow mode, expired coverage, failed provider, missing and unavailable
// checks each give the correct typed reason and no implicit clean result;
// the same ID with other content conflicts; a complete, fresh, bound
// assessment lets the permit issue and the decision is recorded.
func TestM1AssessmentBindingAndFallbacks(t *testing.T) {
	e := newR1Env(t)
	e.policyAdmin("policy-admin")
	e.assessor("risk-svc")
	st, body := e.publish("policy-admin", 0, requiredRules())
	requireStatus(t, "publish", st, body, 201, "")
	m, id, _ := e.openInstruction("po-policy-1")
	digest, context := e.subject(id)

	st, body = e.evaluate("agent-a", id, 1)
	requireDeny(t, "no assessment", st, body, engine.DenyPolicyDenied)
	requireMessageContains(t, "no assessment", body, policy.ReasonAssessmentMissing)
	st, body = e.call("POST", "/v1/actions/simulate", "operator-a", map[string]any{"instruction_id": id, "action_revision": 1})
	if st != 200 || body["decision"] != "DENY" || body["reason"] != engine.DenyPolicyDenied {
		t.Fatalf("simulation parity %d %v", st, body)
	}
	st, body = e.assess("operator-a", id, 1, assessmentOpts{id: "asm-op", digest: digest, context: context})
	requireStatus(t, "operator submits an assessment", st, body, 403, "FORBIDDEN")

	cases := []struct {
		name   string
		opts   assessmentOpts
		reason string
	}{
		// With no other assessment recorded, a shadow one is not consumed and
		// the decision says so.
		{"shadow", assessmentOpts{id: "asm-3", digest: digest, context: context, mode: policy.ModeShadow}, policy.ReasonAssessmentShadow},
		{"wrong digest", assessmentOpts{id: "asm-1", digest: strings.Repeat("0", 64), context: context}, policy.ReasonAssessmentWrongSubject},
		{"context drift", assessmentOpts{id: "asm-2", digest: digest, context: strings.Repeat("0", 64)}, policy.ReasonContextDrift},
		{"failed provider", assessmentOpts{id: "asm-4", digest: digest, context: context, run: policy.RunFailed}, policy.ReasonAssessmentFailed},
		{"expired", assessmentOpts{id: "asm-5", digest: digest, context: context, expires: time.Now().UTC().Add(-20 * time.Minute)}, policy.ReasonAssessmentStale},
		{"wrong profile", assessmentOpts{id: "asm-6", digest: digest, context: context, profile: "purchasing-risk-0"}, policy.ReasonAssessmentWrongProfile},
		{"missing check", assessmentOpts{id: "asm-7", digest: digest, context: context, checks: map[string]any{"sanctions": map[string]any{"status": "PASS"}}}, policy.ReasonCheckMissing + ":domain"},
		{"provider down", assessmentOpts{id: "asm-8", digest: digest, context: context,
			checks: map[string]any{"sanctions": map[string]any{"status": "PASS"}, "domain": map[string]any{"status": "UNAVAILABLE"}}}, policy.ReasonCheckUnavailable + ":domain"},
	}
	// Each submission is observed later than the one before, so it is the
	// latest assessment the policy sees.
	base := time.Now().UTC().Add(-30 * time.Minute)
	for i, c := range cases {
		c.opts.observed = base.Add(time.Duration(i) * time.Second)
		st, body := e.assess("risk-svc", id, 1, c.opts)
		requireStatus(t, c.name+" submit", st, body, 201, "")
		st, body = e.evaluate("agent-a", id, 1)
		requireDeny(t, c.name, st, body, engine.DenyPolicyDenied)
		requireMessageContains(t, c.name, body, c.reason)
		requireBuckets(t, c.name+" reserves nothing", e.buckets(m), buckets{Available: limit})
	}
	// A shadow finding is displayed and never applied. A SHADOW assessment
	// with a failed check is recorded: the decision keeps its outcome,
	// its reasons and the assessment it consumed before, no decision is stored by showing it, the review
	// names it, and its check results are readable by the tenant's owner,
	// operator, observer and assessor only.
	st, body = e.review("owner-a", id)
	requireStatus(t, "review before the shadow finding", st, body, 200, "")
	outcomeBefore := body["policy"].(map[string]any)["outcome"]
	consumedBefore := body["policy"].(map[string]any)["assessment_id"]
	reasonsBefore := fmt.Sprint(body["policy"].(map[string]any)["reasons"])
	storedBefore := e.count(`SELECT count(*) FROM steelmatter.policy_decisions`)
	shadow := assessmentOpts{id: "asm-shadow", digest: digest, context: context, mode: policy.ModeShadow, observed: base.Add(time.Duration(len(cases)) * time.Second),
		checks: map[string]any{"sanctions": map[string]any{"status": "FAIL", "reason_codes": []string{"LISTED_PARTY"}}, "domain": map[string]any{"status": "PASS"}}}
	st, body = e.assess("risk-svc", id, 1, shadow)
	requireStatus(t, "shadow finding", st, body, 201, "")
	st, body = e.review("owner-a", id)
	requireStatus(t, "review with the shadow finding", st, body, 200, "")
	pol := body["policy"].(map[string]any)
	if pol["outcome"] != outcomeBefore || pol["shadow_assessment_id"] != "asm-shadow" {
		t.Fatalf("policy view with a shadow finding %v; want outcome %v and shadow_assessment_id asm-shadow", pol, outcomeBefore)
	}
	if pol["assessment_id"] == "asm-shadow" || pol["assessment_id"] != consumedBefore || fmt.Sprint(pol["reasons"]) != reasonsBefore {
		t.Fatalf("the shadow finding changed what the decision consumed (was %v, %s): %v", consumedBefore, reasonsBefore, pol)
	}
	for _, who := range []string{"owner-a", "operator-a", "observer-a", "risk-svc"} {
		st, body = e.call("GET", "/v1/assessments/asm-shadow", who, nil)
		requireStatus(t, who+" reads the shadow finding", st, body, 200, "")
		checks, _ := body["checks"].([]any)
		if body["assessment_id"] != "asm-shadow" || body["mode"] != policy.ModeShadow || body["instruction_id"] != id || fmt.Sprint(body["action_revision"]) != "1" ||
			body["action_digest"] != digest || body["context_digest"] != context || body["route_id"] != audience || body["profile_version"] != "purchasing-risk-1" ||
			body["run_status"] != policy.RunComplete || body["producer_id"] != "risk-svc" || body["observed_at"] == nil || body["expires_at"] == nil ||
			body["recorded_at"] == nil || len(checks) != 2 {
			t.Fatalf("%s: shadow finding %v", who, body)
		}
		domain, sanctions := checks[0].(map[string]any), checks[1].(map[string]any)
		if domain["name"] != "domain" || domain["status"] != "PASS" || sanctions["name"] != "sanctions" || sanctions["status"] != "FAIL" ||
			fmt.Sprint(sanctions["reason_codes"]) != "[LISTED_PARTY]" {
			t.Fatalf("%s: check results %v", who, checks)
		}
	}
	for _, who := range []string{"agent-a", "issuer-a"} {
		st, body = e.call("GET", "/v1/assessments/asm-shadow", who, nil)
		requireStatus(t, who+" may not read assessments", st, body, 403, "FORBIDDEN")
	}
	// Another tenant, an unknown ID and a malformed ID all read as absent.
	st, body = e.call("GET", "/v1/assessments/asm-shadow", "owner-x", nil)
	requireStatus(t, "another tenant reads the shadow finding", st, body, 404, "NOT_FOUND")
	requireSameAsAbsent(t, e, "another tenant reads the shadow finding", "owner-x", body, "/v1/assessments/asm-does-not-exist")
	requireSameAsAbsent(t, e, "another tenant reads the shadow finding", "owner-a", body, "/v1/assessments/asm-does-not-exist")
	st, body = e.call("GET", "/v1/assessments/not%20an%20id", "owner-a", nil)
	requireStatus(t, "malformed assessment id", st, body, 404, "NOT_FOUND")
	if n := e.count(`SELECT count(*) FROM steelmatter.policy_decisions`); n != storedBefore {
		t.Fatalf("recording and showing a shadow finding stored %d decisions", n-storedBefore)
	}

	// Another tenant's assessor cannot assess this tenant's instruction.
	e.admin(`INSERT INTO steelmatter.principals (principal_id, tenant_id, kind, token_sha256) VALUES ('risk-x', 'other-org', 'ASSESSOR', $1)`, strings.Repeat("e", 64))
	st, body = e.call("GET", "/v1/instructions/"+id+"/review", "risk-x", nil)
	requireStatus(t, "foreign assessor", st, body, 401, "UNAUTHENTICATED") // no token minted: the principal cannot even authenticate here

	// Same ID, different content conflicts; same content repeats.
	st, body = e.assess("risk-svc", id, 1, assessmentOpts{id: "asm-1", digest: digest, context: context})
	requireStatus(t, "same id other content", st, body, 409, "ASSESSMENT_CONFLICT")
	st, body = e.assess("risk-svc", id, 1, assessmentOpts{id: "asm-1", digest: strings.Repeat("0", 64), context: context, observed: base.Add(time.Second)})
	requireStatus(t, "same id same content", st, body, 200, "")

	// Complete, fresh and bound: the permit issues and the decision is recorded
	// with the assessment it consumed.
	good := assessmentOpts{id: "asm-9", digest: digest, context: context}
	st, body = e.assess("risk-svc", id, 1, good)
	requireStatus(t, "good assessment", st, body, 201, "")
	if body["subject_matches"] != true {
		t.Fatalf("receipt %v", body)
	}
	st, body = e.review("owner-a", id)
	requireStatus(t, "owner review", st, body, 200, "")
	pol = body["policy"].(map[string]any)
	if pol["outcome"] != policy.Allow || pol["assessment_id"] != "asm-9" || pol["policy_version"] != audience+"@1" {
		t.Fatalf("policy view %v", pol)
	}
	if _, present := pol["shadow_assessment_id"]; present {
		t.Fatalf("the latest assessment is not a shadow one, yet the view names one: %v", pol)
	}
	// A shadow finding that arrives after the assessment the decision
	// consumes does not mask it: the outcome and the consumed assessment are
	// unchanged, and the finding is named beside them. Before the fix the
	// newest assessment was taken whatever its mode, and this turned ALLOW
	// into DENY (ASSESSMENT_SHADOW), at admission too.
	late := assessmentOpts{id: "asm-late-shadow", digest: digest, context: context, mode: policy.ModeShadow, observed: time.Now().UTC().Add(time.Second),
		checks: map[string]any{"sanctions": map[string]any{"status": "FAIL", "reason_codes": []string{"LIST_MATCH"}}, "domain": map[string]any{"status": "PASS"}}}
	st, body = e.assess("risk-svc", id, 1, late)
	requireStatus(t, "late shadow finding", st, body, 201, "")
	st, body = e.review("owner-a", id)
	requireStatus(t, "review after the late shadow finding", st, body, 200, "")
	pol = body["policy"].(map[string]any)
	if pol["outcome"] != policy.Allow || pol["assessment_id"] != "asm-9" || pol["shadow_assessment_id"] != "asm-late-shadow" {
		t.Fatalf("a late shadow finding changed the decision: %v", pol)
	}
	st, body = e.evaluate("agent-a", id, 1)
	requireStatus(t, "evaluate with a good assessment", st, body, 201, "")
	if n := e.count(`SELECT count(*) FROM steelmatter.policy_decisions WHERE assessment_id = 'asm-9' AND outcome = 'ALLOW' AND stage = 'EVALUATION'`); n != 1 {
		t.Fatalf("recorded allow decisions %d", n)
	}
	if n := e.count(`SELECT count(*) FROM steelmatter.policy_decisions WHERE outcome = 'DENY'`); n < len(cases)+1 {
		t.Fatalf("recorded deny decisions %d", n)
	}
	// The assessment ages past the policy's freshness bound before admission:
	// the admission-time recheck denies, nothing is consumed.
	e.adminBypass(`UPDATE steelmatter.action_assessments SET observed_at = observed_at - interval '2 hours' WHERE assessment_id = 'asm-9'`)
	permit := body["permit"].(map[string]any)
	p := permitted{mandate: m, instruction: id, action: body["action"].(map[string]any), jws: body["permit_jws"].(string),
		permitID: permit["permit_id"].(string), operation: permit["operation_id"].(string)}
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "stale at admission", st, body, 403, engine.DenyPolicyDenied)
	requireBuckets(t, "nothing consumed", e.buckets(m), r1Reserved)
	if n := e.count(`SELECT count(*) FROM steelmatter.dispatches`); n != 0 {
		t.Fatalf("dispatches %d", n)
	}
}

// TestM1ReviewObligationBindsApprovalToShownFacts: a REQUIRE_APPROVAL
// decision is satisfied only by an approval bound to the review facts; a
// bare approval is recorded but does not satisfy it; changed facts (a new
// assessment) invalidate the binding until a fresh bound decision; the
// admitted operation names its decision; a policy change after the permit
// is rechecked at admission.
func TestM1ReviewObligationBindsApprovalToShownFacts(t *testing.T) {
	e := newR1Env(t)
	e.policyAdmin("policy-admin")
	e.assessor("risk-svc")
	e.addPrincipal("approver-a", "OPERATOR")
	e.admin(`INSERT INTO steelmatter.approver_entitlements (tenant_id, approver_principal) VALUES ($1, 'approver-a')`, tenant)
	st, body := e.publish("policy-admin", 0, requiredRules())
	requireStatus(t, "publish", st, body, 201, "")
	m, id, digest := e.openInstruction("po-policy-2")
	_, context := e.subject(id)

	flagged := map[string]any{"sanctions": map[string]any{"status": "PASS"}, "domain": map[string]any{"status": "FAIL", "reason_codes": []string{"DOMAIN_MISMATCH"}}}
	st, body = e.assess("risk-svc", id, 1, assessmentOpts{id: "asm-a", digest: digest, context: context, checks: flagged})
	requireStatus(t, "flagged assessment", st, body, 201, "")
	st, body = e.evaluate("agent-a", id, 1)
	requireDeny(t, "review required", st, body, engine.DenyApprovalRequired)
	requireMessageContains(t, "review required", body, "REVIEW_BINDING_REQUIRED")

	// A legacy bare approval is recorded but cannot satisfy the obligation.
	st, body = e.approve("approver-a", id, 1, digest, true)
	requireStatus(t, "bare approval", st, body, 201, "")
	st, body = e.evaluate("agent-a", id, 1)
	requireDeny(t, "bare approval does not bind", st, body, engine.DenyApprovalRequired)

	// The review view shows the obligation, the reasons and a token for the
	// entitled, separated approver only.
	st, body = e.review("approver-a", id)
	requireStatus(t, "approver review", st, body, 200, "")
	pol := body["policy"].(map[string]any)
	token, _ := pol["review_token"].(string)
	if pol["outcome"] != policy.RequireApproval || token == "" || !has(strs(pol["reasons"]), "RULE:domain-mismatch") || !has(strs(pol["obligations"]), policy.ObligationIndependentReview) {
		t.Fatalf("policy view %v", pol)
	}
	if approvalState(body) != engine.ApprovalPending {
		t.Fatalf("approval state %v", body["approval"])
	}
	st, body = e.review("issuer-a", id)
	requireStatus(t, "issuer review", st, body, 200, "")
	if _, leaked := body["policy"].(map[string]any)["review_token"]; leaked {
		t.Fatal("the issuer received a review token")
	}
	st, body = e.call("POST", "/v1/instructions/"+id+"/approvals", "approver-a",
		map[string]any{"action_revision": 1, "action_digest": digest, "approved": true, "review_token": "not-a-token"})
	requireStatus(t, "malformed token", st, body, 400, "SCHEMA_VIOLATION")
	st, body = e.call("POST", "/v1/instructions/"+id+"/approvals", "approver-a",
		map[string]any{"action_revision": 1, "action_digest": digest, "approved": true, "review_token": audience + "@1:" + strings.Repeat("0", 64)})
	requireStatus(t, "token for other facts", st, body, 403, "APPROVAL_STALE")

	st, body = e.call("POST", "/v1/instructions/"+id+"/approvals", "approver-a",
		map[string]any{"action_revision": 1, "action_digest": digest, "approved": true, "review_token": token})
	requireStatus(t, "bound approval", st, body, 201, "")
	st, body = e.review("approver-a", id)
	requireStatus(t, "review after bound approval", st, body, 200, "")
	if approvalState(body) != engine.ApprovalApproved {
		t.Fatalf("approval state after binding %v", body["approval"])
	}
	st, body = e.evaluate("agent-a", id, 1)
	requireStatus(t, "evaluate with a bound approval", st, body, 201, "")
	permit := body["permit"].(map[string]any)
	p := permitted{mandate: m, instruction: id, action: body["action"].(map[string]any), jws: body["permit_jws"].(string),
		permitID: permit["permit_id"].(string), operation: permit["operation_id"].(string)}

	// New review facts arrive (another assessment): the earlier binding no
	// longer matches, so admission refuses until a fresh bound decision.
	st, body = e.assess("risk-svc", id, 1, assessmentOpts{id: "asm-b", digest: digest, context: context, checks: flagged})
	requireStatus(t, "second assessment", st, body, 201, "")
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "facts changed before admission", st, body, 403, engine.DenyApprovalStale)
	requireBuckets(t, "nothing consumed", e.buckets(m), r1Reserved)
	st, body = e.call("POST", "/v1/instructions/"+id+"/approvals", "approver-a",
		map[string]any{"action_revision": 1, "action_digest": digest, "approved": true, "review_token": token})
	requireStatus(t, "old token after the facts changed", st, body, 403, "APPROVAL_STALE")
	st, body = e.review("approver-a", id)
	requireStatus(t, "fresh review", st, body, 200, "")
	token2 := body["policy"].(map[string]any)["review_token"].(string)
	if token2 == token {
		t.Fatal("a new assessment must change the review token")
	}
	st, body = e.call("POST", "/v1/instructions/"+id+"/approvals", "approver-a",
		map[string]any{"action_revision": 1, "action_digest": digest, "approved": true, "review_token": token2})
	requireStatus(t, "fresh bound approval", st, body, 201, "")
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "dispatch", st, body, 201, "")
	requireBuckets(t, "dispatched", e.buckets(m), r1Unresolved)
	var decision string
	if err := e.h.Admin.QueryRow(t.Context(), `SELECT d.outcome FROM steelmatter.admission_decisions a JOIN steelmatter.policy_decisions d
		ON d.tenant_id = a.tenant_id AND d.decision_id = a.decision_id WHERE a.op_ref = $1`, p.operation).Scan(&decision); err != nil || decision != policy.RequireApproval {
		t.Fatalf("admission decision %q %v", decision, err)
	}
	st, body = e.detail("operator-a", p.operation)
	requireStatus(t, "detail", st, body, 200, "")
	if dp, _ := body["policy"].(map[string]any); dp == nil || dp["assessment_id"] != "asm-b" || dp["policy_version"] != audience+"@1" {
		t.Fatalf("detail policy %v", body["policy"])
	}

	// A policy change after a permit is issued is rechecked at admission:
	// the new revision denies and nothing is consumed (M1-T04 race).
	m2, id2, digest2 := e.openInstruction("po-policy-3")
	_, context2 := e.subject(id2)
	st, body = e.assess("risk-svc", id2, 1, assessmentOpts{id: "asm-c", digest: digest2, context: context2})
	requireStatus(t, "clean assessment", st, body, 201, "")
	st, body = e.evaluate("agent-a", id2, 1)
	requireStatus(t, "permit under revision 1", st, body, 201, "")
	permit2 := body["permit"].(map[string]any)
	q := permitted{mandate: m2, instruction: id2, action: body["action"].(map[string]any), jws: body["permit_jws"].(string),
		permitID: permit2["permit_id"].(string), operation: permit2["operation_id"].(string)}
	denyAll := requiredRules()
	denyAll["default"] = "DENY"
	st, body = e.publish("policy-admin", 1, denyAll)
	requireStatus(t, "publish revision 2", st, body, 201, "")
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(q))
	requireStatus(t, "admission under revision 2", st, body, 403, engine.DenyPolicyDenied)
	requireMessageContains(t, "admission under revision 2", body, audience+"@2")
	requireBuckets(t, "nothing consumed", e.buckets(m2), r1Reserved)
	if n := e.count(`SELECT count(*) FROM steelmatter.dispatches WHERE op_ref = $1`, q.operation); n != 0 {
		t.Fatal("a denied admission recorded a dispatch")
	}
}

func TestM1FirstPolicyCannotOvertakeAdmission(t *testing.T) {
	e := newEnv(t)
	e.policyAdmin("policy-admin")
	p := e.permitted()
	entered := make(chan struct{})
	release := make(chan struct{})
	failpoint.Set(failpoint.AdmissionAfterLocks, func(ctx context.Context) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	defer failpoint.Clear()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	admitted := make(chan int, 1)
	go func() {
		st, _ := e.admit("agent-a", p.action, p.jws)
		admitted <- st
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("admission did not reach the policy boundary")
	}
	published := make(chan int, 1)
	go func() {
		st, _ := e.publish("policy-admin", 0, requiredRules())
		published <- st
	}()
	e.waitFor("publication waits for the in-flight decision", func() bool {
		select {
		case st := <-published:
			t.Fatalf("first publication completed (HTTP %d) inside the admission boundary", st)
		default:
		}
		return e.count(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`) > 0
	})
	close(release)
	if st := <-admitted; st != 201 {
		t.Fatalf("admission returned HTTP %d", st)
	}
	if st := <-published; st != 201 {
		t.Fatalf("publication returned HTTP %d", st)
	}
}

func TestM1PolicyBoundDispatchRetriesAfterAnchorWrite(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	e.policyAdmin("policy-admin")
	st, body := e.publish("policy-admin", 0, disabledRules())
	requireStatus(t, "publish", st, body, 201, "")
	p := e.permitted()
	failpoint.Set(failpoint.DispatchBeforeCommit, func(context.Context) error { return errDBDropped })
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	failpoint.Clear()
	if st < 400 {
		t.Fatalf("interrupted dispatch returned %d %v", st, body)
	}
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "retry the original policy-bound dispatch", st, body, 201, "")
	if a.count("DISPATCH_INTENT") != 1 || e.count(`SELECT count(*) FROM steelmatter.admission_decisions WHERE op_ref = $1`, p.operation) != 1 {
		t.Fatal("retry did not preserve one intent and its decision")
	}
	requireExecution(t, "settle the single dispatch", e.settle(p.operation, a.s), engine.DispatchCommitted)
}
