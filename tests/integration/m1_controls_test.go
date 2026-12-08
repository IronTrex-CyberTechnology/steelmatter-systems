//go:build integration

package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/policy"
)

// Module 1 build §5F: the signed control record. Once an operation's
// execution record exists the service binds the policy decision (with the
// assessment it consumed and the approval that satisfied its review
// obligation), the delegated lineage and the typed pool allocations to the
// exact action digest, the permit digest and the execution digest of the
// established outcome. The record is exported as control_jws, re-verified
// by the service on every read and verified offline by the standalone
// verifier. Valid, tampered, mismatched and missing records are each
// reported distinctly; bundles without a control record verify as before.

func (e *env) evidenceOf(who, op string) map[string]any {
	e.t.Helper()
	st, b := e.call("GET", "/v1/operations/"+op+"/evidence", who, nil)
	requireStatus(e.t, "evidence "+op, st, b, 200, "")
	return b
}

// controlOf verifies the exported control record under the service trust
// store and returns its payload.
func (e *env) controlOf(bundle map[string]any) *contract.Control {
	e.t.Helper()
	jws, _ := bundle["records"].(map[string]any)["control_jws"].(string)
	if jws == "" {
		e.t.Fatalf("no control record exported: %v", bundle["incomplete"])
	}
	v, err := contract.Verify(jws, contract.KindControl, e.eng.Trust)
	if err != nil {
		e.t.Fatalf("control record does not verify: %v", err)
	}
	return v.Value.(*contract.Control)
}

func controls(report map[string]any) map[string]any { return report["controls"].(map[string]any) }

func mismatches(report map[string]any) []string {
	var out []string
	for _, c := range report["linkage"].(map[string]any)["checks"].([]any) {
		m := c.(map[string]any)
		if m["status"] == "MISMATCH" {
			out = append(out, m["name"].(string))
		}
	}
	return out
}

// forgeJWS rewrites one top-level field of a JWS payload, keeping the
// original signature.
func forgeJWS(t *testing.T, jws string, edit func(payload map[string]any)) string {
	t.Helper()
	parts := strings.Split(jws, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	edit(payload)
	forged, _ := json.Marshal(payload)
	return parts[0] + "." + base64.RawURLEncoding.EncodeToString(forged) + "." + parts[2]
}

// TestM1ControlRecordBindsPolicyAssessmentAndApproval: an operation admitted
// under a REQUIRED-intelligence policy with a flagged assessment and a bound
// approval exports a control record naming the decision, the assessment
// digest and the approval, bound to the action, permit and execution.
// Tampering, substituting another operation's record and removing the record
// are each reported, by the service and by the offline verifier.
func TestM1ControlRecordBindsPolicyAssessmentAndApproval(t *testing.T) {
	e := newEnv(t)
	e.policyAdmin("policy-admin")
	e.assessor("risk-svc")
	e.addPrincipal("approver-a", "OPERATOR")
	e.admin(`INSERT INTO steelmatter.approver_entitlements (tenant_id, approver_principal) VALUES ($1, 'approver-a')`, tenant)
	st, body := e.publish("policy-admin", 0, requiredRules())
	requireStatus(t, "publish", st, body, 201, "")
	m, id, digest := e.openInstruction("po-ctl-1")
	_, ctxDigest := e.subject(id)
	flagged := map[string]any{"sanctions": map[string]any{"status": "PASS"}, "domain": map[string]any{"status": "FAIL", "reason_codes": []string{"DOMAIN_MISMATCH"}}}
	st, body = e.assess("risk-svc", id, 1, assessmentOpts{id: "asm-ctl", digest: digest, context: ctxDigest, checks: flagged})
	requireStatus(t, "flagged assessment", st, body, 201, "")
	st, body = e.evaluate("agent-a", id, 1)
	requireDeny(t, "review required", st, body, engine.DenyApprovalRequired)
	st, body = e.review("approver-a", id)
	requireStatus(t, "approver review", st, body, 200, "")
	token := body["policy"].(map[string]any)["review_token"].(string)
	st, body = e.call("POST", "/v1/instructions/"+id+"/approvals", "approver-a",
		map[string]any{"action_revision": 1, "action_digest": digest, "approved": true, "review_token": token})
	requireStatus(t, "bound approval", st, body, 201, "")
	approvalID := body["approval_id"].(string)
	st, body = e.evaluate("agent-a", id, 1)
	requireStatus(t, "evaluate", st, body, 201, "")
	permit := body["permit"].(map[string]any)
	p := permitted{mandate: m, instruction: id, action: body["action"].(map[string]any), jws: body["permit_jws"].(string),
		permitID: permit["permit_id"].(string), operation: permit["operation_id"].(string)}
	st, body = e.admit("agent-a", p.action, p.jws)
	requireStatus(t, "admit", st, body, 201, "")

	// Valid: exported right after admission, before any observation.
	b := e.evidenceOf("agent-a", p.operation)
	if b["evidence"] != "AVAILABLE" || strings.Join(toStrings(b["incomplete"]), ",") != "observation_jws" {
		t.Fatalf("evidence after admission: %v %v", b["evidence"], b["incomplete"])
	}
	c := e.controlOf(b)
	links := b["links"].(map[string]any)
	if c.OperationID != p.operation || c.InstructionID != id || c.ActionRevision != 1 || c.ActionKind != "purchase_order.issue" ||
		c.ActionDigest != links["action_digest"] || c.PermitDigest != links["permit_digest"] || c.ExecutionDigest != links["execution_digest"] ||
		c.Outcome.Status != engine.DispatchCommitted || c.Outcome.AmountMinor != sixLakh || c.Outcome.TargetOrderID == "" {
		t.Fatalf("control binding %+v against links %v", c, links)
	}
	if links["control_digest"] == nil || links["control_digest"] == "" {
		t.Fatalf("no control digest claimed: %v", links)
	}
	if c.Policy == nil || c.Policy.Outcome != policy.RequireApproval || c.Policy.AssessmentID != "asm-ctl" || c.Policy.AssessmentDigest == "" ||
		c.Policy.ApprovalID != approvalID || c.Policy.ReviewDigest == "" || !has(c.Policy.Reasons, "RULE:domain-mismatch") ||
		!has(c.Policy.Obligations, policy.ObligationIndependentReview) || !strings.HasPrefix(c.Policy.PolicyVersion, audience+"@1") {
		t.Fatalf("control policy %+v", c.Policy)
	}
	var contentDigest string
	_ = e.h.Admin.QueryRow(context.Background(), `SELECT content_digest FROM steelmatter.action_assessments WHERE assessment_id = 'asm-ctl'`).Scan(&contentDigest)
	if c.Policy.AssessmentDigest != contentDigest {
		t.Fatalf("assessment digest %s is not the stored content digest %s", c.Policy.AssessmentDigest, contentDigest)
	}
	if c.Grant != nil || len(c.Pools) != 0 {
		t.Fatalf("no grant or pool was involved: %+v %+v", c.Grant, c.Pools)
	}
	r := e.verifyWithCLI(b)
	if rec := record(r, "control"); rec["integrity"] != "VALID" || rec["issuer"] != "TRUSTED" || rec["profile"] != "SUPPORTED" || rec["payload"] != "VALID" {
		t.Fatalf("verifier control record %v", rec)
	}
	ctl := controls(r)
	pol := ctl["policy"].(map[string]any)
	if ctl["status"] != "BOUND" || pol["assessment_id"] != "asm-ctl" || pol["approval_id"] != approvalID || pol["outcome"] != policy.RequireApproval {
		t.Fatalf("verifier controls %v", ctl)
	}
	if r["linkage"].(map[string]any)["status"] != "INCOMPLETE" { // observation still missing
		t.Fatalf("linkage %v", r["linkage"])
	}

	// After observation the whole chain, control included, links completely.
	if st, body := e.reconcile("observer-a", p.operation); st != 200 || body["observation"] != "MATCH" {
		t.Fatalf("reconcile %d %v", st, body)
	}
	b = e.evidenceOf("agent-a", p.operation)
	if len(b["incomplete"].([]any)) != 0 {
		t.Fatalf("incomplete after observation: %v", b["incomplete"])
	}
	r = e.verifyWithCLI(b)
	if r["linkage"].(map[string]any)["status"] != "COMPLETE" || r["chronology"].(map[string]any)["status"] != "CONSISTENT" || controls(r)["status"] != "BOUND" {
		t.Fatalf("complete chain: linkage %v chronology %v controls %v", r["linkage"], r["chronology"], r["controls"])
	}
	if rec := record(r, "control"); rec["key_status"] != "CURRENT" {
		t.Fatalf("control key %v", rec)
	}

	// Missing: a bundle without the control record is still complete
	// evidence of the operation; only the controls dimension says ABSENT.
	without := e.evidenceOf("agent-a", p.operation)
	delete(without["records"].(map[string]any), "control_jws")
	delete(without["links"].(map[string]any), "control_digest")
	r = e.verifyWithCLI(without)
	if r["linkage"].(map[string]any)["status"] != "COMPLETE" || controls(r)["status"] != "ABSENT" || record(r, "control")["integrity"] != "MISSING" {
		t.Fatalf("bundle without control: linkage %v controls %v", r["linkage"], r["controls"])
	}
	if out, code := e.verifyCLIExit(without, "integrity,issuer,profile,linkage,chronology,observation"); code != 0 {
		t.Fatalf("pre-Module-1 gate must still pass without a control record: %d\n%s", code, out)
	}
	if _, code := e.verifyCLIExit(without, "controls"); code != 1 {
		t.Fatalf("--fail-on controls accepted an absent control record (%d)", code)
	}
	if _, code := e.verifyCLIExit(b, "integrity,issuer,profile,linkage,chronology,observation,controls"); code != 0 {
		t.Fatal("the full gate rejected a bound control record")
	}

	// Tampered: changing the recorded outcome of the decision in the stored
	// record breaks its signature. The service says INVALID; the verifier
	// reports the record INVALID and the controls UNVERIFIED.
	original := b["records"].(map[string]any)["control_jws"].(string)
	tampered := forgeJWS(t, original, func(pl map[string]any) { pl["policy"].(map[string]any)["outcome"] = "ALLOW" })
	e.adminBypass(`UPDATE steelmatter.evidence_controls SET control_jws = $1 WHERE operation_id = $2`, tampered, p.operation)
	st, op := e.call("GET", "/v1/operations/"+p.operation, "agent-a", nil)
	requireStatus(t, "status after tamper", st, op, 200, "")
	if op["evidence"] != "INVALID" {
		t.Fatalf("service evidence %v after tampering the control record", op["evidence"])
	}
	r = e.verifyWithCLI(e.evidenceOf("agent-a", p.operation))
	if rec := record(r, "control"); rec["integrity"] != "INVALID" || rec["code"] != "JWS_SIGNATURE_INVALID" || controls(r)["status"] != "UNVERIFIED" {
		t.Fatalf("tampered control: %v controls %v", rec, r["controls"])
	}
	for _, kind := range []string{"mandate", "permit", "execution", "observation"} {
		if record(r, kind)["integrity"] != "VALID" {
			t.Fatalf("%s record affected by the control tamper: %v", kind, record(r, kind))
		}
	}
	e.adminBypass(`UPDATE steelmatter.evidence_controls SET control_jws = $1 WHERE operation_id = $2`, original, p.operation)
	if b := e.evidenceOf("agent-a", p.operation); b["evidence"] != "AVAILABLE" {
		t.Fatalf("restored record: %v", b["evidence"])
	}

	// Mismatched: a validly signed control record of another operation,
	// substituted for this one. Every signature verifies; the binding does
	// not. The service says INVALID; the verifier reports BROKEN controls
	// with the digests that disagree.
	st, body = e.publish("policy-admin", 1, disabledRules()) // the other operation is admitted under a later revision
	requireStatus(t, "publish revision 2", st, body, 201, "")
	other := e.committed()
	otherJWS := e.evidenceOf("agent-a", other.operation)["records"].(map[string]any)["control_jws"].(string)
	swapped := e.evidenceOf("agent-a", p.operation)
	swapped["records"].(map[string]any)["control_jws"] = otherJWS
	r = e.verifyWithCLI(swapped)
	if record(r, "control")["integrity"] != "VALID" || controls(r)["status"] != "BROKEN" || r["linkage"].(map[string]any)["status"] != "BROKEN" {
		t.Fatalf("substituted control: %v controls %v linkage %v", record(r, "control"), r["controls"], r["linkage"])
	}
	broken := mismatches(r)
	for _, want := range []string{"control:action_digest", "control:permit_digest", "control:execution_digest", "control:operation_id", "control:instruction_id", "service_link_claims"} {
		if !has(broken, want) {
			t.Fatalf("substituted control: %s not reported among %v", want, broken)
		}
	}
	e.adminBypass(`UPDATE steelmatter.evidence_controls SET control_jws = $1 WHERE operation_id = $2`, otherJWS, p.operation)
	if b := e.evidenceOf("agent-a", p.operation); b["evidence"] != "INVALID" {
		t.Fatalf("service accepted another operation's control record: %v", b["evidence"])
	}
	e.adminBypass(`UPDATE steelmatter.evidence_controls SET control_jws = $1 WHERE operation_id = $2`, original, p.operation)

	// Stored bytes are immutable for every role; only a NULL signature may be set once.
	if _, err := e.h.Admin.Exec(context.Background(), `UPDATE steelmatter.evidence_controls SET control_canonical = '\x7b7d' WHERE operation_id = $1`, p.operation); err == nil {
		t.Fatal("control canonical bytes were mutable")
	}
	if _, err := e.h.Admin.Exec(context.Background(), `DELETE FROM steelmatter.evidence_controls WHERE operation_id = $1`, p.operation); err == nil {
		t.Fatal("control record was deletable")
	}
}

// verifyCLIExit runs the standalone verifier with --fail-on and returns its
// output and exit code.
func (e *env) verifyCLIExit(bundle map[string]any, failOn string) (string, int) {
	e.t.Helper()
	return runVerifierCLI(e.t, e.keysDir, bundle, "--fail-on", failOn)
}

// TestM1ControlRecordCoversGrantLineageAndPoolsOnDispatch: an operation
// dispatched under a two-level grant and a shared capacity pool, settled
// through a destination with a lost first reply, exports a control record
// carrying the lineage and the consumed allocation. The record is built by
// the evidence worker once the execution record exists and never before.
func TestM1ControlRecordCoversGrantLineageAndPoolsOnDispatch(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	ctx := context.Background()
	e.policyAdmin("policy-admin")
	st, body := e.publish("policy-admin", 0, disabledRules())
	requireStatus(t, "publish", st, body, 201, "")
	m := e.mandate(mandateOpts{})
	e.assign(m, "agent-a")
	st, body = e.createGrant("owner-a", m, e.grantBody("g-1", 50_000_000, []string{"agent-a"}, []string{"supplier-a"}))
	requireStatus(t, "grant", st, body, 201, "")
	g1 := body["grant_id"].(string)
	child := e.grantBody("g-2", 30_000_000, []string{"agent-a"}, []string{"supplier-a"})
	child["parent_grant_id"], child["expected_parent_revision"] = g1, 1
	st, body = e.createGrant("owner-a", m, child)
	requireStatus(t, "child grant", st, body, 201, "")
	g2 := body["grant_id"].(string)
	st, body = e.pool("owner-a", map[string]any{"pool_id": "ai-spend", "kind": "CAPACITY", "unit": "INR", "capacity": 1_000_000, "bindings": []map[string]any{{"mandate_id": m}}})
	requireStatus(t, "pool", st, body, 201, "")
	st, body = e.instructionUnder("po-ctl-g", m, g2, 600_000)
	requireStatus(t, "instruction under the child grant", st, body, 201, "")
	id := body["instruction_id"].(string)
	st, body = e.evaluate("agent-a", id, 1)
	requireStatus(t, "evaluate", st, body, 201, "")
	permit := body["permit"].(map[string]any)
	p := permitted{mandate: m, instruction: id, action: body["action"].(map[string]any), jws: body["permit_jws"].(string),
		permitID: permit["permit_id"].(string), operation: permit["operation_id"].(string)}

	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "dispatch", st, body, 201, "")
	a.s.DropNextReplies(p.operation, 1)
	st, body = e.call("POST", "/v1/dispatches/"+p.operation+"/settle", "operator-a", nil)
	requireStatus(t, "settle (lost reply)", st, body, 200, "")
	// Nothing is established yet: no execution record, so no control record.
	if _, err := e.eng.SignPendingExecutions(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM steelmatter.evidence_controls WHERE operation_id = $1`, p.operation); n != 0 {
		t.Fatalf("control record built before the outcome was established")
	}
	st, body = e.call("POST", "/v1/dispatches/"+p.operation+"/settle", "operator-a", nil)
	requireStatus(t, "settle (established)", st, body, 200, "")
	if body["execution"] != engine.DispatchCommitted {
		t.Fatalf("settle %v", body)
	}
	b := assertR1Evidence(t, e, p) // signs executions, builds and signs the control record, verifies offline
	c := e.controlOf(b)
	if c.Grant == nil || strings.Join(c.Grant.GrantIDs, ",") != g1+","+g2 || fmt.Sprint(c.Grant.Revisions) != "[1 1]" || c.Grant.ChainDigest == "" {
		t.Fatalf("control lineage %+v", c.Grant)
	}
	var chain string
	_ = e.h.Admin.QueryRow(ctx, `SELECT chain_digest FROM steelmatter.operation_grants WHERE op_ref = $1`, p.operation).Scan(&chain)
	if c.Grant.ChainDigest != chain {
		t.Fatalf("chain digest %s is not the one recorded at issuance %s", c.Grant.ChainDigest, chain)
	}
	if len(c.Pools) != 1 || c.Pools[0].PoolID != "ai-spend" || c.Pools[0].Kind != "CAPACITY" || c.Pools[0].Unit != "INR" || c.Pools[0].Quantity != 600_000 || c.Pools[0].State != "CONSUMED" {
		t.Fatalf("control pools %+v", c.Pools)
	}
	if c.Policy == nil || c.Policy.Outcome != policy.Allow || c.Policy.AssessmentID != "" {
		t.Fatalf("control policy %+v", c.Policy)
	}
	ex, err := contract.Verify(b["records"].(map[string]any)["execution_jws"].(string), contract.KindExecution, e.eng.Trust)
	if err != nil {
		t.Fatal(err)
	}
	if c.ExecutionDigest != ex.Digest || c.Outcome.CommittedAt != ex.Value.(*contract.Execution).CommittedAt || c.Outcome.TargetOrderID != ex.Value.(*contract.Execution).TargetOrderID {
		t.Fatalf("control outcome %+v does not match the execution record", c.Outcome)
	}
	r := e.verifyWithCLI(b)
	ctl := controls(r)
	if ctl["status"] != "BOUND" || fmt.Sprint(ctl["grant_chain"]) != fmt.Sprint([]any{g1, g2}) || len(ctl["pools"].([]any)) != 1 {
		t.Fatalf("verifier controls %v", ctl)
	}
	// The worker is idempotent: a second pass builds and signs nothing more.
	if _, err := e.eng.SignPendingExecutions(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM steelmatter.evidence_controls WHERE operation_id = $1`, p.operation); n != 1 {
		t.Fatalf("%d control records", n)
	}
	// The operator's dispatch detail reports the record as present.
	st, d := e.detail("operator-a", p.operation)
	requireStatus(t, "detail", st, d, 200, "")
	if has(strs(d["omitted_evidence"]), "control_jws") {
		t.Fatalf("detail omits the control record: %v", d["omitted_evidence"])
	}
	a.verify()
}

// TestM1ControlRecordWithoutControlKeyStaysPending: a deployment whose
// service key lacks SM-CONTROL+JWS builds the record but cannot sign it; the
// bundle lists control_jws as incomplete and every other record is unaffected.
func TestM1ControlRecordWithoutControlKeyStaysPending(t *testing.T) {
	e := newEnv(t)
	delete(e.eng.Signers, "SM-CONTROL+JWS")
	p := e.committed()
	b := e.evidenceOf("agent-a", p.operation)
	if b["evidence"] != "AVAILABLE" || !has(toStrings(b["incomplete"]), "control_jws") || b["records"].(map[string]any)["control_jws"] != nil {
		t.Fatalf("without a control key: %v %v", b["evidence"], b["incomplete"])
	}
	if n := e.count(`SELECT count(*) FROM steelmatter.evidence_controls WHERE operation_id = $1 AND control_jws IS NULL`, p.operation); n != 1 {
		t.Fatalf("%d unsigned control records", n)
	}
	if _, err := e.eng.SignPendingExecutions(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM steelmatter.evidence_controls WHERE operation_id = $1 AND control_jws IS NULL`, p.operation); n != 1 {
		t.Fatal("signed without a control key")
	}
	r := e.verifyWithCLI(b)
	if controls(r)["status"] != "ABSENT" || record(r, "execution")["integrity"] != "VALID" {
		t.Fatalf("verifier: controls %v execution %v", r["controls"], record(r, "execution"))
	}
}
