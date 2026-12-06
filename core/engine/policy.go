package engine

// Module 1 §5B: versioned policy decisions and Module 4 assessment binding
// (constitution M1-03, C03; M1-04 review binding). The pure function lives
// in core/policy; this file assembles its inputs from the authoritative
// records, takes the policy guard before every ledger lock, persists each
// decision and applies it at evaluation, simulation, approval and admission.
//
// Route selection is server-side: the route is this deployment's destination
// audience. Agent-controlled fields cannot select a profile or an assessor.
// Only the risk service's own principal kind (ASSESSOR) may submit findings.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/policy"
)

// Deny reason and error code for a policy denial.
const DenyPolicyDenied = "POLICY_DENIED"

// Decision stages persisted in policy_decisions.
const (
	stageEvaluation = "EVALUATION"
	stageAdmission  = "ADMISSION"
	stageRecovered  = "RECOVERED"
)

// routeID is the policy route of this deployment: its destination audience.
func (e *Engine) routeID() string { return e.Cfg.Audience }

// activePolicy is the route's active revision as read under the guard.
type activePolicy struct {
	Route    string
	Revision int64
	Rules    policy.Rules
	Digest   string
	// Pointer is the revision the active pointer names, with its digest.
	// It differs from Revision only when that revision has expired and the
	// route follows its recorded fallback.
	Pointer       int64
	PointerDigest string
	// Expired lists the revisions found expired, the pointer's first.
	// DenyAll is set when the recorded fallback is to refuse: Revision is
	// then the last expired revision and its rules are not evaluated.
	Expired []int64
	DenyAll bool
}

// policyLifecycle is the policy lifecycle implementation (drafts, rollback
// and expiry). A build without it publishes directly and no revision expires.
var policyLifecycle interface {
	// inForce replaces an expired active revision by the rule set its
	// recorded fallback names, at database time, inside the caller's
	// transaction and after the guard is held.
	inForce(ctx context.Context, tx pgx.Tx, tenant string, a *activePolicy) error
}

// expiry is the policy function's view of an expired active revision: the
// decision then names the rule set that applied and why. Nil when the
// active revision is in force.
func (a *activePolicy) expiry() *policy.Expiry {
	if len(a.Expired) == 0 {
		return nil
	}
	return &policy.Expiry{Revisions: a.Expired, Deny: a.DenyAll}
}

// Version is the policy version string recorded in decisions.
func (a *activePolicy) Version() string { return fmt.Sprintf("%s@%d", a.Route, a.Revision) }

// policyGuard reads the route's active policy under mode ("FOR SHARE" for
// decisions, "FOR UPDATE" for publication, "" for a read-only snapshot).
// It is taken before the mandate and every subsequent row lock, so a
// publication and a decision never interleave. Nil means no policy is
// active: the baseline decision applies and intelligence is not required.
func (e *Engine) policyGuard(ctx context.Context, tx pgx.Tx, tenant, mode string) (*activePolicy, error) {
	// The active pointer does not exist until the first publication. Readers
	// making a binding decision must serialize with that publication too.
	if mode == "FOR SHARE" {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('steelmatter.policy:' || $1 || ':' || $2, 0))`, tenant, e.routeID()); err != nil {
			return nil, err
		}
	}
	var a activePolicy
	var raw []byte
	lock := ""
	if mode != "" {
		lock = " " + mode + " OF p"
	}
	err := tx.QueryRow(ctx, `SELECT p.route_id, p.revision, v.rules, v.rules_digest FROM steelmatter.active_policy p
		JOIN steelmatter.policy_versions v ON v.tenant_id = p.tenant_id AND v.route_id = p.route_id AND v.revision = p.revision
		WHERE p.tenant_id = $1 AND p.route_id = $2`+lock, tenant, e.routeID()).Scan(&a.Route, &a.Revision, &raw, &a.Digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if a.Rules, err = policy.Parse(raw); err != nil {
		// A stored revision that no longer parses cannot be applied; nothing
		// falls back to an older or more permissive policy.
		return nil, fault("SERVICE_UNAVAILABLE", "the active policy revision %d cannot be evaluated: %v", a.Revision, err)
	}
	a.Pointer, a.PointerDigest = a.Revision, a.Digest
	if policyLifecycle != nil {
		if err := policyLifecycle.inForce(ctx, tx, tenant, &a); err != nil {
			return nil, err
		}
	}
	return &a, nil
}

// subjectFacts are the immutable inputs of one decision.
type subjectFacts struct {
	InstructionID    string
	ActionRevision   int64
	ActionDigest     string
	AmountMinor      int64
	SupplierID       string
	SupplierRevision int64 // the live protected revision
	DeliveryID       string
	DeliveryRevision *int64
}

func factsFromAction(canonical []byte, digest string, liveSupplierRev int64) (subjectFacts, error) {
	a, err := parseMaterial(canonical)
	if err != nil {
		return subjectFacts{}, err
	}
	return subjectFacts{InstructionID: a.InstructionID, ActionRevision: a.ActionRevision, ActionDigest: digest, AmountMinor: a.AmountMinor,
		SupplierID: a.Counterparty, SupplierRevision: liveSupplierRev, DeliveryID: a.Location, DeliveryRevision: a.LocationRevision}, nil
}

// contextDigest binds an assessment to the protected context the action
// was assessed in: the live supplier revision and the delivery revision. A
// context change with an unchanged purchase digest is CONTEXT_DRIFT.
func contextDigest(f subjectFacts) string {
	delivery := "none"
	if f.DeliveryRevision != nil {
		delivery = fmt.Sprint(*f.DeliveryRevision)
	}
	sum := sha256.Sum256([]byte("context:" + f.SupplierID + ":" + fmt.Sprint(f.SupplierRevision) + ":" + f.DeliveryID + ":" + delivery))
	return hex.EncodeToString(sum[:])
}

type querier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// latestAssessment loads the newest recorded assessment for the subject
// under this route, whatever its profile or mode: the policy function
// judges eligibility and records the typed reason.
func (e *Engine) latestAssessment(ctx context.Context, q querier, tenant, instructionID string, revision int64) (*policy.Assessment, error) {
	return e.latestAssessmentOf(ctx, q, tenant, instructionID, revision, true)
}

// latestAssessmentOf is latestAssessment, optionally leaving SHADOW
// assessments out: a shadow finding is displayed and never replaces the
// assessment a decision would otherwise consume.
func (e *Engine) latestAssessmentOf(ctx context.Context, q querier, tenant, instructionID string, revision int64, shadow bool) (*policy.Assessment, error) {
	var a policy.Assessment
	var checks []byte
	err := q.QueryRow(ctx, `SELECT assessment_id, instruction_id, action_revision, action_digest, route_id, context_digest, profile_version, mode, run_status,
		observed_at, expires_at, check_results, producer_id FROM steelmatter.action_assessments
		WHERE tenant_id = $1 AND route_id = $2 AND instruction_id = $3 AND action_revision = $4 AND ($5 OR mode <> $6)
		ORDER BY observed_at DESC, recorded_at DESC, assessment_id DESC LIMIT 1`, tenant, e.routeID(), instructionID, revision, shadow, policy.ModeShadow).
		Scan(&a.AssessmentID, &a.InstructionID, &a.ActionRevision, &a.ActionDigest, &a.RouteID, &a.ContextDigest, &a.ProfileVersion, &a.Mode, &a.RunStatus,
			&a.ObservedAt, &a.ExpiresAt, &checks, &a.ProducerID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.TenantID = tenant
	if err := json.Unmarshal(checks, &a.Checks); err != nil {
		return nil, fmt.Errorf("assessment %s: stored checks: %w", a.AssessmentID, err)
	}
	return &a, nil
}

// policyOutcome is one evaluated (and possibly persisted) decision.
type policyOutcome struct {
	DecisionID    string // "" when not persisted
	Policy        *activePolicy
	Decision      policy.Decision
	ContextDigest string
	ReviewDigest  string
	DecidedAt     time.Time
	ExpiresAt     *time.Time // the consumed assessment's expiry, if any
	// ShadowAssessmentID names the latest assessment when it is a SHADOW
	// one: displayed, never consumed by the decision.
	ShadowAssessmentID string
	// input is exactly what the policy function was evaluated on.
	input policy.Input
}

// decidePolicy evaluates the active policy for the subject at database time
// and, when persist is set, appends the decision. It takes no locks beyond
// those the caller holds.
func (e *Engine) decidePolicy(ctx context.Context, tx pgx.Tx, tenant string, pol *activePolicy, f subjectFacts, stage string, persist bool) (*policyOutcome, error) {
	a, err := e.latestAssessment(ctx, tx, tenant, f.InstructionID, f.ActionRevision)
	if err != nil {
		return nil, err
	}
	// A shadow finding that arrives after an assessment the decision can
	// consume must not mask it: the decision is made on the newest
	// non-shadow assessment, and the shadow one is named beside it. With no
	// other assessment the shadow one is still passed in, so the decision
	// records ASSESSMENT_SHADOW as its reason for not consuming one.
	shadowID := ""
	if a != nil && a.Mode == policy.ModeShadow {
		shadowID = a.AssessmentID
		consumed, err := e.latestAssessmentOf(ctx, tx, tenant, f.InstructionID, f.ActionRevision, false)
		if err != nil {
			return nil, err
		}
		if consumed != nil {
			a = consumed
		}
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, err
	}
	in := policy.Input{Subject: policy.Subject{TenantID: tenant, RouteID: pol.Route, InstructionID: f.InstructionID, ActionRevision: f.ActionRevision,
		ActionDigest: f.ActionDigest, ContextDigest: contextDigest(f), AmountMinor: f.AmountMinor, SupplierID: f.SupplierID}, Assessment: a, Now: now, Expiry: pol.expiry()}
	d := policy.Evaluate(pol.Route, pol.Revision, pol.Rules, in)
	out := &policyOutcome{Policy: pol, Decision: d, ContextDigest: in.Subject.ContextDigest, DecidedAt: now, input: in}
	if d.Outcome == policy.RequireApproval {
		out.ReviewDigest = d.ReviewDigestOf(f.ActionDigest)
	}
	if d.AssessmentID != "" && a != nil {
		exp := a.ExpiresAt
		out.ExpiresAt = &exp
	}
	out.ShadowAssessmentID = shadowID // shown beside the decision, which it did not change
	if !persist {
		return out, nil
	}
	out.DecisionID = newID("dec")
	obligations, _ := json.Marshal(d.Obligations)
	reasons, _ := json.Marshal(d.Reasons)
	missing, _ := json.Marshal(d.MissingChecks)
	var assessment, review any
	if d.AssessmentID != "" {
		assessment = d.AssessmentID
	}
	if out.ReviewDigest != "" {
		review = out.ReviewDigest
	}
	if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.policy_decisions (tenant_id, decision_id, instruction_id, action_revision, action_digest, route_id,
		policy_revision, assessment_id, context_digest, stage, outcome, effective_obligations, reasons, missing_checks, review_digest, decided_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
		tenant, out.DecisionID, f.InstructionID, f.ActionRevision, f.ActionDigest, pol.Route, pol.Revision, assessment, out.ContextDigest, stage,
		d.Outcome, obligations, reasons, missing, review, now); err != nil {
		return nil, err
	}
	if decisionInputs != nil {
		if err := decisionInputs(ctx, tx, tenant, out.DecisionID, pol, in); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// decisionInputs, when a build sets it, stores the exact inputs a persisted
// decision was evaluated on, in the decision's own transaction, so the
// decision can be re-evaluated offline (the flight recorder sets it).
var decisionInputs func(ctx context.Context, tx pgx.Tx, tenant, decisionID string, pol *activePolicy, in policy.Input) error

// policyGate applies a decision: "" allows; otherwise the deny reason and
// message evaluation returns (or admission raises). DENY is final.
// REQUIRE_APPROVAL is satisfied only by a current approval, from an entitled
// approver who is neither issuer nor actor, bound to the review digest of
// exactly these facts; a legacy bare approval does not satisfy it.
func (e *Engine) policyGate(ctx context.Context, tx pgx.Tx, tenant string, out *policyOutcome, f subjectFacts, m *mandateRow, actor string) (reason, msg string, err error) {
	switch out.Decision.Outcome {
	case policy.Allow:
		return "", "", nil
	case policy.Deny:
		return DenyPolicyDenied, fmt.Sprintf("policy %s denies this action: %s", out.Decision.PolicyVersion, strings.Join(out.Decision.Reasons, ", ")), nil
	}
	ap, err := latestApproval(ctx, tx, tenant, f.InstructionID, f.ActionRevision)
	if err != nil {
		return "", "", err
	}
	if ap == nil {
		return DenyApprovalRequired, fmt.Sprintf("REVIEW_BINDING_REQUIRED: policy %s requires an independent review of %s", out.Decision.PolicyVersion, strings.Join(out.Decision.Reasons, ", ")), nil
	}
	if r, m, err := approvalCurrent(ctx, tx, tenant, ap, f.ActionDigest, f.SupplierRevision, m, actor); err != nil || r != "" {
		return r, m, err
	}
	var bound string
	err = tx.QueryRow(ctx, `SELECT review_digest FROM steelmatter.approval_bindings WHERE tenant_id = $1 AND approval_id = $2`, tenant, ap.ApprovalID).Scan(&bound)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return DenyApprovalRequired, "REVIEW_BINDING_REQUIRED: the latest approval was not given against the review facts the policy requires; approve again with the review token", nil
	case err != nil:
		return "", "", err
	case bound != out.ReviewDigest:
		return DenyApprovalStale, "the review facts changed after the approval (assessment, policy or reasons); a fresh bound decision is required", nil
	}
	return "", "", nil
}

// recordAdmissionDecision names the decision an operation was admitted under.
func recordAdmissionDecision(ctx context.Context, tx pgx.Tx, tenant, opRef string, out *policyOutcome) error {
	if out == nil || out.DecisionID == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO steelmatter.admission_decisions (tenant_id, op_ref, decision_id) VALUES ($1, $2, $3)`, tenant, opRef, out.DecisionID)
	return err
}

// PolicyBindingRecord is the versioned binding carried in a DISPATCH_INTENT
// for the enabled profile, so recovery can show which decision admitted the
// operation even after an engine restore.
type PolicyBindingRecord struct {
	DecisionID    string   `json:"decision_id"`
	PolicyVersion string   `json:"policy_version"`
	Outcome       string   `json:"outcome"`
	AssessmentID  string   `json:"assessment_id,omitempty"`
	ContextDigest string   `json:"context_digest"`
	ReviewDigest  string   `json:"review_digest,omitempty"`
	Reasons       []string `json:"reasons"`
	Obligations   []string `json:"obligations"`
}

func (out *policyOutcome) binding() *PolicyBindingRecord {
	if out == nil || out.DecisionID == "" {
		return nil
	}
	return &PolicyBindingRecord{DecisionID: out.DecisionID, PolicyVersion: out.Decision.PolicyVersion, Outcome: out.Decision.Outcome,
		AssessmentID: out.Decision.AssessmentID, ContextDigest: out.ContextDigest, ReviewDigest: out.ReviewDigest,
		Reasons: out.Decision.Reasons, Obligations: out.Decision.Obligations}
}

func (b *PolicyBindingRecord) sameDecision(other *PolicyBindingRecord) bool {
	return b != nil && other != nil && b.DecisionID == other.DecisionID && b.PolicyVersion == other.PolicyVersion &&
		b.Outcome == other.Outcome && b.AssessmentID == other.AssessmentID && b.ContextDigest == other.ContextDigest &&
		b.ReviewDigest == other.ReviewDigest && slices.Equal(b.Reasons, other.Reasons) && slices.Equal(b.Obligations, other.Obligations)
}

// restoreAdmissionDecision re-appends, from an anchored intent, the decision
// an operation was admitted under when the engine database lacks it. The
// policy revision must still exist; otherwise the historic binding cannot be
// reconstructed and the rebuild is refused, leaving recovery fenced.
func restoreAdmissionDecision(ctx context.Context, tx pgx.Tx, tenant, opRef string, instructionID string, revision int64, digest string, b *PolicyBindingRecord) error {
	if b == nil {
		return nil
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.policy_decisions WHERE tenant_id = $1 AND decision_id = $2)`, tenant, b.DecisionID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		route, revText, ok := strings.Cut(b.PolicyVersion, "@")
		var policyRev int64
		if !ok {
			return fault("REVISION_STALE", "REBUILD_REFUSED POLICY_BINDING_INVALID: operation %s: anchored policy version %q", opRef, b.PolicyVersion)
		}
		if _, err := fmt.Sscan(revText, &policyRev); err != nil {
			return fault("REVISION_STALE", "REBUILD_REFUSED POLICY_BINDING_INVALID: operation %s: anchored policy version %q", opRef, b.PolicyVersion)
		}
		var have bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.policy_versions WHERE tenant_id = $1 AND route_id = $2 AND revision = $3)`,
			tenant, route, policyRev).Scan(&have); err != nil {
			return err
		}
		if !have {
			return fault("REVISION_STALE", "REBUILD_REFUSED POLICY_HISTORY_MISSING: operation %s was admitted under policy %s, which this database lacks", opRef, b.PolicyVersion)
		}
		var assessment, review any
		if b.AssessmentID != "" {
			var haveA bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.action_assessments WHERE tenant_id = $1 AND assessment_id = $2)`, tenant, b.AssessmentID).Scan(&haveA); err != nil {
				return err
			}
			if !haveA {
				return fault("REVISION_STALE", "REBUILD_REFUSED ASSESSMENT_HISTORY_MISSING: operation %s was admitted on assessment %s, which this database lacks", opRef, b.AssessmentID)
			}
			assessment = b.AssessmentID
		}
		if b.ReviewDigest != "" {
			review = b.ReviewDigest
		}
		reasons, _ := json.Marshal(orEmptyStrings(b.Reasons))
		obligations, _ := json.Marshal(orEmptyStrings(b.Obligations))
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.policy_decisions (tenant_id, decision_id, instruction_id, action_revision, action_digest, route_id,
			policy_revision, assessment_id, context_digest, stage, outcome, effective_obligations, reasons, missing_checks, review_digest, decided_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'RECOVERED', $10, $11, $12, '[]', $13, clock_timestamp())`,
			tenant, b.DecisionID, instructionID, revision, digest, route, policyRev, assessment, b.ContextDigest, b.Outcome, obligations, reasons, review); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO steelmatter.admission_decisions (tenant_id, op_ref, decision_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, tenant, opRef, b.DecisionID)
	return err
}

func orEmptyStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ---- review token ----

// Review tokens are opaque to clients: "<policy version>:<review digest>".
// They carry no secret; the server recomputes the digest from current facts.
func reviewToken(out *policyOutcome) string {
	if out == nil || out.ReviewDigest == "" {
		return ""
	}
	return out.Decision.PolicyVersion + ":" + out.ReviewDigest
}

func parseReviewToken(tok string) (version, digest string, ok bool) {
	i := strings.LastIndex(tok, ":")
	if i < 1 || i+1 >= len(tok) {
		return "", "", false
	}
	version, digest = tok[:i], tok[i+1:]
	if len(digest) != 64 || !sha256Hex(digest) {
		return "", "", false
	}
	return version, digest, true
}

func sha256Hex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return len(s) == 64
}

// PolicyView is the policy section of the review and detail views.
type PolicyView struct {
	PolicyVersion string   `json:"policy_version"`
	Outcome       string   `json:"outcome"`
	Reasons       []string `json:"reasons"`
	Obligations   []string `json:"obligations"`
	MissingChecks []string `json:"missing_checks"`
	AssessmentID  string   `json:"assessment_id,omitempty"`
	ContextDigest string   `json:"context_digest"`
	ExpiresAt     string   `json:"expires_at,omitempty"`
	DecisionID    string   `json:"decision_id,omitempty"`
	// ReviewToken is present for an entitled approver when the decision
	// carries a review obligation; it is sent back with the approval.
	ReviewToken string `json:"review_token,omitempty"`
	// ShadowAssessmentID names the latest assessment when it is a SHADOW
	// one. A shadow finding is displayed (GET /v1/assessments/{id}) and
	// never changes the decision, which does not consume it.
	ShadowAssessmentID string `json:"shadow_assessment_id,omitempty"`
}

func policyViewOf(out *policyOutcome, withToken bool) *PolicyView {
	if out == nil {
		return nil
	}
	v := &PolicyView{PolicyVersion: out.Decision.PolicyVersion, Outcome: out.Decision.Outcome, Reasons: orEmptyStrings(out.Decision.Reasons),
		Obligations: orEmptyStrings(out.Decision.Obligations), MissingChecks: orEmptyStrings(out.Decision.MissingChecks),
		AssessmentID: out.Decision.AssessmentID, ContextDigest: out.ContextDigest, DecisionID: out.DecisionID,
		ShadowAssessmentID: out.ShadowAssessmentID}
	if out.ExpiresAt != nil {
		v.ExpiresAt = ts(*out.ExpiresAt)
	}
	if withToken {
		v.ReviewToken = reviewToken(out)
	}
	return v
}

// ---- publication ----

// PublishPolicyRequest is an administrator's new revision for the route.
type PublishPolicyRequest struct {
	RouteID          string
	ExpectedRevision int64 // the revision currently active; 0 when none
	Rules            json.RawMessage
	Reason           string
}

// PolicyVersionView is one revision as stored.
type PolicyVersionView struct {
	RouteID          string          `json:"route_id"`
	Revision         int64           `json:"revision"`
	PreviousRevision int64           `json:"previous_revision"`
	Rules            json.RawMessage `json:"rules"`
	RulesDigest      string          `json:"rules_digest"`
	IssuedBy         string          `json:"issued_by"`
	Reason           string          `json:"reason,omitempty"`
	EffectiveAt      string          `json:"effective_at"`
	Active           bool            `json:"active"`
}

func (e *Engine) policyAdministrator(ctx context.Context, q querier, tenant, principal string) (bool, error) {
	var ok bool
	err := q.QueryRow(ctx, `SELECT a.enabled AND p.enabled AND p.tenant_id = a.tenant_id FROM steelmatter.policy_administrators a
		JOIN steelmatter.principals p ON p.principal_id = a.principal WHERE a.tenant_id = $1 AND a.principal = $2`, tenant, principal).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return ok, err
}

// PublishPolicy appends an immutable revision and moves the active pointer
// in one transaction, under the same guard decisions take. The caller must
// name the revision it expects to replace; a stale expectation conflicts. A
// repeat of the publication that produced the active revision (same rules,
// same expectation) returns it unchanged.
func (e *Engine) PublishPolicy(ctx context.Context, p auth.Principal, r PublishPolicyRequest) (*PolicyVersionView, bool, error) {
	if err := e.publisher(p, r.RouteID); err != nil {
		return nil, false, err
	}
	rules, err := policy.Parse(r.Rules)
	if err != nil {
		return nil, false, fault("SCHEMA_VIOLATION", "%s", err.Error())
	}
	canonical, digest, err := canonicalRules(rules)
	if err != nil {
		return nil, false, err
	}
	return e.publish(ctx, p, r.RouteID, r.ExpectedRevision, r.Reason, func(_ context.Context, _ pgx.Tx, cur *activePolicy) (*publication, error) {
		pub := &publication{Canonical: canonical, Digest: digest}
		if cur != nil && r.ExpectedRevision == cur.Pointer-1 && cur.PointerDigest == digest {
			pub.Existing = cur.Pointer
		}
		return pub, nil
	})
}

// publisher checks what can be checked before the transaction: the
// deployment serves the tenant and the route, and the principal kind may
// hold policy administration rights at all.
func (e *Engine) publisher(p auth.Principal, route string) error {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return err
	}
	if p.Kind != auth.Owner && p.Kind != auth.Operator {
		return fault("FORBIDDEN", "only an entitled policy administrator publishes policy")
	}
	if route != e.routeID() {
		return fault("ADAPTER_UNSUPPORTED", "route %s is not served by this deployment", route)
	}
	return nil
}

// canonicalRules returns the stored bytes and digest of a rule set.
func canonicalRules(rules policy.Rules) ([]byte, string, error) {
	canonical, err := contract.Canonicalize(mustJSON(rules))
	if err != nil {
		return nil, "", err
	}
	digest, err := policy.Digest(rules)
	if err != nil {
		return nil, "", err
	}
	return canonical, digest, nil
}

// publication is what one publication appends, decided under the guard.
type publication struct {
	// Existing, when positive, is the revision this same request already
	// produced: it is returned and nothing is appended.
	Existing  int64
	Canonical []byte
	Digest    string
	// After runs in the same transaction once the revision and the pointer
	// are written.
	After func(ctx context.Context, tx pgx.Tx, previous, next int64, now time.Time) error
	// Event adds members to the policy.published outbox payload.
	Event map[string]any
}

// publish is the one publication transaction: entitlement, the route's
// advisory lock, the guard FOR UPDATE, the expected revision, the appended
// revision, the pointer, the audit row and the outbox event. plan runs under
// the guard and says what to append.
func (e *Engine) publish(ctx context.Context, p auth.Principal, route string, expected int64, reasonText string,
	plan func(ctx context.Context, tx pgx.Tx, cur *activePolicy) (*publication, error)) (*PolicyVersionView, bool, error) {
	var view *PolicyVersionView
	created := false
	err := e.inTx(ctx, "", func(tx pgx.Tx) error {
		view, created = nil, false
		ok, err := e.policyAdministrator(ctx, tx, p.Tenant, p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault("FORBIDDEN", "principal holds no policy administration rights in this tenant")
		}
		// Serialise publications for the route whether or not a pointer row
		// exists yet, then take the guard itself.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('steelmatter.policy:' || $1 || ':' || $2, 0))`, p.Tenant, route); err != nil {
			return err
		}
		cur, err := e.policyGuard(ctx, tx, p.Tenant, "FOR UPDATE")
		if err != nil {
			return err
		}
		var current int64
		if cur != nil {
			current = cur.Pointer
		}
		pub, err := plan(ctx, tx, cur)
		if err != nil {
			return err
		}
		if pub.Existing > 0 {
			view, err = e.loadPolicyVersion(ctx, tx, p.Tenant, route, pub.Existing, pub.Existing == current)
			return err
		}
		if expected != current {
			return fault("REVISION_STALE", "policy revision %d is active; the publication expected %d", current, expected)
		}
		next := current + 1
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		var reason any
		if reasonText != "" {
			reason = reasonText
		}
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.policy_versions (tenant_id, route_id, revision, rules, rules_digest, issued_by, reason, effective_at)
			VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8)`, p.Tenant, route, next, string(pub.Canonical), pub.Digest, p.ID, reason, now); err != nil {
			return err
		}
		if cur == nil {
			if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.active_policy (tenant_id, route_id, revision, updated_at) VALUES ($1, $2, $3, $4)`,
				p.Tenant, route, next, now); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `UPDATE steelmatter.active_policy SET revision = $3, updated_at = $4 WHERE tenant_id = $1 AND route_id = $2`,
			p.Tenant, route, next, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.policy_audit (tenant_id, audit_id, route_id, previous_revision, revision, actor, reason, recorded_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, p.Tenant, newID("pa"), route, current, next, p.ID, reason, now); err != nil {
			return err
		}
		event := map[string]any{"route_id": route, "previous_revision": current, "revision": next, "rules_digest": pub.Digest, "actor": p.ID}
		for k, v := range pub.Event {
			event[k] = v
		}
		payload, _ := json.Marshal(event)
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.outbox (event_id, tenant_id, event_type, aggregate_id, payload, created_at)
			VALUES ($1, $2, 'policy.published', $3, $4, $5)`, newID("evt"), p.Tenant, fmt.Sprintf("%s@%d", route, next), payload, now); err != nil {
			return err
		}
		if pub.After != nil {
			if err := pub.After(ctx, tx, current, next, now); err != nil {
				return err
			}
		}
		created = true
		view, err = e.loadPolicyVersion(ctx, tx, p.Tenant, route, next, true)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	return view, created, nil
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func (e *Engine) loadPolicyVersion(ctx context.Context, q querier, tenant, route string, revision int64, active bool) (*PolicyVersionView, error) {
	var v PolicyVersionView
	var reason *string
	var effective time.Time
	err := q.QueryRow(ctx, `SELECT v.route_id, v.revision, v.rules, v.rules_digest, v.issued_by, v.reason, v.effective_at,
		COALESCE((SELECT a.previous_revision FROM steelmatter.policy_audit a WHERE a.tenant_id = v.tenant_id AND a.route_id = v.route_id AND a.revision = v.revision LIMIT 1), 0)
		FROM steelmatter.policy_versions v WHERE v.tenant_id = $1 AND v.route_id = $2 AND v.revision = $3`, tenant, route, revision).
		Scan(&v.RouteID, &v.Revision, &v.Rules, &v.RulesDigest, &v.IssuedBy, &reason, &effective, &v.PreviousRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fault("NOT_FOUND", "policy not found")
	}
	if err != nil {
		return nil, err
	}
	if reason != nil {
		v.Reason = *reason
	}
	v.EffectiveAt, v.Active = ts(effective), active
	return &v, nil
}

// GetPolicy returns the route's active policy revision to an owner, operator,
// observer or assessor of the tenant; NOT_FOUND when none is active.
func (e *Engine) GetPolicy(ctx context.Context, p auth.Principal, route string) (*PolicyVersionView, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, err
	}
	switch p.Kind {
	case auth.Owner, auth.Operator, auth.Observer, auth.Assessor:
	default:
		return nil, fault("FORBIDDEN", "principal kind %s may not read policy", p.Kind)
	}
	if route != e.routeID() {
		return nil, fault("NOT_FOUND", "policy not found")
	}
	var view *PolicyVersionView
	err := e.readSnapshot(ctx, func(tx pgx.Tx) error {
		cur, err := e.policyGuard(ctx, tx, p.Tenant, "")
		if err != nil {
			return err
		}
		if cur == nil {
			return fault("NOT_FOUND", "policy not found")
		}
		view, err = e.loadPolicyVersion(ctx, tx, p.Tenant, route, cur.Pointer, true)
		return err
	})
	if err != nil {
		return nil, err
	}
	return view, nil
}

// ---- assessment ingestion ----

// AssessmentSubmission is the trusted producer's finding set for one exact
// action. Everything is bound: tenant from authentication, the subject by
// instruction, revision and digest, the context by digest, the profile and
// mode as reported.
type AssessmentSubmission struct {
	AssessmentID   string
	InstructionID  string
	ActionRevision int64
	ActionDigest   string
	RouteID        string
	ContextDigest  string
	ProfileVersion string
	Mode           string
	RunStatus      string
	ObservedAt     string
	ExpiresAt      string
	Checks         map[string]policy.CheckResult
}

// AssessmentReceipt is returned to the producer.
type AssessmentReceipt struct {
	AssessmentID   string `json:"assessment_id"`
	InstructionID  string `json:"instruction_id"`
	ActionRevision int64  `json:"action_revision"`
	ContentDigest  string `json:"content_digest"`
	RecordedAt     string `json:"recorded_at"`
	// SubjectMatches says whether the submission names the subject's current
	// action digest and context; a mismatch is stored (as evidence) but can
	// never satisfy a policy.
	SubjectMatches bool `json:"subject_matches"`
}

// SubmitAssessment records a producer's assessment. Same ID and same bytes
// returns the stored receipt (200); same ID with different content is
// ASSESSMENT_CONFLICT (409). Only an ASSESSOR principal of the tenant may
// submit, and only for this deployment's route.
func (e *Engine) SubmitAssessment(ctx context.Context, p auth.Principal, s AssessmentSubmission) (*AssessmentReceipt, bool, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, false, err
	}
	if p.Kind != auth.Assessor {
		return nil, false, fault("FORBIDDEN", "only the risk service's assessor identity submits assessments")
	}
	if s.RouteID != e.routeID() {
		return nil, false, fault("ADAPTER_UNSUPPORTED", "route %s is not served by this deployment", s.RouteID)
	}
	observed, err := contract.ParseTimestamp(s.ObservedAt)
	if err != nil {
		return nil, false, fault("INVALID_TIMESTAMP", "observed_at: %v", err)
	}
	expires, err := contract.ParseTimestamp(s.ExpiresAt)
	if err != nil {
		return nil, false, fault("INVALID_TIMESTAMP", "expires_at: %v", err)
	}
	if !expires.After(observed) {
		return nil, false, fault("INVALID_TIME_RANGE", "expires_at must be after observed_at")
	}
	checks := s.Checks
	if checks == nil {
		checks = map[string]policy.CheckResult{}
	}
	for name, c := range checks {
		switch c.Status {
		case policy.CheckPass, policy.CheckFail, policy.CheckUnavailable:
		default:
			return nil, false, fault("SCHEMA_VIOLATION", "check %s status must be PASS, FAIL or UNAVAILABLE", name)
		}
	}
	content := map[string]any{"assessment_id": s.AssessmentID, "instruction_id": s.InstructionID, "action_revision": s.ActionRevision,
		"action_digest": s.ActionDigest, "route_id": s.RouteID, "context_digest": s.ContextDigest, "profile_version": s.ProfileVersion,
		"mode": s.Mode, "run_status": s.RunStatus, "observed_at": ts(observed), "expires_at": ts(expires), "checks": checks}
	canonical, err := contract.Canonicalize(mustJSON(content))
	if err != nil {
		return nil, false, err
	}
	sum := sha256.Sum256(canonical)
	contentDigest := hex.EncodeToString(sum[:])
	checksJSON := mustJSON(checks)

	var receipt *AssessmentReceipt
	created := false
	err = e.inTx(ctx, "", func(tx pgx.Tx) error {
		receipt, created = nil, false
		// The subject must exist in this tenant; a producer learns nothing
		// about other tenants' instructions.
		var digest, supplier, delivery string
		var canonicalAction []byte
		var supplierRev int64
		err := tx.QueryRow(ctx, `SELECT action_digest, supplier_id, supplier_revision, delivery_id, action_canonical FROM steelmatter.action_revisions
			WHERE tenant_id = $1 AND instruction_id = $2 AND action_revision = $3`, p.Tenant, s.InstructionID, s.ActionRevision).
			Scan(&digest, &supplier, &supplierRev, &delivery, &canonicalAction)
		if errors.Is(err, pgx.ErrNoRows) {
			return fault("NOT_FOUND", "instruction revision not found")
		}
		if err != nil {
			return err
		}
		var liveRev int64
		if err := tx.QueryRow(ctx, `SELECT revision FROM target.suppliers WHERE tenant_id = $1 AND supplier_id = $2`, p.Tenant, supplier).Scan(&liveRev); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		f, err := factsFromAction(canonicalAction, digest, liveRev)
		if err != nil {
			return err
		}
		matches := digest == s.ActionDigest && contextDigest(f) == s.ContextDigest
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO steelmatter.action_assessments (tenant_id, assessment_id, instruction_id, action_revision, action_digest, route_id,
			context_digest, profile_version, mode, run_status, observed_at, expires_at, check_results, content_digest, producer_id, recorded_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14, $15, $16)`,
			p.Tenant, s.AssessmentID, s.InstructionID, s.ActionRevision, s.ActionDigest, s.RouteID, s.ContextDigest, s.ProfileVersion, s.Mode, s.RunStatus,
			observed, expires, string(checksJSON), contentDigest, p.ID, now)
		if isUnique(err, "") {
			// A savepoint is not needed: inTx retries only on serialization
			// failures, and the unique violation aborted this transaction, so
			// read the stored row in a fresh transaction below.
			return errAssessmentExists
		}
		if err != nil {
			return err
		}
		created = true
		receipt = &AssessmentReceipt{AssessmentID: s.AssessmentID, InstructionID: s.InstructionID, ActionRevision: s.ActionRevision,
			ContentDigest: contentDigest, RecordedAt: ts(now), SubjectMatches: matches}
		return nil
	})
	if errors.Is(err, errAssessmentExists) {
		var stored AssessmentReceipt
		var storedDigest, storedDigestAction, storedContext string
		var recorded time.Time
		if err := e.Pool.QueryRow(ctx, `SELECT content_digest, instruction_id, action_revision, recorded_at, action_digest, context_digest FROM steelmatter.action_assessments
			WHERE tenant_id = $1 AND assessment_id = $2`, p.Tenant, s.AssessmentID).
			Scan(&storedDigest, &stored.InstructionID, &stored.ActionRevision, &recorded, &storedDigestAction, &storedContext); err != nil {
			return nil, false, unavailable(err)
		}
		if storedDigest != contentDigest {
			return nil, false, fault("ASSESSMENT_CONFLICT", "assessment %s was already recorded with different content", s.AssessmentID)
		}
		stored.AssessmentID, stored.ContentDigest, stored.RecordedAt = s.AssessmentID, storedDigest, ts(recorded)
		stored.SubjectMatches = true // the same content was accepted before; the receipt does not re-judge it
		return &stored, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return receipt, created, nil
}

// AssessmentCheck is one named check of a stored assessment.
type AssessmentCheck struct {
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	ReasonCodes []string `json:"reason_codes,omitempty"`
}

// AssessmentView is GET /v1/assessments/{assessment_id}: one assessment as
// its producer recorded it, including a SHADOW one no decision consumes.
type AssessmentView struct {
	AssessmentID   string            `json:"assessment_id"`
	InstructionID  string            `json:"instruction_id"`
	ActionRevision int64             `json:"action_revision"`
	ActionDigest   string            `json:"action_digest"`
	RouteID        string            `json:"route_id"`
	ContextDigest  string            `json:"context_digest"`
	ProfileVersion string            `json:"profile_version"`
	Mode           string            `json:"mode"`
	RunStatus      string            `json:"run_status"`
	ObservedAt     string            `json:"observed_at"`
	ExpiresAt      string            `json:"expires_at"`
	RecordedAt     string            `json:"recorded_at"`
	Checks         []AssessmentCheck `json:"checks"`
	ProducerID     string            `json:"producer_id"`
}

// GetAssessment returns one recorded assessment of the caller's tenant, in
// a read-only snapshot. Owner, operator, observer and assessor may read it.
// Another tenant's assessment and an unknown ID give the same NOT_FOUND.
// Reading changes nothing: a shadow finding is displayed, never applied.
func (e *Engine) GetAssessment(ctx context.Context, p auth.Principal, id string) (*AssessmentView, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, err
	}
	switch p.Kind {
	case auth.Owner, auth.Operator, auth.Observer, auth.Assessor:
	default:
		return nil, fault("FORBIDDEN", "principal kind %s may not read assessments", p.Kind)
	}
	var v AssessmentView
	err := e.readSnapshot(ctx, func(tx pgx.Tx) error {
		var observed, expires, recorded time.Time
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT assessment_id, instruction_id, action_revision, action_digest, route_id, context_digest, profile_version, mode,
			run_status, observed_at, expires_at, recorded_at, check_results, producer_id FROM steelmatter.action_assessments
			WHERE tenant_id = $1 AND assessment_id = $2`, p.Tenant, id).
			Scan(&v.AssessmentID, &v.InstructionID, &v.ActionRevision, &v.ActionDigest, &v.RouteID, &v.ContextDigest, &v.ProfileVersion, &v.Mode,
				&v.RunStatus, &observed, &expires, &recorded, &raw, &v.ProducerID)
		if errors.Is(err, pgx.ErrNoRows) {
			return fault("NOT_FOUND", "assessment not found")
		}
		if err != nil {
			return err
		}
		v.ObservedAt, v.ExpiresAt, v.RecordedAt = ts(observed), ts(expires), ts(recorded)
		checks := map[string]policy.CheckResult{}
		if err := json.Unmarshal(raw, &checks); err != nil {
			return fmt.Errorf("assessment %s: stored checks: %w", id, err)
		}
		v.Checks = make([]AssessmentCheck, 0, len(checks))
		for name, c := range checks {
			v.Checks = append(v.Checks, AssessmentCheck{Name: name, Status: c.Status, ReasonCodes: c.ReasonCodes})
		}
		slices.SortFunc(v.Checks, func(a, b AssessmentCheck) int { return strings.Compare(a.Name, b.Name) })
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// errAssessmentExists is a Fault so inTx returns it unchanged; the caller
// then reads the stored row to decide between a repeat and a conflict.
var errAssessmentExists = &Fault{Code: "ASSESSMENT_CONFLICT", Message: "assessment exists"}

// ---- approvals: shared helpers used by the baseline threshold check and the policy gate ----

type approvalRow struct {
	ApprovalID       string
	ActionDigest     string
	SupplierRevision int64
	MandateRevision  int64
	ControlEpoch     int64
	Approver         string
	Decision         string
	Issuer           string
}

func latestApproval(ctx context.Context, tx pgx.Tx, tenant, instructionID string, revision int64) (*approvalRow, error) {
	var a approvalRow
	err := tx.QueryRow(ctx, `SELECT a.approval_id, a.action_digest, a.supplier_revision, a.mandate_revision, a.control_epoch, a.approver_principal, a.decision,
		i.issuer_principal
		FROM steelmatter.approvals a JOIN steelmatter.instructions i ON i.tenant_id = a.tenant_id AND i.instruction_id = a.instruction_id
		WHERE a.tenant_id = $1 AND a.instruction_id = $2 AND a.action_revision = $3
		ORDER BY a.decided_at DESC, a.approval_id DESC LIMIT 1`, tenant, instructionID, revision).
		Scan(&a.ApprovalID, &a.ActionDigest, &a.SupplierRevision, &a.MandateRevision, &a.ControlEpoch, &a.Approver, &a.Decision, &a.Issuer)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// approvalCurrent reports whether the latest decision still authorises the
// exact action: approved, by a separated approver who still holds rights,
// for the current digest, supplier revision, mandate revision and epoch.
func approvalCurrent(ctx context.Context, tx pgx.Tx, tenant string, a *approvalRow, actionDigest string, liveSupplierRev int64, m *mandateRow, actor string) (reason, msg string, err error) {
	if a.Decision != ApprovalApproved {
		return DenyApprovalRequired, "the latest decision rejected this action; a fresh approval is required", nil
	}
	if a.Approver == a.Issuer || a.Approver == actor {
		return DenyApprovalRequired, "separation of duties: the approval was given by the issuer or actor", nil
	}
	switch {
	case a.ActionDigest != actionDigest:
		return DenyApprovalStale, "the approval was given for another action digest; a fresh decision is required", nil
	case a.SupplierRevision != liveSupplierRev:
		return DenyApprovalStale, "the protected supplier changed after the approval; a fresh decision is required", nil
	case a.MandateRevision != m.Revision || a.ControlEpoch != m.Epoch:
		return DenyApprovalStale, "the mandate changed after the approval; a fresh decision is required", nil
	}
	// The policy route reaches this without approvalDenial: order it too.
	if err := shareApprovalConfig(ctx, tx); err != nil {
		return "", "", err
	}
	entitled, err := approverEntitled(ctx, tx, tenant, a.Approver)
	if err != nil {
		return "", "", err
	}
	if !entitled {
		return DenyApprovalStale, "the approver no longer holds approval rights; a fresh decision is required", nil
	}
	return "", "", nil
}
