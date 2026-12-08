package engine

// Module 1 read projections for Module 2 (engineering build §5A). These are
// read-only views over the authoritative records: the instruction review
// view an approver sees before deciding, the dispatch detail an operator
// investigates, and a paginated dispatch list. They advertise permitted
// actions as a convenience; every mutation endpoint recomputes eligibility
// itself, so a stale or forged view can never authorise anything.
//
// Each view is read in one REPEATABLE READ, READ ONLY transaction so the
// values shown together are contemporaneous (as_of is the database clock at
// that snapshot). Nothing here takes row locks or writes.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/anchor"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/policy"
)

// Approval obligation states shown by the review view (constitution,
// lifecycle table: NOT_REQUIRED, PENDING, APPROVED, REJECTED, STALE).
const (
	ApprovalNotRequired = "NOT_REQUIRED"
	ApprovalPending     = "PENDING"
	ApprovalStale       = "STALE"
)

// Reservation states shown by the review and detail views.
const (
	ReservationNone     = "NONE"
	ReservationHeld     = "HELD"
	ReservationConsumed = "CONSUMED"
	ReservationReleased = "RELEASED"
)

// Reconciliation case states shown by the detail view.
const (
	ReconciliationNotNeeded     = "NOT_NEEDED"
	ReconciliationPending       = "PENDING"
	ReconciliationInvestigating = "INVESTIGATING"
	ReconciliationResolved      = "RESOLVED"
)

// Permitted actions and commands advertised by the views.
const (
	ActionApprove  = "APPROVE"
	ActionReject   = "REJECT"
	ActionWithdraw = "WITHDRAW"
	ActionEvaluate = "EVALUATE"
	ActionAmend    = "AMEND"

	CommandSettle        = "SETTLE"
	CommandRecordFinding = "RECORD_FINDING"
	CommandPrepareRepair = "PREPARE_REPAIR"
	CommandReviewRepair  = "REVIEW_REPAIR"
	CommandConfirmRepair = "CONFIRM_REPAIR"
)

// MaterialView is the readable material action: what a person must see
// before approving. The digest is supporting evidence, not the explanation.
type MaterialView struct {
	// Kind is the action kind (Module 1 §5E); purchase_order.issue for a
	// purchase. Restart carries the material of a service.restart, whose
	// purchase fields below are then empty and amount_minor is 0.
	Kind    string                  `json:"kind"`
	Restart *contract.RestartAction `json:"restart,omitempty"`
	// Material carries the fields of an action profile kind (a software
	// deployment and the other destination profiles), envelope excluded.
	Material           map[string]any  `json:"material,omitempty"`
	Operation          string          `json:"operation"`
	SupplierID         string          `json:"supplier_id,omitempty"`
	SupplierRevision   int64           `json:"supplier_revision,omitempty"`
	DeliveryID         string          `json:"delivery_id,omitempty"`
	DeliveryRevision   *int64          `json:"delivery_revision,omitempty"`
	Currency           string          `json:"currency"`
	Lines              []contract.Line `json:"lines"`
	AmountUntaxedMinor *int64          `json:"amount_untaxed_minor,omitempty"`
	TaxMinor           *int64          `json:"tax_minor,omitempty"`
	AmountMinor        int64           `json:"amount_minor"`
}

// materialView projects a stored action of any kind.
func materialView(m *material) MaterialView {
	if a := m.Purchase; a != nil {
		v := MaterialView{Kind: m.Kind, Operation: a.Operation, SupplierID: a.SupplierID, SupplierRevision: a.SupplierRevision, DeliveryID: a.DeliveryID,
			DeliveryRevision: a.DeliveryRevision, Currency: a.Currency, Lines: a.Lines, AmountUntaxedMinor: a.AmountUntaxedMinor, TaxMinor: a.TaxMinor,
			AmountMinor: a.AmountMinor}
		if v.Lines == nil {
			v.Lines = []contract.Line{}
		}
		return v
	}
	v := MaterialView{Kind: m.Kind, Restart: m.Restart, Operation: m.Kind, Currency: m.Currency, Lines: []contract.Line{}, AmountMinor: m.AmountMinor}
	if m.Profile != nil {
		v.Material = map[string]any{}
		for _, f := range m.Profile.Profile.MaterialFields() {
			if val, ok := m.Profile.Fields[f]; ok {
				v.Material[f] = val
			}
		}
	}
	return v
}

// ApprovalObligationView says whether the tenant's policy requires a human
// decision for this action and where that decision stands.
type ApprovalObligationView struct {
	Required       bool   `json:"required"`
	ThresholdMinor *int64 `json:"threshold_minor,omitempty"`
	State          string `json:"state"`
	Reason         string `json:"reason,omitempty"`
}

// DecisionView is the latest recorded approval decision with its binding.
type DecisionView struct {
	ApprovalID       string `json:"approval_id"`
	Decision         string `json:"decision"`
	ApproverID       string `json:"approver_id"`
	ActionDigest     string `json:"action_digest"`
	SupplierRevision int64  `json:"supplier_revision"`
	MandateRevision  int64  `json:"mandate_revision"`
	ControlEpoch     int64  `json:"control_epoch"`
	DecidedAt        string `json:"decided_at"`
	Note             string `json:"note,omitempty"`
}

// ReservationView is this operation's own allocation, never the mandate's
// total: a mandate-level unresolved total includes other orders.
type ReservationView struct {
	State       string `json:"state"`
	AmountMinor int64  `json:"amount_minor"`
	Unit        string `json:"unit"`
	PermitID    string `json:"permit_id,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
}

// ReviewView is GET /v1/instructions/{instruction_id}/review.
type ReviewView struct {
	InstructionID  string `json:"instruction_id"`
	SourceSystem   string `json:"source_system,omitempty"`
	SourceRecordID string `json:"source_record_id,omitempty"`
	MandateID      string `json:"mandate_id"`
	ActorID        string `json:"actor_id"`
	ActionRevision int64  `json:"action_revision"`
	ActionDigest   string `json:"action_digest"`
	// Status is OPEN, COMMITTED or SUPERSEDED, as GET instruction reports.
	Status          string                 `json:"status"`
	Material        MaterialView           `json:"material"`
	Currency        string                 `json:"currency"`
	AmountMinor     int64                  `json:"amount_minor"`
	Approval        ApprovalObligationView `json:"approval"`
	LatestDecision  *DecisionView          `json:"latest_decision,omitempty"`
	Reservation     ReservationView        `json:"reservation"`
	Execution       string                 `json:"execution"`
	PermittedAction []string               `json:"permitted_actions"`
	// Policy is the active policy's decision as evaluation would take it
	// now (Module 1 §5B); absent when no policy is active for the route.
	Policy *PolicyView `json:"policy,omitempty"`
	// ReversesOpRef is the earlier operation this instruction reverses, so a
	// person approving a rollback sees what it undoes; absent otherwise.
	ReversesOpRef string `json:"reverses_op_ref,omitempty"`
	AsOf          string `json:"as_of"`
}

// reviewRole is how the caller is entitled to the review view.
type reviewRole string

const (
	roleNone     reviewRole = ""
	roleIssuer   reviewRole = "ISSUER"
	roleActor    reviewRole = "ACTOR"
	roleOwner    reviewRole = "OWNER"
	roleApprover reviewRole = "APPROVER"
	roleAssessor reviewRole = "ASSESSOR" // the risk service reads the subject it assesses
)

// ReviewInstruction returns the review view. The tenant must match. Callers:
// an approver with current approval rights (operator or owner), the mandate
// owner, the entitled issuer of the source system and the assigned actor.
// Observers can never review (403); anyone else gets the same answer as for
// an absent instruction. The actor sees no source fields.
func (e *Engine) ReviewInstruction(ctx context.Context, p auth.Principal, id string) (*ReviewView, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, err
	}
	if p.Kind == auth.Observer {
		return nil, fault("FORBIDDEN", "principal kind OBSERVER cannot review instructions")
	}
	var v *ReviewView
	err := e.readSnapshot(ctx, func(tx pgx.Tx) error {
		pol, err := e.policyGuard(ctx, tx, p.Tenant, "")
		if err != nil {
			return err
		}
		var mandateID, actor, issuer, source, record, supersededBy string
		var current int64
		err = tx.QueryRow(ctx, `SELECT mandate_id, actor_id, issuer_principal, source_system, source_record_id, current_revision, COALESCE(superseded_by, '')
			FROM steelmatter.instructions WHERE tenant_id = $1 AND instruction_id = $2`, p.Tenant, id).
			Scan(&mandateID, &actor, &issuer, &source, &record, &current, &supersededBy)
		if errors.Is(err, pgx.ErrNoRows) {
			return fault("NOT_FOUND", "instruction not found")
		}
		if err != nil {
			return err
		}
		m, err := lockMandate(ctx, tx, p.Tenant, mandateID, "")
		if err != nil {
			return err
		}
		role, err := e.reviewRole(ctx, tx, p, m, actor, source)
		if err != nil {
			return err
		}
		if role == roleNone {
			return fault("NOT_FOUND", "instruction not found")
		}
		var aStatus, digest, supplier string
		var canonical []byte
		var supplierRev, amount int64
		if err := tx.QueryRow(ctx, `SELECT status, action_canonical, action_digest, supplier_id, supplier_revision, amount_minor
			FROM steelmatter.action_revisions WHERE tenant_id = $1 AND instruction_id = $2 AND action_revision = $3`,
			p.Tenant, id, current).Scan(&aStatus, &canonical, &digest, &supplier, &supplierRev, &amount); err != nil {
			return err
		}
		mat, err := parseMaterial(canonical)
		if err != nil {
			return fmt.Errorf("instruction %s: %w", id, err)
		}
		v = &ReviewView{InstructionID: id, MandateID: mandateID, ActorID: actor, ActionRevision: current, ActionDigest: digest,
			Status: "OPEN", Currency: mat.Currency, AmountMinor: amount, PermittedAction: []string{}, Material: materialView(mat)}
		if v.Material.Lines == nil {
			v.Material.Lines = []contract.Line{}
		}
		if role != roleActor && role != roleAssessor {
			v.SourceSystem, v.SourceRecordID = source, record
		}
		switch {
		case supersededBy != "":
			v.Status = "SUPERSEDED"
		case aStatus == "COMMITTED":
			v.Status = "COMMITTED"
		}
		if reversalOf != nil {
			if v.ReversesOpRef, err = reversalOf(ctx, tx, p.Tenant, id); err != nil {
				return err
			}
		}
		// The live protected supplier revision, read without a lock.
		var liveSupplierRev int64
		if err := tx.QueryRow(ctx, `SELECT revision FROM target.suppliers WHERE tenant_id = $1 AND supplier_id = $2`, p.Tenant, supplier).
			Scan(&liveSupplierRev); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := e.approvalView(ctx, tx, p.Tenant, id, current, digest, amount, liveSupplierRev, m, actor, v); err != nil {
			return err
		}
		if err := reservationView(ctx, tx, p.Tenant, id, current, &v.Reservation); err != nil {
			return err
		}
		v.Reservation.Unit = mat.Currency
		if v.Execution, err = e.executionFor(ctx, tx, p.Tenant, id); err != nil {
			return err
		}
		entitledApprover := role == roleApprover
		if role == roleOwner {
			// The mandate owner may also hold approval rights.
			if entitledApprover, err = approverEntitled(ctx, tx, p.Tenant, p.ID); err != nil {
				return err
			}
		}
		open := v.Status == "OPEN"
		separated := p.ID != issuer && p.ID != actor
		if pol != nil {
			f, err := factsFromAction(canonical, digest, liveSupplierRev)
			if err != nil {
				return err
			}
			out, err := e.decidePolicy(ctx, tx, p.Tenant, pol, f, stageEvaluation, false)
			if err != nil {
				return err
			}
			v.Policy = policyViewOf(out, entitledApprover && separated)
			if out.Decision.Outcome == policy.Deny {
				v.PermittedAction = []string{} // nothing a person can do admits a denied action
				if role == roleIssuer && open {
					v.PermittedAction = append(v.PermittedAction, ActionAmend)
				}
				return asOf(ctx, tx, &v.AsOf)
			}
			if out.Decision.Outcome == policy.RequireApproval && v.Approval.State == ApprovalNotRequired {
				v.Approval = ApprovalObligationView{Required: true, State: ApprovalPending, Reason: "policy " + out.Decision.PolicyVersion + " requires an independent review"}
				if reason, msg, err := e.policyGate(ctx, tx, p.Tenant, out, f, m, actor); err != nil {
					return err
				} else if reason == "" {
					v.Approval.State, v.Approval.Reason = ApprovalApproved, ""
				} else if reason == DenyApprovalStale {
					v.Approval.State, v.Approval.Reason = ApprovalStale, msg
				} else {
					v.Approval.Reason = msg
				}
			}
		}
		if entitledApprover && separated && open && liveSupplierRev == supplierRev && m.Status == "ACTIVE" {
			if v.LatestDecision == nil || v.LatestDecision.Decision != ApprovalApproved || v.Approval.State != ApprovalApproved {
				v.PermittedAction = append(v.PermittedAction, ActionApprove)
			}
			v.PermittedAction = append(v.PermittedAction, ActionReject)
			if v.Approval.State == ApprovalApproved && v.Approval.Required {
				v.PermittedAction = append(v.PermittedAction, ActionWithdraw)
			}
		}
		if role == roleAssessor {
			return asOf(ctx, tx, &v.AsOf) // the producer reads facts; it takes no actions
		}
		if role == roleActor && open && (v.Approval.State == ApprovalNotRequired || v.Approval.State == ApprovalApproved) &&
			m.Status == "ACTIVE" && !m.Expired {
			v.PermittedAction = append(v.PermittedAction, ActionEvaluate)
		}
		if role == roleIssuer && open {
			v.PermittedAction = append(v.PermittedAction, ActionAmend)
		}
		return asOf(ctx, tx, &v.AsOf)
	})
	if err != nil {
		return nil, err
	}
	return v, nil
}

// reviewRole decides how p may read the review view, or roleNone.
func (e *Engine) reviewRole(ctx context.Context, tx pgx.Tx, p auth.Principal, m *mandateRow, actor, source string) (reviewRole, error) {
	switch p.Kind {
	case auth.Actor:
		if p.ID == actor {
			return roleActor, nil
		}
	case auth.Issuer:
		ok, err := issuerEntitled(ctx, tx, p, source)
		if err != nil {
			return roleNone, err
		}
		if ok {
			return roleIssuer, nil
		}
	case auth.Owner:
		if p.ID == m.Owner {
			return roleOwner, nil
		}
		ok, err := approverEntitled(ctx, tx, p.Tenant, p.ID)
		if err != nil {
			return roleNone, err
		}
		if ok {
			return roleApprover, nil
		}
	case auth.Operator:
		ok, err := approverEntitled(ctx, tx, p.Tenant, p.ID)
		if err != nil {
			return roleNone, err
		}
		if ok {
			return roleApprover, nil
		}
	case auth.Assessor:
		return roleAssessor, nil
	}
	return roleNone, nil
}

// latestDecision is the most recent recorded decision on one action
// revision, with the time it was decided; nil when none was recorded.
func latestDecision(ctx context.Context, tx pgx.Tx, tenant, id string, rev int64) (*DecisionView, time.Time, error) {
	var d DecisionView
	var decidedAt time.Time
	var note *string
	err := tx.QueryRow(ctx, `SELECT approval_id, decision, approver_principal, action_digest, supplier_revision, mandate_revision, control_epoch, decided_at, note
		FROM steelmatter.approvals WHERE tenant_id = $1 AND instruction_id = $2 AND action_revision = $3
		ORDER BY decided_at DESC, approval_id DESC LIMIT 1`, tenant, id, rev).
		Scan(&d.ApprovalID, &d.Decision, &d.ApproverID, &d.ActionDigest, &d.SupplierRevision, &d.MandateRevision, &d.ControlEpoch, &decidedAt, &note)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	d.DecidedAt = ts(decidedAt)
	if note != nil {
		d.Note = *note
	}
	return &d, decidedAt, nil
}

// approvalView fills the obligation and latest decision using the same
// derivation evaluation and admission apply (approvalDenial).
func (e *Engine) approvalView(ctx context.Context, tx pgx.Tx, tenant, id string, rev int64, digest string, amount, liveSupplierRev int64,
	m *mandateRow, actor string, v *ReviewView) error {
	var above int64
	err := tx.QueryRow(ctx, `SELECT approval_above_minor FROM steelmatter.approval_policies WHERE tenant_id = $1`, tenant).Scan(&above)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		v.Approval = ApprovalObligationView{Required: false, State: ApprovalNotRequired}
	case err != nil:
		return err
	default:
		v.Approval = ApprovalObligationView{Required: amount > above, ThresholdMinor: &above, State: ApprovalNotRequired}
	}
	if v.LatestDecision, _, err = latestDecision(ctx, tx, tenant, id, rev); err != nil {
		return err
	}
	if !v.Approval.Required {
		return nil
	}
	reason, msg, err := approvalDenial(ctx, tx, tenant, id, rev, digest, amount, liveSupplierRev, m, actor)
	if err != nil {
		return err
	}
	switch reason {
	case "":
		v.Approval.State = ApprovalApproved
	case DenyApprovalRequired:
		v.Approval.State = ApprovalPending
		if v.LatestDecision != nil && v.LatestDecision.Decision == ApprovalRejected {
			v.Approval.State = ApprovalRejected
		}
		v.Approval.Reason = msg
	case DenyApprovalStale:
		v.Approval.State = ApprovalStale
		v.Approval.Reason = msg
	}
	return nil
}

// reservationView reports the live issuance for the revision, if any.
func reservationView(ctx context.Context, tx pgx.Tx, tenant, id string, rev int64, r *ReservationView) error {
	var status, permit, op string
	var amount int64
	err := tx.QueryRow(ctx, `SELECT status, permit_id, operation_id, amount_minor FROM steelmatter.issuances
		WHERE tenant_id = $1 AND instruction_id = $2 AND action_revision = $3 ORDER BY issued_at DESC, permit_id DESC LIMIT 1`, tenant, id, rev).
		Scan(&status, &permit, &op, &amount)
	if errors.Is(err, pgx.ErrNoRows) {
		*r = ReservationView{State: ReservationNone}
		return nil
	}
	if err != nil {
		return err
	}
	*r = ReservationView{AmountMinor: amount, PermitID: permit, OperationID: op}
	switch status {
	case "UNSIGNED", "ACTIVE":
		r.State = ReservationHeld
	case "CONSUMED":
		r.State = ReservationConsumed
	default:
		r.State = ReservationReleased
	}
	return nil
}

// executionFor is the instruction's execution state: a synthetic admission
// is COMMITTED, an R1 dispatch reports its stored status, else NOT_ADMITTED.
func (e *Engine) executionFor(ctx context.Context, tx pgx.Tx, tenant, id string) (string, error) {
	var status string
	err := tx.QueryRow(ctx, `SELECT status FROM steelmatter.dispatches WHERE tenant_id = $1 AND instruction_id = $2`, tenant, id).Scan(&status)
	if err == nil {
		return status, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM steelmatter.operations WHERE tenant_id = $1 AND instruction_id = $2`, tenant, id).Scan(&n); err != nil {
		return "", err
	}
	if n > 0 {
		return DispatchCommitted, nil
	}
	return "NOT_ADMITTED", nil
}

// ---- dispatch detail ----

// ExposureView is this operation's own exposure, in its unit. AmountMinor is
// the reserved ceiling and never changes. Once the operation is settled,
// CommittedMinor and ReleasedMinor say how that ceiling was split and
// Settlement says on what basis: FINAL_CHARGE when the settlement recorded
// the split it applied (for a metered action the charge may be below the
// ceiling), CEILING when it recorded none (a settlement from before
// final-charge accounting) and the whole reservation moved in one piece.
// All three are absent while the reservation is held.
type ExposureView struct {
	State          string `json:"state"`
	AmountMinor    int64  `json:"amount_minor"`
	Unit           string `json:"unit"`
	CommittedMinor *int64 `json:"committed_minor,omitempty"`
	ReleasedMinor  *int64 `json:"released_minor,omitempty"`
	Settlement     string `json:"settlement,omitempty"`
	// Discrepancy is set when the recorded settlement is known not to rest
	// on a provider charge: a metered operation committed at its whole
	// ceiling (by a repair or a settlement from before the charge proof).
	// The record is shown as it stands; it is not rewritten.
	Discrepancy string `json:"discrepancy,omitempty"`
}

// DiscrepancyMeteredAtCeiling: a metered operation is committed at the whole
// authorised ceiling and no provider charge is recorded for it. The
// provider's charge may be lower; the difference is not established.
const DiscrepancyMeteredAtCeiling = "METERED_COMMITTED_AT_CEILING_WITHOUT_CHARGE"

// Settlement bases of ExposureView.
const (
	SettlementFinalCharge = "FINAL_CHARGE"
	SettlementCeiling     = "CEILING"
)

// settle fills the settled split of a reservation from the dispatch row's
// recorded charge (NULL for a settlement that moved the whole ceiling).
func (x *ExposureView) settle(execution string, committed, released *int64) {
	var zero int64
	whole := x.AmountMinor
	switch {
	case execution != DispatchCommitted && execution != DispatchFenced:
		return // still held: nothing is settled
	case committed != nil && released != nil:
		x.CommittedMinor, x.ReleasedMinor, x.Settlement = committed, released, SettlementFinalCharge
	case execution == DispatchCommitted:
		x.CommittedMinor, x.ReleasedMinor, x.Settlement = &whole, &zero, SettlementCeiling
	default:
		x.CommittedMinor, x.ReleasedMinor, x.Settlement = &zero, &whole, SettlementCeiling
	}
}

// RepairView is one repair's progress through prepare, review and confirm.
type RepairView struct {
	RepairID    string `json:"repair_id"`
	Outcome     string `json:"outcome"`
	PreparedBy  string `json:"prepared_by"`
	ReviewedBy  string `json:"reviewed_by,omitempty"`
	Approved    *bool  `json:"approved,omitempty"`
	ConfirmedBy string `json:"confirmed_by,omitempty"`
	Applied     bool   `json:"applied"`
	// Charge is the charge proof of a COMMIT of a metered operation: what
	// the engine read at the destination when the repair was prepared (and,
	// once confirmed, read again). Absent for fixed-price repairs.
	Charge *ChargeProof `json:"charge,omitempty"`
	// ReviewedProofDigest is the proof digest the latest review was bound
	// to; ProofDigest is the proof as read now (operators only, unapplied
	// repairs). When they differ the review no longer covers the proof and
	// a confirmation is refused until the current proof is reviewed.
	ReviewedProofDigest string `json:"reviewed_proof_digest,omitempty"`
	ProofDigest         string `json:"proof_digest,omitempty"`
	ProofChanged        *bool  `json:"proof_changed_since_review,omitempty"`
}

// ReconciliationView is the operation's case state and references.
type ReconciliationView struct {
	Case     string       `json:"case"`
	Findings int          `json:"findings"`
	Repairs  []RepairView `json:"repairs"`
}

// ObservationView is the latest independent readback.
type ObservationView struct {
	Status     string `json:"status"`
	ObservedAt string `json:"observed_at"`
	RecordedAt string `json:"recorded_at"`
}

// DispatchDetail is GET /v1/dispatches/{op_ref}/detail.
type DispatchDetail struct {
	OpRef            string          `json:"op_ref"`
	InstructionID    string          `json:"instruction_id"`
	SourceSystem     string          `json:"source_system"`
	SourceRecordID   string          `json:"source_record_id"`
	MandateID        string          `json:"mandate_id"`
	ActionRevision   int64           `json:"action_revision"`
	ActionDigest     string          `json:"action_digest"`
	Material         MaterialView    `json:"material"`
	Execution        string          `json:"execution"`
	LastOutcome      string          `json:"last_outcome,omitempty"`
	DestinationOrder string          `json:"destination_order,omitempty"`
	DestinationFacts json.RawMessage `json:"destination_facts,omitempty"`
	// Conflict preserves every destination row of a MISMATCH (M1-T15),
	// exactly as reported, with the classified reason.
	Conflict       json.RawMessage    `json:"conflict,omitempty"`
	Flag           string             `json:"flag,omitempty"`
	Attempts       int                `json:"attempts"`
	AdmittedAt     string             `json:"admitted_at,omitempty"`
	CreatedAt      string             `json:"created_at"`
	UpdatedAt      string             `json:"updated_at"`
	SettledAt      string             `json:"settled_at,omitempty"`
	Exposure       ExposureView       `json:"exposure"`
	Reconciliation ReconciliationView `json:"reconciliation"`
	Observation    *ObservationView   `json:"latest_observation,omitempty"`
	// Policy is the decision the operation was admitted under (Module 1
	// §5B); absent for operations admitted without an active policy.
	Policy *PolicyView `json:"policy,omitempty"`
	// Approval is the latest human decision recorded on the admitted action
	// revision: approval status, separate from the policy outcome. Absent
	// when no decision was recorded (none was required).
	Approval *DecisionView `json:"approval,omitempty"`
	// ApprovalAfterAdmission is true when that decision was recorded after
	// the operation was admitted: it did not govern the admission.
	ApprovalAfterAdmission bool `json:"approval_after_admission,omitempty"`
	// Recovery says, for an operation that is not settled, what the engine
	// itself can establish about it and what an operator can do next.
	Recovery         *RecoveryView `json:"recovery,omitempty"`
	Evidence         string        `json:"evidence"`
	PermittedCommand []string      `json:"permitted_commands"`
	OmittedEvidence  []string      `json:"omitted_evidence"`
	AsOf             string        `json:"as_of"`
}

// DispatchDetailFor returns the detail view for an observer or operator of
// the deployment's tenant. Unknown facts are represented explicitly: an
// unreadable or unconfigured recovery anchor is listed in omitted_evidence,
// never silently shown as "no findings".
func (e *Engine) DispatchDetailFor(ctx context.Context, p auth.Principal, opRef string) (*DispatchDetail, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, err
	}
	if p.Kind != auth.Observer && p.Kind != auth.Operator {
		return nil, fault("FORBIDDEN", "principal kind %s may not read dispatch detail", p.Kind)
	}
	var v *DispatchDetail
	evidenceAt := 0
	err := e.readSnapshot(ctx, func(tx pgx.Tx) error {
		var canonical []byte
		var facts []byte
		var admitted, settled *time.Time
		var created, updated time.Time
		var repairRef *string
		var conflict []byte
		var committedMinor, releasedMinor *int64
		d := &DispatchDetail{OpRef: opRef, PermittedCommand: []string{}, OmittedEvidence: []string{}, Reconciliation: ReconciliationView{Repairs: []RepairView{}}}
		err := tx.QueryRow(ctx, `SELECT d.instruction_id, i.source_system, i.source_record_id, d.mandate_id, d.action_revision, d.action_digest, d.action_canonical,
			d.status, COALESCE(d.last_outcome, ''), COALESCE(d.destination_order, ''), d.destination_facts, COALESCE(d.flag, ''), d.attempts,
			d.admitted_at, d.created_at, d.updated_at, d.settled_at, d.repair_ref, d.amount_minor, d.conflict_facts,
			d.committed_minor, d.released_minor
			FROM steelmatter.dispatches d JOIN steelmatter.instructions i ON i.tenant_id = d.tenant_id AND i.instruction_id = d.instruction_id
			WHERE d.tenant_id = $1 AND d.op_ref = $2`, p.Tenant, opRef).
			Scan(&d.InstructionID, &d.SourceSystem, &d.SourceRecordID, &d.MandateID, &d.ActionRevision, &d.ActionDigest, &canonical,
				&d.Execution, &d.LastOutcome, &d.DestinationOrder, &facts, &d.Flag, &d.Attempts, &admitted, &created, &updated, &settled, &repairRef,
				&d.Exposure.AmountMinor, &conflict, &committedMinor, &releasedMinor)
		if errors.Is(err, pgx.ErrNoRows) {
			return fault("NOT_FOUND", "operation not found")
		}
		if err != nil {
			return err
		}
		mat, err := parseMaterial(canonical)
		if err != nil {
			return fmt.Errorf("dispatch %s: %w", opRef, err)
		}
		d.Material = materialView(mat)
		if len(conflict) > 0 {
			d.Conflict = json.RawMessage(conflict)
		}
		if len(facts) > 0 {
			d.DestinationFacts = json.RawMessage(facts)
		}
		d.CreatedAt, d.UpdatedAt = ts(created), ts(updated)
		if admitted != nil {
			d.AdmittedAt = ts(*admitted)
		}
		if settled != nil {
			d.SettledAt = ts(*settled)
		}
		d.Exposure.Unit = mat.Currency
		switch d.Execution {
		case DispatchCommitted:
			d.Exposure.State = ReservationConsumed
		case DispatchFenced:
			d.Exposure.State = ReservationReleased
		default:
			d.Exposure.State = ReservationHeld // unresolved: possibly effective, still accounted
		}
		d.Exposure.settle(d.Execution, committedMinor, releasedMinor)
		if d.Execution == DispatchCommitted && d.Exposure.Settlement == SettlementCeiling && mat.metered() {
			d.Exposure.Discrepancy = DiscrepancyMeteredAtCeiling
		}
		// Latest independent readback, if any.
		var obs ObservationView
		var observedAt, recordedAt time.Time
		err = tx.QueryRow(ctx, `SELECT status, observed_at, recorded_at FROM steelmatter.r1_observations WHERE tenant_id = $1 AND operation_id = $2
			ORDER BY recorded_at DESC LIMIT 1`, p.Tenant, opRef).Scan(&obs.Status, &observedAt, &recordedAt)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			d.OmittedEvidence = append(d.OmittedEvidence, "observation")
		case err != nil:
			return err
		default:
			obs.ObservedAt, obs.RecordedAt = ts(observedAt), ts(recordedAt)
			d.Observation = &obs
		}
		evidenceAt = len(d.OmittedEvidence) // where the evidence gaps are listed (filled below)
		if d.Policy, err = admissionPolicyView(ctx, tx, p.Tenant, opRef); err != nil {
			return err
		}
		var decidedAt time.Time
		if d.Approval, decidedAt, err = latestDecision(ctx, tx, p.Tenant, d.InstructionID, d.ActionRevision); err != nil {
			return err
		}
		if d.Approval != nil {
			since := created
			if admitted != nil {
				since = *admitted
			}
			// Admission time is recorded to the second, so the comparison is too.
			d.ApprovalAfterAdmission = decidedAt.Truncate(time.Second).After(since.Truncate(time.Second))
		}
		findings, repairs, err := e.anchorCase(ctx, p.Tenant, opRef, &d.OmittedEvidence)
		if err != nil {
			return err
		}
		if p.Kind == auth.Operator && e.Anchor != nil {
			for i := range repairs {
				if repairs[i].Applied || repairs[i].Outcome == RepairAnchor {
					continue
				}
				st, err := e.repairState(ctx, p.Tenant, opRef, repairs[i].RepairID)
				if err != nil {
					continue // shown without a proof digest; the gap is not a claim
				}
				if digest, err := e.repairProofDigest(ctx, opRef, st, d.Execution, d.Exposure.AmountMinor); err == nil {
					repairs[i].ProofDigest = digest
					if repairs[i].ReviewedProofDigest != "" {
						changed := digest != repairs[i].ReviewedProofDigest
						repairs[i].ProofChanged = &changed
					}
				}
			}
		}
		d.Reconciliation.Findings, d.Reconciliation.Repairs = findings, repairs
		d.Reconciliation.Case = reconciliationCase(d.Execution, d.Flag, repairRef != nil, findings)
		if p.Kind == auth.Operator {
			d.PermittedCommand = e.permittedCommands(p, d.Execution, d.Flag, findings, repairs)
		}
		v = d
		return asOf(ctx, tx, &v.AsOf)
	})
	if err != nil {
		return nil, err
	}
	// The evidence status is read after the snapshot has given its
	// connection back. loadEvidence takes its own connection from the same
	// pool; calling it inside the snapshot made every detail read hold one
	// connection while waiting for a second, and as many concurrent reads as
	// the pool has connections stalled the whole service until the request
	// deadline. Evidence records are append-only, so a status read a moment
	// after as_of can only be the same or more complete.
	ev, err := e.loadEvidence(ctx, p.Tenant, opRef, v.InstructionID)
	if err != nil {
		return nil, err
	}
	v.Evidence = ev.Evidence
	var gaps []string
	for _, inc := range ev.Incomplete {
		if inc != "observation_jws" { // already reported as "observation"
			gaps = append(gaps, inc)
		}
	}
	v.OmittedEvidence = append(v.OmittedEvidence[:evidenceAt:evidenceAt], append(gaps, v.OmittedEvidence[evidenceAt:]...)...)
	v.Recovery = e.recoveryView(ctx, v)
	return v, nil
}

// RecoveryView is the recovery status of an operation whose outcome is not
// settled: the evidence the engine holds or can read for the same tenant,
// destination and operation, what is missing, and the next supported steps.
// It is a reading, never a decision: every command rechecks its own rule.
type RecoveryView struct {
	// State: IN_PROGRESS (the worker is still reading the destination),
	// NO_EFFECT_PROVABLE (parked; the destination journal shows the
	// reference blocked with no create attempt), OUTCOME_NOT_ESTABLISHED
	// (parked or open; the evidence does not decide it) or CONFLICT.
	State string `json:"state"`
	// SendMarker: QUEUED (provably never sent), SEND_STARTED (a send was
	// started) or NOT_RECORDED (the row holds no proof either way: it was
	// admitted by a release without the marker, or a later outcome replaced it).
	SendMarker string `json:"send_marker"`
	// RouteProvesNoEffect: whether this route releases automatically on the
	// destination's proof of no effect.
	RouteProvesNoEffect bool `json:"route_proves_no_effect"`
	// DestinationJournal is what the destination's own journal in the
	// recovery anchor holds for the reference; absent when it cannot be read.
	DestinationJournal *JournalView `json:"destination_journal,omitempty"`
	// Missing names the evidence that would decide the operation.
	Missing []string `json:"missing"`
	// Next lists the supported steps, in order.
	Next []string `json:"next"`
}

// JournalView is the destination journal's reading for one reference.
type JournalView struct {
	CreateAttempt bool `json:"create_attempt"`
	CreateDone    bool `json:"create_done"`
	Blocked       bool `json:"blocked"`
}

func (e *Engine) recoveryView(ctx context.Context, d *DispatchDetail) *RecoveryView {
	switch d.Execution {
	case DispatchPending, DispatchUnresolved, DispatchHeld, DispatchMismatch:
	default:
		return nil
	}
	r := &RecoveryView{SendMarker: "NOT_RECORDED", Missing: []string{}, Next: []string{}, RouteProvesNoEffect: routeProvesNoEffect(d.Material.Kind)}
	if d.LastOutcome == OutcomeQueued || d.LastOutcome == OutcomeSendStarted {
		r.SendMarker = d.LastOutcome
	}
	if e.Anchor != nil {
		if p, err := e.Anchor.ProofFor(ctx, e.Cfg.CompanyRef, d.OpRef); err == nil {
			r.DestinationJournal = &JournalView{CreateAttempt: p.CreateIntent || p.CreateDone != nil, CreateDone: p.CreateDone != nil, Blocked: p.Blocked}
		}
	}
	j := r.DestinationJournal
	settle := "POST /v1/dispatches/" + d.OpRef + "/settle reads the destination again now"
	finding := "record the finding: POST /v1/dispatches/" + d.OpRef + "/findings"
	switch {
	case d.Execution == DispatchMismatch:
		r.State = "CONFLICT"
		r.Missing = append(r.Missing, "a destination record that matches the approved action (see conflict)")
		r.Next = append(r.Next, finding, "a COMMIT or RELEASE repair by three different operators decides it; RELEASE needs the route's proof of no effect")
	case j == nil:
		r.State = "OUTCOME_NOT_ESTABLISHED"
		r.Missing = append(r.Missing, "the destination journal in the recovery anchor (not configured or unreadable)")
		r.Next = append(r.Next, "restore read access to the recovery anchor", settle)
	case d.Execution == DispatchHeld && j.Blocked && !j.CreateAttempt:
		r.State = "NO_EFFECT_PROVABLE"
		r.Next = append(r.Next, finding,
			"POST /v1/recovery/resume: a held operation with a finding does not keep the installation closed",
			"RELEASE repair by three different operators (POST .../repairs, .../review, .../confirm): the engine reads the journal and the destination again at confirmation and returns the hold once",
			"the request is then cancelled: running it needs a new instruction and a new approval")
	case d.Execution == DispatchHeld:
		r.State = "OUTCOME_NOT_ESTABLISHED"
		r.Missing = append(r.Missing, "the destination's record for this reference: its journal shows a create attempt whose result is not established")
		r.Next = append(r.Next, finding, "establish at the destination what the create did; a COMMIT repair records an effect, RELEASE is refused while a create attempt is journalled")
	case j.CreateAttempt:
		r.State = "IN_PROGRESS"
		r.Missing = append(r.Missing, "the destination's terminal record for this reference (the destination accepted the request)")
		r.Next = append(r.Next, "the worker repeats the lookup; "+settle, "if the destination's record needs a provider step (for example a meter record), obtain it there: the hold stays whole until it is read")
	case !j.Blocked:
		r.State = "IN_PROGRESS"
		r.Missing = append(r.Missing, "either a destination record for this reference or the destination's durable block of it: a late write is not excluded yet")
		r.Next = append(r.Next, "the worker repeats the lookup and the block; "+settle)
	default:
		r.State = "IN_PROGRESS"
		r.Next = append(r.Next, settle)
	}
	return r
}

// admissionPolicyView loads the decision an operation was admitted under.
func admissionPolicyView(ctx context.Context, tx pgx.Tx, tenant, opRef string) (*PolicyView, error) {
	var v PolicyView
	var route string
	var revision int64
	var assessment, review *string
	var reasons, obligations, missing []byte
	err := tx.QueryRow(ctx, `SELECT d.decision_id, d.route_id, d.policy_revision, d.outcome, d.reasons, d.effective_obligations, d.missing_checks,
		d.assessment_id, d.context_digest, d.review_digest
		FROM steelmatter.admission_decisions a JOIN steelmatter.policy_decisions d ON d.tenant_id = a.tenant_id AND d.decision_id = a.decision_id
		WHERE a.tenant_id = $1 AND a.op_ref = $2`, tenant, opRef).
		Scan(&v.DecisionID, &route, &revision, &v.Outcome, &reasons, &obligations, &missing, &assessment, &v.ContextDigest, &review)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v.PolicyVersion = fmt.Sprintf("%s@%d", route, revision)
	for _, pair := range []struct {
		dst *[]string
		raw []byte
	}{{&v.Reasons, reasons}, {&v.Obligations, obligations}, {&v.MissingChecks, missing}} {
		if err := json.Unmarshal(pair.raw, pair.dst); err != nil {
			return nil, err
		}
		*pair.dst = orEmptyStrings(*pair.dst)
	}
	if assessment != nil {
		v.AssessmentID = *assessment
	}
	return &v, nil
}

// anchorCase reads the operation's findings and repairs from the recovery
// anchor. Without an anchor, or when it cannot be read, the gap is recorded
// in omitted and the counts are zero: absence of evidence is shown as such.
func (e *Engine) anchorCase(ctx context.Context, tenant, opRef string, omitted *[]string) (int, []RepairView, error) {
	repairs := []RepairView{}
	if e.Anchor == nil {
		*omitted = append(*omitted, "anchor_not_configured")
		return 0, repairs, nil
	}
	recs, err := e.Anchor.RecordsFor(ctx, tenant, opRef)
	if err != nil {
		*omitted = append(*omitted, "anchor_unavailable")
		return 0, repairs, nil
	}
	findings := 0
	byID := map[string]*RepairView{}
	for _, r := range recs {
		switch r.Type {
		case anchor.OperatorFinding:
			findings++
		case anchor.RepairEvidence:
			var ev RepairEvidenceRecord
			if json.Unmarshal(r.Payload, &ev) == nil {
				rv := &RepairView{RepairID: ev.RepairID, Outcome: ev.Outcome, PreparedBy: ev.PreparedBy, Charge: ev.Charge}
				byID[ev.RepairID] = rv
				repairs = append(repairs, *rv)
			}
		case anchor.RepairReviewed:
			var rv RepairReviewRecord
			if json.Unmarshal(r.Payload, &rv) == nil {
				if cur := byID[rv.RepairID]; cur != nil {
					approved := rv.Approved
					cur.ReviewedBy, cur.Approved, cur.ReviewedProofDigest = rv.ReviewedBy, &approved, rv.ProofDigest
				}
			}
		case anchor.RepairConfirmed:
			var rc RepairConfirmRecord
			if json.Unmarshal(r.Payload, &rc) == nil {
				if cur := byID[rc.RepairID]; cur != nil {
					cur.ConfirmedBy, cur.Applied = rc.ConfirmedBy, true
				}
			}
		}
	}
	for i := range repairs {
		repairs[i] = *byID[repairs[i].RepairID]
	}
	return findings, repairs, nil
}

// reconciliationCase derives the case state from the stored facts.
func reconciliationCase(status, flag string, repaired bool, findings int) string {
	switch {
	case status == DispatchHeld || status == DispatchMismatch:
		if findings > 0 {
			return ReconciliationInvestigating
		}
		return ReconciliationPending
	case flag != "":
		// Later drift on a committed order: a new case; prior accounting kept.
		if findings > 0 {
			return ReconciliationInvestigating
		}
		return ReconciliationPending
	case status == DispatchUnresolved:
		return ReconciliationPending
	case repaired:
		return ReconciliationResolved
	default:
		return ReconciliationNotNeeded
	}
}

// permittedCommands lists what this operator may try next. The endpoints
// recheck everything; this never grants anything.
func (e *Engine) permittedCommands(p auth.Principal, status, flag string, findings int, repairs []RepairView) []string {
	out := []string{}
	switch status {
	case DispatchPending, DispatchUnresolved:
		out = append(out, CommandSettle)
	}
	flagged := status == DispatchHeld || status == DispatchMismatch || flag != ""
	if flagged {
		out = append(out, CommandRecordFinding)
	}
	if (status == DispatchHeld || status == DispatchMismatch) && findings > 0 {
		out = append(out, CommandPrepareRepair)
	}
	for _, r := range repairs {
		if r.Applied {
			continue
		}
		if r.ReviewedBy == "" && slices.Contains(e.RepairReviewers, p.ID) && r.PreparedBy != p.ID {
			out = append(out, CommandReviewRepair)
		}
		if r.Approved != nil && *r.Approved && slices.Contains(e.RepairConfirmers, p.ID) && r.PreparedBy != p.ID && r.ReviewedBy != p.ID {
			out = append(out, CommandConfirmRepair)
		}
	}
	return slices.Compact(out)
}

// ---- dispatch list ----

// DispatchListItem is one row of GET /v1/dispatches.
type DispatchListItem struct {
	DispatchResult
	AmountMinor int64  `json:"amount_minor"`
	CreatedAt   string `json:"created_at"`
}

// DispatchList is GET /v1/dispatches.
type DispatchList struct {
	Items      []DispatchListItem `json:"items"`
	NextCursor string             `json:"next_cursor,omitempty"`
	AsOf       string             `json:"as_of"`
}

// DispatchListQuery is the validated query of GET /v1/dispatches.
type DispatchListQuery struct {
	Execution string // "" or one of the six dispatch statuses
	Limit     int    // 1..100; 0 means the default of 50
	Cursor    string
}

// List page bounds.
const (
	ListDefaultLimit = 50
	ListMaxLimit     = 100
)

var dispatchStatuses = []string{DispatchPending, DispatchUnresolved, DispatchCommitted, DispatchFenced, DispatchMismatch, DispatchHeld}

type listCursor struct {
	CreatedAt int64  `json:"t"` // unix nanoseconds
	OpRef     string `json:"r"`
	Scope     string `json:"s"` // digest of tenant and filter set
}

// ListDispatches pages the deployment tenant's dispatches, newest first, in
// a stable (created_at, op_ref) order. The cursor is authenticated by the
// service and bound to the tenant and filter set, so it cannot be edited to
// reach another scope. Entitlement is checked on every page.
func (e *Engine) ListDispatches(ctx context.Context, p auth.Principal, q DispatchListQuery) (*DispatchList, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, err
	}
	if p.Kind != auth.Observer && p.Kind != auth.Operator {
		return nil, fault("FORBIDDEN", "principal kind %s may not list dispatches", p.Kind)
	}
	if q.Execution != "" && !slices.Contains(dispatchStatuses, q.Execution) {
		return nil, fault("SCHEMA_VIOLATION", "execution must be one of %s", strings.Join(dispatchStatuses, ", "))
	}
	if q.Limit == 0 {
		q.Limit = ListDefaultLimit
	}
	if q.Limit < 1 || q.Limit > ListMaxLimit {
		return nil, fault("SCHEMA_VIOLATION", "limit must be in [1, %d]", ListMaxLimit)
	}
	scope := listScope(p.Tenant, q.Execution)
	var after *listCursor
	if q.Cursor != "" {
		c, err := e.openCursor(q.Cursor)
		if err != nil || c.Scope != scope {
			return nil, fault("SCHEMA_VIOLATION", "cursor is not valid for this tenant and filter set")
		}
		after = c
	}
	var out *DispatchList
	err := e.readSnapshot(ctx, func(tx pgx.Tx) error {
		var afterT *time.Time
		var afterR *string
		if after != nil {
			t := time.Unix(0, after.CreatedAt).UTC()
			afterT, afterR = &t, &after.OpRef
		}
		rows, err := tx.Query(ctx, `SELECT `+dispatchCols+`, amount_minor, created_at FROM steelmatter.dispatches
			WHERE tenant_id = $1 AND ($2 = '' OR status = $2) AND ($3::timestamptz IS NULL OR (created_at, op_ref) < ($3, $4))
			ORDER BY created_at DESC, op_ref DESC LIMIT $5`, p.Tenant, q.Execution, afterT, afterR, q.Limit+1)
		if err != nil {
			return err
		}
		list := &DispatchList{Items: []DispatchListItem{}}
		var last time.Time
		more := false
		for rows.Next() {
			var it DispatchListItem
			var created time.Time
			if err := rows.Scan(&it.OpRef, &it.InstructionID, &it.ActionRevision, &it.ActionDigest, &it.Execution, &it.LastOutcome, &it.DestinationOrder, &it.Flag,
				&it.AmountMinor, &created); err != nil {
				rows.Close()
				return err
			}
			if len(list.Items) == q.Limit {
				more = true // one more row exists: the page is full and continues
				continue
			}
			it.CreatedAt = ts(created)
			last = created
			list.Items = append(list.Items, it)
		}
		rows.Close() // the connection must be free before the next query
		if err := rows.Err(); err != nil {
			return err
		}
		if more {
			prev := list.Items[len(list.Items)-1]
			list.NextCursor = e.sealCursor(listCursor{CreatedAt: last.UnixNano(), OpRef: prev.OpRef, Scope: scope})
		}
		out = list
		return asOf(ctx, tx, &out.AsOf)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func listScope(tenant, execution string) string {
	sum := sha256.Sum256([]byte("dispatch-list:" + tenant + "\x00" + execution))
	return hex.EncodeToString(sum[:8])
}

// cursorKey returns the per-process cursor authentication key. Cursors are
// bound to the process that issued them (one active backend per deployment,
// R1 decision); a cursor from another process is simply invalid.
func (e *Engine) cursorKey() []byte {
	e.cursorOnce.Do(func() {
		e.cursorSecret = make([]byte, 32)
		if _, err := rand.Read(e.cursorSecret); err != nil {
			panic(err) // crypto/rand failure is unrecoverable
		}
	})
	return e.cursorSecret
}

func (e *Engine) sealCursor(c listCursor) string {
	body, _ := json.Marshal(c)
	enc := base64.RawURLEncoding.EncodeToString(body)
	mac := hmac.New(sha256.New, e.cursorKey())
	mac.Write([]byte(enc))
	return enc + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (e *Engine) openCursor(s string) (*listCursor, error) {
	enc, sig, ok := strings.Cut(s, ".")
	if !ok || len(s) > 512 {
		return nil, errors.New("malformed cursor")
	}
	want, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, e.cursorKey())
	mac.Write([]byte(enc))
	if !hmac.Equal(mac.Sum(nil), want) {
		return nil, errors.New("cursor signature invalid")
	}
	body, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil, err
	}
	var c listCursor
	if err := json.Unmarshal(body, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// ---- snapshot helpers ----

// readSnapshot runs fn in a REPEATABLE READ, READ ONLY transaction so every
// value a view shows is from one consistent snapshot and nothing can be
// written. Faults pass through; other errors are classified.
func (e *Engine) readSnapshot(ctx context.Context, fn func(tx pgx.Tx) error) error {
	err := pgx.BeginTxFunc(ctx, e.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = '30s'`); err != nil {
			return err
		}
		return fn(tx)
	})
	if err != nil {
		if _, ok := AsFault(err); ok {
			return err
		}
		return classify(err)
	}
	return nil
}

func asOf(ctx context.Context, tx pgx.Tx, dst *string) error {
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	*dst = ts(now)
	return nil
}
