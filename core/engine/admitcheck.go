package engine

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/failpoint"
)

// admission carries the checks shared by R0 admission (Admit) and R1
// dispatch intent (Dispatch). Both run the same authorisation gate; they
// differ only in what they commit afterwards.
type admission struct {
	permit   *contract.Permit
	verified *contract.Verified
	// action is the purchase action (nil for another kind); material is the
	// kind-aware view of whichever kind was presented.
	action       *contract.Action
	material     *material
	actionDigest string
	canonical    []byte // canonical action bytes

	// Set inside the transaction by lockForAdmission and verifyLiveAdmission.
	mandate  *mandateRow
	issuance *issuanceRow
	current  int64
	// policy is the active policy read under the guard (nil: none), and
	// decision the admission decision appended under it (Module 1 §5B).
	policy        *activePolicy
	decision      *policyOutcome
	priorDecision *PolicyBindingRecord
	// grantScope is the instruction's delegated lineage as read under the
	// locks (nil: not delegated), Module 1 §5C.
	grantScope *EffectiveScope
	// pools are the typed pools the operation draws on, locked (Module 1 §5D).
	pools     *poolSet
	countedAt *time.Time
}

// preAdmit runs the transport and holder checks that need no lock.
func (e *Engine) preAdmit(p auth.Principal, actionJSON []byte, permitJWS string) (*admission, error) {
	if p.Kind != auth.Actor {
		return nil, fault("FORBIDDEN", "only the assigned actor can admit an operation")
	}
	// Transport and holder checks before any lock.
	verified, verr := contract.Verify(permitJWS, contract.KindPermit, e.Trust)
	if verr != nil {
		return nil, fault(string(verr.Code), "permit: %s", verr.Detail)
	}
	permit := verified.Value.(*contract.Permit)
	if verified.SignedKey.RetiredAt(e.Now()) {
		return nil, fault("JWS_KEY_UNTRUSTED", "permit signing key is retired; re-evaluate for a new permit")
	}
	// The action's kind selects its schema and digest domain (Module 1
	// §5E): a permit binds the digest of exactly one kind, so a purchase
	// permit can never admit a restart.
	action, actionDigest, verr := validateMaterial(actionJSON)
	if verr != nil {
		return nil, fault(string(verr.Code), "action: %s", verr.Detail)
	}
	actionCanonical := action.Canonical

	if permit.TenantID != p.Tenant || action.TenantID != p.Tenant {
		// Inaccessible identity: no disclosure (document 03 errors, D-5).
		return nil, fault("NOT_FOUND", "operation not found")
	}
	if permit.ActorID != p.ID || action.ActorID != p.ID {
		return nil, fault("ACTOR_MISMATCH", "permit or action names a different actor")
	}
	if permit.Audience != e.Cfg.Audience || action.Audience != e.Cfg.Audience {
		return nil, fault("AUDIENCE_MISMATCH", "permit is for a different destination")
	}
	if permit.InstructionID != action.InstructionID || permit.ActionRevision != action.ActionRevision ||
		permit.ActionDigest != actionDigest || permit.AmountMinor != action.AmountMinor {
		return nil, fault("ACTION_CHANGED", "presented action does not match the permitted action digest")
	}

	return &admission{permit: permit, verified: verified, action: action.Purchase, material: action, actionDigest: actionDigest, canonical: actionCanonical}, nil
}

// lockForAdmission locks the mandate and instruction and checks the caller's
// current entitlement. Locks are taken mandate first, as everywhere else.
func (e *Engine) lockForAdmission(ctx context.Context, tx pgx.Tx, p auth.Principal, a *admission) error {
	permit := a.permit
	if err := e.checkClock(ctx, tx); err != nil {
		return err
	}
	pol, err := e.policyGuard(ctx, tx, p.Tenant, "FOR SHARE") // before the mandate (Module 1 §5B)
	if err != nil {
		return err
	}
	a.policy = pol
	m, err := lockMandate(ctx, tx, p.Tenant, permit.MandateID, "FOR UPDATE")
	if err != nil {
		return err
	}
	if err := e.guardMandateHistory(ctx, tx, p.Tenant, permit.MandateID); err != nil {
		return err
	}
	var current int64
	var actor, sourceSystem, grantID string
	err = tx.QueryRow(ctx, `SELECT current_revision, actor_id, source_system, COALESCE(grant_id, '') FROM steelmatter.instructions WHERE tenant_id = $1 AND instruction_id = $2 FOR UPDATE`,
		p.Tenant, permit.InstructionID).Scan(&current, &actor, &sourceSystem, &grantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return fault("NOT_FOUND", "instruction not found")
	}
	if err != nil {
		return err
	}
	if actor != p.ID {
		return fault("ACTOR_MISMATCH", "caller is not the instruction's assigned actor")
	}
	if err := currentEntitlement(ctx, tx, p, sourceSystem, permit.MandateID, m, actor); err != nil {
		return err
	}
	// Module 1 §5C: the lineage, root to leaf, in the same position as at
	// evaluation (after the instruction, before every later row lock).
	if a.grantScope, err = e.grantScopeFor(ctx, tx, p.Tenant, grantID, permit.MandateID, "FOR SHARE", m); err != nil {
		return err
	}
	if a.pools, err = readBoundPools(ctx, tx, p.Tenant, permit.MandateID, chainIDs(a.grantScope), "FOR UPDATE", ""); err != nil {
		return err
	}

	a.mandate, a.current = m, current
	return nil
}

// verifyLiveAdmission locks the action revision, issuance and protected
// supplier record, reads time after every lock wait, and refuses anything no
// longer current.
func (e *Engine) verifyLiveAdmission(ctx context.Context, tx pgx.Tx, p auth.Principal, a *admission) error {
	permit, verified, actionDigest, m, current := a.permit, a.verified, a.actionDigest, a.mandate, a.current
	var aStatus, storedDigest, supplier, delivery string
	var supplierRev int64
	err := tx.QueryRow(ctx, `SELECT status, action_digest, supplier_id, supplier_revision, delivery_id FROM steelmatter.action_revisions
		WHERE tenant_id = $1 AND instruction_id = $2 AND action_revision = $3 FOR UPDATE`,
		p.Tenant, permit.InstructionID, permit.ActionRevision).Scan(&aStatus, &storedDigest, &supplier, &supplierRev, &delivery)
	if errors.Is(err, pgx.ErrNoRows) {
		return fault("REVISION_STALE", "action revision not found")
	}
	if err != nil {
		return err
	}
	is, err := scanIssuance(tx.QueryRow(ctx, `SELECT `+issuanceCols+` FROM steelmatter.issuances WHERE tenant_id = $1 AND permit_id = $2 FOR UPDATE`,
		p.Tenant, permit.PermitID))
	if errors.Is(err, pgx.ErrNoRows) {
		return fault("PERMIT_NOT_ACTIVE", "permit is not known to this service")
	}
	if err != nil {
		return err
	}
	var liveSupplierRev int64
	var supplierStatus string
	if err := tx.QueryRow(ctx, `SELECT revision, status FROM target.suppliers WHERE tenant_id = $1 AND supplier_id = $2 FOR SHARE`,
		p.Tenant, supplier).Scan(&liveSupplierRev, &supplierStatus); err != nil {
		return err
	}
	if err := failpoint.Inject(ctx, failpoint.AdmissionAfterLocks); err != nil {
		return err
	}

	// Time is read fresh here, after every lock wait and stall, not when
	// the rows were locked (I2). The consuming UPDATE below re-guards it.
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp() >= m.expires_at, clock_timestamp() >= i.expires_at
		FROM steelmatter.mandates m, steelmatter.issuances i
		WHERE m.tenant_id = $1 AND m.mandate_id = $2 AND i.tenant_id = $1 AND i.permit_id = $3`,
		p.Tenant, permit.MandateID, permit.PermitID).Scan(&m.Expired, &is.Expired); err != nil {
		return err
	}
	// Module 1 §5C: the lineage must still authorise the exact action and be
	// the lineage the permit was issued under; a revoked ancestor stops every
	// descendant here, before any send, in the same position as a revoked
	// mandate.
	if err := m.requireActionKind(a.material.Kind, a.grantScope); err != nil {
		return err
	}
	if a.grantScope != nil {
		if reason, msg := grantDenial(*a.grantScope, p.ID, supplier, delivery, is.Amount); reason != "" {
			return fault(reason, "%s", msg)
		}
		if err := requireSameLineage(ctx, tx, p.Tenant, permit.OperationID, a.grantScope); err != nil {
			return err
		}
	}
	switch {
	case m.Status != "ACTIVE":
		return fault("AUTHORITY_REVOKED", "mandate is revoked")
	case m.Expired:
		return fault("MANDATE_EXPIRED", "mandate has expired")
	case permit.ControlEpoch != m.Epoch || is.Epoch != m.Epoch:
		return fault("AUTHORITY_REVOKED", "mandate control epoch changed")
	case permit.MandateRevision != m.Revision || permit.MandateDigest != m.Digest:
		return fault("AUTHORITY_REVOKED", "mandate revision changed")
	case current != permit.ActionRevision || aStatus != "CURRENT":
		return fault("REVISION_STALE", "permit is for a superseded action revision")
	case storedDigest != actionDigest:
		return fault("ACTION_CHANGED", "presented action differs from the stored revision")
	case is.Digest != verified.Digest:
		return fault("PERMIT_NOT_ACTIVE", "permit does not match the stored issuance")
	case is.Status != "ACTIVE":
		return fault("PERMIT_NOT_ACTIVE", "permit is %s", is.Status)
	case is.Expired:
		return fault("PERMIT_EXPIRED", "permit has expired")
	case liveSupplierRev != supplierRev || supplierStatus != "ACTIVE":
		return fault("SUPPLIER_REVISION_STALE", "protected supplier revision changed; amend and re-evaluate")
	}

	// Module 2 containment: an effective admission fence covering the actor,
	// mandate, source system or audience refuses new admission here, under
	// the same locks a fence commit takes, so the two serialise.
	var sourceSystem string
	if err := tx.QueryRow(ctx, `SELECT source_system FROM steelmatter.instructions WHERE tenant_id = $1 AND instruction_id = $2`, p.Tenant, permit.InstructionID).Scan(&sourceSystem); err != nil {
		return err
	}
	if fenceID, gen, err := activeFence(ctx, tx, p.Tenant, p.ID, permit.MandateID, sourceSystem, e.Cfg.Audience); err != nil {
		return err
	} else if isRecoveryHold(fenceID) {
		e.countRefusedByHold(ctx, p.Tenant, fenceID, "admission")
		return fault("CONTAINED", "%s is active: a mandatory freeze has not been put back in force after a restore; nothing was admitted", fenceID)
	} else if fenceID != "" {
		return fault("CONTAINED", "containment fence %s (generation %d) covers this action; nothing was admitted", fenceID, gen)
	}

	if err := e.checkRecoveryWrite(ctx, tx, p.Tenant); err != nil {
		return err
	}

	// Qualification Envelope (QE-1..QE-3): after Module 1's own refusals,
	// the route's current envelope must admit this operation. Evaluated
	// under a lock on the head row, so publication and revocation are
	// ordered against this admission.
	if err := e.envelopeAdmission(ctx, tx, p.Tenant, permit.MandateID, permit.OperationID); err != nil {
		return err
	}

	// Host and session context: the session the permit was issued in must
	// still be unfrozen and unchanged. A freeze takes the session row; this
	// reads it under a share lock, so whichever commits first wins.
	if sessionControl != nil {
		if err := sessionControl.recheck(ctx, tx, e, p.Tenant, permit.PermitID); err != nil {
			return err
		}
	}

	// RecordApproval shares the mandate and instruction locks. Once their
	// latest decision is visible here, withdrawal cannot overtake this commit.
	reason, message, err := approvalDenial(ctx, tx, p.Tenant, permit.InstructionID, permit.ActionRevision,
		actionDigest, is.Amount, liveSupplierRev, m, p.ID)
	if err != nil {
		return err
	}
	if reason != "" {
		return fault(reason, "%s", message)
	}
	// Module 1 §5D: every bound pool must still hold this operation's
	// allocation, and rolling windows count the admission now: all or none.
	// A non-monetary kind never drew on a CAPACITY pool.
	if err := a.admitPools(ctx, tx, p.Tenant, permit.OperationID, a.pools.forAmount(is.Amount), p.ID); err != nil {
		return err
	}
	// Module 1 §5B: recheck the policy at the admission boundary with the
	// assessment and approval binding as they are now, and append the
	// admission decision. A decision cached at evaluation is insufficient.
	if a.policy != nil {
		f, err := factsFromAction(a.canonical, actionDigest, liveSupplierRev)
		if err != nil {
			return err
		}
		out, err := e.decidePolicy(ctx, tx, p.Tenant, a.policy, f, stageAdmission, a.priorDecision == nil)
		if err != nil {
			return err
		}
		if reason, msg, err := e.policyGate(ctx, tx, p.Tenant, out, f, m, p.ID); err != nil {
			return err
		} else if reason != "" {
			// The refusal rolls this transaction back, and the decision
			// appended above with it: carry the decision out with the fault.
			return &admissionRefusal{Fault: fault(reason, "%s", msg), decision: out}
		}
		if a.priorDecision != nil {
			// Recheck current facts before reusing the decision identity from
			// a dispatch whose anchor write survived its SQL rollback.
			out.DecisionID = a.priorDecision.DecisionID
			if !out.binding().sameDecision(a.priorDecision) {
				return fault("REVISION_STALE", "the current policy decision differs from the anchored admission")
			}
		}
		a.decision = out
	}
	a.issuance = is
	return nil
}

// admissionRefusal is the fault of an admission the policy recheck refused.
// It carries the decision that refused it out of the rolled-back admission
// transaction, so a build that records refusals (dispatchRefused) can keep
// the decision, its reasons and its inputs (Module 1 M1-03, B11). Callers
// see the embedded Fault unchanged.
type admissionRefusal struct {
	*Fault
	decision *policyOutcome
}

func (r *admissionRefusal) Unwrap() error { return r.Fault }

// consume applies the same database-time cutoff on both admission paths.
// Older signed permits may outlive a narrower grant in their locked lineage.
func (a *admission) consume(ctx context.Context, tx pgx.Tx) error {
	var grantExpiry *time.Time
	if a.grantScope != nil {
		until, err := contract.ParseTimestamp(a.grantScope.ValidUntil)
		if err != nil {
			return err
		}
		grantExpiry = &until
	}
	tag, err := tx.Exec(ctx, `UPDATE steelmatter.issuances SET status = 'CONSUMED', consumed_at = clock_timestamp()
		WHERE tenant_id = $1 AND permit_id = $2 AND status = 'ACTIVE'
		  AND clock_timestamp() < LEAST(expires_at, $3::timestamptz)`, a.permit.TenantID, a.permit.PermitID, grantExpiry)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fault("PERMIT_EXPIRED", "permit or delegated authority expired during admission")
	}
	return nil
}
