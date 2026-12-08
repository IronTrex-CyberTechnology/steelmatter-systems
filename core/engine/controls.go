package engine

// Module 1 §5F: the signed control record. Once an operation's execution
// record exists, the engine assembles one control record from the
// authoritative records (the admission decision with the assessment it
// consumed and the approval binding it relied on, the delegated lineage
// recorded at issuance and the typed pool allocations) and binds them to
// the action digest, the permit digest and the execution digest of the
// established outcome. The canonical bytes are written once; the evidence
// worker signs them with SM-CONTROL+JWS. A deployment whose service key
// lacks that purpose exports no control record and the bundle says so.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/actionkind"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/failpoint"
)

// buildPendingControls writes the control record of every operation whose
// execution record exists and whose control record does not.
func (e *Engine) buildPendingControls(ctx context.Context) error {
	ops, err := e.listOps(ctx, `SELECT o.tenant_id, o.operation_id FROM steelmatter.evidence_operations o
		WHERE NOT EXISTS (SELECT 1 FROM steelmatter.evidence_controls c WHERE c.tenant_id = o.tenant_id AND c.operation_id = o.operation_id)
		AND `+notBackedOff(workerEvidence, "o.tenant_id", "o.operation_id")+` ORDER BY o.committed_at LIMIT 100`)
	if err != nil {
		return err
	}
	return runIsolated(ctx, e, workerEvidence, ops, opKey, func(k [2]string) error {
		return e.buildControl(ctx, k[0], k[1])
	})
}

// buildControl assembles and stores the control record of one committed
// operation, once. It reads only authoritative records and never a
// projection; every digest it binds is recomputed from stored bytes.
func (e *Engine) buildControl(ctx context.Context, tenant, op string) error {
	return e.inTx(ctx, op, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.evidence_controls WHERE tenant_id = $1 AND operation_id = $2)`, tenant, op).Scan(&exists); err != nil || exists {
			return err
		}
		var instructionID, targetOrder string
		var revision, amount int64
		var actionCanonical, execCanonical []byte
		var permitDigest *string
		var committed time.Time
		err := tx.QueryRow(ctx, `SELECT o.instruction_id, o.action_revision, o.target_order_id, o.execution_canonical, o.committed_at, i.permit_digest, a.action_canonical,
			i.amount_minor
			FROM steelmatter.evidence_operations o
			JOIN steelmatter.issuances i ON i.tenant_id = o.tenant_id AND i.operation_id = o.operation_id
			JOIN steelmatter.action_revisions a ON a.tenant_id = o.tenant_id AND a.instruction_id = o.instruction_id AND a.action_revision = o.action_revision
			WHERE o.tenant_id = $1 AND o.operation_id = $2`, tenant, op).
			Scan(&instructionID, &revision, &targetOrder, &execCanonical, &committed, &permitDigest, &actionCanonical, &amount)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if permitDigest == nil {
			return fmt.Errorf("operation %s: no permit digest to bind", op)
		}
		kind := actionkind.PurchaseOrderIssue
		var head struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal(actionCanonical, &head) == nil && head.Kind != "" {
			kind = head.Kind
		}
		c := contract.Control{SchemaVersion: contract.SchemaVersion, CryptoProfile: contract.CryptoProfile, ControlID: newID("ctl"), OperationID: op,
			TenantID: tenant, InstructionID: instructionID, ActionRevision: revision, ActionKind: kind,
			ActionDigest: contract.Digest(contract.KindAction, actionCanonical), PermitDigest: *permitDigest,
			ExecutionDigest: contract.Digest(contract.KindExecution, execCanonical), RouteID: e.routeID(), Pools: []contract.ControlPool{},
			Outcome: contract.ControlOutcome{Status: DispatchCommitted, TargetOrderID: targetOrder, AmountMinor: amount, Currency: contract.Currency, CommittedAt: ts(committed)}}
		if k, ok := actionkind.Default.Lookup(kind); ok && k.DigestKind != string(contract.KindAction) {
			c.ActionDigest = contract.Digest(contract.Kind(k.DigestKind), actionCanonical)
		}
		// The admission decision, its assessment's content digest and the
		// approval that satisfied its review obligation.
		var pol contract.ControlPolicy
		var route string
		var policyRev int64
		var reasons, obligations []byte
		var assessment, review *string
		err = tx.QueryRow(ctx, `SELECT d.decision_id, d.route_id, d.policy_revision, d.outcome, d.reasons, d.effective_obligations, d.context_digest, d.assessment_id, d.review_digest
			FROM steelmatter.admission_decisions a JOIN steelmatter.policy_decisions d ON d.tenant_id = a.tenant_id AND d.decision_id = a.decision_id
			WHERE a.tenant_id = $1 AND a.op_ref = $2`, tenant, op).
			Scan(&pol.DecisionID, &route, &policyRev, &pol.Outcome, &reasons, &obligations, &pol.ContextDigest, &assessment, &review)
		switch {
		case err == nil:
			pol.PolicyVersion = fmt.Sprintf("%s@%d", route, policyRev)
			if err := json.Unmarshal(reasons, &pol.Reasons); err != nil {
				return err
			}
			if err := json.Unmarshal(obligations, &pol.Obligations); err != nil {
				return err
			}
			pol.Reasons, pol.Obligations = orEmptyStrings(pol.Reasons), orEmptyStrings(pol.Obligations)
			if assessment != nil {
				pol.AssessmentID = *assessment
				if err := tx.QueryRow(ctx, `SELECT content_digest FROM steelmatter.action_assessments WHERE tenant_id = $1 AND assessment_id = $2`, tenant, *assessment).
					Scan(&pol.AssessmentDigest); err != nil {
					return err
				}
			}
			if review != nil {
				pol.ReviewDigest = *review
				var approvalID string
				if err := tx.QueryRow(ctx, `SELECT b.approval_id FROM steelmatter.approval_bindings b JOIN steelmatter.approvals ap ON ap.tenant_id = b.tenant_id AND ap.approval_id = b.approval_id
					WHERE b.tenant_id = $1 AND ap.instruction_id = $2 AND ap.action_revision = $3 AND b.review_digest = $4
					ORDER BY ap.decided_at DESC, ap.approval_id DESC LIMIT 1`, tenant, instructionID, revision, *review).Scan(&approvalID); err == nil {
					pol.ApprovalID = approvalID
				} else if !errors.Is(err, pgx.ErrNoRows) {
					return err
				}
			}
			c.Policy = &pol
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		// The lineage the permit was issued under, exactly as recorded.
		var grantID, chain string
		var grantRev int64
		err = tx.QueryRow(ctx, `SELECT grant_id, revision, chain_digest FROM steelmatter.operation_grants WHERE tenant_id = $1 AND op_ref = $2`, tenant, op).
			Scan(&grantID, &grantRev, &chain)
		switch {
		case err == nil:
			g := &contract.ControlGrant{ChainDigest: chain}
			ch, err := loadGrantChain(ctx, tx, tenant, grantID, "")
			if err != nil {
				return err
			}
			for _, l := range ch.Links {
				g.GrantIDs = append(g.GrantIDs, l.GrantID)
				g.Revisions = append(g.Revisions, l.Revision)
			}
			c.Grant = g
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		rows, err := tx.Query(ctx, `SELECT a.pool_id, p.kind, p.unit, a.quantity, a.state FROM steelmatter.resource_allocations a
			JOIN steelmatter.resource_pools p ON p.tenant_id = a.tenant_id AND p.pool_id = a.pool_id WHERE a.tenant_id = $1 AND a.op_ref = $2 ORDER BY a.pool_id`, tenant, op)
		if err != nil {
			return err
		}
		for rows.Next() {
			var p contract.ControlPool
			if err := rows.Scan(&p.PoolID, &p.Kind, &p.Unit, &p.Quantity, &p.State); err != nil {
				rows.Close()
				return err
			}
			c.Pools = append(c.Pools, p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		c.RecordedAt = ts(now)
		if sessionControl != nil {
			if c.Session, err = sessionControl.control(ctx, tx, tenant, op); err != nil {
				return err
			}
		}
		raw, _ := json.Marshal(c)
		canonical, digest, err := contract.CanonicalDigest(contract.KindControl, raw)
		if err != nil {
			return fmt.Errorf("operation %s: control record: %w", op, err)
		}
		_, err = tx.Exec(ctx, `INSERT INTO steelmatter.evidence_controls (tenant_id, operation_id, control_id, control_canonical, control_digest, created_at)
			VALUES ($1, $2, $3, $4, $5, $6)`, tenant, op, c.ControlID, canonical, digest, now)
		return err
	})
}

// SignControl signs a stored control record if it is not yet signed and a
// control signing key is configured. Without one the record stays
// unsigned and the bundle lists control_jws as incomplete.
func (e *Engine) SignControl(ctx context.Context, tenant, operationID string) error {
	var canonical []byte
	err := e.Pool.QueryRow(ctx, `SELECT control_canonical FROM steelmatter.evidence_controls WHERE tenant_id = $1 AND operation_id = $2 AND control_jws IS NULL`,
		tenant, operationID).Scan(&canonical)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	signer, err := e.signer("SM-CONTROL+JWS")
	if err != nil {
		return err
	}
	if err := failpoint.Inject(ctx, failpoint.EvidenceBeforeSign); err != nil {
		return err
	}
	jws, err := contract.Sign(contract.KindControl, canonical, signer)
	if err != nil {
		return err
	}
	_, err = e.Pool.Exec(ctx, `UPDATE steelmatter.evidence_controls SET control_jws = $3 WHERE tenant_id = $1 AND operation_id = $2 AND control_jws IS NULL`,
		tenant, operationID, jws)
	return err
}

// signPendingControls signs unsigned control records; without a control
// key nothing is attempted and the records stay pending.
func (e *Engine) signPendingControls(ctx context.Context) (int, error) {
	if _, ok := e.Signers["SM-CONTROL+JWS"]; !ok {
		return 0, nil
	}
	ops, err := e.listOps(ctx, `SELECT c.tenant_id, c.operation_id FROM steelmatter.evidence_controls c
		WHERE c.control_jws IS NULL AND `+notBackedOff(workerEvidence, "c.tenant_id", "c.operation_id")+` ORDER BY c.created_at LIMIT 100`)
	if err != nil || len(ops) == 0 {
		return 0, err
	}
	n := 0
	err = runIsolated(ctx, e, workerEvidence, ops, opKey, func(o [2]string) error {
		if err := e.SignControl(failpoint.WithKey(ctx, o[1]), o[0], o[1]); err != nil {
			return err
		}
		n++
		return nil
	})
	return n, err
}
