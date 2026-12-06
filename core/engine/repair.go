package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/anchor"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/failpoint"
)

// HELD findings and repairs (D5 decision, 28 Oct 2026): the preparer
// records HELD findings and prepares repair evidence, the reviewer checks it, and
// the confirmer authorizes repairs after the recovery checks pass. An operator note
// alone cannot release budget: only ConfirmRepair moves a HELD or MISMATCH
// amount, and only after all three steps are in the anchor.

// Repair outcomes.
const (
	RepairCommit  = "COMMIT"  // the earlier order is established: unresolved -> committed
	RepairRelease = "RELEASE" // no order exists or can exist: unresolved -> available
	// RepairAnchor re-appends a missing DISPATCH_INTENT to an anchor found
	// behind the engine database (R1 decision 4). It moves no budget and goes
	// through the same three people: prepare, review, ConfirmAnchorRepair.
	RepairAnchor = "ANCHOR_REPAIR"
)

// requireReleaseRoute decides whether a RELEASE repair is possible on the
// operation's route at all.
//
// A route whose kind proves no effect may release under releaseProof alone.
// A route whose kind does not (its provider's lookup may lag a write it
// already accepted, so an empty read proves nothing) may release only an
// operation that was parked HELD, and only on evidence the engine reads
// itself, never on an operator's statement:
//
//   - the destination's own journal in the recovery anchor shows the
//     reference permanently blocked and no create attempt before the block,
//     so no effect was accepted and none can be accepted later;
//   - at confirmation (fresh), the destination is read again through the
//     connector and holds no record for the reference.
//
// A route with no such journal (a provider reached without a guard that
// writes it) never satisfies this: its hold stays until the provider's own
// record establishes the outcome.
func (e *Engine) requireReleaseRoute(ctx context.Context, q querier, tenant, opRef string, c connector.Connector, fresh bool) error {
	var canonical []byte
	var status string
	if err := q.QueryRow(ctx, `SELECT action_canonical, status FROM steelmatter.dispatches WHERE tenant_id = $1 AND op_ref = $2`, tenant, opRef).Scan(&canonical, &status); err != nil {
		return classify(err)
	}
	m, err := parseMaterial(canonical)
	if err != nil {
		return fault("FORBIDDEN", "RELEASE_NOT_PROVEN: the stored action cannot be read; the amount stays held")
	}
	if routeProvesNoEffect(m.Kind) {
		return nil
	}
	if status != DispatchHeld && status != DispatchFenced {
		return fault("FORBIDDEN", "RELEASE_NOT_PROVEN: the action route cannot prove no effect and the operation is %s, not parked HELD; the amount stays held", status)
	}
	if e.Anchor == nil {
		return fault("FORBIDDEN", "RELEASE_NOT_PROVEN: the action route cannot prove no effect and no recovery anchor holds a destination journal; the amount stays held")
	}
	p, err := e.Anchor.ProofFor(ctx, e.Cfg.CompanyRef, opRef)
	if err != nil {
		return dependency("recovery anchor", err)
	}
	switch {
	case p.CreateIntent || p.CreateDone != nil:
		return fault("FORBIDDEN", "RELEASE_NOT_PROVEN: the destination journal records a create attempt for %s; the amount stays held until the destination's record establishes the outcome", opRef)
	case !p.Blocked:
		return fault("FORBIDDEN", "RELEASE_NOT_PROVEN: the destination journal holds no BLOCK for %s, so a late write is not excluded; the amount stays held", opRef)
	}
	if !fresh {
		return nil
	}
	if c == nil {
		return fault("FORBIDDEN", "RELEASE_NOT_PROVEN: no destination connector to read %s again; the amount stays held", opRef)
	}
	res, err := c.Lookup(ctx, opRef)
	if err != nil {
		return dependency("destination", err)
	}
	if res.Outcome != connector.NotFoundNow && res.Outcome != connector.Fenced {
		return fault("FORBIDDEN", "RELEASE_NOT_PROVEN: the destination answered %s for %s on a fresh read; the amount stays held", res.Outcome, opRef)
	}
	return nil
}

// releaseProof (R1 decision 3, R1-DEF-08): HELD money is released only with
// machine proof that no purchase occurred and that the reference is
// permanently blocked. Human approval alone is not enough. The proof is the
// anchor's destination stream, written by the module's own identity:
//
//   - any CREATE_INTENT or CREATE_DONE means a create was attempted, so
//     whether a purchase occurred cannot be proven: RELEASE is refused and
//     the money stays HELD (only COMMIT, or nothing, is possible);
//   - a BLOCK record makes the reference permanently blocked: the anchor
//     refuses any later CREATE_INTENT for it, even after an Odoo restore.
//
// When there is no BLOCK yet and connector c is given, the engine fences the
// reference first and reads the proof again. Every HELD produced by today's
// settle path carries a create attempt, so in practice RELEASE is refused for
// them; it succeeds only for an operation the anchor shows was never sent.
func (e *Engine) releaseProof(ctx context.Context, c connector.Connector, opRef string) error {
	p, err := e.Anchor.ProofFor(ctx, e.Cfg.CompanyRef, opRef)
	if err != nil {
		return dependency("recovery anchor", err)
	}
	if p.CreateIntent || p.CreateDone != nil {
		return fault("FORBIDDEN", "RELEASE_NOT_PROVEN: the recovery anchor records a create attempt for %s, so no purchase cannot be proven; the amount stays HELD", opRef)
	}
	if p.Blocked {
		return nil
	}
	if c == nil {
		return nil // checked again, with a fence, at confirmation
	}
	if e.Cfg.ObserveOnly {
		return fault("FORBIDDEN", "OBSERVE_ONLY: %s has no BLOCK record and this deployment never writes to the destination; "+
			"a deployment with write authority must fence it before a release", opRef)
	}
	if _, err := c.Fence(ctx, opRef, 0); err != nil {
		return dependency("destination", err)
	}
	if p, err = e.Anchor.ProofFor(ctx, e.Cfg.CompanyRef, opRef); err != nil {
		return dependency("recovery anchor", err)
	}
	switch {
	case p.CreateIntent || p.CreateDone != nil:
		return fault("FORBIDDEN", "RELEASE_NOT_PROVEN: the recovery anchor records a create attempt for %s; the amount stays HELD", opRef)
	case !p.Blocked:
		return fault("FORBIDDEN", "RELEASE_NOT_PROVEN: %s is not permanently blocked (no BLOCK record in the recovery anchor); the amount stays HELD", opRef)
	}
	return nil
}

// FindingRecord is the OPERATOR_FINDING payload.
type FindingRecord struct {
	Finding     string `json:"finding"`
	EvidenceRef string `json:"evidence_ref"`
	RecordedBy  string `json:"recorded_by"`
	Status      string `json:"status"`
}

// RepairEvidenceRecord is the REPAIR_EVIDENCE payload.
type RepairEvidenceRecord struct {
	RepairID    string `json:"repair_id"`
	Outcome     string `json:"outcome"`
	EvidenceRef string `json:"evidence_ref"`
	Summary     string `json:"summary"`
	PreparedBy  string `json:"prepared_by"`
	// Charge is the proof a COMMIT of a metered operation rests on: what
	// the engine itself read at the destination when the repair was
	// prepared. The reviewer approves this, and nothing else is settled.
	Charge *ChargeProof `json:"charge,omitempty"`
}

// ChargeProof binds the final charge of a metered operation to the
// provider record that establishes it: this tenant, this operation, this
// destination route, this currency and the digest of the record as the
// engine read it through the connector. An operator's reference or figure
// is never part of it. It is computed at preparation, shown for review and
// computed again at confirmation; if it changed, the repair needs a fresh
// preparation and review.
type ChargeProof struct {
	Tenant        string `json:"tenant_id"`
	OpRef         string `json:"op_ref"`
	Route         string `json:"route"` // the destination this deployment is bound to
	Kind          string `json:"kind"`
	Unit          string `json:"unit"`
	ExposureMinor int64  `json:"exposure_minor"`
	ChargeMinor   int64  `json:"charge_minor"`
	ReleasedMinor int64  `json:"released_minor"`
	RecordID      string `json:"record_id"`
	RecordDigest  string `json:"record_digest"`
}

func (c *ChargeProof) same(o *ChargeProof) bool {
	return c != nil && o != nil && *c == *o
}

// chargeProofFor reads the destination now and returns the proof of the
// final charge of a metered operation, with the row and the reading it
// rests on. It returns (nil, ...) for a kind that settles at its authorised
// amount: fixed-price repairs are unchanged. When the record does not
// establish a charge (missing, not final, corrected, aggregate only, above
// the authorised ceiling, not matching the approved action, or more than
// one record) it returns CHARGE_NOT_PROVEN: nothing is settled and the
// whole reservation stays held.
func (e *Engine) chargeProofFor(ctx context.Context, c connector.Connector, tenant, opRef string) (*ChargeProof, *dispatchRow, connector.Result, error) {
	var res connector.Result
	d, err := e.loadDispatchForSettle(ctx, tenant, opRef)
	if err != nil {
		return nil, nil, res, err
	}
	if d == nil {
		return nil, nil, res, fault("NOT_FOUND", "operation not found")
	}
	if !d.m.metered() {
		return nil, d, res, nil
	}
	notProven := func(format string, args ...any) error {
		return fault("FORBIDDEN", "%s", fmt.Sprintf("CHARGE_NOT_PROVEN: "+format, args...)+fmt.Sprintf("; nothing is settled and the whole reservation of %d stays held", d.amount))
	}
	if c == nil {
		return nil, d, res, notProven("no destination connector to read the provider's charge record for %s", opRef)
	}
	if res, err = c.Lookup(ctx, opRef); err != nil {
		return nil, d, res, dependency("destination", err)
	}
	if res.OpRef != "" && res.OpRef != opRef {
		return nil, d, res, notProven("the destination answered for another operation")
	}
	if res.Destination == nil || len(res.Duplicates) > 0 {
		return nil, d, res, notProven("the destination returned %s with %d further record(s), not one charge record for %s", res.Outcome, len(res.Duplicates), opRef)
	}
	charge, record, cerr := d.m.reviewedCharge(d.companyRef, d.permitDigest, res.Destination, d.amount)
	if cerr != nil {
		return nil, d, res, notProven("the provider's record does not establish a final charge for this operation (%v)", cerr)
	}
	// The digest covers the record and what binds it to this operation.
	h := sha256.New()
	for _, part := range []string{tenant, opRef, d.companyRef, d.permitDigest, d.m.Kind, res.Destination.ID} {
		fmt.Fprintf(h, "%d:%s|", len(part), part)
	}
	h.Write(record)
	sum := h.Sum(nil)
	return &ChargeProof{Tenant: tenant, OpRef: opRef, Route: d.companyRef, Kind: d.m.Kind, Unit: d.m.Currency, ExposureMinor: d.amount,
		ChargeMinor: charge, ReleasedMinor: d.amount - charge, RecordID: res.Destination.ID, RecordDigest: hex.EncodeToString(sum)}, d, res, nil
}

// RepairReviewRecord is the REPAIR_REVIEWED payload.
type RepairReviewRecord struct {
	RepairID   string `json:"repair_id"`
	Approved   bool   `json:"approved"`
	Note       string `json:"note"`
	ReviewedBy string `json:"reviewed_by"`
	// ProofDigest binds the review to the proof the reviewer saw
	// (repairProofDigest). A confirmation is refused when the proof read at
	// confirmation differs. Reviews recorded before this field existed
	// carry none and keep the earlier behaviour.
	ProofDigest string `json:"proof_digest,omitempty"`
}

// RepairConfirmRecord is the REPAIR_CONFIRMED payload.
type RepairConfirmRecord struct {
	RepairID    string `json:"repair_id"`
	Outcome     string `json:"outcome"`
	EvidenceRef string `json:"evidence_ref"`
	PreparedBy  string `json:"prepared_by"`
	ReviewedBy  string `json:"reviewed_by"`
	ConfirmedBy string `json:"confirmed_by"`
	FromStatus  string `json:"from_status"`
	ToStatus    string `json:"to_status"`
	Move        string `json:"move"`
	// Charge is the reviewed proof a metered COMMIT settles at, as it was
	// read again at confirmation. Absent for a fixed-price operation.
	Charge *ChargeProof `json:"charge,omitempty"`
}

func (e *Engine) needAnchor() error {
	if e.Anchor == nil {
		return fault("SERVICE_UNAVAILABLE", "no recovery anchor is configured")
	}
	return nil
}

// heldOp loads an operation that may carry a finding: HELD, MISMATCH, or
// committed with its order missing after a restore.
func (e *Engine) heldOp(ctx context.Context, tenant, opRef string) (engineOp, error) {
	var o engineOp
	err := e.Pool.QueryRow(ctx, `SELECT tenant_id, op_ref, status, COALESCE(flag, ''), mandate_id, amount_minor FROM steelmatter.dispatches
		WHERE tenant_id = $1 AND op_ref = $2`, tenant, opRef).Scan(&o.tenant, &o.opRef, &o.status, &o.flag, &o.mandate, &o.amount)
	if errors.Is(err, pgx.ErrNoRows) {
		return o, fault("NOT_FOUND", "operation not found")
	}
	if err != nil {
		return o, classify(err)
	}
	if o.status != DispatchHeld && o.status != DispatchMismatch && o.flag == "" {
		return o, fault("REVISION_STALE", "operation is %s; findings and repairs apply only to HELD, MISMATCH or flagged operations", o.status)
	}
	return o, nil
}

// RecordHeldFinding records a HELD finding. It never moves budget.
func (e *Engine) RecordHeldFinding(ctx context.Context, p auth.Principal, opRef, finding, evidenceRef string) (int64, error) {
	if err := e.needAnchor(); err != nil {
		return 0, err
	}
	if err := e.ServesTenant(p.Tenant); err != nil {
		return 0, err
	}
	if p.Kind != auth.Operator {
		return 0, fault("FORBIDDEN", "only an operator records HELD findings")
	}
	if finding == "" || evidenceRef == "" {
		return 0, fault("SCHEMA_VIOLATION", "a finding and an evidence reference are required")
	}
	o, err := e.heldOp(ctx, p.Tenant, opRef)
	if err != nil {
		return 0, err
	}
	return e.Anchor.Append(ctx, anchor.OperatorFinding, p.Tenant, opRef,
		FindingRecord{Finding: finding, EvidenceRef: evidenceRef, RecordedBy: p.ID, Status: o.status}, 0)
}

// PrepareRepair records the repair evidence for a HELD or MISMATCH
// operation with a recorded finding, proposing COMMIT or RELEASE. It returns
// the repair ID. Nothing moves yet.
func (e *Engine) PrepareRepair(ctx context.Context, p auth.Principal, opRef, outcome, evidenceRef, summary string) (string, error) {
	if err := e.needAnchor(); err != nil {
		return "", err
	}
	if err := e.ServesTenant(p.Tenant); err != nil {
		return "", err
	}
	if p.Kind != auth.Operator {
		return "", fault("FORBIDDEN", "only an operator prepares repair evidence")
	}
	if outcome != RepairCommit && outcome != RepairRelease && outcome != RepairAnchor {
		return "", fault("SCHEMA_VIOLATION", "repair outcome must be COMMIT, RELEASE or ANCHOR_REPAIR")
	}
	if evidenceRef == "" {
		return "", fault("SCHEMA_VIOLATION", "an evidence reference is required")
	}
	if outcome == RepairAnchor {
		return e.prepareAnchorRepair(ctx, p, opRef, evidenceRef, summary)
	}
	o, err := e.heldOp(ctx, p.Tenant, opRef)
	if err != nil {
		return "", err
	}
	if o.status != DispatchHeld && o.status != DispatchMismatch {
		return "", fault("REVISION_STALE", "only HELD or MISMATCH operations have amounts to repair")
	}
	recs, err := e.Anchor.RecordsFor(ctx, p.Tenant, opRef)
	if err != nil {
		return "", dependency("recovery anchor", err)
	}
	if !slices.ContainsFunc(recs, func(r anchor.Record) bool { return r.Type == anchor.OperatorFinding }) {
		return "", fault("REVISION_STALE", "record the HELD finding before preparing a repair")
	}
	if outcome == RepairRelease {
		if err := e.requireReleaseRoute(ctx, e.Pool, p.Tenant, opRef, nil, false); err != nil {
			return "", err
		}
		if err := e.releaseProof(ctx, nil, opRef); err != nil {
			return "", err
		}
	}
	var charge *ChargeProof
	if outcome == RepairCommit {
		// A metered operation is committed only at the charge the provider's
		// own record establishes, read here by the engine. Without it there
		// is nothing to review: the reservation is not a charge.
		if charge, _, _, err = e.chargeProofFor(ctx, e.Connector, p.Tenant, opRef); err != nil {
			return "", err
		}
	}
	id := newID("rep")
	_, err = e.Anchor.Append(ctx, anchor.RepairEvidence, p.Tenant, opRef,
		RepairEvidenceRecord{RepairID: id, Outcome: outcome, EvidenceRef: evidenceRef, Summary: summary, PreparedBy: p.ID, Charge: charge}, 0)
	return id, err
}

type repairState struct {
	evidence          *RepairEvidenceRecord
	review            *RepairReviewRecord
	confirmed         *RepairConfirmRecord
	otherConfirmation bool
	// otherWithProof: another confirmation is a release, or a commit that
	// carries a charge proof. A confirmed COMMIT without one cannot be
	// applied to a metered operation, so it does not close the case.
	otherWithProof bool
	// findings are the operation's OPERATOR_FINDING payloads in anchor order.
	findings []json.RawMessage
}

// unprovenConfirmationOnly reports whether every other confirmation of this
// operation is a COMMIT of a metered operation without a charge proof that
// was never applied: the record of a release from before the proof. It can
// never be applied, so it does not close the case; a new repair may be
// reviewed and confirmed. The record itself stays.
func (e *Engine) unprovenConfirmationOnly(ctx context.Context, tenant, opRef string, st repairState, status, applied string) (bool, error) {
	if st.otherWithProof || applied != "" || (status != DispatchHeld && status != DispatchMismatch) {
		return false, nil
	}
	d, err := e.loadDispatchForSettle(ctx, tenant, opRef)
	if err != nil {
		return false, err
	}
	return d != nil && d.m.metered(), nil
}

// repairProof is the material a repair review is bound to: the prepared
// evidence, every operator finding on the operation, the destination's
// restore-proof stream for the operation and the held state itself.
type repairProof struct {
	Evidence     RepairEvidenceRecord `json:"evidence"`
	Findings     []json.RawMessage    `json:"findings"`
	CreateIntent bool                 `json:"create_intent"`
	Blocked      bool                 `json:"blocked"`
	CreateDone   json.RawMessage      `json:"create_done"`
	Status       string               `json:"status"`
	AmountMinor  int64                `json:"amount_minor"`
}

// repairProofDigest reads the current proof for a repair and returns its
// SHA-256 (lowercase hex) over a fixed field order. It is computed when a
// review is recorded and again at confirmation, under the same operation
// lock, so a finding added, a destination record that appeared or was
// blocked, or a changed held state between the two invalidates the review.
func (e *Engine) repairProofDigest(ctx context.Context, opRef string, st repairState, status string, amount int64) (string, error) {
	p, err := e.Anchor.ProofFor(ctx, e.Cfg.CompanyRef, opRef)
	if err != nil {
		return "", dependency("recovery anchor", err)
	}
	proof := repairProof{Evidence: *st.evidence, Findings: st.findings, CreateIntent: p.CreateIntent, Blocked: p.Blocked, Status: status, AmountMinor: amount}
	if proof.Findings == nil {
		proof.Findings = []json.RawMessage{}
	}
	if p.CreateDone != nil {
		if proof.CreateDone, err = json.Marshal(p.CreateDone); err != nil {
			return "", err
		}
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// RepairProofDigest returns the current proof digest of a prepared repair
// for an operator (the value a reviewer is shown and binds a review to).
func (e *Engine) RepairProofDigest(ctx context.Context, p auth.Principal, opRef, repairID string) (string, error) {
	if err := e.needAnchor(); err != nil {
		return "", err
	}
	if err := e.ServesTenant(p.Tenant); err != nil {
		return "", err
	}
	if p.Kind != auth.Operator {
		return "", fault("FORBIDDEN", "only an operator reads repair proof")
	}
	var status string
	var amount int64
	if err := e.Pool.QueryRow(ctx, `SELECT status, amount_minor FROM steelmatter.dispatches WHERE tenant_id = $1 AND op_ref = $2`, p.Tenant, opRef).Scan(&status, &amount); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", fault("NOT_FOUND", "operation not found")
		}
		return "", err
	}
	st, err := e.repairState(ctx, p.Tenant, opRef, repairID)
	if err != nil {
		return "", err
	}
	return e.repairProofDigest(ctx, opRef, st, status, amount)
}

func (e *Engine) repairState(ctx context.Context, tenant, opRef, repairID string) (repairState, error) {
	var st repairState
	recs, err := e.Anchor.RecordsFor(ctx, tenant, opRef)
	if err != nil {
		return st, dependency("recovery anchor", err)
	}
	for _, r := range recs {
		switch r.Type {
		case anchor.OperatorFinding:
			st.findings = append(st.findings, r.Payload)
		case anchor.RepairEvidence:
			var ev RepairEvidenceRecord
			if json.Unmarshal(r.Payload, &ev) == nil && ev.RepairID == repairID {
				st.evidence = &ev
			}
		case anchor.RepairReviewed:
			var rv RepairReviewRecord
			if json.Unmarshal(r.Payload, &rv) == nil && rv.RepairID == repairID {
				st.review = &rv // the latest review counts
			}
		case anchor.RepairConfirmed:
			var rc RepairConfirmRecord
			if err := json.Unmarshal(r.Payload, &rc); err != nil {
				return st, err
			}
			if rc.RepairID == repairID {
				st.confirmed = &rc
			} else if rc.RepairID != "" && rc.Outcome != RepairAnchor {
				st.otherConfirmation = true // anchor repairs move no budget
				if rc.Outcome != RepairCommit || rc.Charge != nil {
					st.otherWithProof = true
				}
			}
		}
	}
	if st.evidence == nil {
		return st, fault("NOT_FOUND", "repair not found")
	}
	return st, nil
}

// ReviewRepair records the independent review. The reviewer must be a configured
// repair reviewer and must not have prepared the evidence.
func (e *Engine) ReviewRepair(ctx context.Context, p auth.Principal, opRef, repairID string, approve bool, note string) error {
	return e.ReviewRepairBound(ctx, p, opRef, repairID, approve, note, "")
}

// ReviewRepairBound is ReviewRepair for a reviewer who states the proof
// digest they were shown. A non-empty expectedProof that no longer equals
// the proof read under the operation lock is refused with REVISION_STALE
// and nothing is recorded. Every review records the digest it was made
// against.
func (e *Engine) ReviewRepairBound(ctx context.Context, p auth.Principal, opRef, repairID string, approve bool, note, expectedProof string) error {
	if err := e.needAnchor(); err != nil {
		return err
	}
	if err := e.ServesTenant(p.Tenant); err != nil {
		return err
	}
	if p.Kind != auth.Operator || !slices.Contains(e.RepairReviewers, p.ID) {
		return fault("FORBIDDEN", "only a configured repair reviewer can review repair evidence")
	}
	return e.inTx(ctx, opRef, func(tx pgx.Tx) error {
		_, status, amount, applied, err := lockRepairOperation(ctx, tx, p.Tenant, opRef)
		if err != nil {
			return err
		}
		st, err := e.repairState(ctx, p.Tenant, opRef, repairID)
		if err != nil {
			return err
		}
		if st.otherConfirmation && st.confirmed == nil {
			if st.otherConfirmation, err = e.unprovenConfirmationOnly(ctx, p.Tenant, opRef, st, status, applied); err != nil {
				return err
			}
			st.otherConfirmation = !st.otherConfirmation
		}
		if st.confirmed != nil || st.otherConfirmation {
			return fault("ALREADY_COMMITTED", "repair already confirmed")
		}
		if st.evidence.PreparedBy == p.ID {
			return fault("FORBIDDEN", "the reviewer must not be the person who prepared the evidence")
		}
		proof, err := e.repairProofDigest(ctx, opRef, st, status, amount)
		if err != nil {
			return err
		}
		if expectedProof != "" && expectedProof != proof {
			return fault("REVISION_STALE", "PROOF_CHANGED: the proof for repair %s changed since it was shown; reload it and review the current proof", repairID)
		}
		_, err = e.Anchor.Append(ctx, anchor.RepairReviewed, p.Tenant, opRef,
			RepairReviewRecord{RepairID: repairID, Approved: approve, Note: note, ReviewedBy: p.ID, ProofDigest: proof}, 0)
		return err
	})
}

// ConfirmRepair durably records the human decision BEFORE applying it to
// the engine. These are separate databases, not an atomic transaction.
// Retries and restore reconciliation replay the same decision idempotently;
// they never ask humans to approve an already-durable decision again.
func (e *Engine) ConfirmRepair(ctx context.Context, p auth.Principal, opRef, repairID string, c connector.Connector) (*DispatchResult, error) {
	if err := e.recoveryReady(c); err != nil {
		return nil, err
	}
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, err
	}
	if p.Kind != auth.Operator || !slices.Contains(e.RepairConfirmers, p.ID) {
		return nil, fault("FORBIDDEN", "only a configured repair confirmer can confirm a repair")
	}
	var fresh *connector.Result // the destination reading a metered COMMIT settles on
	err := e.inTx(ctx, opRef, func(tx pgx.Tx) error {
		fresh = nil
		mandate, status, amount, applied, err := lockRepairOperation(ctx, tx, p.Tenant, opRef)
		if err != nil {
			return err
		}
		// Read the latest review under the SAME lock used by ReviewRepair.
		st, err := e.repairState(ctx, p.Tenant, opRef, repairID)
		if err != nil {
			return err
		}
		if st.evidence.Outcome == RepairAnchor {
			return fault("REVISION_STALE", "an ANCHOR_REPAIR is confirmed with the anchor-repair endpoint")
		}
		if st.otherConfirmation {
			// One exception: the other confirmation is a COMMIT of a metered
			// operation without a charge proof (recorded by a release from
			// before the proof). It was never applied and never can be; the
			// record stays, and this repair supersedes it.
			superseded, err := e.unprovenConfirmationOnly(ctx, p.Tenant, opRef, st, status, applied)
			if err != nil {
				return err
			}
			if !superseded {
				return fault("ALREADY_COMMITTED", "another repair was already confirmed for this operation")
			}
		}
		if st.confirmed != nil {
			return e.applyConfirmedRepairTx(ctx, tx, p.Tenant, opRef, mandate, status, amount, applied, *st.confirmed, nil)
		}
		if st.review == nil || !st.review.Approved {
			return fault("FORBIDDEN", "the repair evidence has not been approved by a reviewer")
		}
		if p.ID == st.evidence.PreparedBy || p.ID == st.review.ReviewedBy {
			return fault("FORBIDDEN", "the confirmer must be different from the preparer and the reviewer")
		}
		if status != DispatchHeld && status != DispatchMismatch {
			return fault("ALREADY_COMMITTED", "operation is already %s", status)
		}
		// A release that the anchor already disproves keeps its own answer
		// (RELEASE_NOT_PROVEN): this is the read-only half of releaseProof,
		// before anything is compared or written.
		if st.evidence.Outcome == RepairRelease {
			if err := e.releaseProof(ctx, nil, opRef); err != nil {
				return err
			}
		}
		// The confirmation is bound to the proof the reviewer approved: read
		// it again under the same lock and refuse when it changed. The
		// decision is not recorded, nothing moves, and a fresh review of the
		// current proof is required. This runs before releaseProof fences
		// the reference, so a refused confirmation writes nothing.
		if st.review.ProofDigest != "" {
			proof, err := e.repairProofDigest(ctx, opRef, st, status, amount)
			if err != nil {
				return err
			}
			if proof != st.review.ProofDigest {
				return fault("REVISION_STALE", "PROOF_CHANGED: the proof for repair %s changed after %s reviewed it; a new review of the current proof is required before confirmation", repairID, st.review.ReviewedBy)
			}
		}
		if on, _, err := e.writesOn(ctx); err != nil || !on {
			return fault("FORBIDDEN", "recovery checks have not passed: writes are not enabled at this engine's generation")
		}
		v, err := e.readViewWithDB(ctx, c, tx)
		if err != nil {
			return err
		}
		if sig := v.signals(); len(sig) > 0 {
			return fault("FORBIDDEN", "recovery checks have not passed: %s %s", sig[0].Code, sig[0].OpRef)
		}
		ev := st.evidence
		to := DispatchCommitted
		if ev.Outcome == RepairRelease {
			if err := e.requireReleaseRoute(ctx, tx, p.Tenant, opRef, c, true); err != nil {
				return err
			}
			if err := e.releaseProof(ctx, c, opRef); err != nil {
				return err
			}
			// G0-3: a reviewed release waits for the destination's declared
			// consistency window like an automatic one; review cannot
			// shorten it.
			if inside, err := e.insideConsistencyWindow(ctx, p.Tenant, opRef, false); err != nil {
				return err
			} else if inside {
				return fault("FORBIDDEN", "RELEASE_NOT_PROVEN: %s is still inside the destination's minimum consistency window; the amount stays HELD", opRef)
			}
			to = DispatchFenced
		}
		var charge *ChargeProof
		if ev.Outcome == RepairCommit {
			// Revalidate: the provider's record is read again now. What is
			// settled is what was reviewed, or nothing.
			now, _, res, err := e.chargeProofFor(ctx, c, p.Tenant, opRef)
			if err != nil {
				return err
			}
			if now != nil {
				if ev.Charge == nil {
					return fault("REVISION_STALE", "PROOF_REQUIRED: this repair was prepared without a charge proof; prepare and review it again")
				}
				if !now.same(ev.Charge) {
					return fault("REVISION_STALE", "PROOF_CHANGED: the provider's charge record changed since it was reviewed (reviewed charge %d on record %s, now %d on record %s); prepare and review the repair again",
						ev.Charge.ChargeMinor, ev.Charge.RecordDigest, now.ChargeMinor, now.RecordDigest)
				}
				charge, fresh = now, &res
			}
		}
		rc := RepairConfirmRecord{RepairID: repairID, Outcome: ev.Outcome, EvidenceRef: ev.EvidenceRef,
			PreparedBy: ev.PreparedBy, ReviewedBy: st.review.ReviewedBy, ConfirmedBy: p.ID,
			FromStatus: status, ToStatus: to, Move: moveFor(to), Charge: charge}
		if _, err := e.Anchor.Append(ctx, anchor.RepairConfirmed, p.Tenant, opRef, rc, e.WriteGeneration()); err != nil {
			return anchorFault(err)
		}
		if err := failpoint.Inject(ctx, failpoint.RepairAfterDecision); err != nil {
			return err
		}
		return e.applyConfirmedRepairTx(ctx, tx, p.Tenant, opRef, mandate, status, amount, applied, rc, fresh)
	})
	if err != nil {
		return nil, err
	}
	return e.GetDispatch(ctx, p.Tenant, opRef)
}

func lockRepairOperation(ctx context.Context, tx pgx.Tx, tenant, opRef string) (mandate, status string, amount int64, applied string, err error) {
	if err = tx.QueryRow(ctx, `SELECT mandate_id FROM steelmatter.dispatches WHERE tenant_id = $1 AND op_ref = $2`, tenant, opRef).Scan(&mandate); err != nil {
		return
	}
	if _, err = lockMandate(ctx, tx, tenant, mandate, "FOR UPDATE"); err != nil {
		return
	}
	err = tx.QueryRow(ctx, `SELECT status, amount_minor, COALESCE(repair_ref, '') FROM steelmatter.dispatches
		WHERE tenant_id = $1 AND op_ref = $2 FOR UPDATE`, tenant, opRef).Scan(&status, &amount, &applied)
	return
}

func (e *Engine) applyConfirmedRepairTx(ctx context.Context, tx pgx.Tx, tenant, opRef, mandate, status string, amount int64, applied string, rc RepairConfirmRecord, fresh *connector.Result) error {
	if rc.RepairID == "" || rc.EvidenceRef == "" || rc.PreparedBy == "" || rc.ReviewedBy == "" || rc.ConfirmedBy == "" ||
		rc.PreparedBy == rc.ReviewedBy || rc.PreparedBy == rc.ConfirmedBy || rc.ReviewedBy == rc.ConfirmedBy ||
		!((rc.Outcome == RepairCommit && rc.ToStatus == DispatchCommitted) || (rc.Outcome == RepairRelease && rc.ToStatus == DispatchFenced)) {
		return fault("SERVICE_UNAVAILABLE", "invalid confirmed repair record; keep budget held")
	}
	if applied == rc.RepairID && status == rc.ToStatus {
		return nil
	}
	if rc.Outcome == RepairRelease {
		if err := e.requireReleaseRoute(ctx, tx, tenant, opRef, nil, false); err != nil {
			return err
		}
	}
	if applied == "" && status == rc.ToStatus {
		// Recovery may already have established the same destination outcome.
		// Attach the surviving decision without moving its budget a second time.
		_, err := tx.Exec(ctx, `UPDATE steelmatter.dispatches SET repair_ref = $3
			WHERE tenant_id = $1 AND op_ref = $2`, tenant, opRef, rc.RepairID)
		return err
	}
	if applied != "" || (status != DispatchHeld && status != DispatchMismatch) {
		return fault("REVISION_STALE", "confirmed repair cannot be applied to operation in %s", status)
	}
	if rc.Outcome == RepairCommit {
		done, err := e.applyMeteredCommitTx(ctx, tx, tenant, opRef, status, amount, rc, fresh)
		if err != nil || done {
			return err
		}
	}
	move := `UPDATE steelmatter.mandates SET unresolved_minor = unresolved_minor - $3, committed_minor = committed_minor + $3 WHERE tenant_id = $1 AND mandate_id = $2`
	if rc.Outcome == RepairRelease {
		move = `UPDATE steelmatter.mandates SET unresolved_minor = unresolved_minor - $3, available_minor = available_minor + $3 WHERE tenant_id = $1 AND mandate_id = $2`
	}
	if err := e.anchorOutcome(ctx, anchor.OutcomeRecord{Tenant: tenant, OpRef: opRef, Destination: e.Cfg.CompanyRef,
		Outcome: "REPAIR_" + rc.Outcome, Status: rc.ToStatus, Move: moveFor(rc.ToStatus), RepairID: rc.RepairID}); err != nil {
		return err
	}
	if err := failpoint.Inject(ctx, failpoint.RepairAfterOutcome); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, move, tenant, mandate, amount); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE steelmatter.dispatches SET status = $3, repair_ref = $4, updated_at = clock_timestamp(), settled_at = clock_timestamp()
		WHERE tenant_id = $1 AND op_ref = $2`, tenant, opRef, rc.ToStatus, rc.RepairID); err != nil {
		return err
	}
	if err := e.settlePoolHolds(ctx, tx, tenant, opRef, rc.ToStatus, rc.ConfirmedBy); err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]any{"op_ref": opRef, "repair_id": rc.RepairID, "outcome": rc.Outcome, "amount_minor": amount,
		"confirmed_by": rc.ConfirmedBy, "reviewed_by": rc.ReviewedBy, "prepared_by": rc.PreparedBy})
	if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.outbox (event_id, tenant_id, event_type, aggregate_id, payload, created_at)
		VALUES ($1, $2, 'operation.repaired', $3, $4, clock_timestamp())`, newID("evt"), tenant, opRef, payload); err != nil {
		return err
	}
	return failpoint.Inject(ctx, failpoint.RepairBeforeCommit)
}

// replayConfirmedRepairs runs after unsettled dispatches have been recovered.
// A durable human decision survives a rollback of the engine database.
func (e *Engine) replayConfirmedRepairs(ctx context.Context) ([]string, error) {
	recs, err := e.Anchor.Records(ctx, anchor.RepairConfirmed)
	if err != nil {
		return nil, err
	}
	var problems []string
	for _, r := range recs {
		var rc RepairConfirmRecord
		if err := json.Unmarshal(r.Payload, &rc); err != nil {
			return problems, err
		}
		if rc.RepairID == "" || rc.Outcome == RepairAnchor {
			continue
		} // anchor-history repair, not a budget decision
		err := e.inTx(ctx, r.OpRef, func(tx pgx.Tx) error {
			m, status, amount, applied, err := lockRepairOperation(ctx, tx, r.Tenant, r.OpRef)
			if err != nil {
				return err
			}
			if rc.Outcome == RepairCommit && rc.Charge == nil && applied != "" && applied != rc.RepairID {
				return nil // superseded by the repair that was applied; the record stays
			}
			return e.applyConfirmedRepairTx(ctx, tx, r.Tenant, r.OpRef, m, status, amount, applied, rc, nil)
		})
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: confirmed repair not applied: %v", r.OpRef, err))
		}
	}
	return problems, nil
}

// prepareAnchorRepair records the preparer's evidence that an anchor found behind
// the engine database may be repaired for opRef: the engine has the
// dispatch, the anchor has no DISPATCH_INTENT for it.
func (e *Engine) prepareAnchorRepair(ctx context.Context, p auth.Principal, opRef, evidenceRef, summary string) (string, error) {
	var n int
	if err := e.Pool.QueryRow(ctx, `SELECT count(*) FROM steelmatter.dispatches WHERE tenant_id = $1 AND op_ref = $2`, p.Tenant, opRef).Scan(&n); err != nil {
		return "", classify(err)
	}
	if n == 0 {
		return "", fault("NOT_FOUND", "operation not found")
	}
	recs, err := e.Anchor.RecordsFor(ctx, p.Tenant, opRef)
	if err != nil {
		return "", dependency("recovery anchor", err)
	}
	if slices.ContainsFunc(recs, func(r anchor.Record) bool { return r.Type == anchor.DispatchIntent }) {
		return "", fault("REVISION_STALE", "the recovery anchor already records this operation; nothing to repair")
	}
	id := newID("rep")
	if _, err := e.Anchor.Append(ctx, anchor.RepairEvidence, p.Tenant, opRef,
		RepairEvidenceRecord{RepairID: id, Outcome: RepairAnchor, EvidenceRef: evidenceRef, Summary: summary, PreparedBy: p.ID}, 0); err != nil {
		return "", dependency("recovery anchor", err)
	}
	return id, nil
}

// ConfirmAnchorRepair is the designated confirmer's confirmation (R1 decision 4) of an
// ANCHOR_REPAIR that the preparer submitted and the reviewer approved: three different
// people, as for budget repairs. The DISPATCH_INTENT is re-appended from the
// stored dispatch, then a REPAIR_CONFIRMED record names the three people and
// the evidence. A repeat is idempotent. It moves no budget; the resume gate
// still has to pass before writes resume.
func (e *Engine) ConfirmAnchorRepair(ctx context.Context, p auth.Principal, opRef, repairID string) error {
	if err := e.needAnchor(); err != nil {
		return err
	}
	if err := e.ServesTenant(p.Tenant); err != nil {
		return err
	}
	if p.Kind != auth.Operator || !slices.Contains(e.RepairConfirmers, p.ID) {
		return fault("FORBIDDEN", "only a configured repair confirmer can confirm an anchor repair")
	}
	return e.inTx(ctx, opRef, func(tx pgx.Tx) error {
		if _, _, _, _, err := lockRepairOperation(ctx, tx, p.Tenant, opRef); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fault("NOT_FOUND", "operation not found")
			}
			return err
		}
		st, err := e.repairState(ctx, p.Tenant, opRef, repairID)
		if err != nil {
			return err
		}
		if st.evidence.Outcome != RepairAnchor {
			return fault("REVISION_STALE", "repair %s is a %s repair, not an ANCHOR_REPAIR", repairID, st.evidence.Outcome)
		}
		if st.confirmed != nil {
			return nil // already confirmed: the same decision, nothing more to do
		}
		if st.review == nil || !st.review.Approved {
			return fault("FORBIDDEN", "the anchor repair evidence has not been approved by a reviewer")
		}
		if p.ID == st.evidence.PreparedBy || p.ID == st.review.ReviewedBy {
			return fault("FORBIDDEN", "the confirmer must be different from the preparer and the reviewer")
		}
		ir, err := intentFromDispatch(ctx, tx, p.Tenant, opRef)
		if err != nil {
			return err
		}
		if _, err := e.Anchor.Append(ctx, anchor.DispatchIntent, p.Tenant, opRef, ir, 0); err != nil {
			return dependency("recovery anchor", err)
		}
		rc := RepairConfirmRecord{RepairID: repairID, Outcome: RepairAnchor, EvidenceRef: st.evidence.EvidenceRef,
			PreparedBy: st.evidence.PreparedBy, ReviewedBy: st.review.ReviewedBy, ConfirmedBy: p.ID}
		if _, err := e.Anchor.Append(ctx, anchor.RepairConfirmed, p.Tenant, opRef, rc, 0); err != nil {
			return dependency("recovery anchor", err)
		}
		return nil
	})
}

// intentFromDispatch rebuilds the DISPATCH_INTENT from the stored dispatch,
// with the same action facts Dispatch writes (found missing by the first
// engine-plus-Odoo run, case C).
func intentFromDispatch(ctx context.Context, tx pgx.Tx, tenant, opRef string) (anchor.IntentRecord, error) {
	var ir anchor.IntentRecord
	var canonical []byte
	err := tx.QueryRow(ctx, `SELECT d.instruction_id, d.action_revision, d.mandate_id, d.control_epoch, d.company_ref, d.permit_id,
		COALESCE(i.permit_jws, ''), d.permit_digest, d.action_canonical, d.action_digest, d.amount_minor,
		COALESCE(to_char(d.admitted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), '')
		FROM steelmatter.dispatches d JOIN steelmatter.issuances i ON i.tenant_id = d.tenant_id AND i.permit_id = d.permit_id
		WHERE d.tenant_id = $1 AND d.op_ref = $2`, tenant, opRef).Scan(&ir.InstructionID, &ir.ActionRevision, &ir.MandateID, &ir.ControlEpoch,
		&ir.CompanyRef, &ir.PermitID, &ir.PermitJWS, &ir.PermitDigest, &canonical, &ir.ActionDigest, &ir.AmountMinor, &ir.AdmittedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ir, fault("NOT_FOUND", "operation not found")
	}
	if err != nil {
		return ir, classify(err)
	}
	ir.Tenant, ir.OpRef, ir.ActionCanonical = tenant, opRef, string(canonical)
	var act struct {
		Currency         string `json:"currency"`
		SupplierID       string `json:"supplier_id"`
		SupplierRevision int64  `json:"supplier_revision"`
		DeliveryID       string `json:"delivery_id"`
	}
	if err := json.Unmarshal(canonical, &act); err != nil {
		return ir, fmt.Errorf("stored action for %s: %w", opRef, err)
	}
	ir.Currency, ir.SupplierRef, ir.SupplierRevision, ir.DeliveryRef = act.Currency, act.SupplierID, act.SupplierRevision, act.DeliveryID
	var src instructionSource
	if err := tx.QueryRow(ctx, `SELECT source_system, source_record_id, issuer_principal, creation_request_digest FROM steelmatter.instructions
		WHERE tenant_id = $1 AND instruction_id = $2`, tenant, ir.InstructionID).Scan(&src.System, &src.RecordID, &src.Issuer, &src.Digest); err != nil {
		return ir, classify(err)
	}
	src.apply(&ir)
	return ir, nil
}

// applyMeteredCommitTx settles a confirmed COMMIT of a metered operation at
// the charge its proof established, through the settlement transaction the
// worker uses: committed charge, released remainder, pool holds, witness and
// recorded attempt. done is false for a fixed-price operation, which the
// caller commits at its authorised amount as before.
//
// A metered operation is never committed without a proof bound to it. A
// confirmation recorded without one (by a release from before the proof
// existed) is refused: its reservation stays held and the record is kept
// for an operator to resolve with a new repair.
func (e *Engine) applyMeteredCommitTx(ctx context.Context, tx pgx.Tx, tenant, opRef, status string, amount int64, rc RepairConfirmRecord, fresh *connector.Result) (done bool, err error) {
	d, err := e.loadDispatchForSettle(ctx, tenant, opRef)
	if err != nil {
		return false, err
	}
	if d == nil {
		return false, fault("NOT_FOUND", "operation not found")
	}
	if !d.m.metered() {
		return false, nil
	}
	c := rc.Charge
	if c == nil {
		return true, fault("FORBIDDEN", "CHARGE_NOT_PROVEN: the confirmed repair %s carries no charge proof for this metered operation; nothing is settled and the reservation of %d stays held", rc.RepairID, amount)
	}
	if c.Tenant != tenant || c.OpRef != opRef || c.Route != d.companyRef || c.Kind != d.m.Kind || c.Unit != d.m.Currency || c.ExposureMinor != amount ||
		c.ChargeMinor < 0 || c.ChargeMinor > amount || c.ReleasedMinor != amount-c.ChargeMinor || c.RecordDigest == "" {
		return true, fault("FORBIDDEN", "CHARGE_NOT_PROVEN: the charge proof of repair %s is not bound to this tenant, operation, route, currency and reservation; nothing is settled", rc.RepairID)
	}
	d.status, d.repairRef = status, rc.RepairID
	res := connector.Result{Outcome: connector.Found, OpRef: opRef}
	if fresh != nil {
		res = *fresh
	}
	fs := finalSettlement{exposure: amount, committed: c.ChargeMinor, released: c.ReleasedMinor, observed: true, recorded: true, proof: c.RecordID}
	if _, err := e.applySettlementTx(ctx, tx, d, res, DispatchCommitted, "operation.committed", newID("evt"), fs, "repair:"+rc.ConfirmedBy, rc.RepairID); err != nil {
		return true, err
	}
	if err := failpoint.Inject(ctx, failpoint.RepairAfterOutcome); err != nil {
		return true, err
	}
	payload, _ := json.Marshal(map[string]any{"op_ref": opRef, "repair_id": rc.RepairID, "outcome": rc.Outcome, "amount_minor": amount,
		"committed_minor": c.ChargeMinor, "released_minor": c.ReleasedMinor, "record_digest": c.RecordDigest,
		"confirmed_by": rc.ConfirmedBy, "reviewed_by": rc.ReviewedBy, "prepared_by": rc.PreparedBy})
	if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.outbox (event_id, tenant_id, event_type, aggregate_id, payload, created_at)
		VALUES ($1, $2, 'operation.repaired', $3, $4, clock_timestamp())`, newID("evt"), tenant, opRef, payload); err != nil {
		return true, err
	}
	return true, failpoint.Inject(ctx, failpoint.RepairBeforeCommit)
}
