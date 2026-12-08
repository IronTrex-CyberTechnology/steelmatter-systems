package engine

// Module 1 §5E: the engine's kind-aware view of a stored action. The
// purchase action (contract.Action) and the restart action
// (contract.RestartAction) are separate payloads in separate digest
// domains; this file maps each onto the few generic facts the engine needs
// (identity, counterparty and location with their protected revisions, the
// monetary amount) without changing a byte of either payload.

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/actionkind"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
)

// material is one stored action of any registered kind.
type material struct {
	Kind           string // actionkind ID
	InstructionID  string
	ActionRevision int64
	ActorID        string
	Audience       string
	TenantID       string
	// Counterparty is the protected party the action is with: the supplier
	// of a purchase, the service of a restart. Its revision is the
	// destination's protected revision read when the action was built and
	// compared again at authorisation and inside the destination's create.
	Counterparty         string
	CounterpartyRevision int64
	// Location is the delivery point of a purchase or the region of a
	// restart; its revision is the destination's protected revision of that
	// definition, when the destination provides one.
	Location         string
	LocationRevision *int64
	// AmountMinor is the amount held: the full total of a purchase, 0 for a
	// non-monetary kind. Currency is always the deployment currency.
	AmountMinor int64
	Currency    string

	Purchase *contract.Action
	Restart  *contract.RestartAction
	// Profile is an action defined as a contract action profile (software
	// deployment and the other destination profiles): one path for all.
	Profile   *contract.ProfileAction
	Canonical []byte
}

// kindOf reads the kind a stored or presented action names; an action
// without a kind field is the purchase action.
func kindOf(raw []byte) string {
	var head struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal(raw, &head) == nil && head.Kind != "" {
		return head.Kind
	}
	return actionkind.PurchaseOrderIssue
}

// routeProvesNoEffect is the registered route's authority to release exposure
// after a confirmed block. Unknown routes cannot release a hold.
func routeProvesNoEffect(kind string) bool {
	profile, ok := actionkind.Default.Lookup(kind)
	return ok && profile.Capability.ProvesNoEffect
}

// digestKindOf is the contract digest domain of kind.
func digestKindOf(kind string) contract.Kind {
	if k, ok := actionkind.Default.Lookup(kind); ok {
		return contract.Kind(k.DigestKind)
	}
	return contract.KindAction
}

// parseMaterial reads stored canonical bytes (already validated when they
// were written).
func parseMaterial(canonical []byte) (*material, error) {
	m := &material{Kind: kindOf(canonical), Canonical: canonical, Currency: contract.Currency}
	switch m.Kind {
	case actionkind.PurchaseOrderIssue:
		var a contract.Action
		if err := json.Unmarshal(canonical, &a); err != nil {
			return nil, fmt.Errorf("stored action: %w", err)
		}
		m.Purchase = &a
		m.InstructionID, m.ActionRevision, m.ActorID, m.Audience, m.TenantID = a.InstructionID, a.ActionRevision, a.ActorID, a.Audience, a.TenantID
		m.Counterparty, m.CounterpartyRevision, m.Location, m.LocationRevision = a.SupplierID, a.SupplierRevision, a.DeliveryID, a.DeliveryRevision
		m.AmountMinor = a.AmountMinor
	case actionkind.ServiceRestart:
		var r contract.RestartAction
		if err := json.Unmarshal(canonical, &r); err != nil {
			return nil, fmt.Errorf("stored restart action: %w", err)
		}
		m.Restart = &r
		m.InstructionID, m.ActionRevision, m.ActorID, m.Audience, m.TenantID = r.InstructionID, r.ActionRevision, r.ActorID, r.Audience, r.TenantID
		rev := r.RegionRevision
		m.Counterparty, m.CounterpartyRevision, m.Location, m.LocationRevision = r.Service, r.ServiceRevision, r.Region, &rev
	default:
		p := contract.ProfileOfAction(m.Kind)
		if p == nil {
			return nil, fmt.Errorf("stored action of unregistered kind %q", m.Kind)
		}
		tree, perr := contract.ParseStrict(canonical)
		fields, ok := tree.(map[string]any)
		if perr != nil || !ok {
			return nil, fmt.Errorf("stored %s action is not a JSON object", m.Kind)
		}
		a := &contract.ProfileAction{Profile: p, Fields: fields}
		m.Profile = a
		m.InstructionID, m.ActionRevision, m.ActorID, m.Audience, m.TenantID = a.Str("instruction_id"), a.Int("action_revision"), a.Str("actor_id"), a.Str("audience"), a.Str("tenant_id")
		m.Counterparty, m.CounterpartyRevision, m.Location = a.Str(p.Counterparty), a.Int(p.CounterpartyRevision), a.Str(p.Location)
		if p.LocationRevision != "" {
			rev := a.Int(p.LocationRevision)
			m.LocationRevision = &rev
		}
		if p.Amount != "" {
			m.AmountMinor = a.Int(p.Amount)
		}
	}
	return m, nil
}

// validateMaterial validates a presented action of any registered kind
// (strict profile, closed schema, semantics) and returns it with its
// canonical bytes and digest in the kind's own domain.
func validateMaterial(raw []byte) (*material, string, *contract.Error) {
	kind := kindOf(raw)
	k, ok := actionkind.Default.Lookup(kind)
	if !ok {
		return nil, "", &contract.Error{Code: contract.CodeSchemaViolation, Detail: fmt.Sprintf("action kind %q is not registered", kind)}
	}
	if _, verr := contract.Validate(contract.Kind(k.DigestKind), raw); verr != nil {
		return nil, "", verr
	}
	canonical, digest, err := k.Encode(raw)
	if err != nil {
		if ce, ok := err.(*contract.Error); ok {
			return nil, "", ce
		}
		return nil, "", &contract.Error{Code: contract.CodeSchemaViolation, Detail: err.Error()}
	}
	m, perr := parseMaterial(canonical)
	if perr != nil {
		return nil, "", &contract.Error{Code: contract.CodeSchemaViolation, Detail: perr.Error()}
	}
	return m, digest, nil
}

// digest recomputes the action digest in the kind's domain.
func (m *material) digest() string {
	return contract.Digest(digestKindOf(m.Kind), m.Canonical)
}

// monetary reports whether the kind holds money.
func (m *material) monetary() bool {
	return m.Kind == actionkind.PurchaseOrderIssue || (m.Profile != nil && m.Profile.Profile.Amount != "")
}

// connectorAction maps the stored, authorised action to the canonical
// action the connector sends (D1 v1.2). Nothing caller-supplied is added.
// A purchase is sent exactly as before; another kind is sent as its kind
// and canonical material.
func (m *material) connectorAction(opRef, companyRef, permitDigest string, expectedMinSeq int64) connector.Action {
	if m.Purchase != nil {
		return toConnectorAction(opRef, companyRef, permitDigest, m.Purchase, expectedMinSeq)
	}
	return connector.Action{OpRef: opRef, ActionRevision: m.ActionRevision, CompanyRef: companyRef, DeliveryRef: m.Location, SupplierRef: m.Counterparty,
		SupplierRevision: m.CounterpartyRevision, Lines: []connector.Line{}, AmountMinor: m.AmountMinor, Currency: m.Currency, PermitDigest: permitDigest,
		ExpectedMinSeq: expectedMinSeq, DeliveryRevision: m.LocationRevision, Kind: m.Kind, Material: append(json.RawMessage(nil), m.Canonical...)}
}

// matches reports whether a destination record is the established, matching
// outcome of this action: for a purchase, a confirmed order with exactly the
// approved details (dispatchRow.matches); for another kind, the kind's own
// comparator over the destination's record, under the same company and
// permit binding.
func (m *material) matches(companyRef, permitDigest string, o *connector.Order) bool {
	if o == nil {
		return false
	}
	if m.Purchase != nil {
		d := dispatchRow{companyRef: companyRef, permitDigest: permitDigest, action: *m.Purchase}
		return d.matches(o)
	}
	k, ok := actionkind.Default.Lookup(m.Kind)
	if !ok || o.ID == "" || o.CompanyRef != companyRef || o.PermitDigest != permitDigest || o.Kind != m.Kind || len(o.Record) == 0 {
		return false
	}
	c, err := k.Compare(m.Canonical, o.Record)
	return err == nil && c.Match
}

// finalCharge is what settlement commits for an established, matching
// outcome of this action that held amount: the kind's final charge read
// from the destination's record when the kind reports one (ai.allowance:
// the provider's METERED charge), otherwise the whole amount. observed is
// false in the second case: the record carries a ceiling only. An error
// means the record is not positive, final proof of a charge within the
// hold; the caller keeps the exposure and opens a discrepancy.
func (m *material) finalCharge(o *connector.Order, amount int64) (charge int64, observed bool, err error) {
	if m.Purchase != nil {
		return amount, false, nil
	}
	k, ok := actionkind.Default.Lookup(m.Kind)
	if !ok || k.FinalCharge == nil {
		return amount, false, nil
	}
	if o == nil || len(o.Record) == 0 {
		return 0, false, errors.New("no destination record to read the final charge from")
	}
	if charge, err = k.FinalCharge(m.Canonical, o.Record); err != nil {
		return 0, false, err
	}
	if charge < 0 || charge > amount {
		return 0, false, fmt.Errorf("final charge %d is outside the held exposure %d", charge, amount)
	}
	return charge, true, nil
}

// reviewedCharge is the charge a reviewed repair of a metered operation may
// settle at: read from the one destination record of this operation, on
// this route and under this permit, by the kind's rule for reviewed
// charges. An error means the record establishes no charge within the hold.
func (m *material) reviewedCharge(companyRef, permitDigest string, o *connector.Order, amount int64) (charge int64, record []byte, err error) {
	k, ok := actionkind.Default.Lookup(m.Kind)
	if !ok || k.FinalCharge == nil {
		return 0, nil, errors.New("the kind does not settle at a metered charge")
	}
	if o == nil || o.ID == "" || len(o.Record) == 0 {
		return 0, nil, errors.New("no destination record to read the charge from")
	}
	if o.CompanyRef != companyRef || o.PermitDigest != permitDigest || o.Kind != m.Kind {
		return 0, nil, errors.New("the destination record is not this operation's: route, permit or kind differ")
	}
	if k.ReviewedCharge != nil {
		charge, record, err = k.ReviewedCharge(m.Canonical, o.Record)
	} else {
		charge, err = k.FinalCharge(m.Canonical, o.Record)
		record = o.Record
	}
	if err != nil {
		return 0, nil, err
	}
	if charge < 0 || charge > amount {
		return 0, nil, fmt.Errorf("the charge %d is outside the authorised ceiling %d", charge, amount)
	}
	return charge, record, nil
}

// metered reports whether the kind settles at a final charge read from the
// destination (ai.allowance), and not at the authorised amount.
func (m *material) metered() bool {
	if m.Purchase != nil {
		return false
	}
	k, ok := actionkind.Default.Lookup(m.Kind)
	return ok && k.FinalCharge != nil
}

// pending reports whether a destination record shows this action accepted
// and still in progress under its kind's rules (a rollout that is accepted
// or rolling): not success, not conflict. The operation stays unresolved
// and keeps its hold until a terminal record is read.
func (m *material) pending(companyRef, permitDigest string, o *connector.Order) bool {
	k, ok := actionkind.Default.Lookup(m.Kind)
	if !ok || o == nil || o.ID == "" || o.Kind != m.Kind || o.CompanyRef != companyRef || o.PermitDigest != permitDigest {
		return false
	}
	for _, s := range k.PendingStates {
		if o.State == s {
			return true
		}
	}
	return false
}
