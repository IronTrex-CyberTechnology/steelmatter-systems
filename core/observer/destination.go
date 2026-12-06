package observer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/actionkind"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
)

// kindOf reads the kind a stored action names; absent means the purchase
// action.
func kindOf(raw []byte) string {
	var head struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal(raw, &head) == nil && head.Kind != "" {
		return head.Kind
	}
	return actionkind.PurchaseOrderIssue
}

// observeKind reads back an action of a non-purchase kind: the destination
// is asked for its record of op_ref with the observer identity and the
// kind's comparator judges it against the authorised material. The
// observed digest is the digest, in the kind's domain, of the destination's
// record when one exists; it equals the expected action digest only when
// the comparator finds no difference, so MATCH and digest equality agree.
func (o *Observer) observeKind(ctx context.Context, tenant, op string, destination DestinationReader, kind *actionkind.Kind, canonical []byte,
	executionDigest, company, permitDigest, orderID string) (*Result, error) {
	var head struct {
		InstructionID  string `json:"instruction_id"`
		ActionRevision int64  `json:"action_revision"`
	}
	if err := json.Unmarshal(canonical, &head); err != nil {
		return nil, err
	}
	digestKind := contract.Kind(kind.DigestKind)
	a := connector.Action{OpRef: op, ActionRevision: head.ActionRevision, CompanyRef: company, Currency: contract.Currency, PermitDigest: permitDigest,
		Kind: kind.ID, Material: append(json.RawMessage(nil), canonical...)}
	readback, err := destination.Observe(ctx, a)
	if err != nil {
		return nil, err
	}
	if readback.OpRef != "" && readback.OpRef != op {
		return nil, fmt.Errorf("observer received another operation: %s", readback.OpRef)
	}
	if readback.Outcome != connector.Match && readback.Outcome != connector.Mismatch && readback.Outcome != connector.InsufficientEvidence && readback.Outcome != connector.NotFound {
		return nil, fmt.Errorf("destination observation unavailable: %s", readback.Outcome)
	}
	res := &Result{ObservationID: newID("obs"), OperationID: op, ExpectedActionDigest: contract.Digest(digestKind, canonical), Status: "INSUFFICIENT_EVIDENCE"}
	res.Rows = rowsOf(readback)
	observedCompany, observedState, observedPermit := "", "", ""
	if dest := readback.Destination; dest != nil {
		observedCompany, observedState, observedPermit = dest.CompanyRef, dest.State, dest.PermitDigest
		if dest.ID == orderID && dest.Kind == kind.ID && len(dest.Record) > 0 {
			c, cerr := kind.Compare(canonical, dest.Record)
			if cerr != nil {
				return nil, cerr
			}
			digest := res.ExpectedActionDigest
			if !c.Match {
				rec, err := contract.Canonicalize(dest.Record)
				if err != nil {
					return nil, err
				}
				digest = contract.Digest(digestKind, rec)
			}
			if len(readback.Duplicates) > 0 {
				digest = conflictDigest(digestKind, res.Rows)
			}
			res.ObservedActionDigest = &digest
			res.Status = "MISMATCH"
			if c.Match && observedCompany == company && observedPermit == permitDigest && len(readback.Duplicates) == 0 {
				res.Status = "MATCH"
			}
		}
	}
	if err := o.Pool.QueryRow(ctx, `SELECT date_trunc('second',clock_timestamp())`).Scan(&res.ObservedAt); err != nil {
		return nil, err
	}
	payload := contract.Observation{SchemaVersion: contract.ExternalEvidenceVersion, CryptoProfile: contract.CryptoProfile,
		ObservationID: res.ObservationID, ObserverID: o.ObserverID, OperationID: op, TenantID: tenant, InstructionID: head.InstructionID,
		ExecutionDigest: executionDigest, ExpectedActionDigest: res.ExpectedActionDigest, ObservedActionDigest: res.ObservedActionDigest,
		TargetOrderID: orderID, Status: res.Status, ObservedAt: res.ObservedAt.UTC().Format("2006-01-02T15:04:05Z"),
		ExpectedCompanyRef: company, ObservedCompanyRef: &observedCompany, ObservedState: &observedState, ExpectedPermitDigest: permitDigest, ObservedPermitDigest: &observedPermit}
	raw, _ := json.Marshal(payload)
	res.Canonical, res.Digest, err = contract.CanonicalDigest(contract.KindObservation, raw)
	if err != nil {
		return nil, err
	}
	res.JWS, err = contract.Sign(contract.KindObservation, res.Canonical, o.Signer)
	return res, err
}

// conflictDigest digests every reported row together (M1-T15): the
// observed digest of a destination that holds more than one row for an
// op_ref, which can never equal the digest of one authorised action.
func conflictDigest(kind contract.Kind, rows []connector.Order) string {
	raw, _ := json.Marshal(map[string]any{"conflict": "DUPLICATE_ROWS", "rows": rows})
	canon, err := contract.Canonicalize(raw)
	if err != nil {
		canon = raw
	}
	return contract.Digest(kind, canon)
}

// rowsOf lists every destination row a readback reported (M1-T15): the
// primary row and any duplicates, in the order reported.
func rowsOf(r connector.Result) []connector.Order {
	var rows []connector.Order
	if r.Destination != nil {
		rows = append(rows, *r.Destination)
	}
	return append(rows, r.Duplicates...)
}

// DestinationReader exposes only observation, never create or fence.
// The Odoo implementation uses its separate observer credential for this call.
type DestinationReader interface {
	Observe(context.Context, connector.Action) (connector.Result, error)
}

func (o *Observer) ObserveDestination(ctx context.Context, tenant, op string, destination DestinationReader) (*Result, error) {
	if destination == nil {
		return nil, errors.New("destination observer is unavailable")
	}
	var executionDigest, company, permitDigest, orderID string
	var canonical []byte
	err := o.Pool.QueryRow(ctx, `SELECT x.execution_digest,d.company_ref,d.permit_digest,x.target_order_id,d.action_canonical
  FROM steelmatter.r1_executions x JOIN steelmatter.dispatches d ON d.tenant_id=x.tenant_id AND d.op_ref=x.operation_id
  WHERE x.tenant_id=$1 AND x.operation_id=$2`, tenant, op).Scan(&executionDigest, &company, &permitDigest, &orderID, &canonical)
	if err != nil {
		return nil, err
	}
	// Module 1 §5E: a restart action is read back by its own kind.
	if kind, ok := actionkind.Default.Lookup(kindOf(canonical)); ok && kind.ID != actionkind.PurchaseOrderIssue {
		return o.observeKind(ctx, tenant, op, destination, kind, canonical, executionDigest, company, permitDigest, orderID)
	}
	var expected contract.Action
	if err := json.Unmarshal(canonical, &expected); err != nil {
		return nil, err
	}
	a := connector.Action{OpRef: op, ActionRevision: expected.ActionRevision, CompanyRef: company, DeliveryRef: expected.DeliveryID,
		SupplierRef: expected.SupplierID, SupplierRevision: expected.SupplierRevision, AmountMinor: expected.AmountMinor, Currency: expected.Currency, PermitDigest: permitDigest}
	for _, l := range expected.Lines {
		a.Lines = append(a.Lines, connector.Line{ItemRef: l.ItemID, Quantity: l.Quantity, UnitPriceMinor: l.UnitPriceMinor})
	}
	readback, err := destination.Observe(ctx, a)
	if err != nil {
		return nil, err
	}
	if readback.OpRef != "" && readback.OpRef != op {
		return nil, fmt.Errorf("observer received another operation: %s", readback.OpRef)
	}
	if readback.Outcome != connector.Match && readback.Outcome != connector.Mismatch && readback.Outcome != connector.InsufficientEvidence && readback.Outcome != connector.NotFound {
		return nil, fmt.Errorf("destination observation unavailable: %s", readback.Outcome)
	}
	res := &Result{ObservationID: newID("obs"), OperationID: op, ExpectedActionDigest: contract.Digest(contract.KindAction, canonical), Status: "INSUFFICIENT_EVIDENCE"}
	res.Rows = rowsOf(readback)
	observedCompany, observedState, observedPermit := "", "", ""
	if dest := readback.Destination; dest != nil {
		observedCompany, observedState, observedPermit = dest.CompanyRef, dest.State, dest.PermitDigest
		// Identity is part of readback too. An order with another ID cannot attest
		// this execution, even if all its commercial fields happen to match.
		if dest.ID == orderID && dest.SupplierRevision > 0 && dest.SupplierRef != "" && dest.DeliveryRef != "" && dest.Currency != "" && len(dest.Lines) > 0 {
			observed := expected
			observed.SupplierID, observed.SupplierRevision, observed.DeliveryID = dest.SupplierRef, dest.SupplierRevision, dest.DeliveryRef
			observed.Currency, observed.AmountMinor = dest.Currency, dest.AmountMinor
			observed.Lines = nil
			for _, l := range dest.Lines {
				observed.Lines = append(observed.Lines, contract.Line{ItemID: l.ItemRef, Quantity: l.Quantity, UnitPriceMinor: l.UnitPriceMinor})
			}
			raw, _ := json.Marshal(observed)
			canon, err := contract.Canonicalize(raw)
			if err != nil {
				return nil, err
			}
			digest := contract.Digest(contract.KindAction, canon)
			if len(readback.Duplicates) > 0 {
				// More than one row: the observed digest is the digest of
				// every row together, never equal to one authorised action.
				digest = conflictDigest(contract.KindAction, res.Rows)
			}
			res.ObservedActionDigest = &digest
			res.Status = "MISMATCH"
			if digest == res.ExpectedActionDigest && observedCompany == company && observedState == connector.StateConfirmed && observedPermit == permitDigest && len(readback.Duplicates) == 0 {
				res.Status = "MATCH"
			}
		}
	}
	if err := o.Pool.QueryRow(ctx, `SELECT date_trunc('second',clock_timestamp())`).Scan(&res.ObservedAt); err != nil {
		return nil, err
	}
	payload := contract.Observation{SchemaVersion: contract.ExternalEvidenceVersion, CryptoProfile: contract.CryptoProfile,
		ObservationID: res.ObservationID, ObserverID: o.ObserverID, OperationID: op, TenantID: tenant, InstructionID: expected.InstructionID,
		ExecutionDigest: executionDigest, ExpectedActionDigest: res.ExpectedActionDigest, ObservedActionDigest: res.ObservedActionDigest,
		TargetOrderID: orderID, Status: res.Status, ObservedAt: res.ObservedAt.UTC().Format("2006-01-02T15:04:05Z"),
		ExpectedCompanyRef: company, ObservedCompanyRef: &observedCompany, ObservedState: &observedState, ExpectedPermitDigest: permitDigest, ObservedPermitDigest: &observedPermit}
	raw, _ := json.Marshal(payload)
	res.Canonical, res.Digest, err = contract.CanonicalDigest(contract.KindObservation, raw)
	if err != nil {
		return nil, err
	}
	res.JWS, err = contract.Sign(contract.KindObservation, res.Canonical, o.Signer)
	return res, err
}
