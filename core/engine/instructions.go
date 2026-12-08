package engine

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"

	"fmt"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/actionkind"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/failpoint"
	"strings"
)

// ProposedAction holds the material fields an issuer may propose.
type ProposedAction struct {
	SupplierID string          `json:"supplier_id"`
	DeliveryID string          `json:"delivery_id"`
	Currency   string          `json:"currency"`
	Lines      []contract.Line `json:"lines"`
	// TaxMinor is the issuer's tax amount for lines with tax_ids (D1 v1.4,
	// R1 decision 1). The engine holds untaxed + tax; the destination
	// recomputes the tax at create and refuses any difference.
	TaxMinor *int64 `json:"tax_minor,omitempty"`
	// DeliveryRevision is read by the engine from the destination, never
	// proposed (R1 decision 2); it is not part of the request identity.
	DeliveryRevision *int64 `json:"-"`

	// Kind names the action kind (Module 1 §5E). Empty is the purchase
	// kind, whose request identity is unchanged. Another kind carries its
	// own material instead of the purchase fields above.
	Kind    string           `json:"kind,omitempty"`
	Restart *RestartProposal `json:"restart,omitempty"`
	// Material holds the proposable fields of an action profile kind
	// (contract.ActionProfile): everything except the envelope, the
	// protected revisions and the fields the engine resolves.
	Material map[string]any `json:"material,omitempty"`
	// Resolved is what the destination's observer reported as the running
	// base when the action was built; never proposed, not request identity.
	Resolved map[string]any `json:"-"`
}

// RestartProposal holds the material fields an issuer may propose for a
// service.restart. The protected service and region revisions are read by
// the engine from the destination, never proposed.
type RestartProposal struct {
	Service                   string `json:"service"`
	Environment               string `json:"environment"`
	Region                    string `json:"region"`
	WindowFrom                string `json:"window_from"`
	WindowUntil               string `json:"window_until"`
	RequireOtherRegionServing bool   `json:"require_other_region_serving"`
}

// kind is the proposal's action kind.
func (pa ProposedAction) kind() string {
	if pa.Kind == "" {
		return actionkind.PurchaseOrderIssue
	}
	return pa.Kind
}

// counterparty and location are the protected parties the proposal names:
// supplier and delivery point of a purchase, service and region of a
// restart.
func (pa ProposedAction) counterparty() string {
	if pa.Restart != nil {
		return pa.Restart.Service
	}
	if p := contract.ProfileOfAction(pa.Kind); p != nil {
		s, _ := pa.Material[p.Counterparty].(string)
		return s
	}
	return pa.SupplierID
}

func (pa ProposedAction) location() string {
	if pa.Restart != nil {
		return pa.Restart.Region
	}
	if p := contract.ProfileOfAction(pa.Kind); p != nil {
		s, _ := pa.Material[p.Location].(string)
		return s
	}
	return pa.DeliveryID
}

// InstructionRequest is the trusted issuer's creation request.
// ClientRequestID is correlation only and never part of identity.
type InstructionRequest struct {
	SourceSystem    string
	SourceRecordID  string
	MandateID       string
	Proposed        ProposedAction
	ClientRequestID string
	// GrantID names the delegated grant under the mandate the instruction
	// is placed under (Module 1 §5C); "" means the mandate itself.
	GrantID string
	// ReversesOpRef names an earlier operation this instruction reverses
	// (build specification B11). The reversal is an ordinary instruction
	// with its own approval, permit and operation; the original is never
	// changed. "" means the instruction reverses nothing.
	ReversesOpRef string
}

// Hooks a build sets to record that an instruction reverses an earlier
// operation. With none set a request naming one is refused.
var (
	reversalLink func(ctx context.Context, tx pgx.Tx, tenant, instructionID string, a *material, opRef string) error
	reversalOf   func(ctx context.Context, q pgx.Tx, tenant, instructionID string) (string, error)
)

// InstructionView is returned by create.
type InstructionView struct {
	InstructionID  string          `json:"instruction_id"`
	SourceSystem   string          `json:"source_system"`
	SourceRecordID string          `json:"source_record_id"`
	MandateID      string          `json:"mandate_id"`
	ActorID        string          `json:"actor_id"`
	ActionRevision int64           `json:"action_revision"`
	Action         json.RawMessage `json:"action"`
	ActionDigest   string          `json:"action_digest"`
	// Status is OPEN, COMMITTED, or SUPERSEDED: recovery replaced this
	// instruction with SupersededBy, the one the recovery anchor shows was
	// dispatched (NEW-RTFC79 API finding). A superseded instruction keeps its
	// history but can no longer be amended, evaluated or dispatched.
	Status       string `json:"status"`
	SupersededBy string `json:"superseded_by,omitempty"`
	// GrantID is the delegated grant the instruction was placed under, if any.
	GrantID string `json:"grant_id,omitempty"`
	// ReversesOpRef is the earlier operation this instruction reverses, if any.
	ReversesOpRef string `json:"reverses_op_ref,omitempty"`
}

// AmendmentRequest is the issuer's revision request.
type AmendmentRequest struct {
	AmendmentID      string
	ExpectedRevision int64
	Proposed         ProposedAction
}

// AmendmentView is returned by amend.
type AmendmentView struct {
	AmendmentID          string          `json:"amendment_id"`
	InstructionID        string          `json:"instruction_id"`
	PreviousRevision     int64           `json:"previous_action_revision"`
	ActionRevision       int64           `json:"action_revision"`
	Action               json.RawMessage `json:"action"`
	ActionDigest         string          `json:"action_digest"`
	InvalidatedPermitIDs []string        `json:"invalidated_permit_ids"`
	ReleasedMinor        int64           `json:"released_minor"`
	// Status is CURRENT while ActionRevision is the instruction's live
	// revision, SUPERSEDED once a later amendment replaced it. Effective is
	// Status == CURRENT. CurrentRevision is the live revision now.
	Status          string `json:"status"`
	Effective       bool   `json:"effective"`
	CurrentRevision int64  `json:"current_action_revision"`
}

type mandateRow struct {
	Operation string
	Status    string
	Epoch     int64
	Expired   bool
	Audience  string
	Actors    []string
	Supplier  []string
	Delivery  []string
	Owner     string
	Revision  int64
	Digest    string
}

func lockMandate(ctx context.Context, tx pgx.Tx, tenant, id, mode string) (*mandateRow, error) {
	var m mandateRow
	err := tx.QueryRow(ctx, `SELECT status, control_epoch, clock_timestamp() >= expires_at, audience, actor_ids, supplier_ids, delivery_ids,
		owner_principal, revision, mandate_digest, convert_from(payload_canonical, 'UTF8')::jsonb->>'operation' FROM steelmatter.mandates WHERE tenant_id = $1 AND mandate_id = $2 `+mode, tenant, id).
		Scan(&m.Status, &m.Epoch, &m.Expired, &m.Audience, &m.Actors, &m.Supplier, &m.Delivery, &m.Owner, &m.Revision, &m.Digest, &m.Operation)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fault("NOT_FOUND", "mandate not found")
	}
	return &m, err
}

func (m *mandateRow) usable() error {
	if m.Status != "ACTIVE" {
		return fault("AUTHORITY_REVOKED", "mandate is revoked")
	}
	if m.Expired {
		return fault("MANDATE_EXPIRED", "mandate has expired")
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func issuerEntitled(ctx context.Context, q pgx.Tx, p auth.Principal, sourceSystem string) (bool, error) {
	if p.Kind != auth.Issuer {
		return false, nil
	}
	var ok bool
	err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.issuer_entitlements
		WHERE tenant_id = $1 AND issuer_principal = $2 AND source_system = $3)`, p.Tenant, p.ID, sourceSystem).Scan(&ok)
	return ok, err
}

// resolveActor selects the executing actor from the trusted source-workflow
// assignment. The issuer identity is never used (T05, T12).
func resolveActor(ctx context.Context, tx pgx.Tx, tenant, sourceSystem, mandateID string, m *mandateRow) (string, error) {
	rows, err := tx.Query(ctx, `SELECT wa.actor_id, wa.enabled, p.enabled, p.kind, p.tenant_id
		FROM steelmatter.workflow_assignments wa JOIN steelmatter.principals p ON p.principal_id = wa.actor_id
		WHERE wa.tenant_id = $1 AND wa.source_system = $2 AND wa.mandate_id = $3 ORDER BY wa.assignment_id`, tenant, sourceSystem, mandateID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	enabled := map[string]bool{}
	var actor string
	var anyDisabled, principalOK bool
	for rows.Next() {
		var id, kind, ptenant string
		var waEnabled, pEnabled bool
		if err := rows.Scan(&id, &waEnabled, &pEnabled, &kind, &ptenant); err != nil {
			return "", err
		}
		if !waEnabled {
			anyDisabled = true
			continue
		}
		enabled[id] = true
		actor = id
		principalOK = pEnabled && kind == auth.Actor && ptenant == tenant
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	switch {
	case len(enabled) == 0 && anyDisabled:
		return "", fault("ACTOR_ASSIGNMENT_INVALID", "actor assignment is disabled")
	case len(enabled) == 0:
		return "", fault("ACTOR_ASSIGNMENT_INVALID", "no actor assignment for this source workflow and mandate")
	case len(enabled) > 1:
		return "", fault("ACTOR_ASSIGNMENT_INVALID", "actor assignment is ambiguous")
	case !principalOK:
		return "", fault("ACTOR_ASSIGNMENT_INVALID", "assigned actor is not an enabled actor in this tenant")
	case !contains(m.Actors, actor):
		return "", fault("ACTOR_ASSIGNMENT_INVALID", "assigned actor is outside the mandate")
	}
	return actor, nil
}

// currentEntitlement re-reads the trusted source-workflow assignment under
// the instruction lock and requires it to still select the stored actor, who
// must be the caller (documents 02/03: "current entitlement"; F-04).
// Disabling or changing the assignment therefore stops further permits and
// admissions for that instruction.
func currentEntitlement(ctx context.Context, tx pgx.Tx, p auth.Principal, sourceSystem, mandateID string, m *mandateRow, actor string) error {
	resolved, err := resolveActor(ctx, tx, p.Tenant, sourceSystem, mandateID, m)
	if f, ok := AsFault(err); ok && f.Code == "ACTOR_ASSIGNMENT_INVALID" {
		return fault("ACTOR_MISMATCH", "caller's actor assignment is no longer current")
	}
	if err != nil {
		return err
	}
	if resolved != actor || p.ID != actor {
		return fault("ACTOR_MISMATCH", "caller's actor assignment is no longer current")
	}
	return nil
}

// buildAction normalises the proposal, reads the protected supplier revision
// (FOR SHARE, last in lock order) and returns the canonical action.
// requireKindEnabled refuses a kind this deployment cannot execute. The
// purchase kind is always accepted here: an R0 deployment admits it through
// the synthetic adapter and an R1 deployment through its connector.
func (e *Engine) requireKindEnabled(kind string) error {
	if _, ok := actionkind.Default.Lookup(kind); !ok {
		return fault("ADAPTER_UNSUPPORTED", "action kind %s is not registered", kind)
	}
	if kind != actionkind.PurchaseOrderIssue && !e.kindEnabled(kind) {
		return fault("ADAPTER_UNSUPPORTED", "KIND_NOT_ENABLED: action kind %s is not enabled for execution on this deployment", kind)
	}
	return nil
}

// buildMaterial builds the exact action of the proposal's kind: the
// purchase action through buildAction (byte for byte as before) or the
// restart action through buildRestart. Both read the protected
// counterparty revision under a share lock so that evaluation sees the same
// revision the action was built against.
func buildMaterial(ctx context.Context, tx pgx.Tx, tenant, instructionID string, revision int64, actor string, m *mandateRow, pa ProposedAction) ([]byte, string, *material, error) {
	if err := m.requireActionKind(pa.kind(), nil); err != nil {
		return nil, "", nil, err
	}
	switch pa.kind() {
	case actionkind.PurchaseOrderIssue:
		canonical, digest, a, err := buildAction(ctx, tx, tenant, instructionID, revision, actor, m, pa)
		if err != nil {
			return nil, "", nil, err
		}
		mat, err := parseMaterial(canonical)
		if err != nil {
			return nil, "", nil, err
		}
		_ = a
		return canonical, digest, mat, nil
	case actionkind.ServiceRestart:
		return buildRestart(ctx, tx, tenant, instructionID, revision, actor, m, pa)
	default:
		if p := contract.ProfileOfAction(pa.kind()); p != nil {
			return buildProfile(ctx, tx, p, tenant, instructionID, revision, actor, m, pa)
		}
		return nil, "", nil, fault("ADAPTER_UNSUPPORTED", "action kind %s is not registered", pa.kind())
	}
}

// buildProfile builds an action of a profile kind: the issuer's material,
// the envelope from authenticated state, the protected counterparty and
// location revisions from the destination, and the resolved base. Nothing
// a caller adds to the material can select any of those.
func buildProfile(ctx context.Context, tx pgx.Tx, p *contract.ActionProfile, tenant, instructionID string, revision int64, actor string, m *mandateRow, pa ProposedAction) ([]byte, string, *material, error) {
	if pa.Material == nil {
		return nil, "", nil, fault("SCHEMA_VIOLATION", "a %s proposal needs its material", p.ActionKind)
	}
	fields := map[string]any{}
	for k, v := range pa.Material {
		fields[k] = v
	}
	for _, f := range p.ServerOwned() {
		if _, proposed := pa.Material[f]; proposed {
			return nil, "", nil, fault("SCHEMA_VIOLATION", "%s is set by the service and cannot be proposed", f)
		}
	}
	var counterpartyRev int64
	var status string
	err := tx.QueryRow(ctx, `SELECT revision, status FROM target.suppliers WHERE tenant_id = $1 AND supplier_id = $2 FOR SHARE`,
		tenant, pa.counterparty()).Scan(&counterpartyRev, &status)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && status != "ACTIVE") {
		return nil, "", nil, fault("SUPPLIER_UNAVAILABLE", "%s %s is unknown at the destination or suspended", p.Counterparty, pa.counterparty())
	}
	if err != nil {
		return nil, "", nil, err
	}
	fields["schema_version"], fields["crypto_profile"], fields["kind"] = contract.SchemaVersion, contract.CryptoProfile, p.ActionKind
	fields["tenant_id"], fields["instruction_id"], fields["action_revision"], fields["actor_id"], fields["audience"] = tenant, instructionID, revision, actor, m.Audience
	fields[p.CounterpartyRevision] = counterpartyRev
	if p.LocationRevision != "" {
		if pa.DeliveryRevision == nil {
			return nil, "", nil, fault("ADAPTER_UNSUPPORTED", "the destination reported no %s; a %s cannot be authorised without one", p.LocationRevision, p.ActionKind)
		}
		fields[p.LocationRevision] = *pa.DeliveryRevision
	}
	for _, f := range p.Resolved {
		v, ok := pa.Resolved[f]
		if !ok {
			return nil, "", nil, fault("ADAPTER_UNSUPPORTED", "the destination did not report %s; a %s cannot be authorised without it", f, p.ActionKind)
		}
		fields[f] = v
	}
	// A precondition the issuer left out is the one the observer reported;
	// one the issuer stated was already checked against it.
	for f, v := range pa.Resolved {
		if _, stated := fields[f]; !stated {
			fields[f] = v
		}
	}
	raw, _ := json.Marshal(fields)
	mat, digest, verr := validateMaterial(raw)
	if verr != nil {
		return nil, "", nil, fault(string(verr.Code), "%s", verr.Detail)
	}
	return mat.Canonical, digest, mat, nil
}

// resolveBaseFor reads, for an issuer building a profile action, what the
// destination's observer reports is running now. A precondition the issuer
// stated that the destination no longer holds refuses the request: the
// preview the issuer worked from is stale.
func (e *Engine) resolveBaseFor(ctx context.Context, p auth.Principal, pa ProposedAction) (map[string]any, error) {
	profile := contract.ProfileOfAction(pa.Kind)
	if p.Kind != auth.Issuer || profile == nil || len(profile.Resolved) == 0 || e.Connector == nil {
		return nil, nil
	}
	src, ok := e.Connector.(connector.BaseSource)
	if !ok {
		return nil, fault("ADAPTER_UNSUPPORTED", "the destination cannot report the running base; a %s cannot be authorised without it", profile.ActionKind)
	}
	base, err := src.Base(ctx, pa.Kind, pa.counterparty(), pa.location())
	if err != nil {
		if strings.Contains(err.Error(), connector.ReasonMappingMissing) {
			return nil, fault("ADAPTER_UNSUPPORTED", "%s %s is not mapped at the destination (%s); nothing was authorised", profile.Location, pa.location(), connector.ReasonMappingMissing)
		}
		return nil, dependency("destination", err)
	}
	for f, current := range base {
		if stated, ok := pa.Material[f]; ok && fmt.Sprint(stated) != fmt.Sprint(current) {
			return nil, fault("DELIVERY_REVISION_STALE", "%s is no longer %v at the destination; preview again and propose over the current base", f, stated)
		}
	}
	return base, nil
}

// buildRestart builds a service.restart action: the service is the
// protected counterparty (target.suppliers carries its destination
// revision, synced through the connector like a supplier's), the region is
// the location with the revision the destination reported, and nothing is
// held (amount 0).
func buildRestart(ctx context.Context, tx pgx.Tx, tenant, instructionID string, revision int64, actor string, m *mandateRow, pa ProposedAction) ([]byte, string, *material, error) {
	if pa.Restart == nil {
		return nil, "", nil, fault("SCHEMA_VIOLATION", "a service.restart proposal needs restart material")
	}
	if pa.DeliveryRevision == nil {
		return nil, "", nil, fault("ADAPTER_UNSUPPORTED", "the destination reported no region revision; a restart cannot be authorised without one")
	}
	var serviceRev int64
	var status string
	err := tx.QueryRow(ctx, `SELECT revision, status FROM target.suppliers WHERE tenant_id = $1 AND supplier_id = $2 FOR SHARE`,
		tenant, pa.Restart.Service).Scan(&serviceRev, &status)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && status != "ACTIVE") {
		return nil, "", nil, fault("SUPPLIER_UNAVAILABLE", "service is unknown at the destination or suspended")
	}
	if err != nil {
		return nil, "", nil, err
	}
	r := &contract.RestartAction{SchemaVersion: contract.SchemaVersion, CryptoProfile: contract.CryptoProfile, Kind: contract.ServiceRestartKind,
		TenantID: tenant, InstructionID: instructionID, ActionRevision: revision, ActorID: actor, Audience: m.Audience,
		Service: pa.Restart.Service, ServiceRevision: serviceRev, Environment: pa.Restart.Environment, Region: pa.Restart.Region, RegionRevision: *pa.DeliveryRevision,
		WindowFrom: pa.Restart.WindowFrom, WindowUntil: pa.Restart.WindowUntil, RequireOtherRegionServing: pa.Restart.RequireOtherRegionServing}
	raw, _ := json.Marshal(r)
	mat, digest, verr := validateMaterial(raw)
	if verr != nil {
		return nil, "", nil, fault(string(verr.Code), "%s", verr.Detail)
	}
	return mat.Canonical, digest, mat, nil
}

func buildAction(ctx context.Context, tx pgx.Tx, tenant, instructionID string, revision int64, actor string, m *mandateRow, pa ProposedAction) (canonical []byte, digest string, a *contract.Action, err error) {
	if pa.Currency != contract.Currency {
		return nil, "", nil, fault("UNSUPPORTED_CURRENCY", "only INR is supported")
	}
	lines, cerr := contract.NormaliseLines(pa.Lines)
	if cerr != nil {
		return nil, "", nil, fault(string(cerr.Code), "%s", cerr.Detail)
	}
	total, cerr := contract.LineTotal(lines)
	if cerr != nil {
		return nil, "", nil, fault(string(cerr.Code), "%s", cerr.Detail)
	}
	// D1 v1.4 (R1 decision 1): the exact taxes and the full total are
	// authorised. Taxes without a tax amount, or a tax amount without taxes,
	// are refused; nothing is ever dropped or recomputed here.
	taxed := false
	for _, l := range lines {
		taxed = taxed || len(l.TaxIDs) > 0
	}
	var untaxed, tax *int64
	amount := total
	switch {
	case taxed && pa.TaxMinor == nil:
		return nil, "", nil, fault("SCHEMA_VIOLATION", "lines with tax_ids require tax_minor")
	case !taxed && pa.TaxMinor != nil:
		return nil, "", nil, fault("SCHEMA_VIOLATION", "tax_minor requires at least one line with tax_ids")
	case taxed:
		if *pa.TaxMinor < 0 || *pa.TaxMinor > contract.MaxSafeInteger-total {
			return nil, "", nil, fault("ARITHMETIC_OVERFLOW", "line total + tax_minor exceeds 2^53-1")
		}
		u, t := total, *pa.TaxMinor
		untaxed, tax, amount = &u, &t, total+t
	}
	if amount < 1 {
		return nil, "", nil, fault("SCHEMA_VIOLATION", "the order total must be at least 1")
	}
	var supplierRev int64
	var supplierStatus string
	err = tx.QueryRow(ctx, `SELECT revision, status FROM target.suppliers WHERE tenant_id = $1 AND supplier_id = $2 FOR SHARE`,
		tenant, pa.SupplierID).Scan(&supplierRev, &supplierStatus)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && supplierStatus != "ACTIVE") {
		return nil, "", nil, fault("SUPPLIER_UNAVAILABLE", "supplier is unknown or suspended")
	}
	if err != nil {
		return nil, "", nil, err
	}
	a = &contract.Action{
		SchemaVersion: contract.SchemaVersion, CryptoProfile: contract.CryptoProfile,
		TenantID: tenant, InstructionID: instructionID, ActionRevision: revision, ActorID: actor,
		Audience: m.Audience, Operation: "purchase_order.issue", SupplierID: pa.SupplierID, SupplierRevision: supplierRev,
		DeliveryID: pa.DeliveryID, Currency: contract.Currency, Lines: lines, AmountMinor: amount,
		AmountUntaxedMinor: untaxed, TaxMinor: tax, DeliveryRevision: pa.DeliveryRevision,
	}
	raw, _ := json.Marshal(a)
	canonical, digest, err = contract.CanonicalDigest(contract.KindAction, raw)
	if err != nil {
		if ce, ok := err.(*contract.Error); ok {
			return nil, "", nil, fault(string(ce.Code), "%s", ce.Detail)
		}
		return nil, "", nil, err
	}
	return canonical, digest, a, nil
}

// requestDigest digests a request with normalised lines, so proposal order
// does not change identity (T40) and client_request_id is excluded (T11).
func requestDigest(v any) string {
	raw, _ := json.Marshal(v)
	canonical, err := contract.Canonicalize(raw)
	if err != nil {
		panic(err)
	}
	return contract.Digest(contract.KindAction, append([]byte("request:"), canonical...))
}

func normalisedProposal(pa ProposedAction) (ProposedAction, error) {
	if pa.kind() != actionkind.PurchaseOrderIssue {
		if pa.SupplierID != "" || pa.DeliveryID != "" || pa.Currency != "" || len(pa.Lines) > 0 || pa.TaxMinor != nil {
			return pa, fault("SCHEMA_VIOLATION", "a %s proposal carries no purchase fields", pa.kind())
		}
		profile := contract.ProfileOfAction(pa.kind())
		if (profile == nil) != (pa.Restart != nil) || (profile != nil) != (pa.Material != nil) {
			return pa, fault("SCHEMA_VIOLATION", "a %s proposal needs its own material and no other", pa.kind())
		}
		return pa, nil
	}
	if pa.Restart != nil || pa.Material != nil {
		return pa, fault("SCHEMA_VIOLATION", "a purchase proposal carries no other kind's material")
	}
	lines, cerr := contract.NormaliseLines(pa.Lines)
	if cerr != nil {
		return pa, fault(string(cerr.Code), "%s", cerr.Detail)
	}
	pa.Lines = lines
	return pa, nil
}

// requireSourceRecord applies a profile's source-record rule
// (contract.ActionProfile.SourceRecord): the instruction's source_record_id
// must be the record the material names. The source identity
// (tenant_id, source_system, source_record_id) is then that record, so a
// second submission of the same record, by any issuer entitled to the
// source system, finds the first instruction (identical request) or
// conflicts with it (changed request) instead of creating a second
// operation. A kind without the rule, the purchase kind included, is
// untouched.
func requireSourceRecord(pa ProposedAction, sourceRecordID string) error {
	p := contract.ProfileOfAction(pa.Kind)
	if p == nil || p.SourceRecord == "" {
		return nil
	}
	if named, _ := pa.Material[p.SourceRecord].(string); named != sourceRecordID {
		return fault("SCHEMA_VIOLATION", "the source_record_id of a %s instruction must be its %s", p.ActionKind, p.SourceRecord)
	}
	return nil
}

// insertRevision stores a revision of any kind: the counterparty and
// location columns carry the supplier and delivery point of a purchase or
// the service and region of a restart; amount_minor is what is held.
func insertRevision(ctx context.Context, tx pgx.Tx, a *material, canonical []byte, digest string) error {
	_, err := tx.Exec(ctx, `INSERT INTO steelmatter.action_revisions (tenant_id, instruction_id, action_revision, status, action_canonical,
		action_digest, supplier_id, supplier_revision, delivery_id, audience, amount_minor, created_at)
		VALUES ($1, $2, $3, 'CURRENT', $4, $5, $6, $7, $8, $9, $10, clock_timestamp())`,
		a.TenantID, a.InstructionID, a.ActionRevision, canonical, digest, a.Counterparty, a.CounterpartyRevision, a.Location, a.Audience, a.AmountMinor)
	return err
}

func loadInstruction(ctx context.Context, q pgx.Tx, tenant, id string) (*InstructionView, error) {
	var v InstructionView
	var committed bool
	err := q.QueryRow(ctx, `SELECT i.instruction_id, i.source_system, i.source_record_id, i.mandate_id, i.actor_id, i.current_revision,
		a.action_canonical, a.action_digest, a.status = 'COMMITTED', COALESCE(i.superseded_by, ''), COALESCE(i.grant_id, '')
		FROM steelmatter.instructions i JOIN steelmatter.action_revisions a
		  ON a.tenant_id = i.tenant_id AND a.instruction_id = i.instruction_id AND a.action_revision = i.current_revision
		WHERE i.tenant_id = $1 AND i.instruction_id = $2`, tenant, id).
		Scan(&v.InstructionID, &v.SourceSystem, &v.SourceRecordID, &v.MandateID, &v.ActorID, &v.ActionRevision, &v.Action, &v.ActionDigest, &committed, &v.SupersededBy, &v.GrantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fault("NOT_FOUND", "instruction not found")
	}
	v.Status = "OPEN"
	switch {
	case v.SupersededBy != "":
		v.Status = "SUPERSEDED"
	case committed:
		v.Status = "COMMITTED"
	}
	if err == nil && reversalOf != nil {
		v.ReversesOpRef, err = reversalOf(ctx, q, tenant, id)
	}
	return &v, err
}

// GetInstruction returns an instruction with its live status (OPEN,
// COMMITTED or SUPERSEDED). The trusted issuer of its source system and the
// assigned actor may read it; anyone else gets the same answer as for an
// absent instruction (no existence oracle).
func (e *Engine) GetInstruction(ctx context.Context, p auth.Principal, id string) (*InstructionView, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, err
	}
	if p.Kind != auth.Issuer && p.Kind != auth.Actor {
		return nil, fault("FORBIDDEN", "only the trusted issuer or the assigned actor reads an instruction")
	}
	var source, actor string
	err := e.Pool.QueryRow(ctx, `SELECT source_system, actor_id FROM steelmatter.instructions WHERE tenant_id = $1 AND instruction_id = $2`,
		p.Tenant, id).Scan(&source, &actor)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fault("NOT_FOUND", "instruction not found")
	}
	if err != nil {
		return nil, unavailable(err)
	}
	allowed := p.Kind == auth.Actor && p.ID == actor
	if !allowed && p.Kind == auth.Issuer {
		if err := e.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.issuer_entitlements
			WHERE tenant_id = $1 AND issuer_principal = $2 AND source_system = $3)`, p.Tenant, p.ID, source).Scan(&allowed); err != nil {
			return nil, unavailable(err)
		}
	}
	if !allowed {
		return nil, fault("NOT_FOUND", "instruction not found")
	}
	tx, err := e.Pool.Begin(ctx)
	if err != nil {
		return nil, unavailable(err)
	}
	defer tx.Rollback(ctx)
	return loadInstruction(ctx, tx, p.Tenant, id)
}

// requireIssuer is the first check of every issuer operation: the caller must
// be an issuer entitled to the source system. It runs before the recovery
// check and before any call to the destination, so a caller who is not a
// trusted issuer always gets 403, whatever the recovery state is (NEW-RTFC79).
func (e *Engine) requireIssuer(ctx context.Context, p auth.Principal, sourceSystem, what string) error {
	if p.Kind != auth.Issuer {
		return fault("FORBIDDEN", "%s", what)
	}
	var ok bool
	if err := e.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.issuer_entitlements
		WHERE tenant_id = $1 AND issuer_principal = $2 AND source_system = $3)`, p.Tenant, p.ID, sourceSystem).Scan(&ok); err != nil {
		return unavailable(err)
	}
	if !ok {
		return fault("FORBIDDEN", "%s", what)
	}
	return nil
}

// requireTenantMandate answers NOT_FOUND for a mandate that is not in the
// caller's own tenant, without touching recovery state or the destination.
func (e *Engine) requireTenantMandate(ctx context.Context, tenant, mandateID string) error {
	var ok bool
	if err := e.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.mandates
		WHERE tenant_id = $1 AND mandate_id = $2)`, tenant, mandateID).Scan(&ok); err != nil {
		return unavailable(err)
	}
	if !ok {
		return fault("NOT_FOUND", "mandate not found")
	}
	return nil
}

// CreateInstruction creates a trusted instruction (201), returns the existing
// one for an identical request (200, at its current revision), or conflicts
// on a changed request for the same source record (409 SOURCE_CONFLICT).
func (e *Engine) CreateInstruction(ctx context.Context, p auth.Principal, r InstructionRequest) (*InstructionView, bool, error) {
	if err := e.requireIssuer(ctx, p, r.SourceSystem, "principal is not a trusted issuer for this source system"); err != nil {
		return nil, false, err
	}
	norm, err := normalisedProposal(r.Proposed)
	if err != nil {
		return nil, false, err
	}
	if err := requireSourceRecord(norm, r.SourceRecordID); err != nil {
		return nil, false, err
	}
	identity := map[string]any{"source_system": r.SourceSystem, "source_record_id": r.SourceRecordID, "mandate_id": r.MandateID, "proposed_action": norm}
	if r.GrantID != "" {
		identity["grant_id"] = r.GrantID // a request without a grant keeps its pre-§5C digest
	}
	if r.ReversesOpRef != "" {
		if reversalLink == nil {
			return nil, false, fault("ADAPTER_UNSUPPORTED", "this deployment does not record reversals")
		}
		identity["reverses_op_ref"] = r.ReversesOpRef // a request that reverses nothing keeps its digest
	}
	digest := requestDigest(identity)
	instructionID := newID("inst")
	// NEW-RT913-SEC-01: tenant authorisation comes before the recovery state.
	// A mandate outside the caller's tenant is NOT_FOUND whatever the state of
	// recovery, so another tenant learns nothing about it.
	if err := e.requireTenantMandate(ctx, p.Tenant, r.MandateID); err != nil {
		return nil, false, err
	}
	if err := e.requireNoRecovery(ctx); err != nil {
		return nil, false, err
	}
	if err := e.requireRouteOpen(ctx); err != nil {
		return nil, false, err
	}
	if err := e.requireKindEnabled(norm.kind()); err != nil {
		return nil, false, err
	}
	if err := e.syncSupplierFor(ctx, p, norm.counterparty()); err != nil {
		return nil, false, err
	}
	if norm.DeliveryRevision, err = e.deliveryRevisionFor(ctx, p, norm.location()); err != nil {
		return nil, false, err
	}
	if norm.Resolved, err = e.resolveBaseFor(ctx, p, norm); err != nil {
		return nil, false, err
	}

	var view *InstructionView
	var created bool
	for attempt := 0; attempt < 2; attempt++ {
		err = e.inTx(ctx, "", func(tx pgx.Tx) error {
			ok, err := issuerEntitled(ctx, tx, p, r.SourceSystem)
			if err != nil {
				return err
			}
			if !ok {
				return fault("FORBIDDEN", "principal is not a trusted issuer for this source system")
			}
			m, err := lockMandate(ctx, tx, p.Tenant, r.MandateID, "FOR SHARE")
			if err != nil {
				return err
			}
			var existingID, existingDigest string
			err = tx.QueryRow(ctx, `SELECT instruction_id, creation_request_digest FROM steelmatter.instructions
				WHERE tenant_id = $1 AND source_system = $2 AND source_record_id = $3 AND superseded_by IS NULL FOR UPDATE`,
				p.Tenant, r.SourceSystem, r.SourceRecordID).Scan(&existingID, &existingDigest)
			if err == nil {
				if existingDigest != digest {
					return fault("SOURCE_CONFLICT", "source record already exists with a different request")
				}
				view, err = loadInstruction(ctx, tx, p.Tenant, existingID)
				created = false
				return err
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			// NEW-RTFC79-01: a source record the anchor shows was dispatched
			// cannot get a new instruction (under any mandate) while the engine
			// database lacks it.
			if err := e.guardSourceHistory(ctx, tx, p.Tenant, r.SourceSystem, r.SourceRecordID, "", ""); err != nil {
				return err
			}
			if err := m.usable(); err != nil {
				return err
			}
			actor, err := resolveActor(ctx, tx, p.Tenant, r.SourceSystem, r.MandateID, m)
			if err != nil {
				return err
			}
			// Module 1 §5C: an instruction under a grant must lie within the
			// lineage's effective scope now, actor included.
			var grantID any
			if r.GrantID != "" {
				var grantMandate string
				gerr := tx.QueryRow(ctx, `SELECT mandate_id FROM steelmatter.grants WHERE tenant_id = $1 AND grant_id = $2`, p.Tenant, r.GrantID).Scan(&grantMandate)
				if errors.Is(gerr, pgx.ErrNoRows) || (gerr == nil && grantMandate != r.MandateID) {
					return fault("NOT_FOUND", "grant not found under this mandate")
				}
				if gerr != nil {
					return gerr
				}
				scope, err := e.grantScopeFor(ctx, tx, p.Tenant, r.GrantID, r.MandateID, "FOR SHARE", m)
				if err != nil {
					return err
				}
				if err := m.requireActionKind(norm.kind(), scope); err != nil {
					return err
				}
				// The lineage must be live and select the assigned actor now;
				// supplier, delivery and ceiling are decided at evaluation
				// like the mandate's own scope.
				switch reason, msg := grantDenial(*scope, actor, "", "", 0); reason {
				case "AUTHORITY_REVOKED", "MANDATE_EXPIRED":
					return fault(reason, "%s", msg)
				case "ACTOR_MISMATCH":
					return fault("ACTOR_ASSIGNMENT_INVALID", "assigned actor is outside the delegated grant")
				}
				grantID = r.GrantID
			}
			if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.instructions (tenant_id, instruction_id, source_system, source_record_id,
				mandate_id, actor_id, issuer_principal, creation_request_digest, current_revision, created_at, grant_id)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, clock_timestamp(), $9)`,
				p.Tenant, instructionID, r.SourceSystem, r.SourceRecordID, r.MandateID, actor, p.ID, digest, grantID); err != nil {
				if isUnique(err, "instruction_source_unique") {
					return errSourceRace
				}
				return err
			}
			canonical, adigest, a, err := buildMaterial(ctx, tx, p.Tenant, instructionID, 1, actor, m, norm)
			if err != nil {
				return err
			}
			if err := insertRevision(ctx, tx, a, canonical, adigest); err != nil {
				return err
			}
			if r.ReversesOpRef != "" {
				if err := reversalLink(ctx, tx, p.Tenant, instructionID, a, r.ReversesOpRef); err != nil {
					return err
				}
			}
			created = true
			view = &InstructionView{InstructionID: instructionID, SourceSystem: r.SourceSystem, SourceRecordID: r.SourceRecordID,
				MandateID: r.MandateID, ActorID: actor, ActionRevision: 1, Action: canonical, ActionDigest: adigest, Status: "OPEN", GrantID: r.GrantID,
				ReversesOpRef: r.ReversesOpRef}
			return nil
		})
		// A concurrent identical creation won the unique source key: rerun to
		// return it (or conflict).
		if errors.Is(err, errSourceRace) && attempt == 0 {
			continue
		}
		break
	}
	if errors.Is(err, errSourceRace) {
		err = unavailable(err)
	}
	if err != nil {
		return nil, false, err
	}
	return view, created, nil
}

// errSourceRace signals that a concurrent creation inserted the same source
// key first; the caller reruns once to return or conflict with it.
var errSourceRace = &Fault{Code: "SOURCE_RACE", Message: "concurrent creation of the same source record"}

// AmendInstruction appends an uncommitted revision under the global locks
// (201); an exact amendment_id retry returns the recorded result (200).
func (e *Engine) AmendInstruction(ctx context.Context, p auth.Principal, instructionID string, r AmendmentRequest) (*AmendmentView, bool, error) {
	// Role first, regardless of recovery or the destination (NEW-RTFC79).
	if p.Kind != auth.Issuer {
		return nil, false, fault("FORBIDDEN", "only a trusted issuer can amend an instruction")
	}
	var preSource, preRecord string
	switch err := e.Pool.QueryRow(ctx, `SELECT source_system, source_record_id FROM steelmatter.instructions WHERE tenant_id = $1 AND instruction_id = $2`,
		p.Tenant, instructionID).Scan(&preSource, &preRecord); {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, false, fault("NOT_FOUND", "instruction not found")
	case err != nil:
		return nil, false, unavailable(err)
	}
	var entitled bool
	if err := e.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.issuer_entitlements
		WHERE tenant_id = $1 AND issuer_principal = $2 AND source_system = $3)`, p.Tenant, p.ID, preSource).Scan(&entitled); err != nil {
		return nil, false, unavailable(err)
	}
	if !entitled {
		// Same response as an absent instruction: no existence oracle (F-23).
		return nil, false, fault("NOT_FOUND", "instruction not found")
	}
	norm, err := normalisedProposal(r.Proposed)
	if err != nil {
		return nil, false, err
	}
	// An amendment keeps the instruction's source record: the amended
	// material cannot name another one.
	if err := requireSourceRecord(norm, preRecord); err != nil {
		return nil, false, err
	}
	// An amendment keeps the instruction's kind (Module 1 §5E): a purchase
	// never becomes a restart under the same source record. Decided before
	// any destination read.
	var currentKindCanonical []byte
	if err := e.Pool.QueryRow(ctx, `SELECT a.action_canonical FROM steelmatter.instructions i JOIN steelmatter.action_revisions a
		ON a.tenant_id = i.tenant_id AND a.instruction_id = i.instruction_id AND a.action_revision = i.current_revision
		WHERE i.tenant_id = $1 AND i.instruction_id = $2`, p.Tenant, instructionID).Scan(&currentKindCanonical); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, unavailable(err)
	}
	if len(currentKindCanonical) > 0 && kindOf(currentKindCanonical) != norm.kind() {
		return nil, false, fault("SCHEMA_VIOLATION", "an amendment cannot change the action kind (%s)", kindOf(currentKindCanonical))
	}
	digest := requestDigest(map[string]any{"amendment_id": r.AmendmentID, "expected_action_revision": r.ExpectedRevision, "proposed_action": norm})
	if err := e.requireNoRecovery(ctx); err != nil {
		return nil, false, err
	}
	if err := e.requireRouteOpen(ctx); err != nil {
		return nil, false, err
	}
	if err := e.requireKindEnabled(norm.kind()); err != nil {
		return nil, false, err
	}
	if err := e.syncSupplierFor(ctx, p, norm.counterparty()); err != nil {
		return nil, false, err
	}
	if norm.DeliveryRevision, err = e.deliveryRevisionFor(ctx, p, norm.location()); err != nil {
		return nil, false, err
	}
	if norm.Resolved, err = e.resolveBaseFor(ctx, p, norm); err != nil {
		return nil, false, err
	}
	var view *AmendmentView
	var created bool
	err = e.inTx(ctx, "", func(tx pgx.Tx) error {
		var mandateID, sourceSystem, sourceRecord, actor string
		err := tx.QueryRow(ctx, `SELECT mandate_id, source_system, source_record_id, actor_id FROM steelmatter.instructions WHERE tenant_id = $1 AND instruction_id = $2`,
			p.Tenant, instructionID).Scan(&mandateID, &sourceSystem, &sourceRecord, &actor)
		if errors.Is(err, pgx.ErrNoRows) {
			return fault("NOT_FOUND", "instruction not found")
		}
		if err != nil {
			return err
		}
		ok, err := issuerEntitled(ctx, tx, p, sourceSystem)
		if err != nil {
			return err
		}
		if !ok {
			// Same response as an absent instruction: no existence oracle (F-23).
			return fault("NOT_FOUND", "instruction not found")
		}
		// Global lock order.
		m, err := lockMandate(ctx, tx, p.Tenant, mandateID, "FOR UPDATE")
		if err != nil {
			return err
		}
		var current int64
		var superseded string
		if err := tx.QueryRow(ctx, `SELECT current_revision, COALESCE(superseded_by, '') FROM steelmatter.instructions
			WHERE tenant_id = $1 AND instruction_id = $2 FOR UPDATE`, p.Tenant, instructionID).Scan(&current, &superseded); err != nil {
			return err
		}
		if superseded != "" {
			return fault("REVISION_STALE", "INSTRUCTION_SUPERSEDED: recovery replaced this instruction with %s, the one the anchor shows was dispatched", superseded)
		}
		var aStatus string
		var currentCanonical []byte
		if err := tx.QueryRow(ctx, `SELECT status, action_canonical FROM steelmatter.action_revisions WHERE tenant_id = $1 AND instruction_id = $2 AND action_revision = $3 FOR UPDATE`,
			p.Tenant, instructionID, current).Scan(&aStatus, &currentCanonical); err != nil {
			return err
		}
		var permitID, iStatus, opID string
		var amount int64
		err = tx.QueryRow(ctx, `SELECT permit_id, status, amount_minor, operation_id FROM steelmatter.issuances
			WHERE tenant_id = $1 AND instruction_id = $2 AND action_revision = $3 AND status IN ('UNSIGNED', 'ACTIVE', 'CONSUMED') FOR UPDATE`,
			p.Tenant, instructionID, current).Scan(&permitID, &iStatus, &amount, &opID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := failpoint.Inject(ctx, failpoint.AmendAfterLocks); err != nil {
			return err
		}

		var recordedDigest string
		var recordedResult int64
		err = tx.QueryRow(ctx, `SELECT request_digest, result_revision FROM steelmatter.amendments
			WHERE tenant_id = $1 AND instruction_id = $2 AND issuer_principal = $3 AND amendment_id = $4`,
			p.Tenant, instructionID, p.ID, r.AmendmentID).Scan(&recordedDigest, &recordedResult)
		if err == nil {
			if recordedDigest != digest {
				return fault("AMENDMENT_ID_CONFLICT", "amendment_id was used with a different request")
			}
			// NEW-RTFC79 API finding: an amendment whose revision recovery
			// has since replaced by an older, anchored one is no longer
			// effective. Answering 200 would let the caller carry on as if it
			// were live, so it is a 409 naming the live revision. A revision
			// that a later amendment replaced is still a valid recorded result:
			// 200, with status SUPERSEDED and effective false.
			if current < recordedResult {
				return fault("REVISION_STALE", "AMENDMENT_SUPERSEDED: revision %d of this instruction is no longer effective; recovery restored revision %d "+
					"(the one the recovery anchor shows was dispatched); amend again with a new amendment_id from revision %d", recordedResult, current, current)
			}
			view, err = loadAmendment(ctx, tx, p.Tenant, instructionID, r.AmendmentID, recordedResult)
			if err == nil {
				view.CurrentRevision = current
				view.Status, view.Effective = "CURRENT", current == recordedResult
				if !view.Effective {
					view.Status = "SUPERSEDED"
				}
			}
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if aStatus == "COMMITTED" || iStatus == "CONSUMED" {
			return fault("ALREADY_COMMITTED", "instruction has a committed operation")
		}
		// NEW-RTFC79-01/02: refuse a change the anchor's dispatch history
		// contradicts, before any revision number is used.
		if err := e.guardSourceHistory(ctx, tx, p.Tenant, sourceSystem, sourceRecord, instructionID, ""); err != nil {
			return err
		}
		if current != r.ExpectedRevision {
			return fault("REVISION_STALE", "expected_action_revision %d is not the current revision %d", r.ExpectedRevision, current)
		}
		if err := m.usable(); err != nil {
			return err
		}
		resolved, err := resolveActor(ctx, tx, p.Tenant, sourceSystem, mandateID, m)
		if err != nil {
			return err
		}
		if resolved != actor {
			return fault("ACTOR_ASSIGNMENT_INVALID", "assignment no longer selects this instruction's actor")
		}
		next := current + 1
		if next > contract.MaxSafeInteger {
			return fault("ARITHMETIC_OVERFLOW", "revision overflow")
		}
		var released int64
		var invalidated []string
		if iStatus == "UNSIGNED" || iStatus == "ACTIVE" {
			released = amount
			invalidated = []string{permitID}
			if _, err := tx.Exec(ctx, `UPDATE steelmatter.issuances SET status = 'RELEASED', release_reason = 'AMENDED', released_at = clock_timestamp()
				WHERE tenant_id = $1 AND permit_id = $2`, p.Tenant, permitID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE steelmatter.mandates SET reserved_minor = reserved_minor - $3, available_minor = available_minor + $3
				WHERE tenant_id = $1 AND mandate_id = $2`, p.Tenant, mandateID, released); err != nil {
				return err
			}
			if err := releasePoolHolds(ctx, tx, p.Tenant, []string{opID}, "issuance released: AMENDED", p.ID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE steelmatter.action_revisions SET status = 'SUPERSEDED' WHERE tenant_id = $1 AND instruction_id = $2 AND action_revision = $3`,
			p.Tenant, instructionID, current); err != nil {
			return err
		}
		// An amendment keeps the instruction's kind: a purchase never becomes
		// a restart under the same source record.
		if stored, err := parseMaterial(currentCanonical); err != nil {
			return err
		} else if stored.Kind != norm.kind() {
			return fault("SCHEMA_VIOLATION", "an amendment cannot change the action kind (%s)", stored.Kind)
		}
		canonical, adigest, a, err := buildMaterial(ctx, tx, p.Tenant, instructionID, next, actor, m, norm)
		if err != nil {
			return err
		}
		if err := insertRevision(ctx, tx, a, canonical, adigest); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE steelmatter.instructions SET current_revision = $3 WHERE tenant_id = $1 AND instruction_id = $2`,
			p.Tenant, instructionID, next); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.amendments (tenant_id, instruction_id, issuer_principal, amendment_id, request_digest,
			expected_revision, result_revision, released_minor, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, clock_timestamp())`,
			p.Tenant, instructionID, p.ID, r.AmendmentID, digest, current, next, released); err != nil {
			return err
		}
		created = true
		if invalidated == nil {
			invalidated = []string{}
		}
		view = &AmendmentView{AmendmentID: r.AmendmentID, InstructionID: instructionID, PreviousRevision: current, ActionRevision: next,
			Action: canonical, ActionDigest: adigest, InvalidatedPermitIDs: invalidated, ReleasedMinor: released,
			Status: "CURRENT", Effective: true, CurrentRevision: next}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return view, created, nil
}

func loadAmendment(ctx context.Context, tx pgx.Tx, tenant, instructionID, amendmentID string, result int64) (*AmendmentView, error) {
	v := AmendmentView{AmendmentID: amendmentID, InstructionID: instructionID, ActionRevision: result, PreviousRevision: result - 1, InvalidatedPermitIDs: []string{}}
	if err := tx.QueryRow(ctx, `SELECT a.action_canonical, a.action_digest, m.released_minor
		FROM steelmatter.action_revisions a JOIN steelmatter.amendments m
		  ON m.tenant_id = a.tenant_id AND m.instruction_id = a.instruction_id AND m.result_revision = a.action_revision
		WHERE a.tenant_id = $1 AND a.instruction_id = $2 AND a.action_revision = $3 AND m.amendment_id = $4`,
		tenant, instructionID, result, amendmentID).Scan(&v.Action, &v.ActionDigest, &v.ReleasedMinor); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT permit_id FROM steelmatter.issuances WHERE tenant_id = $1 AND instruction_id = $2
		AND action_revision = $3 AND release_reason = 'AMENDED' ORDER BY permit_id`, tenant, instructionID, result-1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		v.InvalidatedPermitIDs = append(v.InvalidatedPermitIDs, id)
	}
	return &v, rows.Err()
}
