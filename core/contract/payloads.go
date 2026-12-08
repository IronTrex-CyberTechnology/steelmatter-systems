package contract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/schemas"
)

// Kind names one of the five payload types.
type Kind string

const (
	KindMandate     Kind = "mandate"
	KindAction      Kind = "action"
	KindPermit      Kind = "permit"
	KindExecution   Kind = "execution"
	KindObservation Kind = "observation"
	// KindControl is the Module 1 §5F control record: the policy decision,
	// assessment, grant lineage and pool allocations an operation was
	// admitted under, bound to its action, permit and execution digests.
	KindControl Kind = "control"
	// KindRestartAction is the service.restart action (Module 1 §5E): a
	// digested, unsigned payload in its own domain, so a purchase permit can
	// never authorise a restart and the two digests can never collide.
	KindRestartAction Kind = "action.service-restart"
)

// Kinds lists the five baseline payload kinds (packet revision 0.6.2). The
// control record is a later addition with its own schema and vectors.
var Kinds = []Kind{KindMandate, KindAction, KindPermit, KindExecution, KindObservation}

// AllKinds lists every payload kind including the control record.
// Each registered action profile (RegisterProfile) adds one kind.
var AllKinds = append(append([]Kind{}, Kinds...), KindControl, KindRestartAction)

const (
	SchemaVersion           = "1"
	ExternalEvidenceVersion = "2"
	CryptoProfile           = "SM-JWS-ES256-1"
	Currency                = "INR"
	// MaxPermitLifetime is the 5-minute permit limit (document 02).
	MaxPermitLifetime = 5 * time.Minute
	timestampLayout   = "2006-01-02T15:04:05Z"
)

// Mandate is the owner's bounded permission.
type Mandate struct {
	SchemaVersion string   `json:"schema_version"`
	CryptoProfile string   `json:"crypto_profile"`
	MandateID     string   `json:"mandate_id"`
	TenantID      string   `json:"tenant_id"`
	IssuerID      string   `json:"issuer_id"`
	Revision      int64    `json:"revision"`
	ControlEpoch  int64    `json:"control_epoch"`
	ActorIDs      []string `json:"actor_ids"`
	Audience      string   `json:"audience"`
	Operation     string   `json:"operation"`
	SupplierIDs   []string `json:"supplier_ids"`
	DeliveryIDs   []string `json:"delivery_ids"`
	Currency      string   `json:"currency"`
	LimitMinor    int64    `json:"limit_minor"`
	IssuedAt      string   `json:"issued_at"`
	ExpiresAt     string   `json:"expires_at"`
}

// Line is one purchase-order line.
type Line struct {
	ItemID         string `json:"item_id"`
	Quantity       int64  `json:"quantity"`
	UnitPriceMinor int64  `json:"unit_price_minor"` // per UnitID, before tax
	// UnitID is the authorised unit of Quantity (D1 v1.4, R1 decision 1).
	// Absent means the product's base unit; the destination never converts.
	UnitID string `json:"unit_id,omitempty"`
	// TaxIDs are the authorised taxes on the line, sorted and unique (D1
	// v1.4). Absent means no tax: a taxed product is then refused at the
	// destination, never bought with the tax removed.
	TaxIDs []string `json:"tax_ids,omitempty"`
}

// Action is the exact proposed purchase order. It is digested, not signed;
// the permit binds its digest. It never carries an obligation_id (T39).
type Action struct {
	SchemaVersion    string `json:"schema_version"`
	CryptoProfile    string `json:"crypto_profile"`
	TenantID         string `json:"tenant_id"`
	InstructionID    string `json:"instruction_id"`
	ActionRevision   int64  `json:"action_revision"`
	ActorID          string `json:"actor_id"`
	Audience         string `json:"audience"`
	Operation        string `json:"operation"`
	SupplierID       string `json:"supplier_id"`
	SupplierRevision int64  `json:"supplier_revision"`
	DeliveryID       string `json:"delivery_id"`
	Currency         string `json:"currency"`
	Lines            []Line `json:"lines"`
	// AmountMinor is the full total including tax: the amount held.
	AmountMinor int64 `json:"amount_minor"`

	// D1 v1.4 (R1 decisions 1 and 2), optional so every v1 action and test
	// vector keeps its digest. AmountUntaxedMinor and TaxMinor come together:
	// untaxed = Σ quantity × unit_price_minor and amount = untaxed + tax.
	// Without them the action has no tax and no line may carry tax_ids.
	AmountUntaxedMinor *int64 `json:"amount_untaxed_minor,omitempty"`
	TaxMinor           *int64 `json:"tax_minor,omitempty"`
	// DeliveryRevision is the destination's protected revision of the
	// delivery address when the action was authorised; the destination
	// refuses the create if it changed (R1 decision 2).
	DeliveryRevision *int64 `json:"delivery_revision,omitempty"`
}

// Permit is the signed, time-limited permission for one action revision.
type Permit struct {
	SchemaVersion   string `json:"schema_version"`
	CryptoProfile   string `json:"crypto_profile"`
	PermitID        string `json:"permit_id"`
	ReservationID   string `json:"reservation_id"`
	OperationID     string `json:"operation_id"`
	TenantID        string `json:"tenant_id"`
	InstructionID   string `json:"instruction_id"`
	ActionRevision  int64  `json:"action_revision"`
	ActionDigest    string `json:"action_digest"`
	MandateID       string `json:"mandate_id"`
	MandateRevision int64  `json:"mandate_revision"`
	MandateDigest   string `json:"mandate_digest"`
	ControlEpoch    int64  `json:"control_epoch"`
	ActorID         string `json:"actor_id"`
	Audience        string `json:"audience"`
	Currency        string `json:"currency"`
	AmountMinor     int64  `json:"amount_minor"`
	IssuedAt        string `json:"issued_at"`
	ExpiresAt       string `json:"expires_at"`
}

// Execution is the executor's statement of what it committed.
type Execution struct {
	SchemaVersion string `json:"schema_version"`
	CryptoProfile string `json:"crypto_profile"`
	ExecutionID   string `json:"execution_id"`
	OperationID   string `json:"operation_id"`
	TenantID      string `json:"tenant_id"`
	InstructionID string `json:"instruction_id"`
	ObligationID  string `json:"obligation_id"`
	ActionDigest  string `json:"action_digest"`
	PermitDigest  string `json:"permit_digest"`
	TargetOrderID string `json:"target_order_id"`
	Currency      string `json:"currency"`
	AmountMinor   int64  `json:"amount_minor"`
	Status        string `json:"status"`
	CommittedAt   string `json:"committed_at"`
	AdmittedAt    string `json:"admitted_at,omitempty"`
	CompanyRef    string `json:"company_ref,omitempty"`
}

// Observation is the observer's readback comparison.
type Observation struct {
	SchemaVersion        string  `json:"schema_version"`
	CryptoProfile        string  `json:"crypto_profile"`
	ObservationID        string  `json:"observation_id"`
	ObserverID           string  `json:"observer_id"`
	OperationID          string  `json:"operation_id"`
	TenantID             string  `json:"tenant_id"`
	InstructionID        string  `json:"instruction_id"`
	ExecutionDigest      string  `json:"execution_digest"`
	ExpectedActionDigest string  `json:"expected_action_digest"`
	ObservedActionDigest *string `json:"observed_action_digest"`
	TargetOrderID        string  `json:"target_order_id"`
	Status               string  `json:"status"`
	ObservedAt           string  `json:"observed_at"`
	ExpectedCompanyRef   string  `json:"expected_company_ref,omitempty"`
	ObservedCompanyRef   *string `json:"observed_company_ref,omitempty"`
	ObservedState        *string `json:"observed_state,omitempty"`
	ExpectedPermitDigest string  `json:"expected_permit_digest,omitempty"`
	ObservedPermitDigest *string `json:"observed_permit_digest,omitempty"`
}

// ControlPolicy is the policy decision an operation was admitted under
// (Module 1 §5B), as bound by the control record.
type ControlPolicy struct {
	PolicyVersion    string   `json:"policy_version"`
	DecisionID       string   `json:"decision_id"`
	Outcome          string   `json:"outcome"`
	Reasons          []string `json:"reasons"`
	Obligations      []string `json:"obligations"`
	ContextDigest    string   `json:"context_digest"`
	AssessmentID     string   `json:"assessment_id,omitempty"`
	AssessmentDigest string   `json:"assessment_digest,omitempty"`
	ReviewDigest     string   `json:"review_digest,omitempty"`
	ApprovalID       string   `json:"approval_id,omitempty"`
}

// ControlGrant is the delegated lineage (Module 1 §5C) bound by the control record.
type ControlGrant struct {
	GrantIDs    []string `json:"grant_ids"`
	Revisions   []int64  `json:"revisions"`
	ChainDigest string   `json:"chain_digest"`
}

// ControlPool is one typed pool allocation (Module 1 §5D) bound by the control record.
type ControlPool struct {
	PoolID   string `json:"pool_id"`
	Kind     string `json:"kind"`
	Unit     string `json:"unit"`
	Quantity int64  `json:"quantity"`
	State    string `json:"state"`
}

// ControlOutcome is the established outcome the controls are bound to.
type ControlOutcome struct {
	Status        string `json:"status"`
	TargetOrderID string `json:"target_order_id"`
	AmountMinor   int64  `json:"amount_minor"`
	Currency      string `json:"currency"`
	CommittedAt   string `json:"committed_at"`
}

// Control is the Module 1 §5F signed control record: the policy decision,
// assessment, delegated lineage and pool allocations an operation was
// admitted under, bound to the exact action digest, the permit digest and
// the execution digest of its established outcome. Absent policy or grant
// means the operation was admitted without one, and the record says so.
type Control struct {
	SchemaVersion   string         `json:"schema_version"`
	CryptoProfile   string         `json:"crypto_profile"`
	ControlID       string         `json:"control_id"`
	OperationID     string         `json:"operation_id"`
	TenantID        string         `json:"tenant_id"`
	InstructionID   string         `json:"instruction_id"`
	ActionRevision  int64          `json:"action_revision"`
	ActionKind      string         `json:"action_kind"`
	ActionDigest    string         `json:"action_digest"`
	PermitDigest    string         `json:"permit_digest"`
	ExecutionDigest string         `json:"execution_digest"`
	RouteID         string         `json:"route_id"`
	Policy          *ControlPolicy `json:"policy,omitempty"`
	Grant           *ControlGrant  `json:"grant,omitempty"`
	Pools           []ControlPool  `json:"pools"`
	Outcome         ControlOutcome `json:"outcome"`
	RecordedAt      string         `json:"recorded_at"`
	// Session is the host session context the permit was issued in and
	// admission rechecked (Module 1 host and session context). Absent
	// means no session context was bound; it does not mean a clean one.
	Session *ControlSession `json:"session,omitempty"`
}

// ControlSession is the session context bound by the control record.
// ContextDigest covers every other field; the host's own policy digest is
// the session policy the labels were decided under.
type ControlSession struct {
	ConnectionID     string   `json:"connection_id"`
	SessionID        string   `json:"session_id"`
	Labels           []string `json:"labels"`
	UnknownHistory   bool     `json:"unknown_history"`
	HostPolicyDigest string   `json:"host_policy_digest"`
	EventSeq         int64    `json:"event_seq"`
	FreezeGeneration int64    `json:"freeze_generation"`
	ContextDigest    string   `json:"context_digest"`
}

// RestartAction is the exact proposed restart of one region of one service
// (kind service.restart). Like the purchase action it is digested, not
// signed; the permit binds its digest. service_revision and region_revision
// are the destination's protected revisions of the service and region
// definitions when the action was authorised, compared by the destination
// inside the restart job's create, as supplier_revision and
// delivery_revision are for a purchase.
type RestartAction struct {
	SchemaVersion   string `json:"schema_version"`
	CryptoProfile   string `json:"crypto_profile"`
	Kind            string `json:"kind"`
	TenantID        string `json:"tenant_id"`
	InstructionID   string `json:"instruction_id"`
	ActionRevision  int64  `json:"action_revision"`
	ActorID         string `json:"actor_id"`
	Audience        string `json:"audience"`
	Service         string `json:"service"`
	ServiceRevision int64  `json:"service_revision"`
	Environment     string `json:"environment"`
	Region          string `json:"region"`
	RegionRevision  int64  `json:"region_revision"`
	// WindowFrom and WindowUntil bound the maintenance window (UTC seconds).
	WindowFrom  string `json:"window_from"`
	WindowUntil string `json:"window_until"`
	// RequireOtherRegionServing: the other regions of the service must be
	// serving before the restart is sent, and the slot is released only on
	// fresh health of the restarted region.
	RequireOtherRegionServing bool `json:"require_other_region_serving"`
}

// ServiceRestartKind is the value of RestartAction.Kind.
const ServiceRestartKind = "service.restart"

// Timestamp fields per kind, checked before schema validation.
var timestampFields = map[Kind][]string{
	KindMandate:       {"issued_at", "expires_at"},
	KindPermit:        {"issued_at", "expires_at"},
	KindExecution:     {"committed_at", "admitted_at"},
	KindObservation:   {"observed_at"},
	KindControl:       {"recorded_at"},
	KindRestartAction: {"window_from", "window_until"},
}

var (
	compileOnce sync.Once
	compiled    map[Kind]*jsonschema.Schema
	compileErr  error
)

func schemaFor(k Kind) (*jsonschema.Schema, error) {
	compileOnce.Do(func() {
		registryMu.Lock()
		schemasCompiled = true
		kinds := append([]Kind{}, AllKinds...)
		registryMu.Unlock()
		c := jsonschema.NewCompiler()
		c.DefaultDraft(jsonschema.Draft2020)
		c.AssertFormat()
		compiled = map[Kind]*jsonschema.Schema{}
		for _, kind := range kinds {
			name := string(kind) + ".schema.json"
			raw, err := schemas.FS.ReadFile(name)
			if err != nil {
				compileErr = err
				return
			}
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
			if err != nil {
				compileErr = err
				return
			}
			if err := c.AddResource(name, doc); err != nil {
				compileErr = err
				return
			}
			s, err := c.Compile(name)
			if err != nil {
				compileErr = err
				return
			}
			compiled[kind] = s
		}
	})
	if compileErr != nil {
		return nil, compileErr
	}
	s, ok := compiled[k]
	if !ok {
		return nil, fmt.Errorf("unknown payload kind %q", k)
	}
	return s, nil
}

// ExtraPayload describes a signed payload kind a build adds from its own
// file (RegisterPayload): its typed value and semantic check.
type ExtraPayload struct {
	Kind Kind
	// Type is the JWS typ the kind is signed as.
	Type string
	// New returns a pointer to the kind's zero typed payload.
	New func() any
	// Fields lists optional top-level fields that zero-value marshaling omits.
	Fields []string
	// Timestamps are top-level timestamp fields.
	Timestamps []string
	// Check applies semantic rules to a decoded payload of any kind and
	// returns nil for a payload that is not its own.
	Check func(p any) *Error
}

var extraPayloads = map[Kind]*ExtraPayload{}

// RegisterPayload adds a signed payload kind with its own schema file. Like
// RegisterProfile it must be called during package initialisation.
func RegisterPayload(p *ExtraPayload) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if schemasCompiled {
		panic("contract: payload " + string(p.Kind) + " registered after the schemas were compiled")
	}
	for _, k := range AllKinds {
		if k == p.Kind {
			panic("contract: payload kind " + string(p.Kind) + " is already registered")
		}
	}
	b, _ := json.Marshal(p.New())
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	fields := map[string]bool{}
	for f := range m {
		fields[f] = true
	}
	for _, f := range p.Fields {
		fields[f] = true
	}
	knownFields[p.Kind] = fields
	timestampFields[p.Kind] = p.Timestamps
	jwsTypes[p.Kind] = p.Type
	extraPayloads[p.Kind] = p
	AllKinds = append(AllKinds, p.Kind)
}

// knownFields returns the closed property set for an object schema.
var knownFields = map[Kind]map[string]bool{}
var lineFields = map[string]bool{"item_id": true, "quantity": true, "unit_price_minor": true, "unit_id": true, "tax_ids": true}

func init() {
	for k, v := range map[Kind]any{KindMandate: Mandate{}, KindAction: Action{}, KindPermit: Permit{}, KindExecution: Execution{}, KindObservation: Observation{}, KindControl: Control{},
		KindRestartAction: RestartAction{}} {
		b, _ := json.Marshal(v)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		knownFields[k] = map[string]bool{}
		for f := range m {
			knownFields[k][f] = true
		}
	}
	// Optional v2 fields are omitted by zero-value marshaling above.
	for _, f := range []string{"admitted_at", "company_ref"} {
		knownFields[KindExecution][f] = true
	}
	for _, f := range []string{"policy", "grant", "session"} {
		knownFields[KindControl][f] = true
	}
	for _, f := range []string{"amount_untaxed_minor", "tax_minor", "delivery_revision"} {
		knownFields[KindAction][f] = true
	}
	for _, f := range []string{"expected_company_ref", "observed_company_ref", "observed_state", "expected_permit_digest", "observed_permit_digest"} {
		knownFields[KindObservation][f] = true
	}
}

// Validate parses raw strictly and validates it as kind, returning the typed
// payload (*Mandate, *Action, *Permit, *Execution or *Observation).
//
// Check order (pinned, mirrored by the verifier): strict parse; top-level
// object; schema_version; crypto_profile; unknown fields; currency;
// timestamps; JSON Schema; semantic rules.
func Validate(kind Kind, raw []byte) (any, *Error) {
	tree, perr := ParseStrict(raw)
	if perr != nil {
		return nil, perr
	}
	obj, ok := tree.(map[string]any)
	if !ok {
		return nil, errf(CodeSchemaViolation, "", "payload must be a JSON object")
	}
	if v, ok := obj["schema_version"].(string); !ok || (v != SchemaVersion && !(v == ExternalEvidenceVersion && (kind == KindExecution || kind == KindObservation))) {
		return nil, errf(CodeUnsupportedVersion, "/schema_version", "schema_version must be %q", SchemaVersion)
	}
	if v, ok := obj["crypto_profile"].(string); !ok || v != CryptoProfile {
		return nil, errf(CodeUnsupportedProfile, "/crypto_profile", "crypto_profile must be %q", CryptoProfile)
	}
	fields, ok := knownFields[kind]
	if !ok {
		return nil, errf(CodeSchemaViolation, "", "unknown payload kind %q", kind)
	}
	for _, f := range sortedKeys(obj) {
		if !fields[f] {
			return nil, errf(CodeUnknownField, "/"+escapePointer(f), "field %q is not part of the %s payload", f, kind)
		}
	}
	if kind == KindAction {
		if lines, ok := obj["lines"].([]any); ok {
			for i, l := range lines {
				if lo, ok := l.(map[string]any); ok {
					for _, f := range sortedKeys(lo) {
						if !lineFields[f] {
							return nil, errf(CodeUnknownField, fmt.Sprintf("/lines/%d/%s", i, escapePointer(f)), "field %q is not part of a line", f)
						}
					}
				}
			}
		}
	}
	if c, present := obj["currency"]; present {
		if s, ok := c.(string); !ok || s != Currency {
			return nil, errf(CodeUnsupportedCurrency, "/currency", "only %s is supported", Currency)
		}
	}
	for _, f := range timestampFields[kind] {
		if s, ok := obj[f].(string); ok {
			if _, err := ParseTimestamp(s); err != nil {
				return nil, errf(CodeInvalidTimestamp, "/"+f, "%v", err)
			}
		}
	}
	sch, err := schemaFor(kind)
	if err != nil {
		return nil, errf(CodeSchemaViolation, "", "schema unavailable: %v", err)
	}
	if err := sch.Validate(tree); err != nil {
		return nil, errf(CodeSchemaViolation, "", "%s", firstSchemaError(err))
	}

	var out any
	switch kind {
	case KindMandate:
		out = &Mandate{}
	case KindAction:
		out = &Action{}
	case KindPermit:
		out = &Permit{}
	case KindExecution:
		out = &Execution{}
	case KindObservation:
		out = &Observation{}
	case KindControl:
		out = &Control{}
	case KindRestartAction:
		out = &RestartAction{}
	default:
		if ext, ok := extraPayloads[kind]; ok {
			out = ext.New()
			break
		}
		// An action profile has no struct: the closed field check and the
		// schema above have already typed every field of the parsed tree.
		pa := &ProfileAction{Profile: ProfileOf(kind), Fields: obj}
		if e := checkSemantics(pa); e != nil {
			return nil, e
		}
		return pa, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return nil, errf(CodeSchemaViolation, "", "decode: %v", err)
	}
	if e := checkSemantics(out); e != nil {
		return nil, e
	}
	return out, nil
}

// ParseTimestamp accepts only real UTC calendar times in whole seconds with a
// Z suffix: YYYY-MM-DDTHH:MM:SSZ. Leap seconds (:60) are rejected.
func ParseTimestamp(s string) (time.Time, error) {
	if len(s) != len(timestampLayout) {
		return time.Time{}, fmt.Errorf("timestamp %q must be YYYY-MM-DDTHH:MM:SSZ", s)
	}
	t, err := time.Parse(timestampLayout, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("timestamp %q is not a real UTC time: %v", s, err)
	}
	if t.Format(timestampLayout) != s {
		return time.Time{}, fmt.Errorf("timestamp %q does not round-trip", s)
	}
	return t, nil
}

func checkSemantics(p any) *Error {
	for _, ext := range extraPayloads {
		if ext.Check != nil {
			if e := ext.Check(p); e != nil {
				return e
			}
		}
	}
	switch v := p.(type) {
	case *Action:
		return checkAction(v)
	case *Mandate:
		return checkRange(v.IssuedAt, v.ExpiresAt, 0)
	case *Permit:
		return checkRange(v.IssuedAt, v.ExpiresAt, MaxPermitLifetime)
	case *Execution:
		if v.SchemaVersion == ExternalEvidenceVersion {
			a, _ := ParseTimestamp(v.AdmittedAt)
			c, _ := ParseTimestamp(v.CommittedAt)
			if a.After(c) {
				return errf(CodeInvalidTimeRange, "/committed_at", "settlement precedes admission")
			}
		}
	case *Observation:
		return checkObservation(v)
	case *ProfileAction:
		if v.Profile != nil && v.Profile.Check != nil {
			return v.Profile.Check(v.Fields)
		}
	case *RestartAction:
		from, _ := ParseTimestamp(v.WindowFrom)
		until, _ := ParseTimestamp(v.WindowUntil)
		if !until.After(from) {
			return errf(CodeInvalidTimeRange, "/window_until", "window_until must be after window_from")
		}
	case *Control:
		if v.Policy != nil && v.Policy.AssessmentID != "" && v.Policy.AssessmentDigest == "" {
			return errf(CodeSchemaViolation, "/policy/assessment_digest", "an assessment binding needs the assessment's content digest")
		}
		if v.Grant != nil && len(v.Grant.GrantIDs) != len(v.Grant.Revisions) {
			return errf(CodeSchemaViolation, "/grant/revisions", "one revision per grant in the lineage")
		}
		if v.Outcome.CommittedAt != "" {
			if _, err := ParseTimestamp(v.Outcome.CommittedAt); err != nil {
				return errf(CodeInvalidTimestamp, "/outcome/committed_at", "%v", err)
			}
		}
	}
	return nil
}

// checkLines enforces unique item IDs, ascending byte order and
// amount_minor = Σ quantity × unit_price_minor with checked arithmetic.
// Signed or stored actions must already be canonical; NormaliseLines is the
// only place proposal order is corrected.
func checkLines(lines []Line, amount int64) *Error {
	seen := map[string]bool{}
	for i, l := range lines {
		if seen[l.ItemID] {
			return errf(CodeDuplicateLineItem, fmt.Sprintf("/lines/%d/item_id", i), "item_id %q appears more than once", l.ItemID)
		}
		seen[l.ItemID] = true
	}
	for i := 1; i < len(lines); i++ {
		if lines[i-1].ItemID >= lines[i].ItemID {
			return errf(CodeLinesNotCanonical, fmt.Sprintf("/lines/%d", i), "lines must be sorted by item_id")
		}
	}
	total, err := LineTotal(lines)
	if err != nil {
		return err
	}
	if total != amount {
		return errf(CodeAmountMismatch, "/amount_minor", "amount_minor %d does not equal line total %d", amount, total)
	}
	return nil
}

// checkAction adds the D1 v1.4 tax rules to checkLines: tax_ids sorted and
// unique per line; amount_untaxed_minor and tax_minor together, with
// untaxed = line total and amount = untaxed + tax; no tax_ids without them.
func checkAction(a *Action) *Error {
	taxed := false
	for i, l := range a.Lines {
		for j := 1; j < len(l.TaxIDs); j++ {
			if l.TaxIDs[j-1] >= l.TaxIDs[j] {
				return errf(CodeLinesNotCanonical, fmt.Sprintf("/lines/%d/tax_ids/%d", i, j), "tax_ids must be sorted and unique")
			}
		}
		taxed = taxed || len(l.TaxIDs) > 0
	}
	if (a.AmountUntaxedMinor == nil) != (a.TaxMinor == nil) {
		return errf(CodeSchemaViolation, "/tax_minor", "amount_untaxed_minor and tax_minor must be given together")
	}
	if a.AmountUntaxedMinor == nil {
		if taxed {
			return errf(CodeSchemaViolation, "/tax_minor", "lines with tax_ids require amount_untaxed_minor and tax_minor")
		}
		return checkLines(a.Lines, a.AmountMinor)
	}
	if err := checkLines(a.Lines, *a.AmountUntaxedMinor); err != nil {
		if err.Code == CodeAmountMismatch {
			err.Path = "/amount_untaxed_minor"
		}
		return err
	}
	if *a.TaxMinor > MaxSafeInteger-*a.AmountUntaxedMinor {
		return errf(CodeArithmeticOverflow, "/amount_minor", "amount_untaxed_minor + tax_minor exceeds 2^53-1")
	}
	if *a.AmountUntaxedMinor+*a.TaxMinor != a.AmountMinor {
		return errf(CodeAmountMismatch, "/amount_minor", "amount_minor %d does not equal amount_untaxed_minor %d + tax_minor %d", a.AmountMinor, *a.AmountUntaxedMinor, *a.TaxMinor)
	}
	return nil
}

// LineTotal returns Σ quantity × unit_price_minor, rejecting any intermediate
// value above 2^53-1.
func LineTotal(lines []Line) (int64, *Error) {
	var total int64
	for i, l := range lines {
		if l.Quantity < 0 || l.UnitPriceMinor < 0 {
			return 0, errf(CodeSchemaViolation, fmt.Sprintf("/lines/%d", i), "negative quantity or price")
		}
		if l.UnitPriceMinor != 0 && l.Quantity > MaxSafeInteger/l.UnitPriceMinor {
			return 0, errf(CodeArithmeticOverflow, fmt.Sprintf("/lines/%d", i), "quantity × unit_price_minor exceeds 2^53-1")
		}
		product := l.Quantity * l.UnitPriceMinor
		if total > MaxSafeInteger-product {
			return 0, errf(CodeArithmeticOverflow, "/lines", "line total exceeds 2^53-1")
		}
		total += product
	}
	return total, nil
}

// NormaliseLines prepares issuer-proposed lines before authorisation: it
// rejects duplicate item IDs (never merges) and sorts by item_id bytes.
func NormaliseLines(lines []Line) ([]Line, *Error) {
	seen := map[string]bool{}
	out := make([]Line, len(lines))
	for i, l := range lines {
		if seen[l.ItemID] {
			return nil, errf(CodeDuplicateLineItem, fmt.Sprintf("/lines/%d/item_id", i), "item_id %q appears more than once", l.ItemID)
		}
		seen[l.ItemID] = true
		if len(l.TaxIDs) > 0 {
			taxes := append([]string(nil), l.TaxIDs...)
			sort.Strings(taxes)
			for j := 1; j < len(taxes); j++ {
				if taxes[j-1] == taxes[j] {
					return nil, errf(CodeSchemaViolation, fmt.Sprintf("/lines/%d/tax_ids", i), "tax %q appears more than once", taxes[j])
				}
			}
			l.TaxIDs = taxes
		} else {
			l.TaxIDs = nil
		}
		out[i] = l
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ItemID < out[j].ItemID })
	return out, nil
}

func checkRange(issued, expires string, maxLifetime time.Duration) *Error {
	i, _ := ParseTimestamp(issued)
	e, _ := ParseTimestamp(expires)
	if !e.After(i) {
		return errf(CodeInvalidTimeRange, "/expires_at", "expires_at must be after issued_at")
	}
	if maxLifetime > 0 && e.Sub(i) > maxLifetime {
		return errf(CodeInvalidTimeRange, "/expires_at", "lifetime %s exceeds %s", e.Sub(i), maxLifetime)
	}
	return nil
}

// checkObservation pins status/digest consistency: MATCH requires an observed
// digest equal to the expected one; MISMATCH a different observed digest;
// INSUFFICIENT_EVIDENCE no observed digest.
// ConfirmedStates are the destination states that count as the established
// success of a kind: a confirmed purchase order ("purchase") and a succeeded
// restart job ("SUCCEEDED", Module 1 §5E). A v2 observation is MATCH only in
// one of them; the verifier mirrors this list.
var ConfirmedStates = map[string]bool{"purchase": true, "SUCCEEDED": true}

func checkObservation(o *Observation) *Error {
	matches := o.ObservedActionDigest != nil && *o.ObservedActionDigest == o.ExpectedActionDigest
	if o.SchemaVersion == ExternalEvidenceVersion {
		matches = matches && o.ObservedCompanyRef != nil && *o.ObservedCompanyRef == o.ExpectedCompanyRef &&
			o.ObservedState != nil && ConfirmedStates[*o.ObservedState] && o.ObservedPermitDigest != nil && *o.ObservedPermitDigest == o.ExpectedPermitDigest
	}
	switch o.Status {
	case "MATCH":
		if !matches {
			return errf(CodeObservationInconsistent, "/status", "MATCH requires observed_action_digest equal to expected_action_digest")
		}
	case "MISMATCH":
		if o.ObservedActionDigest == nil || matches {
			return errf(CodeObservationInconsistent, "/status", "MISMATCH requires a different observed_action_digest")
		}
	case "INSUFFICIENT_EVIDENCE":
		if o.ObservedActionDigest != nil {
			return errf(CodeObservationInconsistent, "/status", "INSUFFICIENT_EVIDENCE requires observed_action_digest null")
		}
	}
	return nil
}

func firstSchemaError(err error) string {
	if ve, ok := err.(*jsonschema.ValidationError); ok {
		for len(ve.Causes) > 0 {
			ve = ve.Causes[0]
		}
		return ve.Error()
	}
	return err.Error()
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// An action profile is an action kind defined by a closed JSON Schema and a
// small description instead of a Go struct (Module 1 build specification
// §5 and §7). Every profile action carries the same envelope as the
// purchase and restart actions (schema_version, crypto_profile, kind,
// tenant_id, instruction_id, action_revision, actor_id, audience) followed
// by its material fields, and is digested in its own domain, so a permit or
// approval for one profile can never authorise another.
//
// The purchase action and the restart action keep their own structs and
// bytes; nothing here changes them.
type ActionProfile struct {
	// Kind is the payload kind and digest domain ("action.software-deploy").
	Kind Kind
	// ActionKind is the value of the payload's kind field ("software.deploy").
	ActionKind string
	// Counterparty and Location name the fields holding the protected party
	// and place of the action (the mandate's supplier_ids and delivery_ids
	// scopes). Their revision fields carry the destination's protected
	// revisions, read by the engine and never proposed.
	Counterparty, CounterpartyRevision string
	Location, LocationRevision         string
	// Amount names the field holding the amount held in minor units; empty
	// for a kind that holds no money.
	Amount string
	// Resolved lists further server-owned fields the engine fills from the
	// destination's observer before review (the running base of a
	// deployment). An issuer may not propose them.
	Resolved []string
	// Timestamps are checked like every other timestamp in the contract.
	Timestamps []string
	// ConfirmedState is the destination state that is this kind's only
	// established success.
	ConfirmedState string
	// Check applies semantic rules the schema cannot state.
	Check func(fields map[string]any) *Error
	// SourceRecord, when set, names the material field that is this kind's
	// source record: an instruction of the kind is accepted only when its
	// source_record_id equals that field, so the instruction's source
	// identity (tenant_id, source_system, source_record_id) is the record
	// the action is for and two submissions naming the same record resolve
	// to one instruction and one operation. It is a rule on the request,
	// not part of the payload: no byte of any action changes.
	SourceRecord string
}

// ProfileAction is a validated profile action: its profile and its fields
// as strictly parsed (string, int64, bool, []any, map[string]any).
type ProfileAction struct {
	Profile *ActionProfile
	Fields  map[string]any
}

// Str and Int read a field; a missing or ill-typed field is the zero value
// (the schema has already required and typed every field).
func (p *ProfileAction) Str(field string) string {
	s, _ := p.Fields[field].(string)
	return s
}

func (p *ProfileAction) Int(field string) int64 {
	n, _ := p.Fields[field].(int64)
	return n
}

// MarshalJSON renders the action's fields.
func (p *ProfileAction) MarshalJSON() ([]byte, error) { return json.Marshal(p.Fields) }

// EnvelopeFields are the fields every action carries before its material.
var EnvelopeFields = []string{"schema_version", "crypto_profile", "kind", "tenant_id", "instruction_id", "action_revision", "actor_id", "audience"}

// Profiles lists every registered action profile. A build that registers
// none validates exactly the baseline kinds.
var Profiles []*ActionProfile

var (
	// registryMu guards Profiles, AllKinds and schemasCompiled.
	registryMu      sync.Mutex
	schemasCompiled bool
)

// ProfileOf returns the profile whose payload kind is k.
func ProfileOf(k Kind) *ActionProfile {
	for _, p := range Profiles {
		if p.Kind == k {
			return p
		}
	}
	return nil
}

// ProfileOfAction returns the profile whose action kind is actionKind.
func ProfileOfAction(actionKind string) *ActionProfile {
	for _, p := range Profiles {
		if p.ActionKind == actionKind {
			return p
		}
	}
	return nil
}

// ServerOwned lists the fields of p an issuer may not propose: the envelope,
// the protected revisions and the resolved fields.
func (p *ActionProfile) ServerOwned() []string {
	out := append([]string{}, EnvelopeFields...)
	for _, f := range append([]string{p.CounterpartyRevision, p.LocationRevision}, p.Resolved...) {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

// MaterialFields lists the fields of p that are not envelope fields, sorted.
func (p *ActionProfile) MaterialFields() []string {
	envelope := map[string]bool{}
	for _, f := range EnvelopeFields {
		envelope[f] = true
	}
	out := []string{}
	for f := range knownFields[p.Kind] {
		if !envelope[f] {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// RegisterProfile adds an action profile: it derives the profile's closed
// field set from its embedded schema, records its timestamp fields and
// confirmed state, and adds its kind to AllKinds. It must be called during
// package initialisation, before any payload is validated; it panics once
// the schemas have been compiled, on a duplicate kind and on a profile
// whose schema is missing or lacks a field the profile names.
func RegisterProfile(p *ActionProfile) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if schemasCompiled {
		panic("contract: profile " + string(p.Kind) + " registered after the schemas were compiled")
	}
	for _, k := range AllKinds {
		if k == p.Kind {
			panic("contract: payload kind " + string(p.Kind) + " is already registered")
		}
	}
	for _, other := range Profiles {
		if other.ActionKind == p.ActionKind {
			panic("contract: action kind " + p.ActionKind + " is already registered")
		}
	}
	raw, err := schemas.FS.ReadFile(string(p.Kind) + ".schema.json")
	if err != nil {
		panic("contract: profile " + string(p.Kind) + " has no schema: " + err.Error())
	}
	var doc struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		panic(err)
	}
	fields := map[string]bool{}
	for f := range doc.Properties {
		fields[f] = true
	}
	named := append(append([]string{}, EnvelopeFields...), p.Counterparty, p.CounterpartyRevision, p.Location)
	named = append(append(named, p.Resolved...), p.Timestamps...)
	for _, f := range []string{p.LocationRevision, p.Amount} {
		if f != "" {
			named = append(named, f)
		}
	}
	for _, f := range named {
		if !fields[f] {
			panic("contract: profile " + string(p.Kind) + " schema lacks field " + f)
		}
	}
	if knownFields == nil {
		knownFields = map[Kind]map[string]bool{}
	}
	if timestampFields == nil {
		timestampFields = map[Kind][]string{}
	}
	if ConfirmedStates == nil {
		ConfirmedStates = map[string]bool{}
	}
	knownFields[p.Kind] = fields
	timestampFields[p.Kind] = p.Timestamps
	if p.ConfirmedState != "" {
		ConfirmedStates[p.ConfirmedState] = true
	}
	Profiles = append(Profiles, p)
	AllKinds = append(AllKinds, p.Kind)
}
