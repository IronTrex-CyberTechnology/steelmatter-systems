// Package actionkind is the Module 1 action-kind registry (engineering build
// §5E, constitution M1-02 and M1-08). Each kind binds a versioned material
// encoder, a capability profile, source identity rules, a business outcome
// comparator, a resource policy and an evidence profile. Kinds are separated
// by schema identity and digest domain, so a permit or approval for one
// kind can never authorise another: a purchase permit cannot authorise a
// restart, and a restart digest can never collide with a purchase digest.
//
// The purchase kind wraps the existing contract encoder byte for byte: its
// canonical bytes, digest and signatures are unchanged. A second kind,
// service.restart (the cloud-operations profile of the engineering build),
// is executed through its own connector (core/connector/restart) only by a
// deployment that enables it; elsewhere it is encodable, comparable and
// described but not executable. Product policy
// cannot add a route by accepting a new string: a deployment enables kinds
// explicitly, and the registry reports what is enabled and what is not.
package actionkind

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
)

// Kind identifiers.
const (
	PurchaseOrderIssue = "purchase_order.issue"
	ServiceRestart     = "service.restart"
)

// Resource kinds a profile may require (matching engine pool kinds).
const (
	ResourceCapacity = "CAPACITY"
	ResourceSlots    = "SLOTS"
	ResourceWindow   = "WINDOW"
)

// Qualification states a deployment reports per kind.
const (
	QualificationQualified    = "QUALIFIED"     // a connector is qualified and the kind is enabled for execution
	QualificationObserveOnly  = "OBSERVE_ONLY"  // readback is qualified; execution is not enabled
	QualificationNotQualified = "NOT_QUALIFIED" // design only; no connector qualified
)

// Capability is what a destination profile for the kind must provide and
// what it may claim (constitution M1-08).
type Capability struct {
	Execute        bool   `json:"execute"`
	Lookup         bool   `json:"lookup"`
	Fence          bool   `json:"fence"`
	Observe        bool   `json:"observe"`
	Readiness      bool   `json:"readiness"`
	ProvesNoEffect bool   `json:"proves_no_effect"` // whether a durable no-effect proof exists after a timeout
	AutoRetry      bool   `json:"auto_retry"`       // whether unattended repeats of an unsent send are permitted
	DedupeHorizon  string `json:"dedupe_horizon"`   // the destination's duplicate-recognition retention, as documented
	StableIdentity string `json:"stable_identity"`  // where the operation reference lives at the destination
}

// ResourcePolicy is how the kind draws on limits.
type ResourcePolicy struct {
	Monetary      bool     `json:"monetary"`
	Unit          string   `json:"unit,omitempty"`
	PoolKinds     []string `json:"pool_kinds"`      // pool kinds the profile may bind
	ConsumeOn     string   `json:"consume_on"`      // the event that consumes capacity
	ReleaseSlotOn string   `json:"release_slot_on"` // the proven end of the constrained activity
}

// Comparison is the outcome comparator's result.
type Comparison struct {
	Match       bool     `json:"match"`
	Differences []string `json:"differences"`
}

// Kind is one registered action kind.
type Kind struct {
	ID              string   `json:"id"`
	Version         int      `json:"version"`
	SchemaID        string   `json:"schema_id"`
	DigestKind      string   `json:"digest_kind"` // the digest domain-separation kind
	MaterialFields  []string `json:"material_fields"`
	SourceIdentity  string   `json:"source_identity"`
	EvidenceProfile string   `json:"evidence_profile"`
	Capability      Capability
	Resources       ResourcePolicy
	// PendingStates are destination record states that mean the effect was
	// accepted and is still in progress: neither success nor conflict. An
	// operation whose record is in one stays unresolved and keeps its hold.
	PendingStates []string `json:"pending_states,omitempty"`
	// Encode validates raw as this kind's material payload and returns its
	// canonical bytes and digest.
	Encode func(raw []byte) (canonical []byte, digest string, err error) `json:"-"`
	// Compare judges an observed destination record against the authorised
	// material payload (both as this kind's JSON).
	Compare func(authorised, observed []byte) (Comparison, error) `json:"-"`
	// FinalCharge, when set, reads the final charge (minor units of the
	// kind's monetary unit) from an observed destination record that
	// Compare has matched. Settlement commits that charge and returns the
	// unused remainder of the hold. It must fail for anything that is not
	// positive, final proof of the charge (a provisional, corrected,
	// aggregate-only or out-of-range record): the hold is then retained.
	// Nil means the kind's effect consumes the whole authorised amount.
	FinalCharge func(authorised, observed []byte) (int64, error) `json:"-"`
	// ReviewedCharge, when set, reads the charge a reviewed repair may
	// settle at from the destination's own record of this request. It
	// accepts what FinalCharge accepts and, in addition, a final record
	// that automatic settlement leaves to people (ai.allowance: a usage
	// record the provider has CORRECTED). The identity, unit, currency and
	// ceiling checks are the same. record is the canonical form of this
	// request's own record (no account aggregates): what the charge proof
	// digests, so the proof changes exactly when the record does.
	ReviewedCharge func(authorised, observed []byte) (charge int64, record []byte, err error) `json:"-"`
}

// Registry holds kinds by ID. The zero value is usable.
type Registry struct {
	mu    sync.RWMutex
	kinds map[string]*Kind
}

// Register adds k. A second registration of the same ID, or a kind sharing
// another kind's digest domain, is an error: separation is what makes a
// permit for one kind useless for another.
func (r *Registry) Register(k *Kind) error {
	if k == nil || k.ID == "" || k.DigestKind == "" || k.Encode == nil || k.Compare == nil {
		return errors.New("actionkind: a kind needs an id, a digest kind, an encoder and a comparator")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.kinds == nil {
		r.kinds = map[string]*Kind{}
	}
	if _, dup := r.kinds[k.ID]; dup {
		return fmt.Errorf("actionkind: %s is already registered", k.ID)
	}
	for _, other := range r.kinds {
		if other.DigestKind == k.DigestKind || other.SchemaID == k.SchemaID {
			return fmt.Errorf("actionkind: %s would share a digest domain or schema with %s", k.ID, other.ID)
		}
	}
	r.kinds[k.ID] = k
	return nil
}

// Lookup returns the kind with id.
func (r *Registry) Lookup(id string) (*Kind, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	k, ok := r.kinds[id]
	return k, ok
}

// IDs lists registered kinds, sorted.
func (r *Registry) IDs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.kinds))
	for id := range r.kinds {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Authorises reports whether a permission issued for kind permitKind may
// admit an action of kind actionKind: only the same kind, ever.
func Authorises(permitKind, actionKind string) bool {
	return permitKind != "" && permitKind == actionKind
}

// Default is the registry with the kinds this build knows. Further kinds
// register themselves from an init function.
var Default = func() *Registry {
	r := &Registry{}
	if err := r.Register(Purchase()); err != nil {
		panic(err)
	}
	if err := r.Register(Restart()); err != nil {
		panic(err)
	}
	return r
}()

// ---- purchase_order.issue: the public Odoo 18 demonstration ----

// Purchase is the purchasing kind. Its encoder is the existing contract
// action profile, unchanged: canonical bytes and digests are byte for byte
// those of every v1 action and test vector.
func Purchase() *Kind {
	return &Kind{
		ID: PurchaseOrderIssue, Version: 1, SchemaID: "urn:steelmatter:proposed:action:1", DigestKind: string(contract.KindAction),
		MaterialFields: []string{"supplier_id", "supplier_revision", "delivery_id", "delivery_revision", "currency", "lines[].item_id", "lines[].quantity",
			"lines[].unit_price_minor", "lines[].unit_id", "lines[].tax_ids", "amount_untaxed_minor", "tax_minor", "amount_minor"},
		SourceIdentity:  "(tenant_id, source_system, source_record_id); op_ref carried in purchase_order.sm_op_ref",
		EvidenceProfile: "SM-EXECUTION+JWS execution record, SM-OBSERVATION+JWS readback, D1 destination facts at commit",
		Capability: Capability{Execute: true, Lookup: true, Fence: true, Observe: true, Readiness: true, ProvesNoEffect: true, AutoRetry: true,
			DedupeHorizon: "the op_ref tombstone in the Odoo add-on and the anchor's destination stream (restore-proof)", StableIdentity: "purchase_order.sm_op_ref"},
		Resources: ResourcePolicy{Monetary: true, Unit: contract.Currency, PoolKinds: []string{ResourceCapacity, ResourceSlots, ResourceWindow},
			ConsumeOn: "confirmed matching purchase order (COMMITTED)", ReleaseSlotOn: "terminal outcome (COMMITTED or FENCED)"},
		Encode: func(raw []byte) ([]byte, string, error) {
			return contract.CanonicalDigest(contract.KindAction, raw)
		},
		Compare: comparePurchase,
	}
}

// purchaseObserved is the destination order as the D1 connector reports it.
type purchaseObserved struct {
	State              string `json:"state"`
	SupplierRef        string `json:"supplier_ref"`
	SupplierRevision   int64  `json:"supplier_revision"`
	DeliveryRef        string `json:"delivery_ref"`
	DeliveryRevision   int64  `json:"delivery_revision"`
	Currency           string `json:"currency"`
	AmountMinor        int64  `json:"amount_minor"`
	AmountUntaxedMinor int64  `json:"amount_untaxed_minor"`
	TaxMinor           int64  `json:"tax_minor"`
	Lines              []struct {
		ItemRef        string   `json:"item_ref"`
		Quantity       int64    `json:"quantity"`
		UnitPriceMinor int64    `json:"unit_price_minor"`
		UnitRef        string   `json:"unit_ref"`
		TaxRefs        []string `json:"tax_refs"`
	} `json:"lines"`
}

// comparePurchase applies the purchasing success rule: a confirmed order
// whose every material field equals the authorised action. It is the same
// rule the engine settles on (dispatchRow.matches), stated on the kind.
func comparePurchase(authorised, observed []byte) (Comparison, error) {
	var a contract.Action
	if err := json.Unmarshal(authorised, &a); err != nil {
		return Comparison{}, fmt.Errorf("authorised action: %w", err)
	}
	var o purchaseObserved
	if err := json.Unmarshal(observed, &o); err != nil {
		return Comparison{}, fmt.Errorf("observed order: %w", err)
	}
	c := Comparison{Differences: []string{}}
	diff := func(field string, same bool) {
		if !same {
			c.Differences = append(c.Differences, field)
		}
	}
	diff("state", o.State == "purchase")
	diff("supplier_id", o.SupplierRef == a.SupplierID)
	diff("supplier_revision", o.SupplierRevision == a.SupplierRevision)
	diff("delivery_id", o.DeliveryRef == a.DeliveryID)
	diff("currency", o.Currency == a.Currency)
	diff("amount_minor", o.AmountMinor == a.AmountMinor)
	if a.AmountUntaxedMinor != nil {
		diff("amount_untaxed_minor", o.AmountUntaxedMinor == *a.AmountUntaxedMinor)
		diff("tax_minor", a.TaxMinor != nil && o.TaxMinor == *a.TaxMinor)
	}
	if a.DeliveryRevision != nil {
		diff("delivery_revision", o.DeliveryRevision == *a.DeliveryRevision)
	}
	if len(o.Lines) != len(a.Lines) {
		diff("lines", false)
	} else {
		for i, l := range a.Lines {
			ol := o.Lines[i]
			same := ol.ItemRef == l.ItemID && ol.Quantity == l.Quantity && ol.UnitPriceMinor == l.UnitPriceMinor && ol.UnitRef == l.UnitID && len(ol.TaxRefs) == len(l.TaxIDs)
			for j := 0; same && j < len(l.TaxIDs); j++ {
				same = ol.TaxRefs[j] == l.TaxIDs[j]
			}
			diff(fmt.Sprintf("lines[%d]", i), same)
		}
	}
	c.Match = len(c.Differences) == 0
	return c, nil
}

// ---- service.restart: the cloud-operations worked design ----

// RestartKind is the digest domain of the restart kind; distinct from every
// other contract kind, so a restart digest never equals a purchase digest.
const RestartKind = contract.KindRestartAction

// RestartAction is the material payload of one region restart
// (contract.RestartAction, schemas/action.service-restart.schema.json).
type RestartAction = contract.RestartAction

// RestartObserved is the destination's record of a restart job, as the
// restart connector reports it in connector.Order.Record.
type RestartObserved struct {
	Service         string `json:"service"`
	ServiceRevision int64  `json:"service_revision"`
	Region          string `json:"region"`
	RegionRevision  int64  `json:"region_revision"`
	Environment     string `json:"environment"`
	JobID           string `json:"job_id"`
	State           string `json:"state"` // SUCCEEDED is the only terminal success
	Healthy         bool   `json:"healthy"`
	// OldPID and NewPID are the destination's evidence that one process was
	// stopped and one started; a restart that did not change the process
	// is not a restart.
	OldPID int64 `json:"old_pid,omitempty"`
	NewPID int64 `json:"new_pid,omitempty"`
}

// RestartSucceeded is the only terminal success state of a restart job.
const RestartSucceeded = "SUCCEEDED"

// RestartRunning is a restart job the destination has started and not yet
// recorded the outcome of: the process may already have been replaced. It
// is in progress, neither success nor conflict (Kind.PendingStates).
const RestartRunning = "RUNNING"

// Restart is the service.restart kind. Its connector (core/connector/restart)
// and staging destination (cmd/smrestartd) are qualified by the Module 1
// build; a deployment enables it explicitly (engine.Config.Kinds).
func Restart() *Kind {
	return &Kind{
		ID: ServiceRestart, Version: 1, SchemaID: "urn:steelmatter:proposed:action.service-restart:1", DigestKind: string(RestartKind),
		MaterialFields:  []string{"service", "service_revision", "environment", "region", "region_revision", "window_from", "window_until", "require_other_region_serving"},
		SourceIdentity:  "(tenant_id, source_system, source_record_id); op_ref is the restart job's idempotency key at the destination",
		EvidenceProfile: "SM-EXECUTION+JWS execution record over the job facts (job id, old and new process, health), SM-OBSERVATION+JWS readback of the job by the observer identity, SM-CONTROL+JWS control record",
		Capability: Capability{Execute: true, Lookup: true, Fence: true, Observe: true, Readiness: true, ProvesNoEffect: true, AutoRetry: false,
			DedupeHorizon:  "the destination's job table keyed by op_ref for the life of the staging database, and the anchor's destination stream (restore-proof)",
			StableIdentity: "restart job idempotency key = op_ref"},
		Resources: ResourcePolicy{Monetary: false, PoolKinds: []string{ResourceSlots, ResourceWindow},
			ConsumeOn: "none (non-monetary; amount_minor is 0)", ReleaseSlotOn: "terminal outcome (COMMITTED: job SUCCEEDED with the region serving again, or FENCED)"},
		PendingStates: []string{RestartRunning},
		Encode: func(raw []byte) ([]byte, string, error) {
			canonical, digest, err := contract.CanonicalDigest(RestartKind, raw)
			if err != nil {
				return nil, "", err
			}
			return canonical, digest, nil
		},
		Compare: CompareRestart,
	}
}

// CompareRestart judges an observed restart job against the authorised
// action: the same service, region and protected revisions, a SUCCEEDED job
// with an identified, healthy replacement for the old process.
func CompareRestart(authorised, observed []byte) (Comparison, error) {
	var a RestartAction
	if err := json.Unmarshal(authorised, &a); err != nil {
		return Comparison{}, err
	}
	var o RestartObserved
	if err := json.Unmarshal(observed, &o); err != nil {
		return Comparison{}, err
	}
	c := Comparison{Differences: []string{}}
	diff := func(field string, same bool) {
		if !same {
			c.Differences = append(c.Differences, field)
		}
	}
	diff("service", o.Service == a.Service)
	diff("service_revision", o.ServiceRevision == a.ServiceRevision)
	diff("region", o.Region == a.Region)
	diff("region_revision", o.RegionRevision == a.RegionRevision)
	diff("environment", o.Environment != "" && o.Environment == a.Environment)
	diff("job_id", o.JobID != "")
	diff("state", o.State == RestartSucceeded)
	diff("process", o.OldPID > 0 && o.NewPID > 0 && o.NewPID != o.OldPID)
	diff("healthy", o.Healthy)
	c.Match = len(c.Differences) == 0
	return c, nil
}

// Describe reports a kind for integrators: its catalogue, capability and
// resource policy, and the qualification state of this deployment.
type Description struct {
	ID              string         `json:"id"`
	Version         int            `json:"version"`
	SchemaID        string         `json:"schema_id"`
	DigestKind      string         `json:"digest_kind"`
	MaterialFields  []string       `json:"material_fields"`
	SourceIdentity  string         `json:"source_identity"`
	EvidenceProfile string         `json:"evidence_profile"`
	Capability      Capability     `json:"capability"`
	Resources       ResourcePolicy `json:"resources"`
	Qualification   string         `json:"qualification"`
	Enabled         bool           `json:"enabled"`
}

// Describe lists every registered kind with the deployment's qualification
// of it. enabled names the kinds the deployment may execute; observeOnly
// names those it may only read back.
func (r *Registry) Describe(enabled, observeOnly []string) []Description {
	out := []Description{}
	for _, id := range r.IDs() {
		k, _ := r.Lookup(id)
		d := Description{ID: k.ID, Version: k.Version, SchemaID: k.SchemaID, DigestKind: k.DigestKind, MaterialFields: k.MaterialFields,
			SourceIdentity: k.SourceIdentity, EvidenceProfile: k.EvidenceProfile, Capability: k.Capability, Resources: k.Resources,
			Qualification: QualificationNotQualified}
		switch {
		case contains(enabled, id):
			d.Qualification, d.Enabled = QualificationQualified, true
		case contains(observeOnly, id):
			d.Qualification = QualificationObserveOnly
		}
		out = append(out, d)
	}
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}
