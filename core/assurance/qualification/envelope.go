// Package qualification verifies Qualification Envelope v1 (Module 3 Gate 0,
// docs/module-3/gate-0.md "QE v1 wire contract") and evaluates the admission
// decision it bounds (QE-1 to QE-3).
//
// The two steps are separate on purpose and are reported separately:
//
//   - VerifyWire answers "are these the bytes an authorised issuer signed for
//     this purpose": size, compact JWS form, pinned ES256 header, RFC 8785
//     payload, closed fields and ranges, semantic relationships, and a key
//     resolved from independently supplied trust by issuer, purpose and scope.
//     A valid wire result confers nothing.
//   - Decide answers "may this action be admitted or handed off now": the
//     verified envelope is intersected with authenticated local facts (the
//     route, the deployed artifacts, the trusted clock, the independently
//     retained scope head, revocations, the last authenticated observation,
//     the production preflight and current exposure). It can only narrow
//     authority; a positive answer is an upper bound for Module 1's own checks.
package qualification

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/assurance/evidence"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/keys"
)

// Wire constants of Qualification Envelope v1.
const (
	Typ           = "SM-M3-QUALIFICATION+JWS"
	SchemaVersion = "steelmatter/qualification-envelope/v1"
	MaxCompact    = 16 << 10 // 16 KiB for the compact object
	Purpose       = "qualification"
	MaxSafeInt    = int64(9007199254740991)
	maxSecond     = int64(253402300799)
)

// Environments, lanes, claim classes and evidence levels.
const (
	EnvSandbox         = "SANDBOX"
	EnvCustomerStaging = "CUSTOMER_STAGING"
	EnvProduction      = "PRODUCTION"
	LaneAutonomous     = "AUTONOMOUS"
	LaneHumanApproved  = "HUMAN_APPROVED"
	ClaimRecovery      = "RECOVERY_QUALIFIED"
	ClaimProduction    = "PRODUCTION_QUALIFIED"
)

// Subject is the route an envelope qualifies.
type Subject struct {
	TenantID      string `json:"tenant_id"`
	DeploymentID  string `json:"deployment_id"`
	Environment   string `json:"environment"`
	RouteID       string `json:"route_id"`
	DestinationID string `json:"destination_id"`
	ActionKind    string `json:"action_kind"`
	Lane          string `json:"lane"`
}

// Bindings are the digests of the deployed bytes and typed documents.
type Bindings struct {
	M1Artifact         string `json:"m1_artifact_sha256"`
	M2Artifact         string `json:"m2_artifact_sha256"`
	ConnectorArtifact  string `json:"connector_artifact_sha256"`
	Policy             string `json:"policy_sha256"`
	ProjectionContract string `json:"projection_contract_sha256"`
	ObservedProjection string `json:"observed_projection_sha256"`
	ObserverContract   string `json:"observer_contract_sha256"`
}

// Review is the reviewed claim behind the envelope.
type Review struct {
	ClaimClass         string  `json:"claim_class"`
	EvidenceLevel      string  `json:"evidence_level"`
	SignedReport       string  `json:"signed_report_sha256"`
	ReviewReceipt      string  `json:"review_receipt_sha256"`
	CustomerAcceptance *string `json:"customer_acceptance_sha256"`
}

// PoolLimit is the tested bound of one resource pool.
type PoolLimit struct {
	PoolID            string `json:"pool_id"`
	Unit              string `json:"unit"`
	Scale             int64  `json:"scale"`
	MaxPerAction      int64  `json:"max_per_action"`
	MaxOutstanding    int64  `json:"max_outstanding"`
	OwnerUncertainBPS int64  `json:"owner_uncertain_bps"`
}

// Limits are the tested bounds of the route.
type Limits struct {
	MaxInFlight         int64       `json:"max_in_flight"`
	OwnerUncertainSlots int64       `json:"owner_uncertain_slots"`
	Pools               []PoolLimit `json:"pools"`
}

// Payload is the envelope payload.
type Payload struct {
	SchemaVersion       string   `json:"schema_version"`
	Issuer              string   `json:"issuer"`
	ClaimID             string   `json:"claim_id"`
	Generation          int64    `json:"generation"`
	Subject             Subject  `json:"subject"`
	Bindings            Bindings `json:"bindings"`
	Qualification       Review   `json:"qualification"`
	Limits              Limits   `json:"limits"`
	IssuedAt            int64    `json:"issued_at"`
	NotBefore           int64    `json:"not_before"`
	ExpiresAt           int64    `json:"expires_at"`
	MaxFreshnessSeconds int64    `json:"max_freshness_seconds"`
}

// TrustedKey is one locally provisioned issuer key. Trust is never taken
// from the envelope or from the bundle it arrived with.
type TrustedKey struct {
	Issuer   string         `json:"issuer"`
	Purposes []string       `json:"purposes"`
	JWK      keys.PublicJWK `json:"jwk"`
	// Tenants and Environments the key may qualify; empty means none.
	Tenants      []string `json:"tenants"`
	Environments []string `json:"environments"`
	// NotAfter is the end of the key's trust validity (Unix seconds; 0: none stated).
	NotAfter int64 `json:"not_after,omitempty"`
}

// Trust is the local trust set for envelope issuers.
type Trust struct {
	Keys []TrustedKey `json:"keys"`
}

// Verified is an envelope whose wire form and issuer authority are established.
type Verified struct {
	Payload Payload
	Kid     string
	// PayloadDigest is SHA-256 over the canonical payload bytes: the identity
	// compared with the scope head and with revocations, independent of the
	// signature bytes.
	PayloadDigest string
	// TrustNotAfter is the signing key's trust validity end (0: none stated).
	TrustNotAfter int64
}

// WireError is a wire-verification failure with a stable code.
type WireError struct {
	Code   string
	Detail string
}

func (e *WireError) Error() string { return e.Code + ": " + e.Detail }

// Wire failure codes.
const (
	WireTooLarge     = "ENVELOPE_TOO_LARGE"
	WireMalformed    = "ENVELOPE_MALFORMED"
	WireSchema       = "ENVELOPE_SCHEMA"
	WireSemantics    = "ENVELOPE_SEMANTICS"
	WireUntrustedKey = "ISSUER_KEY_UNTRUSTED"
	WireWrongPurpose = "ISSUER_KEY_WRONG_PURPOSE"
	WireWrongScope   = "ISSUER_KEY_WRONG_SCOPE"
	WireBadSignature = "SIGNATURE_INVALID"
)

func wireErr(code, format string, a ...any) *WireError {
	return &WireError{Code: code, Detail: fmt.Sprintf(format, a...)}
}

var (
	idPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*$`)
	digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func in(v string, set ...string) bool {
	for _, s := range set {
		if v == s {
			return true
		}
	}
	return false
}

// VerifyWire checks the compact envelope and resolves its signer from trust.
func VerifyWire(compact string, trust Trust) (*Verified, *WireError) {
	if len(compact) > MaxCompact {
		return nil, wireErr(WireTooLarge, "%d bytes; v1 accepts at most %d", len(compact), MaxCompact)
	}
	p, err := evidence.Parse(compact, Typ)
	if err != nil {
		return nil, wireErr(WireMalformed, "%v", err)
	}
	// Duplicate keys, malformed UTF-8 and out-of-range numbers.
	if _, perr := contract.ParseStrict(p.Payload); perr != nil {
		return nil, wireErr(WireMalformed, "payload: %v", perr)
	}
	var pl Payload
	dec := json.NewDecoder(bytes.NewReader(p.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pl); err != nil {
		return nil, wireErr(WireSchema, "%v", err)
	}
	if err := requireAllFields(p.Payload); err != nil {
		return nil, wireErr(WireSchema, "%v", err)
	}
	if err := pl.validate(); err != nil {
		var w *WireError
		if errors.As(err, &w) {
			return nil, w
		}
		return nil, wireErr(WireSchema, "%v", err)
	}
	// Trust: by key identity, then issuer, purpose and scope.
	var key *TrustedKey
	for i := range trust.Keys {
		if keys.Thumbprint(trust.Keys[i].JWK) == p.Kid {
			key = &trust.Keys[i]
			break
		}
	}
	if key == nil || key.Issuer != pl.Issuer {
		return nil, wireErr(WireUntrustedKey, "no locally trusted key %s for issuer %s", p.Kid, pl.Issuer)
	}
	if !in(Purpose, key.Purposes...) {
		return nil, wireErr(WireWrongPurpose, "key %s is not trusted for %s", p.Kid, Purpose)
	}
	if !in(pl.Subject.TenantID, key.Tenants...) || !in(pl.Subject.Environment, key.Environments...) {
		return nil, wireErr(WireWrongScope, "key %s may not qualify tenant %s in %s", p.Kid, pl.Subject.TenantID, pl.Subject.Environment)
	}
	pub, err := keys.PublicKey(key.JWK)
	if err != nil {
		return nil, wireErr(WireUntrustedKey, "trusted key %s is unusable: %v", p.Kid, err)
	}
	if !p.VerifySignature(pub) {
		return nil, wireErr(WireBadSignature, "the signature does not verify under key %s", p.Kid)
	}
	sum := sha256.Sum256(p.Payload)
	return &Verified{Payload: pl, Kid: p.Kid, PayloadDigest: hex.EncodeToString(sum[:]), TrustNotAfter: key.NotAfter}, nil
}

// requireAllFields rejects a payload that omits a required member (a Go
// decode would read it as a zero value).
func requireAllFields(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return err
	}
	need := func(obj map[string]json.RawMessage, where string, names ...string) error {
		for _, n := range names {
			if _, ok := obj[n]; !ok {
				return fmt.Errorf("%s%s is required", where, n)
			}
		}
		return nil
	}
	if err := need(top, "", "schema_version", "issuer", "claim_id", "generation", "subject", "bindings", "qualification", "limits",
		"issued_at", "not_before", "expires_at", "max_freshness_seconds"); err != nil {
		return err
	}
	sub := func(name string, names ...string) error {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(top[name], &obj); err != nil {
			return fmt.Errorf("%s must be an object", name)
		}
		return need(obj, name+".", names...)
	}
	if err := sub("subject", "tenant_id", "deployment_id", "environment", "route_id", "destination_id", "action_kind", "lane"); err != nil {
		return err
	}
	if err := sub("bindings", "m1_artifact_sha256", "m2_artifact_sha256", "connector_artifact_sha256", "policy_sha256",
		"projection_contract_sha256", "observed_projection_sha256", "observer_contract_sha256"); err != nil {
		return err
	}
	if err := sub("qualification", "claim_class", "evidence_level", "signed_report_sha256", "review_receipt_sha256", "customer_acceptance_sha256"); err != nil {
		return err
	}
	if err := sub("limits", "max_in_flight", "owner_uncertain_slots", "pools"); err != nil {
		return err
	}
	var lim struct {
		Pools []map[string]json.RawMessage `json:"pools"`
	}
	if err := json.Unmarshal(top["limits"], &lim); err != nil {
		return errors.New("limits.pools must be an array of objects")
	}
	for i, pool := range lim.Pools {
		if err := need(pool, fmt.Sprintf("limits.pools[%d].", i), "pool_id", "unit", "scale", "max_per_action", "max_outstanding", "owner_uncertain_bps"); err != nil {
			return err
		}
	}
	return nil
}

// validate applies the closed ranges of the schema and the semantic
// relationships the schema cannot express.
func (p *Payload) validate() error {
	id := func(name, v string) error {
		if len(v) < 1 || len(v) > 128 || !idPattern.MatchString(v) {
			return fmt.Errorf("%s is not an identifier", name)
		}
		return nil
	}
	digest := func(name, v string) error {
		if !digestPattern.MatchString(v) {
			return fmt.Errorf("%s is not a lowercase SHA-256", name)
		}
		return nil
	}
	rng := func(name string, v, lo, hi int64) error {
		if v < lo || v > hi {
			return fmt.Errorf("%s %d is outside %d..%d", name, v, lo, hi)
		}
		return nil
	}
	if p.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unknown schema_version %q", p.SchemaVersion)
	}
	checks := []error{
		id("issuer", p.Issuer), id("claim_id", p.ClaimID), rng("generation", p.Generation, 1, MaxSafeInt),
		id("subject.tenant_id", p.Subject.TenantID), id("subject.deployment_id", p.Subject.DeploymentID), id("subject.route_id", p.Subject.RouteID),
		id("subject.destination_id", p.Subject.DestinationID), id("subject.action_kind", p.Subject.ActionKind),
		digest("bindings.m1_artifact_sha256", p.Bindings.M1Artifact), digest("bindings.m2_artifact_sha256", p.Bindings.M2Artifact),
		digest("bindings.connector_artifact_sha256", p.Bindings.ConnectorArtifact), digest("bindings.policy_sha256", p.Bindings.Policy),
		digest("bindings.projection_contract_sha256", p.Bindings.ProjectionContract), digest("bindings.observed_projection_sha256", p.Bindings.ObservedProjection),
		digest("bindings.observer_contract_sha256", p.Bindings.ObserverContract),
		digest("qualification.signed_report_sha256", p.Qualification.SignedReport), digest("qualification.review_receipt_sha256", p.Qualification.ReviewReceipt),
		rng("limits.max_in_flight", p.Limits.MaxInFlight, 1, 1_000_000), rng("limits.owner_uncertain_slots", p.Limits.OwnerUncertainSlots, 1, 1_000_000),
		rng("issued_at", p.IssuedAt, 0, maxSecond), rng("not_before", p.NotBefore, 0, maxSecond), rng("expires_at", p.ExpiresAt, 0, maxSecond),
		rng("max_freshness_seconds", p.MaxFreshnessSeconds, 1, 86400),
	}
	for _, err := range checks {
		if err != nil {
			return err
		}
	}
	if !in(p.Subject.Environment, EnvSandbox, EnvCustomerStaging, EnvProduction) {
		return fmt.Errorf("subject.environment %q is not known", p.Subject.Environment)
	}
	if !in(p.Subject.Lane, LaneAutonomous, LaneHumanApproved) {
		return fmt.Errorf("subject.lane %q is not known", p.Subject.Lane)
	}
	if !in(p.Qualification.ClaimClass, ClaimRecovery, ClaimProduction) {
		return fmt.Errorf("qualification.claim_class %q is not known", p.Qualification.ClaimClass)
	}
	if !in(p.Qualification.EvidenceLevel, EnvSandbox, EnvCustomerStaging) {
		return fmt.Errorf("qualification.evidence_level %q is not known", p.Qualification.EvidenceLevel)
	}
	if a := p.Qualification.CustomerAcceptance; a != nil {
		if err := digest("qualification.customer_acceptance_sha256", *a); err != nil {
			return err
		}
	}
	if p.Limits.Pools == nil {
		return errors.New("limits.pools must be an array")
	}
	if len(p.Limits.Pools) > 32 {
		return errors.New("limits.pools has more than 32 entries")
	}
	for i, pool := range p.Limits.Pools {
		name := fmt.Sprintf("limits.pools[%d]", i)
		for _, err := range []error{id(name+".pool_id", pool.PoolID), id(name+".unit", pool.Unit), rng(name+".scale", pool.Scale, 0, 9),
			rng(name+".max_per_action", pool.MaxPerAction, 1, MaxSafeInt), rng(name+".max_outstanding", pool.MaxOutstanding, 1, MaxSafeInt),
			rng(name+".owner_uncertain_bps", pool.OwnerUncertainBPS, 1, 10000)} {
			if err != nil {
				return err
			}
		}
		// Semantic relationships.
		if i > 0 && p.Limits.Pools[i-1].PoolID >= pool.PoolID {
			return wireErr(WireSemantics, "limits.pools must have unique pool_ids in ascending order (%s)", pool.PoolID)
		}
		if pool.MaxPerAction > pool.MaxOutstanding {
			return wireErr(WireSemantics, "%s: max_per_action exceeds max_outstanding", name)
		}
	}
	if p.Limits.OwnerUncertainSlots > p.Limits.MaxInFlight {
		return wireErr(WireSemantics, "limits.owner_uncertain_slots exceeds limits.max_in_flight")
	}
	if !(p.IssuedAt <= p.NotBefore && p.NotBefore < p.ExpiresAt) {
		return wireErr(WireSemantics, "require issued_at <= not_before < expires_at")
	}
	return nil
}
