package engine

// M1-T22: a coverage claim is bound to the destination it was qualified
// against. The qualification record holds the destination fingerprint (the
// add-on versions, the privileges each connector identity holds and the
// writer topology) at the time of the qualification run. A later change in
// any of those withdraws the claim: the status names the changed fields and
// the affected tests, and dispatch is refused until the affected
// qualification has been rerun and a new record follows it.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
)

// Qualification statuses.
const (
	QualificationQualified   = "QUALIFIED"   // the recorded fingerprint is the destination's current one
	QualificationWithdrawn   = "WITHDRAWN"   // the destination changed since the record; rerun the affected tests
	QualificationUnqualified = "UNQUALIFIED" // no record exists for this route
	QualificationUnknown     = "UNKNOWN"     // the destination cannot report its fingerprint now
)

// affectedTests names, per changed fingerprint field, the qualification
// that must be rerun before the claim is carried forward.
var affectedTests = map[string][]string{
	"add_ons":    {"TestR1OdooEndToEnd", "TestR1OdooThroughLossProxy", "destinations/odoo/tests/coverage_test.py", "steelmatter_coverage add-on tests", "TestM1RestartWorkflowEndToEnd"},
	"privileges": {"TestT25ObserverSeparation", "TestR1ObserveOnlyNeverPurchases", "TestR1OdooEndToEnd", "TestIdentitiesAndFailureRule"},
	"topology":   {"TestR1SingleBackendPerDeployment", "TestR1InstanceLockInEngineAndAnchor", "TestR1OneTenantPerDeployment"},
}

// QualificationRecord is one recorded qualification.
type QualificationRecord struct {
	QualificationID string                `json:"qualification_id"`
	RouteID         string                `json:"route_id"`
	Fingerprint     connector.Fingerprint `json:"fingerprint"`
	Digest          string                `json:"fingerprint_digest"`
	RecordedBy      string                `json:"recorded_by"`
	RunRef          string                `json:"run_ref"`
	RecordedAt      string                `json:"recorded_at"`
}

// FingerprintChange is one changed field with its affected tests.
type FingerprintChange struct {
	Field         string   `json:"field"`
	Recorded      any      `json:"recorded"`
	Current       any      `json:"current"`
	AffectedTests []string `json:"affected_tests"`
}

// QualificationStatus is the claim's standing against the destination now.
type QualificationStatus struct {
	RouteID  string                 `json:"route_id"`
	Status   string                 `json:"status"`
	Recorded *QualificationRecord   `json:"recorded,omitempty"`
	Current  *connector.Fingerprint `json:"current,omitempty"`
	Changes  []FingerprintChange    `json:"changes"`
	Note     string                 `json:"note"`
}

func fingerprintDigest(f connector.Fingerprint) string {
	raw, _ := json.Marshal(f)
	canonical, err := contract.Canonicalize(raw)
	if err != nil {
		canonical = raw
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

func normaliseFingerprint(f connector.Fingerprint) connector.Fingerprint {
	if f.AddOns == nil {
		f.AddOns = map[string]string{}
	}
	f.Privileges = append([]string(nil), f.Privileges...)
	sort.Strings(f.Privileges)
	return f
}

// currentFingerprint asks the connector; nil when it cannot report one.
func (e *Engine) currentFingerprint(ctx context.Context) (*connector.Fingerprint, error) {
	fp, ok := e.Connector.(connector.Fingerprinter)
	if !ok {
		return nil, nil
	}
	f, err := fp.Fingerprint(ctx)
	if err != nil {
		return nil, dependency("destination", err)
	}
	f = normaliseFingerprint(f)
	return &f, nil
}

// RecordQualification records the destination's current fingerprint as the
// one the coverage claim was qualified against (runRef names the
// qualification run: CI run id and source commit). Operators only.
func (e *Engine) RecordQualification(ctx context.Context, p auth.Principal, runRef string) (*QualificationRecord, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, err
	}
	if p.Kind != auth.Operator {
		return nil, fault("FORBIDDEN", "only an operator records a qualification")
	}
	if runRef == "" {
		return nil, fault("SCHEMA_VIOLATION", "run_ref is required")
	}
	if e.Connector == nil {
		return nil, fault("ADAPTER_UNSUPPORTED", "no destination connector is configured; nothing to qualify")
	}
	f, err := e.currentFingerprint(ctx)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, fault("ADAPTER_UNSUPPORTED", "the destination connector reports no qualification fingerprint")
	}
	rec := &QualificationRecord{QualificationID: newID("qual"), RouteID: e.routeID(), Fingerprint: *f, Digest: fingerprintDigest(*f), RecordedBy: p.ID, RunRef: runRef}
	raw, _ := json.Marshal(f)
	var at time.Time
	if err := e.Pool.QueryRow(ctx, `INSERT INTO steelmatter.qualifications (qualification_id, route_id, fingerprint_digest, fingerprint, recorded_by, run_ref, recorded_at)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6, clock_timestamp()) RETURNING recorded_at`, rec.QualificationID, rec.RouteID, rec.Digest, raw, p.ID, runRef).Scan(&at); err != nil {
		return nil, classify(err)
	}
	rec.RecordedAt = ts(at)
	return rec, nil
}

// Qualification compares the latest record with the destination now.
func (e *Engine) Qualification(ctx context.Context) (*QualificationStatus, error) {
	s := &QualificationStatus{RouteID: e.routeID(), Changes: []FingerprintChange{}}
	var rec QualificationRecord
	var raw []byte
	var at time.Time
	err := e.Pool.QueryRow(ctx, `SELECT qualification_id, route_id, fingerprint_digest, fingerprint, recorded_by, run_ref, recorded_at FROM steelmatter.qualifications
		WHERE route_id = $1 ORDER BY recorded_at DESC, qualification_id DESC LIMIT 1`, e.routeID()).
		Scan(&rec.QualificationID, &rec.RouteID, &rec.Digest, &raw, &rec.RecordedBy, &rec.RunRef, &at)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		s.Status, s.Note = QualificationUnqualified, "no qualification is recorded for this route; the coverage claim cannot be carried forward"
		return s, nil
	case err != nil:
		return nil, unavailable(err)
	}
	_ = json.Unmarshal(raw, &rec.Fingerprint)
	rec.Fingerprint = normaliseFingerprint(rec.Fingerprint)
	rec.RecordedAt = ts(at)
	s.Recorded = &rec
	if e.Connector == nil {
		s.Status, s.Note = QualificationUnknown, "no destination connector is configured"
		return s, nil
	}
	cur, err := e.currentFingerprint(ctx)
	if err != nil || cur == nil {
		s.Status, s.Note = QualificationUnknown, "the destination cannot report its fingerprint now"
		return s, nil
	}
	s.Current = cur
	diff := func(field string, a, b any) {
		ra, _ := json.Marshal(a)
		rb, _ := json.Marshal(b)
		if string(ra) != string(rb) {
			s.Changes = append(s.Changes, FingerprintChange{Field: field, Recorded: a, Current: b, AffectedTests: affectedTests[field]})
		}
	}
	diff("add_ons", rec.Fingerprint.AddOns, cur.AddOns)
	diff("privileges", rec.Fingerprint.Privileges, cur.Privileges)
	diff("topology", rec.Fingerprint.Topology, cur.Topology)
	if len(s.Changes) == 0 {
		s.Status, s.Note = QualificationQualified, "the destination matches the qualified fingerprint; the coverage claim stands"
	} else {
		s.Status, s.Note = QualificationWithdrawn, "the destination changed since qualification; the coverage claim is withdrawn until the affected tests are rerun and a new qualification is recorded"
	}
	return s, nil
}

// requireQualified refuses a dispatch under a withdrawn claim. A route
// with no record at all is not blocked here: qualification is recorded by
// the operator when the deployment is accepted, and its absence is reported
// by Qualification, not enforced retroactively on every stub and test.
func (e *Engine) requireQualified(ctx context.Context) error {
	s, err := e.Qualification(ctx)
	if err != nil {
		return err
	}
	if s.Status != QualificationWithdrawn {
		return nil
	}
	fields := make([]string, 0, len(s.Changes))
	for _, c := range s.Changes {
		fields = append(fields, c.Field)
	}
	return fault("ADAPTER_UNSUPPORTED", "QUALIFICATION_WITHDRAWN: the destination changed since qualification (%v); rerun the affected tests and record a new qualification before dispatching", fields)
}
