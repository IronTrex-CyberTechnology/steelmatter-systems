package engine

// M1-T23: retiring a route with unresolved attempted work. Offboarding
// stops every new write on the route (instructions, amendments, permits,
// admissions and dispatches), keeps settlement to observation (lookup
// only: no create, no fence), and records once, with a named recovery
// owner, every unresolved exposure with its retained proof and its route
// to resolution. The record is append-only; the report is recomputed live
// on request so the owner sees the exposure as it stands.

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/anchor"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
)

// OffboardRequest retires this deployment's route.
type OffboardRequest struct {
	RecoveryOwner string `json:"recovery_owner"` // an enabled operator principal of the tenant
	Reason        string `json:"reason"`
}

// UnresolvedExposure is one operation whose outcome is not established at
// retirement, with the proof retained for it and the route to resolve it.
type UnresolvedExposure struct {
	OpRef           string        `json:"op_ref"`
	InstructionID   string        `json:"instruction_id"`
	Kind            string        `json:"kind"`
	Execution       string        `json:"execution"`
	AmountMinor     int64         `json:"amount_minor"`
	Currency        string        `json:"currency"`
	Attempts        int           `json:"attempts"`
	LastOutcome     string        `json:"last_outcome,omitempty"`
	Flag            string        `json:"flag,omitempty"`
	Proof           RetainedProof `json:"proof"`
	ResolutionRoute string        `json:"resolution_route"`
}

// RetainedProof names what exists for the operation outside the destination.
type RetainedProof struct {
	DispatchRecorded bool   `json:"dispatch_recorded"`
	AnchorIntent     bool   `json:"anchor_intent"`
	AnchorRecords    int    `json:"anchor_records"`
	PoolHolds        int    `json:"pool_holds"`
	Evidence         string `json:"evidence"`
}

// OffboardingReport is the record of a retired route.
type OffboardingReport struct {
	RouteID            string               `json:"route_id"`
	Tenant             string               `json:"tenant_id"`
	RetiredAt          string               `json:"retired_at"`
	RetiredBy          string               `json:"retired_by"`
	RecoveryOwner      string               `json:"recovery_owner"`
	Reason             string               `json:"reason"`
	ReadOnlyIdentities []string             `json:"read_only_identities"` // the observer principals that keep readback access
	WritesStopped      []string             `json:"writes_stopped"`
	SettlementMode     string               `json:"settlement_mode"`
	Unresolved         []UnresolvedExposure `json:"unresolved"`
	UnresolvedMinor    int64                `json:"unresolved_minor"`
	Resolved           int                  `json:"resolved_since_retirement"`
}

var writesStopped = []string{"POST /v1/instructions", "POST /v1/instructions/{id}/revisions", "POST /v1/actions/evaluate", "POST /v1/operations", "POST /v1/dispatches"}

const (
	settlementObserveOnly = "OBSERVE_ONLY: settlement looks the destination up and never creates or fences; an outcome the destination proves is still recorded"
	routeResolution       = "settle by lookup once the destination answers; otherwise record a finding, prepare a repair and have it reviewed and confirmed (POST /v1/dispatches/{op_ref}/findings, /repairs, /review, /confirm); the recovery owner decides"
)

// routeRetired reports whether this deployment's route is retired.
func (e *Engine) routeRetired(ctx context.Context) (bool, error) {
	var retired bool
	if err := e.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.route_retirements WHERE route_id = $1)`, e.routeID()).Scan(&retired); err != nil {
		return false, unavailable(err)
	}
	return retired, nil
}

// requireRouteOpen refuses a new write on a retired route.
func (e *Engine) requireRouteOpen(ctx context.Context) error {
	retired, err := e.routeRetired(ctx)
	if err != nil {
		return err
	}
	if retired {
		return fault("FORBIDDEN", "ROUTE_RETIRED: route %s is retired; no new instruction, permit, admission or dispatch is accepted; unresolved work is settled by observation under its recovery owner", e.routeID())
	}
	return nil
}

// Offboard retires the route (201) or returns the existing record (200).
func (e *Engine) Offboard(ctx context.Context, p auth.Principal, r OffboardRequest) (*OffboardingReport, bool, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, false, err
	}
	if p.Kind != auth.Operator {
		return nil, false, fault("FORBIDDEN", "only an operator retires a route")
	}
	if r.RecoveryOwner == "" || r.Reason == "" {
		return nil, false, fault("SCHEMA_VIOLATION", "recovery_owner and reason are required")
	}
	var ownerOK bool
	if err := e.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.principals WHERE principal_id = $1 AND tenant_id = $2 AND kind = 'OPERATOR' AND enabled)`,
		r.RecoveryOwner, p.Tenant).Scan(&ownerOK); err != nil {
		return nil, false, unavailable(err)
	}
	if !ownerOK {
		return nil, false, fault("SCHEMA_VIOLATION", "recovery_owner must be an enabled operator of the tenant")
	}
	if existing, err := e.OffboardingStatus(ctx, p); err != nil {
		return nil, false, err
	} else if existing != nil {
		return existing, false, nil
	}
	report, err := e.offboardingReport(ctx, p.Tenant, OffboardingReport{RouteID: e.routeID(), Tenant: p.Tenant, RetiredBy: p.ID, RecoveryOwner: r.RecoveryOwner, Reason: r.Reason})
	if err != nil {
		return nil, false, err
	}
	var now time.Time
	if err := e.Pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, false, unavailable(err)
	}
	report.RetiredAt = ts(now)
	raw, _ := json.Marshal(report)
	_, err = e.Pool.Exec(ctx, `INSERT INTO steelmatter.route_retirements (route_id, retired_at, retired_by, recovery_owner, reason, report) VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
		e.routeID(), now, p.ID, r.RecoveryOwner, r.Reason, raw)
	if err != nil {
		if isUnique(err, "route_retirements_pkey") {
			existing, err := e.OffboardingStatus(ctx, p)
			return existing, false, err
		}
		return nil, false, classify(err)
	}
	return report, true, nil
}

// OffboardingStatus returns the retirement record with the exposure as it
// stands now, or nil when the route is not retired. Observers and operators
// of the tenant may read it.
func (e *Engine) OffboardingStatus(ctx context.Context, p auth.Principal) (*OffboardingReport, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, err
	}
	if p.Kind != auth.Operator && p.Kind != auth.Observer {
		return nil, fault("FORBIDDEN", "principal kind %s may not read the offboarding record", p.Kind)
	}
	var retiredAt time.Time
	var raw []byte
	var base OffboardingReport
	err := e.Pool.QueryRow(ctx, `SELECT retired_at, retired_by, recovery_owner, reason, report FROM steelmatter.route_retirements WHERE route_id = $1`, e.routeID()).
		Scan(&retiredAt, &base.RetiredBy, &base.RecoveryOwner, &base.Reason, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, unavailable(err)
	}
	var recorded OffboardingReport
	_ = json.Unmarshal(raw, &recorded)
	base.RouteID, base.Tenant, base.RetiredAt = e.routeID(), p.Tenant, ts(retiredAt)
	live, err := e.offboardingReport(ctx, p.Tenant, base)
	if err != nil {
		return nil, err
	}
	// Exposures recorded at retirement that are no longer unresolved were
	// resolved under the owner since.
	still := map[string]bool{}
	for _, u := range live.Unresolved {
		still[u.OpRef] = true
	}
	for _, u := range recorded.Unresolved {
		if !still[u.OpRef] {
			live.Resolved++
		}
	}
	return live, nil
}

func (e *Engine) offboardingReport(ctx context.Context, tenant string, base OffboardingReport) (*OffboardingReport, error) {
	r := base
	r.ReadOnlyIdentities, r.WritesStopped, r.SettlementMode = []string{}, writesStopped, settlementObserveOnly
	r.Unresolved = []UnresolvedExposure{}
	rows, err := e.Pool.Query(ctx, `SELECT principal_id FROM steelmatter.principals WHERE tenant_id = $1 AND kind = 'OBSERVER' AND enabled ORDER BY principal_id`, tenant)
	if err != nil {
		return nil, unavailable(err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		r.ReadOnlyIdentities = append(r.ReadOnlyIdentities, id)
	}
	rows.Close()
	rows, err = e.Pool.Query(ctx, `SELECT op_ref, instruction_id, status, amount_minor, attempts, COALESCE(last_outcome, ''), COALESCE(flag, ''), action_canonical
		FROM steelmatter.dispatches WHERE tenant_id = $1 AND status IN ('PENDING', 'UNRESOLVED', 'MISMATCH', 'HELD') ORDER BY created_at, op_ref`, tenant)
	if err != nil {
		return nil, unavailable(err)
	}
	type row struct {
		u         UnresolvedExposure
		canonical []byte
	}
	var found []row
	for rows.Next() {
		var x row
		if err := rows.Scan(&x.u.OpRef, &x.u.InstructionID, &x.u.Execution, &x.u.AmountMinor, &x.u.Attempts, &x.u.LastOutcome, &x.u.Flag, &x.canonical); err != nil {
			rows.Close()
			return nil, err
		}
		found = append(found, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, x := range found {
		u := x.u
		u.Kind, u.Currency = kindOf(x.canonical), "INR"
		u.Proof.DispatchRecorded = true
		u.ResolutionRoute = routeResolution
		if e.Anchor != nil {
			if prior, err := e.priorIntent(ctx, tenant, u.OpRef); err == nil && prior != nil {
				u.Proof.AnchorIntent = true
			}
			_ = e.Anchor.Pool.QueryRow(ctx, `SELECT count(*) FROM anchor.engine_records WHERE tenant_id = $1 AND op_ref = $2 AND record_type IN ($3, $4)`,
				tenant, u.OpRef, anchor.DispatchIntent, anchor.Outcome).Scan(&u.Proof.AnchorRecords)
		}
		_ = e.Pool.QueryRow(ctx, `SELECT count(*) FROM steelmatter.resource_allocations WHERE tenant_id = $1 AND op_ref = $2 AND state = 'HELD'`, tenant, u.OpRef).Scan(&u.Proof.PoolHolds)
		if b, err := e.loadEvidence(ctx, tenant, u.OpRef, u.InstructionID); err == nil {
			u.Proof.Evidence = b.Evidence
		} else {
			u.Proof.Evidence = "NONE"
		}
		r.Unresolved = append(r.Unresolved, u)
		r.UnresolvedMinor += u.AmountMinor
	}
	return &r, nil
}
