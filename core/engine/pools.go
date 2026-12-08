package engine

// Module 1 §5D: typed resource pools (constitution M1-05, C05, C09). The
// mandate's buckets remain the sole monetary source for purchasing; a pool is
// a further finite dimension shared by the operations bound to it. Pools are
// locked after the mandate and the grant lineage, in sorted pool_id order,
// at evaluation, admission, settlement, release and administration alike.
// All pools an operation needs are acquired in one transaction or none.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/anchor"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
)

// Pool kinds and release policies.
const (
	PoolCapacity = "CAPACITY" // finite amount; consumed on the settled effect
	PoolSlots    = "SLOTS"    // concurrent permits; released on a proven end
	PoolWindow   = "WINDOW"   // rolling count of admissions; never refunded
)

// Allocation states.
const (
	AllocationHeld     = "HELD"
	AllocationConsumed = "CONSUMED"
	AllocationReleased = "RELEASED"
)

// Error codes introduced by pools.
const (
	CodeCapacityBelowExposure = "CAPACITY_BELOW_EXPOSURE"
	CodePoolRequestConflict   = "POOL_REQUEST_CONFLICT"
)

// PoolBinding names what draws on a pool: a mandate, or a grant subtree
// under it.
type PoolBinding struct {
	MandateID string `json:"mandate_id"`
	GrantID   string `json:"grant_id,omitempty"`
}

// PoolRequest is the owner's pool definition.
type PoolRequest struct {
	PoolID        string
	Kind          string
	Unit          string
	Capacity      int64
	WindowSeconds int64
	Bindings      []PoolBinding
}

// PoolView is a pool with its live accounting.
type PoolView struct {
	PoolID        string        `json:"pool_id"`
	Kind          string        `json:"kind"`
	Unit          string        `json:"unit"`
	Capacity      int64         `json:"capacity"`
	Revision      int64         `json:"revision"`
	WindowSeconds int64         `json:"window_seconds,omitempty"`
	Status        string        `json:"status"`
	OwnerID       string        `json:"owner_id"`
	Bindings      []PoolBinding `json:"bindings"`
	// Held, Consumed and Available use the pool's unit. For WINDOW pools
	// Held is the count inside the current window and Consumed is 0.
	Held      int64  `json:"held"`
	Consumed  int64  `json:"consumed"`
	Available int64  `json:"available"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
	AsOf      string `json:"as_of"`
}

// AdjustmentRequest is a governed capacity change.
type AdjustmentRequest struct {
	AdjustmentID     string
	ExpectedRevision int64
	Delta            int64 // signed; the new capacity is capacity + delta
	Reason           string
	EvidenceRef      string
}

func poolRequestDigest(r PoolRequest) string {
	b := append([]PoolBinding{}, r.Bindings...)
	sort.Slice(b, func(i, j int) bool {
		if b[i].MandateID != b[j].MandateID {
			return b[i].MandateID < b[j].MandateID
		}
		return b[i].GrantID < b[j].GrantID
	})
	raw, _ := json.Marshal(PoolRequest{PoolID: r.PoolID, Kind: r.Kind, Unit: r.Unit, Capacity: r.Capacity, WindowSeconds: r.WindowSeconds, Bindings: b})
	sum := sha256.Sum256(append([]byte("pool-request:"), raw...))
	return hex.EncodeToString(sum[:])
}

// CreatePool defines a pool and its bindings (201), or returns the pool the
// same definition already created (200). The caller must own every bound
// mandate. A CAPACITY pool for purchasing uses the mandate currency as its
// unit; a pool whose unit or effect is unknown is refused rather than
// activated.
func (e *Engine) CreatePool(ctx context.Context, p auth.Principal, r PoolRequest) (*PoolView, bool, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, false, err
	}
	if p.Kind != auth.Owner {
		return nil, false, fault("FORBIDDEN", "only an owner defines resource pools")
	}
	switch r.Kind {
	case PoolCapacity:
		if r.Unit != contract.Currency {
			return nil, false, fault("UNSUPPORTED_CURRENCY", "a CAPACITY pool for purchasing is accounted in %s integer paise; unit %q has no defined economic effect", contract.Currency, r.Unit)
		}
		if r.WindowSeconds != 0 {
			return nil, false, fault("SCHEMA_VIOLATION", "window_seconds applies to WINDOW pools only")
		}
	case PoolSlots:
		if r.Unit != "slot" || r.WindowSeconds != 0 {
			return nil, false, fault("SCHEMA_VIOLATION", "a SLOTS pool has unit \"slot\" and no window")
		}
	case PoolWindow:
		if r.Unit != "count" || r.WindowSeconds < 1 || r.WindowSeconds > 31536000 {
			return nil, false, fault("SCHEMA_VIOLATION", "a WINDOW pool has unit \"count\" and window_seconds in [1, 31536000]")
		}
	default:
		return nil, false, fault("SCHEMA_VIOLATION", "kind must be CAPACITY, SLOTS or WINDOW")
	}
	if len(r.Bindings) == 0 {
		return nil, false, fault("SCHEMA_VIOLATION", "at least one binding is required")
	}
	digest := poolRequestDigest(r)
	var view *PoolView
	created := false
	err := e.inTx(ctx, "", func(tx pgx.Tx) error {
		view, created = nil, false
		// Mandates first, in primary-key order, then the pool.
		mandates := map[string]bool{}
		for _, b := range r.Bindings {
			mandates[b.MandateID] = true
		}
		ids := make([]string, 0, len(mandates))
		for id := range mandates {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			var owner string
			err := tx.QueryRow(ctx, `SELECT owner_principal FROM steelmatter.mandates WHERE tenant_id = $1 AND mandate_id = $2 FOR SHARE`, p.Tenant, id).Scan(&owner)
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && owner != p.ID) {
				return fault("NOT_FOUND", "mandate not found")
			}
			if err != nil {
				return err
			}
		}
		for _, b := range r.Bindings {
			if b.GrantID == "" {
				continue
			}
			var gm string
			err := tx.QueryRow(ctx, `SELECT mandate_id FROM steelmatter.grants WHERE tenant_id = $1 AND grant_id = $2`, p.Tenant, b.GrantID).Scan(&gm)
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && gm != b.MandateID) {
				return fault("NOT_FOUND", "grant not found under this mandate")
			}
			if err != nil {
				return err
			}
		}
		var existing string
		err := tx.QueryRow(ctx, `SELECT request_digest FROM steelmatter.resource_pools WHERE tenant_id = $1 AND pool_id = $2 FOR UPDATE`, p.Tenant, r.PoolID).Scan(&existing)
		switch {
		case err == nil && existing == digest:
			view, err = e.loadPool(ctx, tx, p.Tenant, r.PoolID)
			return err
		case err == nil:
			return fault(CodePoolRequestConflict, "pool %s already exists with a different definition", r.PoolID)
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		var window any
		if r.Kind == PoolWindow {
			window = r.WindowSeconds
		}
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.resource_pools (tenant_id, pool_id, kind, unit, capacity, revision, window_seconds, status, owner_principal,
			request_digest, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, 1, $6, 'ACTIVE', $7, $8, $9, $9)`,
			p.Tenant, r.PoolID, r.Kind, r.Unit, r.Capacity, window, p.ID, digest, now); err != nil {
			return err
		}
		for _, b := range r.Bindings {
			scope := "*"
			if b.GrantID != "" {
				scope = b.GrantID
			}
			if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.pool_bindings (tenant_id, pool_id, mandate_id, grant_scope) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
				p.Tenant, r.PoolID, b.MandateID, scope); err != nil {
				return err
			}
		}
		if err := poolEvent(ctx, tx, p.Tenant, r.PoolID, "", "ADJUST_CAPACITY", r.Capacity, r.Unit, "pool created", p.ID, 1, now); err != nil {
			return err
		}
		created = true
		view, err = e.loadPool(ctx, tx, p.Tenant, r.PoolID)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	return view, created, nil
}

func poolEvent(ctx context.Context, tx pgx.Tx, tenant, pool, opRef, kind string, delta int64, unit, reason, author string, revision int64, at time.Time) error {
	var op any
	if opRef != "" {
		op = opRef
	}
	_, err := tx.Exec(ctx, `INSERT INTO steelmatter.resource_events (tenant_id, event_id, pool_id, op_ref, kind, delta, unit, reason, author, pool_revision, effective_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`, tenant, newID("rev"), pool, op, kind, delta, unit, reason, author, revision, at)
	return err
}

// poolRow is a pool as read under its lock.
type poolRow struct {
	PoolID     string
	Definition string
	Kind       string
	Unit       string
	Capacity   int64
	Revision   int64
	Window     int64
	Status     string
	Owner      string
	Held       int64 // CAPACITY: held amount; SLOTS: held slots; WINDOW: counted admissions in the window
	Consumed   int64
}

func (r poolRow) available() int64 {
	switch r.Kind {
	case PoolCapacity:
		return r.Capacity - r.Held - r.Consumed
	default:
		return r.Capacity - r.Held
	}
}

// exposure is what a capacity decrease may not go below.
func (r poolRow) exposure() int64 {
	if r.Kind == PoolCapacity {
		return r.Held + r.Consumed
	}
	return r.Held
}

// readPool reads one pool under the requested lock. A simulation replacing
// an unused permit excludes only that operation's own held allocation.
func readPool(ctx context.Context, tx pgx.Tx, tenant, poolID, mode, replacingOp string) (*poolRow, error) {
	var r poolRow
	var window *int64
	err := tx.QueryRow(ctx, `SELECT pool_id, kind, unit, capacity, revision, window_seconds, status, owner_principal, request_digest FROM steelmatter.resource_pools
		WHERE tenant_id = $1 AND pool_id = $2 `+mode, tenant, poolID).Scan(&r.PoolID, &r.Kind, &r.Unit, &r.Capacity, &r.Revision, &window, &r.Status, &r.Owner, &r.Definition)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fault("NOT_FOUND", "pool not found")
	}
	if err != nil {
		return nil, err
	}
	if window != nil {
		r.Window = *window
	}
	switch r.Kind {
	case PoolWindow:
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM steelmatter.resource_events WHERE tenant_id = $1 AND pool_id = $2 AND kind = 'COUNT'
			AND effective_at > clock_timestamp() - $3::double precision * interval '1 second'`, tenant, poolID, r.Window).Scan(&r.Held); err != nil {
			return nil, err
		}
	default:
		if err := tx.QueryRow(ctx, `SELECT COALESCE(sum(quantity) FILTER (WHERE state = 'HELD' AND op_ref <> $3), 0), COALESCE(sum(COALESCE(consumed_quantity, quantity)) FILTER (WHERE state = 'CONSUMED'), 0)
			FROM steelmatter.resource_allocations WHERE tenant_id = $1 AND pool_id = $2`, tenant, poolID, replacingOp).Scan(&r.Held, &r.Consumed); err != nil {
			return nil, err
		}
	}
	return &r, nil
}

// boundPools returns the pool IDs an operation under (mandate, grant
// lineage) draws on, sorted: the lock order.
func boundPools(ctx context.Context, tx pgx.Tx, tenant, mandateID string, chain []string) ([]string, error) {
	scopes := append([]string{"*"}, chain...)
	rows, err := tx.Query(ctx, `SELECT DISTINCT pool_id FROM steelmatter.pool_bindings WHERE tenant_id = $1 AND mandate_id = $2 AND grant_scope = ANY($3) ORDER BY pool_id`,
		tenant, mandateID, scopes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// poolSet is the pools an operation needs, locked FOR UPDATE in order.
type poolSet struct {
	pools []*poolRow
}

// readBoundPools visits bound pools in sorted lock order. A read-only
// simulation uses an empty lock mode within its repeatable-read snapshot.
func readBoundPools(ctx context.Context, tx pgx.Tx, tenant, mandateID string, chain []string, mode, replacingOp string) (*poolSet, error) {
	ids, err := boundPools(ctx, tx, tenant, mandateID, chain)
	if err != nil {
		return nil, err
	}
	s := &poolSet{}
	for _, id := range ids {
		r, err := readPool(ctx, tx, tenant, id, mode, replacingOp)
		if err != nil {
			return nil, err
		}
		s.pools = append(s.pools, r)
	}
	return s, nil
}

// forAmount is the subset of pools an issuance of amount draws on: a
// non-monetary kind (amount 0) never draws on a CAPACITY pool, whose unit
// is money; SLOTS and WINDOW pools apply to every kind.
func (s *poolSet) forAmount(amount int64) *poolSet {
	if s == nil || amount > 0 {
		return s
	}
	out := &poolSet{}
	for _, r := range s.pools {
		if r.Kind != PoolCapacity {
			out.pools = append(out.pools, r)
		}
	}
	return out
}

func quantityFor(r *poolRow, amount int64) int64 {
	if r.Kind == PoolCapacity {
		return amount
	}
	return 1
}

// refusal reports the deny reason and message when any locked pool cannot
// admit a new issuance of amount: a fenced pool, or less available than
// needed. WINDOW pools are pre-checked here and counted at admission.
func (s *poolSet) refusal(amount int64) (reason, msg string) {
	if s == nil {
		return "", ""
	}
	for _, r := range s.pools {
		if r.Status != "ACTIVE" {
			return "CAPACITY_EXHAUSTED", fmt.Sprintf("resource pool %s is fenced", r.PoolID)
		}
		q := quantityFor(r, amount)
		if q > r.available() {
			return "CAPACITY_EXHAUSTED", fmt.Sprintf("resource pool %s (%s) has %d %s available of %d; %d needed", r.PoolID, r.Kind, r.available(), r.Unit, r.Capacity, q)
		}
	}
	return "", ""
}

// recordHolds writes the holds of a new issuance on every CAPACITY and SLOTS
// pool, with their events: all or none (one transaction).
func recordHolds(ctx context.Context, tx pgx.Tx, tenant, opRef string, s *poolSet, amount int64, author string) error {
	if s == nil {
		return nil
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	for _, r := range s.pools {
		if r.Kind == PoolWindow {
			continue
		}
		q := quantityFor(r, amount)
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.resource_allocations (tenant_id, pool_id, op_ref, allocation_key, quantity, state, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, 'HELD', $6, $6)`, tenant, r.PoolID, opRef, "hold:"+opRef, q, now); err != nil {
			return err
		}
		if err := poolEvent(ctx, tx, tenant, r.PoolID, opRef, "HOLD", q, r.Unit, "reserved at issuance", author, r.Revision, now); err != nil {
			return err
		}
	}
	return nil
}

// admitPools is the admission-time check: CAPACITY and SLOTS holds must exist
// for the operation; WINDOW pools count the admission now, all or none. A
// fenced pool or a full window refuses admission.
func (a *admission) admitPools(ctx context.Context, tx pgx.Tx, tenant, opRef string, s *poolSet, author string) error {
	if s == nil {
		return nil
	}
	for _, r := range s.pools {
		if r.Status != "ACTIVE" {
			return fault("CAPACITY_EXHAUSTED", "resource pool %s is fenced; nothing was admitted", r.PoolID)
		}
		switch r.Kind {
		case PoolWindow:
			if r.Held >= r.Capacity {
				return fault("CAPACITY_EXHAUSTED", "resource pool %s allows %d admissions per %d seconds; the window is full", r.PoolID, r.Capacity, r.Window)
			}
		default:
			var state string
			err := tx.QueryRow(ctx, `SELECT state FROM steelmatter.resource_allocations WHERE tenant_id = $1 AND pool_id = $2 AND op_ref = $3`, tenant, r.PoolID, opRef).Scan(&state)
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && state != AllocationHeld) {
				return fault("CAPACITY_EXHAUSTED", "resource pool %s holds no allocation for this operation (%s); re-evaluate", r.PoolID, state)
			}
			if err != nil {
				return err
			}
		}
	}
	for _, r := range s.pools {
		if r.Kind != PoolWindow {
			continue
		}
		if a.countedAt == nil {
			var now time.Time
			if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				return err
			}
			now = now.UTC()
			a.countedAt = &now
		}
		now := *a.countedAt
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.resource_allocations (tenant_id, pool_id, op_ref, allocation_key, quantity, state, created_at, updated_at)
			VALUES ($1, $2, $3, $4, 1, 'CONSUMED', $5, $5)`, tenant, r.PoolID, opRef, "count:"+opRef, now); err != nil {
			return err
		}
		if err := poolEvent(ctx, tx, tenant, r.PoolID, opRef, "COUNT", 1, r.Unit, "admission counted", author, r.Revision, now); err != nil {
			return err
		}
	}
	return nil
}

// settlePoolHolds applies an operation's settled outcome to its holds, once.
// COMMITTED: CAPACITY consumed, SLOTS released (the constrained activity has
// a proven end). FENCED: both released (no effect proven). Any other status
// keeps the holds: the exposure is still possible.
func (e *Engine) settlePoolHolds(ctx context.Context, tx pgx.Tx, tenant, opRef, status, author string) error {
	return e.settlePoolHoldsAt(ctx, tx, tenant, opRef, status, author, finalSettlement{})
}

// settlePoolHoldsAt is settlePoolHolds with the operation's final-charge
// settlement (Gate 0, G0-4). When the destination's final charge was
// observed below the exposure, each CAPACITY hold of that exposure is
// consumed at the charge and the unused remainder is released in the same
// move: the allocation leaves HELD exactly once, so neither part can be
// applied again. A CAPACITY hold whose quantity is not the operation's
// exposure (a pool in another unit) is consumed whole, as before.
func (e *Engine) settlePoolHoldsAt(ctx context.Context, tx pgx.Tx, tenant, opRef, status, author string, fs finalSettlement) error {
	rows, err := tx.Query(ctx, `SELECT a.pool_id, a.quantity, p.kind, p.unit, p.revision FROM steelmatter.resource_allocations a
		JOIN steelmatter.resource_pools p ON p.tenant_id = a.tenant_id AND p.pool_id = a.pool_id
		WHERE a.tenant_id = $1 AND a.op_ref = $2 AND a.state = 'HELD' ORDER BY a.pool_id`, tenant, opRef)
	if err != nil {
		return err
	}
	type held struct {
		pool, kind, unit string
		quantity, rev    int64
	}
	var holds []held
	for rows.Next() {
		var h held
		if err := rows.Scan(&h.pool, &h.quantity, &h.kind, &h.unit, &h.rev); err != nil {
			rows.Close()
			return err
		}
		holds = append(holds, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, h := range holds {
		// Lock the pool row (after the mandate and dispatch the caller holds).
		if _, err := tx.Exec(ctx, `SELECT 1 FROM steelmatter.resource_pools WHERE tenant_id = $1 AND pool_id = $2 FOR UPDATE`, tenant, h.pool); err != nil {
			return err
		}
		var next, kind, reason string
		switch {
		case status == DispatchCommitted && h.kind == PoolCapacity:
			next, kind, reason = AllocationConsumed, "CONSUME", "matching effect established"
		case status == DispatchCommitted:
			next, kind, reason = AllocationReleased, "RELEASE", "constrained activity ended (committed)"
		case status == DispatchFenced:
			next, kind, reason = AllocationReleased, "RELEASE", "no effect proven (fenced)"
		default:
			continue
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		if next == AllocationConsumed && fs.observed && fs.recorded && h.quantity == fs.exposure && fs.committed < h.quantity {
			tag, err := tx.Exec(ctx, `UPDATE steelmatter.resource_allocations SET state = 'CONSUMED', consumed_quantity = $4, updated_at = $5
				WHERE tenant_id = $1 AND pool_id = $2 AND op_ref = $3 AND state = 'HELD'`, tenant, h.pool, opRef, fs.committed, now)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				continue // another settler moved this hold first
			}
			if err := poolEvent(ctx, tx, tenant, h.pool, opRef, "CONSUME", -fs.committed, h.unit, "final charge established", author, h.rev, now); err != nil {
				return err
			}
			if err := poolEvent(ctx, tx, tenant, h.pool, opRef, "RELEASE", -fs.released, h.unit, "unused remainder of the hold returned at final charge", author, h.rev, now); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE steelmatter.resource_allocations SET state = $4, updated_at = $5 WHERE tenant_id = $1 AND pool_id = $2 AND op_ref = $3 AND state = 'HELD'`,
			tenant, h.pool, opRef, next, now); err != nil {
			return err
		}
		if err := poolEvent(ctx, tx, tenant, h.pool, opRef, kind, -h.quantity, h.unit, reason, author, h.rev, now); err != nil {
			return err
		}
	}
	return nil
}

// releasePoolHolds releases every HELD allocation of the operations whose
// issuances were just released before any admission (expiry, amendment,
// revocation, key retirement, recovery of unused work). Pools are locked in
// sorted order after the caller's mandate lock.
func releasePoolHolds(ctx context.Context, tx pgx.Tx, tenant string, opRefs []string, reason, author string) error {
	if len(opRefs) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT a.pool_id, a.op_ref, a.quantity, p.unit, p.revision FROM steelmatter.resource_allocations a
		JOIN steelmatter.resource_pools p ON p.tenant_id = a.tenant_id AND p.pool_id = a.pool_id
		WHERE a.tenant_id = $1 AND a.op_ref = ANY($2) AND a.state = 'HELD' ORDER BY a.pool_id, a.op_ref`, tenant, opRefs)
	if err != nil {
		return err
	}
	type held struct {
		pool, op, unit string
		quantity, rev  int64
	}
	var holds []held
	for rows.Next() {
		var h held
		if err := rows.Scan(&h.pool, &h.op, &h.quantity, &h.unit, &h.rev); err != nil {
			rows.Close()
			return err
		}
		holds = append(holds, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	locked := map[string]bool{}
	for _, h := range holds {
		if !locked[h.pool] {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM steelmatter.resource_pools WHERE tenant_id = $1 AND pool_id = $2 FOR UPDATE`, tenant, h.pool); err != nil {
				return err
			}
			locked[h.pool] = true
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE steelmatter.resource_allocations SET state = 'RELEASED', updated_at = $4 WHERE tenant_id = $1 AND pool_id = $2 AND op_ref = $3 AND state = 'HELD'`,
			tenant, h.pool, h.op, now); err != nil {
			return err
		}
		if err := poolEvent(ctx, tx, tenant, h.pool, h.op, "RELEASE", -h.quantity, h.unit, reason, author, h.rev, now); err != nil {
			return err
		}
	}
	return nil
}

// releasePoolHoldsForPermits maps released permits to their operations.
func releasePoolHoldsForPermits(ctx context.Context, tx pgx.Tx, tenant string, permitIDs []string, reason, author string) error {
	if len(permitIDs) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT operation_id FROM steelmatter.issuances WHERE tenant_id = $1 AND permit_id = ANY($2) ORDER BY operation_id`, tenant, permitIDs)
	if err != nil {
		return err
	}
	var ops []string
	for rows.Next() {
		var op string
		if err := rows.Scan(&op); err != nil {
			rows.Close()
			return err
		}
		ops = append(ops, op)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	return releasePoolHolds(ctx, tx, tenant, ops, reason, author)
}

// restoreAdmissionResources reconstructs the original exposures even when the
// issuance survived but the dispatch and its rolling-window count did not.
// A different or missing definition leaves the recovery write gate closed.
func restoreAdmissionResources(ctx context.Context, tx pgx.Tx, ir anchor.IntentRecord) error {
	var grantID string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(grant_id, '') FROM steelmatter.instructions
		WHERE tenant_id = $1 AND instruction_id = $2`, ir.Tenant, ir.InstructionID).Scan(&grantID); err != nil {
		return err
	}
	b := ir.Resources
	if b == nil {
		// Older intents have no independent record of the pools or grant.
		// Never reconstruct governed exposure from a possibly older binding.
		var pooled bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.pool_bindings WHERE tenant_id = $1 AND mandate_id = $2)`, ir.Tenant, ir.MandateID).Scan(&pooled); err != nil {
			return err
		}
		if pooled || grantID != "" {
			return fault("REVISION_STALE", "REBUILD_REFUSED RESOURCE_SCOPE_UNPROVEN: legacy intent %s lacks the original grant or pool snapshot", ir.OpRef)
		}
		return nil
	}
	if grantID != b.GrantID {
		return fault("REVISION_STALE", "REBUILD_REFUSED GRANT_LINEAGE_DIFFERS: operation %s", ir.OpRef)
	}
	if grantID != "" {
		// The chain digest was verified under the mandate lock before rebuild.
		tag, err := tx.Exec(ctx, `INSERT INTO steelmatter.operation_grants (tenant_id, op_ref, grant_id, revision, chain_digest)
			SELECT tenant_id, $2, grant_id, current_revision, $4 FROM steelmatter.grants
			WHERE tenant_id = $1 AND grant_id = $3 AND mandate_id = $5 ON CONFLICT DO NOTHING`,
			ir.Tenant, ir.OpRef, grantID, b.ChainDigest, ir.MandateID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var same bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.operation_grants WHERE tenant_id = $1 AND op_ref = $2 AND grant_id = $3 AND chain_digest = $4)`, ir.Tenant, ir.OpRef, grantID, b.ChainDigest).Scan(&same); err != nil {
				return err
			}
			if !same {
				return fault("REVISION_STALE", "REBUILD_REFUSED GRANT_LINEAGE_DIFFERS: operation %s", ir.OpRef)
			}
		}
	}

	ids := make([]string, 0, len(b.Pools))
	for id := range b.Pools {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		r, err := readPool(ctx, tx, ir.Tenant, id, "FOR UPDATE", "")
		if err != nil {
			return fault("REVISION_STALE", "REBUILD_REFUSED POOL_UNPROVEN: %s: %v", id, err)
		}
		if r.Definition != b.Pools[id] {
			return fault("REVISION_STALE", "REBUILD_REFUSED POOL_DEFINITION_DIFFERS: %s", id)
		}
		if err := restoreAllocation(ctx, tx, ir, r); err != nil {
			return err
		}
	}
	return nil
}

func restoreAllocation(ctx context.Context, tx pgx.Tx, ir anchor.IntentRecord, r *poolRow) error {
	q := quantityFor(r, ir.AmountMinor)
	state, key, event := AllocationHeld, "hold:"+ir.OpRef, "REBUILD"
	var at time.Time
	if r.Kind == PoolWindow {
		if ir.Resources.CountedAt == nil {
			return fault("REVISION_STALE", "REBUILD_REFUSED WINDOW_TIME_MISSING: %s", r.PoolID)
		}
		state, key, event, at = AllocationConsumed, "count:"+ir.OpRef, "COUNT", *ir.Resources.CountedAt
	}
	var savedState string
	var savedQuantity int64
	var savedAt time.Time
	err := tx.QueryRow(ctx, `SELECT state, quantity, created_at FROM steelmatter.resource_allocations
		WHERE tenant_id = $1 AND pool_id = $2 AND op_ref = $3`, ir.Tenant, r.PoolID, ir.OpRef).Scan(&savedState, &savedQuantity, &savedAt)
	if err == nil {
		if savedState != state || savedQuantity != q || (r.Kind == PoolWindow && !savedAt.Equal(at)) {
			return fault("REVISION_STALE", "REBUILD_REFUSED ALLOCATION_DIFFERS: pool %s, operation %s", r.PoolID, ir.OpRef)
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	if at.IsZero() {
		at = now
	}
	active := r.Kind != PoolWindow || at.After(now.Add(-time.Duration(r.Window)*time.Second))
	if active && q > r.available() {
		return fault("REVISION_STALE", "REBUILD_REFUSED POOL_EXHAUSTED: resource pool %s cannot hold %d %s again for operation %s", r.PoolID, q, r.Unit, ir.OpRef)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.resource_allocations
		(tenant_id, pool_id, op_ref, allocation_key, quantity, state, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $7)`, ir.Tenant, r.PoolID, ir.OpRef, key, q, state, at); err != nil {
		return err
	}
	return poolEvent(ctx, tx, ir.Tenant, r.PoolID, ir.OpRef, event, q, r.Unit, "restored from the anchored admission", "recovery", r.Revision, at)
}

// ---- views and adjustments ----

func (e *Engine) loadPool(ctx context.Context, tx pgx.Tx, tenant, poolID string) (*PoolView, error) {
	r, err := readPool(ctx, tx, tenant, poolID, "", "")
	if err != nil {
		return nil, err
	}
	v := &PoolView{PoolID: r.PoolID, Kind: r.Kind, Unit: r.Unit, Capacity: r.Capacity, Revision: r.Revision, WindowSeconds: r.Window, Status: r.Status,
		OwnerID: r.Owner, Bindings: []PoolBinding{}, Held: r.Held, Consumed: r.Consumed, Available: r.available()}
	var created, updated time.Time
	if err := tx.QueryRow(ctx, `SELECT created_at, updated_at FROM steelmatter.resource_pools WHERE tenant_id = $1 AND pool_id = $2`, tenant, poolID).Scan(&created, &updated); err != nil {
		return nil, err
	}
	v.CreatedAt, v.UpdatedAt = ts(created), ts(updated)
	rows, err := tx.Query(ctx, `SELECT mandate_id, grant_scope FROM steelmatter.pool_bindings WHERE tenant_id = $1 AND pool_id = $2 ORDER BY mandate_id, grant_scope`, tenant, poolID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b PoolBinding
		var scope string
		if err := rows.Scan(&b.MandateID, &scope); err != nil {
			return nil, err
		}
		if scope != "*" {
			b.GrantID = scope
		}
		v.Bindings = append(v.Bindings, b)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return v, asOf(ctx, tx, &v.AsOf)
}

// GetPool returns a pool with its live accounting to its owner, an operator
// or an observer of the tenant.
func (e *Engine) GetPool(ctx context.Context, p auth.Principal, poolID string) (*PoolView, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, err
	}
	switch p.Kind {
	case auth.Owner, auth.Operator, auth.Observer:
	default:
		return nil, fault("FORBIDDEN", "principal kind %s may not read resource pools", p.Kind)
	}
	var v *PoolView
	err := e.readSnapshot(ctx, func(tx pgx.Tx) error {
		var err error
		v, err = e.loadPool(ctx, tx, p.Tenant, poolID)
		if err != nil {
			return err
		}
		if p.Kind == auth.Owner && v.OwnerID != p.ID {
			return fault("NOT_FOUND", "pool not found")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return v, nil
}

// AdjustPool applies a governed capacity change: idempotent by adjustment
// ID, ordered by the expected pool revision, with reason and evidence. A
// decrease below current exposure is refused (CAPACITY_BELOW_EXPOSURE);
// existing holds are never released by an adjustment.
func (e *Engine) AdjustPool(ctx context.Context, p auth.Principal, poolID string, r AdjustmentRequest) (*PoolView, bool, error) {
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, false, err
	}
	if p.Kind != auth.Owner {
		return nil, false, fault("FORBIDDEN", "only the pool owner adjusts capacity")
	}
	if r.Delta == 0 {
		return nil, false, fault("SCHEMA_VIOLATION", "delta must be non-zero")
	}
	content := fmt.Sprintf("%s|%d|%d|%s|%s", poolID, r.ExpectedRevision, r.Delta, r.Reason, r.EvidenceRef)
	sum := sha256.Sum256([]byte(content))
	digest := hex.EncodeToString(sum[:])
	var view *PoolView
	applied := false
	err := e.inTx(ctx, "", func(tx pgx.Tx) error {
		view, applied = nil, false
		pool, err := readPool(ctx, tx, p.Tenant, poolID, "FOR UPDATE", "")
		if err != nil {
			return err
		}
		if pool.Owner != p.ID {
			return fault("NOT_FOUND", "pool not found")
		}
		var existing string
		err = tx.QueryRow(ctx, `SELECT content_digest FROM steelmatter.resource_adjustments WHERE tenant_id = $1 AND adjustment_id = $2`, p.Tenant, r.AdjustmentID).Scan(&existing)
		switch {
		case err == nil && existing == digest:
			view, err = e.loadPool(ctx, tx, p.Tenant, poolID)
			return err
		case err == nil:
			return fault(CodePoolRequestConflict, "adjustment_id %s was used with a different adjustment", r.AdjustmentID)
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		if pool.Revision != r.ExpectedRevision {
			return fault("REVISION_STALE", "pool %s is at revision %d, not %d", poolID, pool.Revision, r.ExpectedRevision)
		}
		next := pool.Capacity + r.Delta
		if r.Delta > 0 && next > contract.MaxSafeInteger || r.Delta < 0 && next < 0 {
			return fault("NUMBER_OUT_OF_RANGE", "capacity would leave [0, 2^53-1]")
		}
		if next < pool.exposure() {
			return fault(CodeCapacityBelowExposure, "capacity %d would fall below the current exposure of %d %s (held and consumed); existing holds are never released by an adjustment",
				next, pool.exposure(), pool.Unit)
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE steelmatter.resource_pools SET capacity = $3, revision = revision + 1, updated_at = $4 WHERE tenant_id = $1 AND pool_id = $2`,
			p.Tenant, poolID, next, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.resource_adjustments (tenant_id, adjustment_id, pool_id, expected_revision, delta, reason, evidence_ref, author, content_digest, applied_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, p.Tenant, r.AdjustmentID, poolID, r.ExpectedRevision, r.Delta, r.Reason, r.EvidenceRef, p.ID, digest, now); err != nil {
			return err
		}
		if err := poolEvent(ctx, tx, p.Tenant, poolID, "", "ADJUST_CAPACITY", r.Delta, pool.Unit, r.Reason+" ["+r.EvidenceRef+"]", p.ID, pool.Revision+1, now); err != nil {
			return err
		}
		applied = true
		view, err = e.loadPool(ctx, tx, p.Tenant, poolID)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	return view, applied, nil
}
