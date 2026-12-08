package engine

// The recovery hold (Module 3 Gate 0, G0-1; migration 0049). After a
// restore, a mandatory freeze that Module 2 cannot put back in force leaves
// its scope unenforced. Module 2 then raises a recovery hold for the
// tenant. While one is active the engine admits nothing new and hands off
// nothing unsent for that tenant: it is read wherever an admission fence is
// read, so admission, sub-permit issuance and the settle worker's first
// send all stop, and already-dispatched work is only looked up and fenced.
// A hold is cleared only with the generation of the reinstated fence: fresh
// enforcement confirmation. Nothing an operator accepts clears it.

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// recoveryHoldPrefix marks a hold's ID where a fence ID is reported.
const recoveryHoldPrefix = "recovery-hold:"

// RecoveryHold is one hold as stored.
type RecoveryHold struct {
	HoldID            string     `json:"hold_id"`
	RecoveryRef       string     `json:"recovery_ref"`
	FenceID           string     `json:"fence_id"`
	WitnessRef        string     `json:"witness_ref"`
	Reason            string     `json:"reason"`
	RaisedAt          time.Time  `json:"raised_at"`
	RefusedAdmissions int64      `json:"refused_admissions"`
	RefusedHandoffs   int64      `json:"refused_handoffs"`
	ClearedAt         *time.Time `json:"cleared_at,omitempty"`
	ClearedEvidence   string     `json:"cleared_evidence,omitempty"`
	ClearedGeneration int64      `json:"cleared_generation,omitempty"`
}

// RaiseRecoveryHold records that fenceID could not be reinstated in the
// recovery recoveryRef. Idempotent per (recovery, fence): a repeated
// failure of the same reinstatement keeps the one hold and its counters.
func (e *Engine) RaiseRecoveryHold(ctx context.Context, tenant, recoveryRef, fenceID, witnessRef, reason string) (string, error) {
	if tenant == "" || recoveryRef == "" || fenceID == "" {
		return "", fault("SCHEMA_VIOLATION", "a recovery hold needs a tenant, a recovery and a fence")
	}
	id := recoveryHoldPrefix + recoveryRef + ":" + fenceID
	_, err := e.Pool.Exec(ctx, `INSERT INTO steelmatter.recovery_holds (tenant_id, hold_id, recovery_ref, fence_id, witness_ref, reason)
		VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (tenant_id, hold_id) DO NOTHING`, tenant, id, recoveryRef, fenceID, witnessRef, reason)
	if err != nil {
		return "", unavailable(err)
	}
	return id, nil
}

// ClearRecoveryHolds clears the active holds raised for fenceID once the
// fence is in force again at generation (the engine's own receipt). It
// refuses unless that admission fence is effective at that generation now.
func (e *Engine) ClearRecoveryHolds(ctx context.Context, tenant, fenceID string, generation int64) (int64, error) {
	var cleared int64
	err := e.inTx(ctx, "", func(tx pgx.Tx) error {
		var inForce bool
		err := tx.QueryRow(ctx, `SELECT released_at IS NULL AND generation = $3 FROM steelmatter.admission_fences WHERE tenant_id = $1 AND fence_id = $2 FOR SHARE`,
			tenant, fenceID, generation).Scan(&inForce)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !inForce) {
			return fault("FORBIDDEN", "the admission fence %s is not in force at generation %d; the recovery hold stays", fenceID, generation)
		}
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE steelmatter.recovery_holds SET cleared_at = clock_timestamp(), cleared_evidence = $3, cleared_generation = $4
			WHERE tenant_id = $1 AND fence_id = $2 AND cleared_at IS NULL`, tenant, fenceID, "steelmatter.admission_fences/"+fenceID, generation)
		cleared = tag.RowsAffected()
		return err
	})
	return cleared, err
}

// JournalOnlyTenantFence is the fence_id of the hold raised for a tenant that
// exists only in the recovery journal (G0-2): no freeze is behind it, so no
// fence generation can clear it.
const JournalOnlyTenantFence = "journal-only-tenant"

// ClearJournalOnlyTenantHolds clears the holds raised because the tenant had
// no authoritative record in the primary, once that record is back
// (evidence names it). Holds raised for a freeze are not touched.
func (e *Engine) ClearJournalOnlyTenantHolds(ctx context.Context, tenant, evidence string) (int64, error) {
	if evidence == "" {
		return 0, fault("SCHEMA_VIOLATION", "clearing a recovery hold needs evidence")
	}
	tag, err := e.Pool.Exec(ctx, `UPDATE steelmatter.recovery_holds SET cleared_at = clock_timestamp(), cleared_evidence = $3, cleared_generation = 0
		WHERE tenant_id = $1 AND fence_id = $2 AND cleared_at IS NULL`, tenant, JournalOnlyTenantFence, evidence)
	if err != nil {
		return 0, unavailable(err)
	}
	return tag.RowsAffected(), nil
}

// RecoveryHolds lists a tenant's holds, oldest first.
func (e *Engine) RecoveryHolds(ctx context.Context, tenant string) ([]RecoveryHold, error) {
	rows, err := e.Pool.Query(ctx, `SELECT hold_id, recovery_ref, fence_id, witness_ref, reason, raised_at, refused_admissions, refused_handoffs,
		cleared_at, COALESCE(cleared_evidence, ''), COALESCE(cleared_generation, 0) FROM steelmatter.recovery_holds WHERE tenant_id = $1 ORDER BY raised_at, hold_id`, tenant)
	if err != nil {
		return nil, unavailable(err)
	}
	defer rows.Close()
	out := []RecoveryHold{}
	for rows.Next() {
		var h RecoveryHold
		if err := rows.Scan(&h.HoldID, &h.RecoveryRef, &h.FenceID, &h.WitnessRef, &h.Reason, &h.RaisedAt, &h.RefusedAdmissions, &h.RefusedHandoffs,
			&h.ClearedAt, &h.ClearedEvidence, &h.ClearedGeneration); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// activeRecoveryHold returns the oldest active hold of the tenant, or "".
func activeRecoveryHold(ctx context.Context, q querier, tenant string) (string, error) {
	var id string
	err := q.QueryRow(ctx, `SELECT hold_id FROM steelmatter.recovery_holds WHERE tenant_id = $1 AND cleared_at IS NULL ORDER BY raised_at, hold_id LIMIT 1`, tenant).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func isRecoveryHold(fenceID string) bool { return strings.HasPrefix(fenceID, recoveryHoldPrefix) }

// countRefusedByHold adds one refused attempt at a boundary ("admission" or
// "handoff") to the hold. It runs on its own connection: the refusal rolls
// the caller's transaction back, and the count must survive it. A count
// that cannot be written does not turn the refusal into anything else.
func (e *Engine) countRefusedByHold(ctx context.Context, tenant, holdID, boundary string) {
	col := "refused_admissions"
	if boundary == "handoff" {
		col = "refused_handoffs"
	}
	_, _ = e.Pool.Exec(context.WithoutCancel(ctx), `UPDATE steelmatter.recovery_holds SET `+col+` = `+col+` + 1 WHERE tenant_id = $1 AND hold_id = $2 AND cleared_at IS NULL`, tenant, holdID)
}

// SetRecoveryWriteCheck attaches the recovery journal's live admission and
// first-send check. It never runs for observation or recovery settlement.
func (e *Engine) SetRecoveryWriteCheck(check func(context.Context, pgx.Tx, string) error) {
	if check == nil {
		e.recoveryWriteCheck.Store(nil)
		return
	}
	e.recoveryWriteCheck.Store(&check)
}

func (e *Engine) checkRecoveryWrite(ctx context.Context, tx pgx.Tx, tenant string) error {
	if check := e.recoveryWriteCheck.Load(); check != nil {
		if err := (*check)(ctx, tx, tenant); err != nil {
			return fault("CONTAINED", "new writes are paused by recovery: %s", err)
		}
	}
	return nil
}
