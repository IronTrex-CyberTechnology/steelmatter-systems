package engine

// Module 2 containment (migration 0028): the admission fence Module 1
// enforces. A fence names a scope (actors, mandates, source systems,
// audiences) and a control generation; while effective it refuses new
// admission in that scope under the admission locks and stops the settle
// worker from sending previously unsent work (lookup and fence only). An
// attempt that committed before the fence stays accountable: the fence
// never undoes an effect. Releasing records its own generation; fences
// are never deleted.

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/failpoint"
)

// FenceScope is the Module 1 part of a containment scope.
type FenceScope struct {
	ActorIDs      []string `json:"actor_ids,omitempty"`
	MandateIDs    []string `json:"mandate_ids,omitempty"`
	SourceSystems []string `json:"source_systems,omitempty"`
	Audiences     []string `json:"audiences,omitempty"`
}

func (f FenceScope) empty() bool {
	return len(f.ActorIDs) == 0 && len(f.MandateIDs) == 0 && len(f.SourceSystems) == 0 && len(f.Audiences) == 0
}

// FenceReceipt is the engine's answer to a fence commit or release.
type FenceReceipt struct {
	FenceID    string `json:"fence_id"`
	Generation int64  `json:"generation"`
	// Admitted lists the operations in scope that were already admitted
	// (PENDING or UNRESOLVED) when the fence committed: the fence stops
	// their unsent steps but cannot undo an effect that already happened.
	Admitted []string `json:"already_admitted"`
	Released bool     `json:"released"`
}

// CommitAdmissionFence records the fence under the mandate locks of the
// scope so that admission and the fence serialise: a fence that commits
// first blocks the dispatch; a dispatch that commits first is listed as
// already admitted.
func (e *Engine) CommitAdmissionFence(ctx context.Context, tenant, fenceID string, scope FenceScope, reason, requestedBy string) (*FenceReceipt, error) {
	if scope.empty() {
		return nil, fault("SCHEMA_VIOLATION", "a fence needs at least one actor, mandate, source system or audience")
	}
	rec := &FenceReceipt{FenceID: fenceID, Admitted: []string{}}
	err := e.inTx(ctx, "", func(tx pgx.Tx) error {
		rec.Admitted = rec.Admitted[:0]
		// Existing fence with this id: idempotent repeat.
		var gen int64
		sj, err := json.Marshal(scope)
		if err != nil {
			return err
		}
		var inForce bool
		err = tx.QueryRow(ctx, `SELECT generation, released_at IS NULL AND scope @> $3::jsonb AND scope <@ $3::jsonb
			FROM steelmatter.admission_fences WHERE tenant_id = $1 AND fence_id = $2 FOR UPDATE`, tenant, fenceID, sj).Scan(&gen, &inForce)
		if err == nil {
			if !inForce {
				return fault("REVISION_STALE", "the stored admission fence is released or has a different scope")
			}
			rec.Generation = gen
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// Serialise with admission: lock the mandates in scope (and every
		// mandate of the actors/sources in scope) in primary-key order.
		rows, err := tx.Query(ctx, `SELECT DISTINCT m.mandate_id FROM steelmatter.mandates m
			LEFT JOIN steelmatter.workflow_assignments w ON w.tenant_id = m.tenant_id AND w.mandate_id = m.mandate_id
			WHERE m.tenant_id = $1 AND m.status = 'ACTIVE' AND (m.mandate_id = ANY($2) OR w.actor_id = ANY($3) OR w.source_system = ANY($4) OR m.audience = ANY($5) OR m.actor_ids && $3)
			ORDER BY m.mandate_id`, tenant, orStrings(scope.MandateIDs), orStrings(scope.ActorIDs), orStrings(scope.SourceSystems), orStrings(scope.Audiences))
		if err != nil {
			return err
		}
		var mandates []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			mandates = append(mandates, id)
		}
		rows.Close()
		for _, m := range mandates {
			if _, err := lockMandate(ctx, tx, tenant, m, "FOR UPDATE"); err != nil {
				return err
			}
		}
		if err := failpoint.Inject(ctx, failpoint.FenceBeforeCommit); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT COALESCE(max(generation), 0) + 1 FROM steelmatter.admission_fences WHERE tenant_id = $1`, tenant).Scan(&gen); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.admission_fences (tenant_id, fence_id, scope, actor_ids, mandate_ids, source_systems, audiences, reason, requested_by, generation)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, tenant, fenceID, sj, orStrings(scope.ActorIDs), orStrings(scope.MandateIDs), orStrings(scope.SourceSystems), orStrings(scope.Audiences), reason, requestedBy, gen); err != nil {
			return err
		}
		rec.Generation = gen
		// Already-admitted work in scope.
		arows, err := tx.Query(ctx, `SELECT d.op_ref FROM steelmatter.dispatches d JOIN steelmatter.instructions i ON i.tenant_id = d.tenant_id AND i.instruction_id = d.instruction_id
			WHERE d.tenant_id = $1 AND d.status IN ('PENDING', 'UNRESOLVED') AND (d.mandate_id = ANY($2) OR i.actor_id = ANY($3) OR i.source_system = ANY($4) OR $5 = ANY($6)) ORDER BY d.op_ref`,
			tenant, orStrings(scope.MandateIDs), orStrings(scope.ActorIDs), orStrings(scope.SourceSystems), e.Cfg.Audience, orStrings(scope.Audiences))
		if err != nil {
			return err
		}
		defer arows.Close()
		for arows.Next() {
			var op string
			if err := arows.Scan(&op); err != nil {
				return err
			}
			rec.Admitted = append(rec.Admitted, op)
		}
		return arows.Err()
	})
	if err != nil {
		return nil, err
	}
	return rec, nil
}

// ReleaseAdmissionFence records the release with its own generation.
func (e *Engine) ReleaseAdmissionFence(ctx context.Context, tenant, fenceID, releasedBy string) (*FenceReceipt, error) {
	rec := &FenceReceipt{FenceID: fenceID, Admitted: []string{}, Released: true}
	err := e.inTx(ctx, "", func(tx pgx.Tx) error {
		var gen int64
		var released bool
		err := tx.QueryRow(ctx, `SELECT generation, released_at IS NOT NULL FROM steelmatter.admission_fences WHERE tenant_id = $1 AND fence_id = $2 FOR UPDATE`, tenant, fenceID).Scan(&gen, &released)
		if errors.Is(err, pgx.ErrNoRows) {
			return fault("NOT_FOUND", "fence not found")
		}
		if err != nil {
			return err
		}
		if released {
			rec.Generation = gen
			return nil
		}
		var rgen int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(max(generation), 0) + 1 FROM steelmatter.admission_fences WHERE tenant_id = $1`, tenant).Scan(&rgen); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE steelmatter.admission_fences SET released_at = clock_timestamp(), released_by = $3, release_generation = $4 WHERE tenant_id = $1 AND fence_id = $2`, tenant, fenceID, releasedBy, rgen); err != nil {
			return err
		}
		rec.Generation = rgen
		return nil
	})
	if err != nil {
		return nil, err
	}
	return rec, nil
}

// MaintenanceFencePrefix marks an admission fence committed for planned
// maintenance. It closes admission like any fence, but it is not
// containment: work that was admitted before it committed is still sent
// and settled, so the queue drains instead of being cancelled.
const MaintenanceFencePrefix = "maintenance-"

// activeSendFence is activeFence for the send path: a maintenance fence
// stops new admissions only and never an already admitted send.
func activeSendFence(ctx context.Context, q querier, tenant, actor, mandate, source, audience string) (string, error) {
	// A recovery hold stops every handoff of the tenant, like any admission.
	if hold, err := activeRecoveryHold(ctx, q, tenant); err != nil || hold != "" {
		return hold, err
	}
	var id string
	err := q.QueryRow(ctx, `SELECT fence_id FROM steelmatter.admission_fences WHERE tenant_id = $1 AND released_at IS NULL
		AND left(fence_id, $6::int) <> $7
		AND ($2 = ANY(actor_ids) OR $3 = ANY(mandate_ids) OR $4 = ANY(source_systems) OR $5 = ANY(audiences)) ORDER BY generation LIMIT 1`,
		tenant, actor, mandate, source, audience, len(MaintenanceFencePrefix), MaintenanceFencePrefix).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// activeFence returns the first effective fence covering the operation. An
// active recovery hold (recoveryholds.go) covers every operation of the
// tenant and is reported first, with generation 0.
func activeFence(ctx context.Context, q querier, tenant, actor, mandate, source, audience string) (string, int64, error) {
	if hold, err := activeRecoveryHold(ctx, q, tenant); err != nil || hold != "" {
		return hold, 0, err
	}
	var id string
	var gen int64
	err := q.QueryRow(ctx, `SELECT fence_id, generation FROM steelmatter.admission_fences WHERE tenant_id = $1 AND released_at IS NULL
		AND ($2 = ANY(actor_ids) OR $3 = ANY(mandate_ids) OR $4 = ANY(source_systems) OR $5 = ANY(audiences)) ORDER BY generation LIMIT 1`, tenant, actor, mandate, source, audience).Scan(&id, &gen)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", 0, nil
	}
	return id, gen, err
}

// ActiveFences lists the effective fences of a tenant (Module 2 reads).
func (e *Engine) ActiveFences(ctx context.Context, tenant string) ([]map[string]any, error) {
	rows, err := e.Pool.Query(ctx, `SELECT fence_id, scope, generation, reason, requested_by, effective_at FROM steelmatter.admission_fences WHERE tenant_id = $1 AND released_at IS NULL ORDER BY generation`, tenant)
	if err != nil {
		return nil, unavailable(err)
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, reason, by string
		var scope []byte
		var gen int64
		var at time.Time
		if err := rows.Scan(&id, &scope, &gen, &reason, &by, &at); err != nil {
			return nil, err
		}
		var sc FenceScope
		_ = json.Unmarshal(scope, &sc)
		out = append(out, map[string]any{"fence_id": id, "scope": sc, "generation": gen, "reason": reason, "requested_by": by, "effective_at": ts(at)})
	}
	return out, rows.Err()
}

func orStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
