package api

// Module 1 §5D: typed resource pools. Owners define and adjust; owner,
// operator and observer read the live accounting.

import (
	"context"
	"net/http"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
)

func (h *handlers) registerPools(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/pools", h.wrap(h.createPool))
	mux.HandleFunc("GET /v1/pools/{pool_id}", h.wrap(h.getPool))
	mux.HandleFunc("POST /v1/pools/{pool_id}/adjustments", h.wrap(h.adjustPool))
}

func poolID(r *http.Request) (string, error) {
	id := r.PathValue("pool_id")
	if len(id) > 128 || !identifier.MatchString(id) {
		return "", bad("NOT_FOUND", "pool not found")
	}
	return id, nil
}

func (h *handlers) createPool(ctx context.Context, p auth.Principal, r *http.Request) (*response, error) {
	if err := h.r1Kind(p, auth.Owner); err != nil {
		return nil, err
	}
	o, err := readBody(r, false)
	if err != nil {
		return nil, err
	}
	if err := closed(o, "", []string{"pool_id", "kind", "unit", "capacity", "bindings"}, []string{"window_seconds"}); err != nil {
		return nil, err
	}
	var req engine.PoolRequest
	if req.PoolID, err = ident(o, "pool_id", ""); err != nil {
		return nil, err
	}
	if req.Kind, _ = o["kind"].(string); req.Kind != engine.PoolCapacity && req.Kind != engine.PoolSlots && req.Kind != engine.PoolWindow {
		return nil, bad("SCHEMA_VIOLATION", "kind must be CAPACITY, SLOTS or WINDOW")
	}
	unit, ok := o["unit"].(string)
	if !ok || len(unit) == 0 || len(unit) > 32 {
		return nil, bad("SCHEMA_VIOLATION", "unit must be a string of 1..32 characters")
	}
	req.Unit = unit
	if req.Capacity, err = integer(o, "capacity", "", 0); err != nil {
		return nil, err
	}
	if _, present := o["window_seconds"]; present {
		if req.WindowSeconds, err = integer(o, "window_seconds", "", 1); err != nil {
			return nil, err
		}
	}
	arr, ok := o["bindings"].([]any)
	if !ok || len(arr) < 1 || len(arr) > 100 {
		return nil, bad("SCHEMA_VIOLATION", "bindings must be an array of 1..100 bindings")
	}
	for i, raw := range arr {
		bo, ok := raw.(obj)
		if !ok {
			return nil, bad("SCHEMA_VIOLATION", "bindings[%d] must be an object", i)
		}
		if err := closed(bo, "bindings.", []string{"mandate_id"}, []string{"grant_id"}); err != nil {
			return nil, err
		}
		var b engine.PoolBinding
		if b.MandateID, err = ident(bo, "mandate_id", "bindings."); err != nil {
			return nil, err
		}
		if _, present := bo["grant_id"]; present {
			if b.GrantID, err = ident(bo, "grant_id", "bindings."); err != nil {
				return nil, err
			}
		}
		req.Bindings = append(req.Bindings, b)
	}
	v, created, err := h.e.CreatePool(ctx, p, req)
	if err != nil {
		return nil, err
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	return &response{status, v}, nil
}

func (h *handlers) getPool(ctx context.Context, p auth.Principal, r *http.Request) (*response, error) {
	if err := h.r1Kind(p, auth.Owner, auth.Operator, auth.Observer); err != nil {
		return nil, err
	}
	id, err := poolID(r)
	if err != nil {
		return nil, err
	}
	v, err := h.e.GetPool(ctx, p, id)
	if err != nil {
		return nil, err
	}
	return &response{http.StatusOK, v}, nil
}

func (h *handlers) adjustPool(ctx context.Context, p auth.Principal, r *http.Request) (*response, error) {
	if err := h.r1Kind(p, auth.Owner); err != nil {
		return nil, err
	}
	o, err := readBody(r, false)
	if err != nil {
		return nil, err
	}
	if err := closed(o, "", []string{"adjustment_id", "expected_revision", "delta", "reason", "evidence_ref"}, nil); err != nil {
		return nil, err
	}
	var req engine.AdjustmentRequest
	if req.AdjustmentID, err = ident(o, "adjustment_id", ""); err != nil {
		return nil, err
	}
	if req.ExpectedRevision, err = integer(o, "expected_revision", "", 1); err != nil {
		return nil, err
	}
	delta, ok := o["delta"].(int64)
	if !ok || delta == 0 {
		return nil, bad("SCHEMA_VIOLATION", "delta must be a non-zero integer")
	}
	req.Delta = delta
	if req.Reason, err = text(o, "reason", 2000); err != nil {
		return nil, err
	}
	if req.EvidenceRef, err = text(o, "evidence_ref", 512); err != nil {
		return nil, err
	}
	id, err := poolID(r)
	if err != nil {
		return nil, err
	}
	v, applied, err := h.e.AdjustPool(ctx, p, id, req)
	if err != nil {
		return nil, err
	}
	status := http.StatusOK
	if applied {
		status = http.StatusCreated
	}
	return &response{status, v}, nil
}
