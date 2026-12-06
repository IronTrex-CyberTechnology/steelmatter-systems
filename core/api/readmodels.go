package api

// Module 1 read projections for Module 2 (engineering build §5A): the
// instruction review view, the dispatch detail view and the paginated
// dispatch list. Read-only; the engine decides scope and advertises
// permitted actions, and every mutation endpoint rechecks eligibility.

import (
	"context"
	"net/http"
	"strconv"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
)

func (h *handlers) registerReads(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/instructions/{instruction_id}/review", h.wrap(h.reviewInstruction))
	mux.HandleFunc("GET /v1/dispatches/{op_ref}/detail", h.wrap(h.dispatchDetail))
	mux.HandleFunc("GET /v1/dispatches", h.wrap(h.listDispatches))
}

func (h *handlers) reviewInstruction(ctx context.Context, p auth.Principal, r *http.Request) (*response, error) {
	id := r.PathValue("instruction_id")
	if len(id) > 128 || !identifier.MatchString(id) {
		return nil, bad("NOT_FOUND", "instruction not found")
	}
	v, err := h.e.ReviewInstruction(ctx, p, id)
	if err != nil {
		return nil, err
	}
	return &response{http.StatusOK, v}, nil
}

func (h *handlers) dispatchDetail(ctx context.Context, p auth.Principal, r *http.Request) (*response, error) {
	if err := h.r1Kind(p, auth.Observer, auth.Operator); err != nil {
		return nil, err
	}
	ref, err := opRef(r)
	if err != nil {
		return nil, err
	}
	v, err := h.e.DispatchDetailFor(ctx, p, ref)
	if err != nil {
		return nil, err
	}
	return &response{http.StatusOK, v}, nil
}

// listDispatches reads a closed query: execution, limit and cursor only.
func (h *handlers) listDispatches(ctx context.Context, p auth.Principal, r *http.Request) (*response, error) {
	if err := h.r1Kind(p, auth.Observer, auth.Operator); err != nil {
		return nil, err
	}
	query := r.URL.Query()
	for k, vs := range query {
		switch k {
		case "execution", "limit", "cursor":
			if len(vs) != 1 {
				return nil, bad("SCHEMA_VIOLATION", "query parameter %s must be given once", k)
			}
		default:
			return nil, bad("UNKNOWN_FIELD", "query parameter %s is not accepted", k)
		}
	}
	var q engine.DispatchListQuery
	q.Execution = query.Get("execution")
	if v := query.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > engine.ListMaxLimit {
			return nil, bad("SCHEMA_VIOLATION", "limit must be an integer in [1, %d]", engine.ListMaxLimit)
		}
		q.Limit = n
	}
	if q.Cursor = query.Get("cursor"); len(q.Cursor) > 512 {
		return nil, bad("SCHEMA_VIOLATION", "cursor is too long")
	}
	v, err := h.e.ListDispatches(ctx, p, q)
	if err != nil {
		return nil, err
	}
	return &response{http.StatusOK, v}, nil
}
