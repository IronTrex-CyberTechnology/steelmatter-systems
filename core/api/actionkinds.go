package api

// Module 1 §5E: the action-kind registry with this deployment's qualification.

import (
	"context"
	"net/http"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
)

func (h *handlers) registerActionKinds(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/action-kinds", h.wrap(h.actionKinds))
}

func (h *handlers) actionKinds(ctx context.Context, p auth.Principal, _ *http.Request) (*response, error) {
	v, err := h.e.ActionKinds(ctx, p)
	if err != nil {
		return nil, err
	}
	return &response{http.StatusOK, v}, nil
}
