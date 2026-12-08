package engine

// Module 1 §5E: the action-kind registry as this deployment qualifies it.
// A kind is executable only when the deployment names it; accepting a kind
// string in a request never adds a route.

import (
	"context"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/actionkind"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
)

// ActionKindsView is GET /v1/action-kinds.
type ActionKindsView struct {
	RouteID   string                   `json:"route_id"`
	AdapterID string                   `json:"adapter_id"`
	Kinds     []actionkind.Description `json:"kinds"`
}

// EnabledKinds names the kinds this deployment may execute and those it may
// only observe. The purchase kind is executable through the synthetic
// adapter or a configured connector, observe-only under ObserveOnly, and
// nothing else is executable in this build.
func (e *Engine) EnabledKinds() (enabled, observeOnly []string) {
	kinds := e.Cfg.Kinds
	if len(kinds) == 0 {
		kinds = []string{actionkind.PurchaseOrderIssue}
	}
	if e.Cfg.ObserveOnly {
		return nil, kinds
	}
	return kinds, nil
}

// kindEnabled reports whether this deployment may execute kind.
func (e *Engine) kindEnabled(kind string) bool {
	enabled, _ := e.EnabledKinds()
	for _, k := range enabled {
		if k == kind {
			return true
		}
	}
	return false
}

// ActionKinds describes every registered kind with its qualification here,
// to any authenticated reader kind of the tenant (ADR-002 readers).
func (e *Engine) ActionKinds(_ context.Context, p auth.Principal) (*ActionKindsView, error) {
	switch p.Kind {
	case auth.Actor, auth.Issuer, auth.Owner, auth.Observer, auth.Operator, auth.Assessor:
	default:
		return nil, fault("FORBIDDEN", "principal kind %s may not read action kinds", p.Kind)
	}
	if err := e.ServesTenant(p.Tenant); err != nil {
		return nil, err
	}
	enabled, observeOnly := e.EnabledKinds()
	return &ActionKindsView{RouteID: e.routeID(), AdapterID: e.Cfg.AdapterID, Kinds: actionkind.Default.Describe(enabled, observeOnly)}, nil
}
