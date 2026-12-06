package api

// Module 1 §5C: delegated grants under a mandate. The mandate owner creates
// and revokes; owner, operator and observer inspect lineage.

import (
	"context"
	"net/http"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
)

func (h *handlers) registerGrants(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/mandates/{mandate_id}/grants", h.wrap(h.createGrant))
	mux.HandleFunc("GET /v1/grants/{grant_id}", h.wrap(h.getGrant))
	mux.HandleFunc("POST /v1/grants/{grant_id}/revoke", h.wrap(h.revokeGrant))
}

func grantID(r *http.Request) (string, error) {
	id := r.PathValue("grant_id")
	if len(id) > 128 || !identifier.MatchString(id) {
		return "", bad("NOT_FOUND", "grant not found")
	}
	return id, nil
}

func (h *handlers) createGrant(ctx context.Context, p auth.Principal, r *http.Request) (*response, error) {
	if err := h.r1Kind(p, auth.Owner); err != nil {
		return nil, err
	}
	o, err := readBody(r, false)
	if err != nil {
		return nil, err
	}
	if err := closed(o, "", []string{"request_id", "actor_ids", "supplier_ids", "delivery_ids", "ceiling_minor", "valid_until"},
		[]string{"parent_grant_id", "expected_parent_revision", "valid_from"}); err != nil {
		return nil, err
	}
	var req engine.GrantRequest
	req.MandateID = r.PathValue("mandate_id")
	if len(req.MandateID) > 128 || !identifier.MatchString(req.MandateID) {
		return nil, bad("NOT_FOUND", "mandate not found")
	}
	if req.RequestID, err = ident(o, "request_id", ""); err != nil {
		return nil, err
	}
	if req.ActorIDs, err = identList(o, "actor_ids"); err != nil {
		return nil, err
	}
	if req.SupplierIDs, err = identList(o, "supplier_ids"); err != nil {
		return nil, err
	}
	if req.DeliveryIDs, err = identList(o, "delivery_ids"); err != nil {
		return nil, err
	}
	if req.CeilingMinor, err = integer(o, "ceiling_minor", "", 1); err != nil {
		return nil, err
	}
	if _, present := o["parent_grant_id"]; present {
		if req.ParentGrantID, err = ident(o, "parent_grant_id", ""); err != nil {
			return nil, err
		}
	}
	if _, present := o["expected_parent_revision"]; present {
		if req.ExpectedParentRevision, err = integer(o, "expected_parent_revision", "", 1); err != nil {
			return nil, err
		}
	}
	for _, f := range []struct {
		dst      *string
		key      string
		required bool
	}{{&req.ValidFrom, "valid_from", false}, {&req.ValidUntil, "valid_until", true}} {
		v, present := o[f.key]
		if !present && !f.required {
			continue
		}
		s, ok := v.(string)
		if !ok {
			return nil, bad("SCHEMA_VIOLATION", "%s must be a timestamp string", f.key)
		}
		*f.dst = s
	}
	v, created, err := h.e.CreateGrant(ctx, p, req)
	if err != nil {
		return nil, err
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	return &response{status, v}, nil
}

func (h *handlers) getGrant(ctx context.Context, p auth.Principal, r *http.Request) (*response, error) {
	if err := h.r1Kind(p, auth.Owner, auth.Operator, auth.Observer); err != nil {
		return nil, err
	}
	id, err := grantID(r)
	if err != nil {
		return nil, err
	}
	v, err := h.e.GetGrant(ctx, p, id)
	if err != nil {
		return nil, err
	}
	return &response{http.StatusOK, v}, nil
}

func (h *handlers) revokeGrant(ctx context.Context, p auth.Principal, r *http.Request) (*response, error) {
	if err := h.r1Kind(p, auth.Owner); err != nil {
		return nil, err
	}
	if err := emptyBody(r); err != nil {
		return nil, err
	}
	id, err := grantID(r)
	if err != nil {
		return nil, err
	}
	v, err := h.e.RevokeGrant(ctx, p, id)
	if err != nil {
		return nil, err
	}
	return &response{http.StatusOK, v}, nil
}
