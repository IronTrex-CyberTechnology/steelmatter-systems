package api

// Module 1 §5B: policy publication, the active policy read and assessment
// ingestion. Route selection is server-side; the producer is the ASSESSOR
// principal kind only.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/policy"
)

func (h *handlers) registerPolicy(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/policies", h.wrap(h.publishPolicy))
	mux.HandleFunc("GET /v1/policies/{route_id}", h.wrap(h.getPolicy))
	mux.HandleFunc("POST /v1/assessments", h.wrap(h.submitAssessment))
	mux.HandleFunc("GET /v1/assessments/{assessment_id}", h.wrap(h.getAssessment))
}

// getAssessment reads one recorded assessment (a shadow finding included).
// A malformed ID is answered like an unknown one.
func (h *handlers) getAssessment(ctx context.Context, p auth.Principal, r *http.Request) (*response, error) {
	if err := h.r1Kind(p, auth.Owner, auth.Operator, auth.Observer, auth.Assessor); err != nil {
		return nil, err
	}
	id := r.PathValue("assessment_id")
	if len(id) > 128 || !identifier.MatchString(id) {
		return nil, bad("NOT_FOUND", "assessment not found")
	}
	v, err := h.e.GetAssessment(ctx, p, id)
	if err != nil {
		return nil, err
	}
	return &response{http.StatusOK, v}, nil
}

func (h *handlers) publishPolicy(ctx context.Context, p auth.Principal, r *http.Request) (*response, error) {
	if err := h.r1Kind(p, auth.Owner, auth.Operator); err != nil {
		return nil, err
	}
	o, err := readBody(r, false)
	if err != nil {
		return nil, err
	}
	if err := closed(o, "", []string{"route_id", "expected_revision", "rules"}, []string{"reason"}); err != nil {
		return nil, err
	}
	var req engine.PublishPolicyRequest
	if req.RouteID, err = ident(o, "route_id", ""); err != nil {
		return nil, err
	}
	if req.ExpectedRevision, err = integer(o, "expected_revision", "", 0); err != nil {
		return nil, err
	}
	rules, ok := o["rules"].(obj)
	if !ok {
		return nil, bad("SCHEMA_VIOLATION", "rules must be an object")
	}
	if req.Rules, err = json.Marshal(rules); err != nil { // lossless after the strict parser
		return nil, err
	}
	if _, present := o["reason"]; present {
		if req.Reason, err = text(o, "reason", 2000); err != nil {
			return nil, err
		}
	}
	v, created, err := h.e.PublishPolicy(ctx, p, req)
	if err != nil {
		return nil, err
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	return &response{status, v}, nil
}

func (h *handlers) getPolicy(ctx context.Context, p auth.Principal, r *http.Request) (*response, error) {
	if err := h.r1Kind(p, auth.Owner, auth.Operator, auth.Observer, auth.Assessor); err != nil {
		return nil, err
	}
	route := r.PathValue("route_id")
	if len(route) > 128 || !identifier.MatchString(route) {
		return nil, bad("NOT_FOUND", "policy not found")
	}
	v, err := h.e.GetPolicy(ctx, p, route)
	if err != nil {
		return nil, err
	}
	return &response{http.StatusOK, v}, nil
}

func (h *handlers) submitAssessment(ctx context.Context, p auth.Principal, r *http.Request) (*response, error) {
	if err := h.r1Kind(p, auth.Assessor); err != nil {
		return nil, err
	}
	o, err := readBody(r, false)
	if err != nil {
		return nil, err
	}
	if err := closed(o, "", []string{"assessment_id", "instruction_id", "action_revision", "action_digest", "route_id", "context_digest",
		"profile_version", "mode", "run_status", "observed_at", "expires_at", "checks"}, nil); err != nil {
		return nil, err
	}
	var s engine.AssessmentSubmission
	for _, f := range []struct {
		dst *string
		key string
	}{{&s.AssessmentID, "assessment_id"}, {&s.InstructionID, "instruction_id"}, {&s.RouteID, "route_id"}, {&s.ProfileVersion, "profile_version"}} {
		if *f.dst, err = ident(o, f.key, ""); err != nil {
			return nil, err
		}
	}
	if s.ActionRevision, err = integer(o, "action_revision", "", 1); err != nil {
		return nil, err
	}
	for _, f := range []struct {
		dst *string
		key string
	}{{&s.ActionDigest, "action_digest"}, {&s.ContextDigest, "context_digest"}} {
		d, ok := o[f.key].(string)
		if !ok || !sha256Hex.MatchString(d) {
			return nil, bad("SCHEMA_VIOLATION", "%s must be 64 lowercase hex characters", f.key)
		}
		*f.dst = d
	}
	s.Mode, _ = o["mode"].(string)
	if s.Mode != policy.ModeEnforce && s.Mode != policy.ModeShadow {
		return nil, bad("SCHEMA_VIOLATION", "mode must be ENFORCE or SHADOW")
	}
	s.RunStatus, _ = o["run_status"].(string)
	if s.RunStatus != policy.RunComplete && s.RunStatus != policy.RunPartial && s.RunStatus != policy.RunFailed {
		return nil, bad("SCHEMA_VIOLATION", "run_status must be COMPLETE, PARTIAL or FAILED")
	}
	for _, f := range []struct {
		dst *string
		key string
	}{{&s.ObservedAt, "observed_at"}, {&s.ExpiresAt, "expires_at"}} {
		v, ok := o[f.key].(string)
		if !ok {
			return nil, bad("SCHEMA_VIOLATION", "%s must be a timestamp string", f.key)
		}
		*f.dst = v
	}
	checks, ok := o["checks"].([]any)
	if !ok || len(checks) > 50 {
		return nil, bad("SCHEMA_VIOLATION", "checks must be an array of at most 50 named checks")
	}
	s.Checks = map[string]policy.CheckResult{}
	for i, raw := range checks {
		co, ok := raw.(obj)
		path := fmt.Sprintf("checks[%d].", i)
		if !ok {
			return nil, bad("SCHEMA_VIOLATION", "%s must be an object", path)
		}
		if err := closed(co, path, []string{"name", "status"}, []string{"reason_codes"}); err != nil {
			return nil, err
		}
		name, err := ident(co, "name", path)
		if err != nil {
			return nil, err
		}
		if len(name) > 64 {
			return nil, bad("SCHEMA_VIOLATION", "%sname must be at most 64 characters", path)
		}
		if _, dup := s.Checks[name]; dup {
			return nil, bad("SCHEMA_VIOLATION", "check %s is repeated", name)
		}
		var c policy.CheckResult
		if c.Status, ok = co["status"].(string); !ok {
			return nil, bad("SCHEMA_VIOLATION", "%sstatus must be a string", path)
		}
		if _, present := co["reason_codes"]; present {
			arr, ok := co["reason_codes"].([]any)
			if !ok || len(arr) > 20 {
				return nil, bad("SCHEMA_VIOLATION", "%sreason_codes must be an array of at most 20 codes", path)
			}
			for _, v := range arr {
				code, ok := v.(string)
				if !ok || len(code) > 64 || !identifier.MatchString(code) {
					return nil, bad("SCHEMA_VIOLATION", "%sreason_codes must contain identifiers", path)
				}
				c.ReasonCodes = append(c.ReasonCodes, code)
			}
		}
		s.Checks[name] = c
	}
	v, created, err := h.e.SubmitAssessment(ctx, p, s)
	if err != nil {
		return nil, err
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	return &response{status, v}, nil
}
