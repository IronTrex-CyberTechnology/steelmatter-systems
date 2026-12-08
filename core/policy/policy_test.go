package policy

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

func subject() Subject {
	return Subject{TenantID: "t1", RouteID: "odoo-purchasing", InstructionID: "inst-1", ActionRevision: 1,
		ActionDigest: strings.Repeat("a", 64), ContextDigest: strings.Repeat("c", 64), AmountMinor: 8_000_000, SupplierID: "supplier-a"}
}

func good(s Subject) *Assessment {
	return &Assessment{AssessmentID: "asm-1", TenantID: s.TenantID, RouteID: s.RouteID, InstructionID: s.InstructionID, ActionRevision: s.ActionRevision,
		ActionDigest: s.ActionDigest, ContextDigest: s.ContextDigest, ProfileVersion: "purchasing-risk-1", Mode: ModeEnforce, RunStatus: RunComplete,
		ObservedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
		Checks: map[string]CheckResult{"sanctions": {Status: CheckPass}, "domain": {Status: CheckPass}}, ProducerID: "risk-svc"}
}

func required() Rules {
	return Rules{Version: 1, Intelligence: IntelligenceRequired, ProfileVersion: "purchasing-risk-1", RequiredChecks: []string{"sanctions", "domain"},
		MaxAgeSeconds: 3600, Default: Allow, Rules: []Rule{
			{ID: "sanctioned", When: Condition{CheckFailed: "sanctions"}, Outcome: Deny},
			{ID: "domain-mismatch", When: Condition{ReasonCode: "DOMAIN_MISMATCH"}, Outcome: RequireApproval, Obligation: ObligationIndependentReview},
		}}
}

func TestDisabledIntelligenceRecordsThatItWasNotRequired(t *testing.T) {
	r := Rules{Version: 1, Intelligence: IntelligenceDisabled, Default: Allow}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	d := Evaluate("odoo-purchasing", 1, r, Input{Subject: subject(), Now: now})
	if d.Outcome != Allow || !slices.Contains(d.Reasons, ReasonIntelligenceNotRequired) || d.AssessmentID != "" || d.PolicyVersion != "odoo-purchasing@1" {
		t.Fatalf("%+v", d)
	}
}

func TestRequiredCompleteFreshBoundAllows(t *testing.T) {
	s := subject()
	d := Evaluate("r", 2, required(), Input{Subject: s, Assessment: good(s), Now: now})
	if d.Outcome != Allow || d.AssessmentID != "asm-1" || len(d.Obligations) != 0 || !slices.Contains(d.Reasons, ReasonDefault) {
		t.Fatalf("%+v", d)
	}
	if d.Binding == nil || d.Binding.AssessmentID != "asm-1" || len(d.Binding.CompletedChecks) != 2 || len(d.Binding.MissingChecks) != 0 {
		t.Fatalf("binding %+v", d.Binding)
	}
}

// M1-T04: wrong digest, wrong tenant, shadow mode, expired coverage, failed
// provider, missing check, context drift and wrong profile each deny with
// the correct typed reason; none becomes an implicit clean assessment.
func TestRequiredInputProblemsDenyWithTypedReasons(t *testing.T) {
	s := subject()
	cases := map[string]struct {
		mutate func(a *Assessment)
		reason string
	}{
		"wrong digest":   {func(a *Assessment) { a.ActionDigest = strings.Repeat("b", 64) }, ReasonAssessmentWrongSubject},
		"wrong tenant":   {func(a *Assessment) { a.TenantID = "t2" }, ReasonAssessmentWrongSubject},
		"wrong route":    {func(a *Assessment) { a.RouteID = "other" }, ReasonAssessmentWrongSubject},
		"wrong revision": {func(a *Assessment) { a.ActionRevision = 2 }, ReasonAssessmentWrongSubject},
		"wrong profile":  {func(a *Assessment) { a.ProfileVersion = "purchasing-risk-0" }, ReasonAssessmentWrongProfile},
		"shadow":         {func(a *Assessment) { a.Mode = ModeShadow }, ReasonAssessmentShadow},
		"failed":         {func(a *Assessment) { a.RunStatus = RunFailed }, ReasonAssessmentFailed},
		"expired":        {func(a *Assessment) { a.ExpiresAt = now }, ReasonAssessmentStale},
		"too old":        {func(a *Assessment) { a.ObservedAt = now.Add(-2 * time.Hour) }, ReasonAssessmentStale},
		"context drift":  {func(a *Assessment) { a.ContextDigest = strings.Repeat("d", 64) }, ReasonContextDrift},
		"check missing":  {func(a *Assessment) { delete(a.Checks, "domain") }, ReasonCheckMissing + ":domain"},
		"check down":     {func(a *Assessment) { a.Checks["domain"] = CheckResult{Status: CheckUnavailable} }, ReasonCheckUnavailable + ":domain"},
	}
	for name, c := range cases {
		a := good(s)
		c.mutate(a)
		d := Evaluate("r", 2, required(), Input{Subject: s, Assessment: a, Now: now})
		if d.Outcome != Deny || !slices.Contains(d.Reasons, c.reason) || len(d.Obligations) != 0 {
			t.Errorf("%s: %+v", name, d)
		}
	}
	d := Evaluate("r", 2, required(), Input{Subject: s, Now: now})
	if d.Outcome != Deny || !slices.Contains(d.Reasons, ReasonAssessmentMissing) {
		t.Fatalf("missing: %+v", d)
	}
}

func TestDenyOutranksReviewOutranksAllow(t *testing.T) {
	s := subject()
	a := good(s)
	a.Checks["domain"] = CheckResult{Status: CheckFail, ReasonCodes: []string{"DOMAIN_MISMATCH"}}
	d := Evaluate("r", 2, required(), Input{Subject: s, Assessment: a, Now: now})
	if d.Outcome != RequireApproval || !slices.Contains(d.Obligations, ObligationIndependentReview) || !slices.Contains(d.Reasons, "RULE:domain-mismatch") {
		t.Fatalf("review: %+v", d)
	}
	a.Checks["sanctions"] = CheckResult{Status: CheckFail, ReasonCodes: []string{"SANCTIONED"}}
	d = Evaluate("r", 2, required(), Input{Subject: s, Assessment: a, Now: now})
	if d.Outcome != Deny || !slices.Contains(d.Reasons, "RULE:sanctioned") || !slices.Contains(d.Reasons, "RULE:domain-mismatch") || len(d.Obligations) != 0 {
		t.Fatalf("deny: %+v", d)
	}
}

func TestAdvisoryFallbackKeepsMissingReasons(t *testing.T) {
	s := subject()
	r := Rules{Version: 1, Intelligence: IntelligenceAdvisory, AdvisoryChecks: []string{"domain"}, Default: Allow, AdvisoryFallback: RequireApproval}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	d := Evaluate("r", 1, r, Input{Subject: s, Now: now})
	if d.Outcome != RequireApproval || !slices.Contains(d.Reasons, ReasonAssessmentMissing) || !slices.Contains(d.Reasons, ReasonAdvisoryMissing+":domain") ||
		!slices.Equal(d.MissingChecks, []string{"domain"}) {
		t.Fatalf("fallback: %+v", d)
	}
	r.AdvisoryFallback = ""
	d = Evaluate("r", 1, r, Input{Subject: s, Now: now})
	if d.Outcome != Allow || !slices.Contains(d.Reasons, ReasonAdvisoryMissing+":domain") {
		t.Fatalf("default fallback: %+v", d)
	}
	a := good(s)
	a.Checks = map[string]CheckResult{"domain": {Status: CheckPass}}
	d = Evaluate("r", 1, r, Input{Subject: s, Assessment: a, Now: now})
	if d.Outcome != Allow || d.AssessmentID != "asm-1" || len(d.MissingChecks) != 0 {
		t.Fatalf("advisory present: %+v", d)
	}
}

func TestSubjectConditionsAndDefaults(t *testing.T) {
	s := subject()
	above := int64(5_000_000)
	r := Rules{Version: 1, Intelligence: IntelligenceDisabled, Default: Allow, Rules: []Rule{
		{ID: "large", When: Condition{AmountAboveMinor: &above}, Outcome: RequireApproval},
		{ID: "blocked-supplier", When: Condition{SupplierIn: []string{"supplier-z"}}, Outcome: Deny},
	}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	d := Evaluate("r", 1, r, Input{Subject: s, Now: now})
	if d.Outcome != RequireApproval || !slices.Contains(d.Reasons, "RULE:large") || !slices.Contains(d.Obligations, ObligationIndependentReview) {
		t.Fatalf("%+v", d)
	}
	s.SupplierID = "supplier-z"
	if d = Evaluate("r", 1, r, Input{Subject: s, Now: now}); d.Outcome != Deny {
		t.Fatalf("%+v", d)
	}
	s.SupplierID, s.AmountMinor = "supplier-a", above
	if d = Evaluate("r", 1, r, Input{Subject: s, Now: now}); d.Outcome != Allow || !slices.Contains(d.Reasons, ReasonDefault) {
		t.Fatalf("equal to the bound is not above: %+v", d)
	}
	r.Default = Deny
	if d = Evaluate("r", 1, r, Input{Subject: s, Now: now}); d.Outcome != Deny {
		t.Fatalf("default deny: %+v", d)
	}
}

func TestParseRejectsUnusablePolicies(t *testing.T) {
	bad := map[string]string{
		"unknown field":         `{"version":1,"intelligence":"DISABLED","default":"ALLOW","extra":1}`,
		"version":               `{"version":2,"intelligence":"DISABLED","default":"ALLOW"}`,
		"intelligence":          `{"version":1,"intelligence":"MAYBE","default":"ALLOW"}`,
		"default":               `{"version":1,"intelligence":"DISABLED","default":"PERMIT"}`,
		"checks while disabled": `{"version":1,"intelligence":"DISABLED","required_checks":["x"],"default":"ALLOW"}`,
		"no checks":             `{"version":1,"intelligence":"REQUIRED","default":"ALLOW"}`,
		"both lists":            `{"version":1,"intelligence":"REQUIRED","required_checks":["x"],"advisory_checks":["x"],"default":"ALLOW"}`,
		"shadow allowed":        `{"version":1,"intelligence":"REQUIRED","required_checks":["x"],"allowed_modes":["SHADOW"],"default":"ALLOW"}`,
		"duplicate rule":        `{"version":1,"intelligence":"DISABLED","default":"ALLOW","rules":[{"id":"a","when":{"amount_above_minor":1},"outcome":"DENY"},{"id":"a","when":{"amount_above_minor":2},"outcome":"DENY"}]}`,
		"empty condition":       `{"version":1,"intelligence":"DISABLED","default":"ALLOW","rules":[{"id":"a","when":{},"outcome":"DENY"}]}`,
		"finding w/o intel":     `{"version":1,"intelligence":"DISABLED","default":"ALLOW","rules":[{"id":"a","when":{"reason_code":"X"},"outcome":"DENY"}]}`,
		"unknown check":         `{"version":1,"intelligence":"REQUIRED","required_checks":["x"],"default":"ALLOW","rules":[{"id":"a","when":{"check_failed":"y"},"outcome":"DENY"}]}`,
		"obligation on allow":   `{"version":1,"intelligence":"DISABLED","default":"ALLOW","rules":[{"id":"a","when":{"amount_above_minor":1},"outcome":"ALLOW","obligation":"INDEPENDENT_REVIEW"}]}`,
		"trailing":              `{"version":1,"intelligence":"DISABLED","default":"ALLOW"} {}`,
	}
	for name, raw := range bad {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r, err := Parse([]byte(`{"version":1,"intelligence":"REQUIRED","profile_version":"p1","required_checks":["sanctions"],"max_age_seconds":600,"default":"ALLOW",
		"rules":[{"id":"s","when":{"check_failed":"sanctions"},"outcome":"DENY"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	d1, _ := Digest(r)
	raw, _ := json.Marshal(r)
	r2, _ := Parse(raw)
	if d2, _ := Digest(r2); d1 != d2 || len(d1) != 64 {
		t.Fatalf("digest not stable: %s %s", d1, d2)
	}
}

func TestReviewDigestBindsFactsShown(t *testing.T) {
	a := ReviewDigest("d", "r@1", "asm-1", []string{"RULE:x", "DEFAULT"})
	if a != ReviewDigest("d", "r@1", "asm-1", []string{"DEFAULT", "RULE:x"}) {
		t.Fatal("reason order must not matter")
	}
	for _, other := range []string{ReviewDigest("e", "r@1", "asm-1", []string{"RULE:x", "DEFAULT"}), ReviewDigest("d", "r@2", "asm-1", []string{"RULE:x", "DEFAULT"}),
		ReviewDigest("d", "r@1", "asm-2", []string{"RULE:x", "DEFAULT"}), ReviewDigest("d", "r@1", "asm-1", []string{"RULE:y"})} {
		if other == a {
			t.Fatal("changed facts must change the digest")
		}
	}
}
