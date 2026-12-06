// Package policy is the versioned, deterministic policy function of Module 1
// (constitution M1-03, engineering build §5B). It turns immutable inputs (the
// subject action, the active policy revision and at most one trusted Module 4
// assessment) into a decision with typed reasons and obligations.
//
// The function is pure: no clock, no I/O. The engine assembles the inputs,
// reads database time for freshness, persists the decision and applies the
// authority, approval and resource checks that always apply regardless of
// the outcome. An assessment can only narrow what is allowed; a favourable
// one never expands authority.
//
// Precedence: DENY outranks REQUIRE_APPROVAL, which outranks ALLOW. Missing,
// stale, wrongly bound, shadow-only or failed mandatory input denies with a
// typed reason (the profile's default). A missing advisory input applies the
// versioned advisory fallback and keeps the missing-check reasons.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
)

// Outcomes, in precedence order.
const (
	Allow           = "ALLOW"
	RequireApproval = "REQUIRE_APPROVAL"
	Deny            = "DENY"
)

// Intelligence modes a policy may select for its route.
const (
	IntelligenceDisabled = "DISABLED" // baseline decision only; intelligence not required
	IntelligenceRequired = "REQUIRED" // mandatory checks must be complete, fresh and bound
	IntelligenceAdvisory = "ADVISORY" // checks consulted when present; fallback when absent
)

// Assessment modes and run statuses as the producer reports them.
const (
	ModeEnforce = "ENFORCE"
	ModeShadow  = "SHADOW" // never satisfies a mandatory check

	RunComplete = "COMPLETE"
	RunPartial  = "PARTIAL"
	RunFailed   = "FAILED"
)

// Check result statuses.
const (
	CheckPass        = "PASS"
	CheckFail        = "FAIL"
	CheckUnavailable = "UNAVAILABLE"
)

// Obligations a rule may attach.
const (
	ObligationIndependentReview = "INDEPENDENT_REVIEW" // an entitled, separated approver must review the bound facts
)

// Typed reason codes. Those with a colon carry a check or rule name.
const (
	ReasonIntelligenceNotRequired = "INTELLIGENCE_NOT_REQUIRED"
	ReasonAssessmentMissing       = "ASSESSMENT_MISSING"
	ReasonAssessmentWrongSubject  = "ASSESSMENT_WRONG_SUBJECT"
	ReasonAssessmentWrongProfile  = "ASSESSMENT_WRONG_PROFILE"
	ReasonAssessmentShadow        = "ASSESSMENT_SHADOW"
	ReasonAssessmentFailed        = "ASSESSMENT_FAILED"
	ReasonAssessmentStale         = "ASSESSMENT_STALE"
	ReasonContextDrift            = "CONTEXT_DRIFT"
	ReasonCheckMissing            = "CHECK_MISSING"     // CHECK_MISSING:<name>
	ReasonCheckUnavailable        = "CHECK_UNAVAILABLE" // CHECK_UNAVAILABLE:<name>
	ReasonAdvisoryMissing         = "ADVISORY_MISSING"  // ADVISORY_MISSING:<name>
	ReasonRule                    = "RULE"              // RULE:<id>
	ReasonDefault                 = "DEFAULT"
	// A decision taken after the route's active revision expired starts with
	// POLICY_EXPIRED:<revision> for each expired revision, then
	// EXPIRY_FALLBACK:REVISION:<revision> or EXPIRY_FALLBACK:DENY.
	ReasonPolicyExpired  = "POLICY_EXPIRED"
	ReasonExpiryFallback = "EXPIRY_FALLBACK"
)

// RulesVersion is the rules language version this package evaluates.
const RulesVersion = 1

var name = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

// Rules is one immutable policy revision for a route.
type Rules struct {
	Version      int    `json:"version"`
	Intelligence string `json:"intelligence"`
	// ProfileVersion is the assessment profile a mandatory or advisory
	// assessment must carry; empty accepts any profile.
	ProfileVersion string `json:"profile_version,omitempty"`
	// RequiredChecks must be present, complete and fresh (REQUIRED mode).
	RequiredChecks []string `json:"required_checks,omitempty"`
	// AdvisoryChecks are consulted when present; absence applies AdvisoryFallback.
	AdvisoryChecks []string `json:"advisory_checks,omitempty"`
	// MaxAgeSeconds bounds observed_at against database time; 0 means only
	// the assessment's own expiry applies.
	MaxAgeSeconds int64 `json:"max_age_seconds,omitempty"`
	// AllowedModes are the assessment modes that count; SHADOW never does.
	AllowedModes []string `json:"allowed_modes,omitempty"`
	// Rules are evaluated in order; every matching rule contributes and the
	// strongest outcome wins.
	Rules []Rule `json:"rules,omitempty"`
	// Default applies when no rule matches: ALLOW, REQUIRE_APPROVAL or DENY.
	Default string `json:"default"`
	// AdvisoryFallback is the outcome contributed by a missing advisory
	// check: ALLOW (default) or REQUIRE_APPROVAL.
	AdvisoryFallback string `json:"advisory_fallback,omitempty"`
}

// Rule is one versioned reason rule.
type Rule struct {
	ID         string    `json:"id"`
	When       Condition `json:"when"`
	Outcome    string    `json:"outcome"`
	Obligation string    `json:"obligation,omitempty"`
}

// Condition matches on assessment findings and subject facts. All set
// members must hold (conjunction); an empty condition never matches.
type Condition struct {
	ReasonCode       string   `json:"reason_code,omitempty"`        // any check reported this reason code
	CheckFailed      string   `json:"check_failed,omitempty"`       // the named check reported FAIL
	AmountAboveMinor *int64   `json:"amount_above_minor,omitempty"` // subject amount strictly above
	SupplierIn       []string `json:"supplier_in,omitempty"`        // subject supplier among these
}

func (c Condition) empty() bool {
	return c.ReasonCode == "" && c.CheckFailed == "" && c.AmountAboveMinor == nil && len(c.SupplierIn) == 0
}

// CheckResult is one check of an assessment.
type CheckResult struct {
	Status      string   `json:"status"`
	ReasonCodes []string `json:"reason_codes,omitempty"`
}

// Assessment is the trusted reader's view of one Module 4 assessment.
type Assessment struct {
	AssessmentID   string
	TenantID       string
	RouteID        string
	InstructionID  string
	ActionRevision int64
	ActionDigest   string
	ContextDigest  string
	ProfileVersion string
	Mode           string
	RunStatus      string
	ObservedAt     time.Time
	ExpiresAt      time.Time
	Checks         map[string]CheckResult
	ProducerID     string
}

// Subject is the exact action being decided.
type Subject struct {
	TenantID       string
	RouteID        string
	InstructionID  string
	ActionRevision int64
	ActionDigest   string
	ContextDigest  string
	AmountMinor    int64
	SupplierID     string
}

// Input is everything the function sees.
type Input struct {
	Subject Subject
	// Assessment is the latest eligible assessment, or nil.
	Assessment *Assessment
	// Now is database time at the decision.
	Now time.Time
	// Expiry is set when the route's active revision had expired at the
	// decision and the rules evaluated are those of its recorded fallback;
	// nil otherwise.
	Expiry *Expiry
}

// Expiry names the revisions found expired at a decision, the active one
// first, and whether the recorded fallback is to refuse. With Deny the
// rules given to Evaluate are those of the last expired revision and are
// not consulted; without it they are the fallback revision's.
type Expiry struct {
	Revisions []int64 `json:"revisions"`
	Deny      bool    `json:"deny"`
}

// AssessmentBinding records which assessment was consumed and how it was
// judged (engineering build §5B).
type AssessmentBinding struct {
	TenantID, RouteID, InstructionID, ActionDigest, ContextDigest string
	ActionRevision                                                int64
	ProfileVersion, AssessmentID, Mode, RunStatus                 string
	EvaluatedAt, ExpiresAt                                        time.Time
	CompletedChecks, MissingChecks, ReasonCodes                   []string
}

// Decision is the durable result.
type Decision struct {
	PolicyVersion string // route_id@revision
	Outcome       string
	AssessmentID  string
	ContextDigest string
	Reasons       []string
	Obligations   []string
	MissingChecks []string
	Binding       *AssessmentBinding
}

// Parse validates rules from JSON. Unknown fields, unsupported versions,
// unknown outcomes, modes, duplicate rule IDs and empty conditions are
// errors: a policy that cannot be understood is never applied.
func Parse(raw []byte) (Rules, error) {
	var r Rules
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, fmt.Errorf("rules: %w", err)
	}
	if dec.More() {
		return r, errors.New("rules: trailing content")
	}
	return r, r.Validate()
}

// Validate checks a Rules value.
func (r Rules) Validate() error {
	if r.Version != RulesVersion {
		return fmt.Errorf("rules: version %d is not supported (want %d)", r.Version, RulesVersion)
	}
	switch r.Intelligence {
	case IntelligenceDisabled, IntelligenceRequired, IntelligenceAdvisory:
	default:
		return fmt.Errorf("rules: intelligence %q must be DISABLED, REQUIRED or ADVISORY", r.Intelligence)
	}
	if !validOutcome(r.Default) {
		return fmt.Errorf("rules: default %q must be ALLOW, REQUIRE_APPROVAL or DENY", r.Default)
	}
	switch r.AdvisoryFallback {
	case "", Allow, RequireApproval:
	default:
		return fmt.Errorf("rules: advisory_fallback %q must be ALLOW or REQUIRE_APPROVAL", r.AdvisoryFallback)
	}
	if r.MaxAgeSeconds < 0 || r.MaxAgeSeconds > 365*24*3600 {
		return errors.New("rules: max_age_seconds must be in [0, 1 year]")
	}
	if r.ProfileVersion != "" && !name.MatchString(r.ProfileVersion) {
		return errors.New("rules: profile_version must be a short identifier")
	}
	for _, list := range [][]string{r.RequiredChecks, r.AdvisoryChecks} {
		seen := map[string]bool{}
		for _, c := range list {
			if !name.MatchString(c) || seen[c] {
				return fmt.Errorf("rules: check %q must be a unique short identifier", c)
			}
			seen[c] = true
		}
	}
	for _, c := range r.RequiredChecks {
		if slices.Contains(r.AdvisoryChecks, c) {
			return fmt.Errorf("rules: check %q cannot be both required and advisory", c)
		}
	}
	for _, m := range r.AllowedModes {
		if m != ModeEnforce {
			return fmt.Errorf("rules: allowed mode %q is not supported (only ENFORCE; SHADOW never counts)", m)
		}
	}
	if r.Intelligence != IntelligenceDisabled && len(r.RequiredChecks)+len(r.AdvisoryChecks) == 0 {
		return errors.New("rules: intelligence is enabled but no checks are named")
	}
	if r.Intelligence == IntelligenceDisabled && len(r.RequiredChecks)+len(r.AdvisoryChecks) > 0 {
		return errors.New("rules: intelligence is disabled but checks are named")
	}
	ids := map[string]bool{}
	for _, rule := range r.Rules {
		if !name.MatchString(rule.ID) || ids[rule.ID] {
			return fmt.Errorf("rules: rule id %q must be a unique short identifier", rule.ID)
		}
		ids[rule.ID] = true
		if !validOutcome(rule.Outcome) {
			return fmt.Errorf("rules: rule %s outcome %q must be ALLOW, REQUIRE_APPROVAL or DENY", rule.ID, rule.Outcome)
		}
		if rule.Obligation != "" && rule.Obligation != ObligationIndependentReview {
			return fmt.Errorf("rules: rule %s obligation %q is not supported", rule.ID, rule.Obligation)
		}
		if rule.Obligation != "" && rule.Outcome != RequireApproval {
			return fmt.Errorf("rules: rule %s carries an obligation but its outcome is not REQUIRE_APPROVAL", rule.ID)
		}
		if rule.When.empty() {
			return fmt.Errorf("rules: rule %s has an empty condition", rule.ID)
		}
		if rule.When.AmountAboveMinor != nil && (*rule.When.AmountAboveMinor < 0 || *rule.When.AmountAboveMinor > contract.MaxSafeInteger) {
			return fmt.Errorf("rules: rule %s amount_above_minor out of range", rule.ID)
		}
		if (rule.When.ReasonCode != "" || rule.When.CheckFailed != "") && r.Intelligence == IntelligenceDisabled {
			return fmt.Errorf("rules: rule %s uses assessment findings but intelligence is disabled", rule.ID)
		}
		if rule.When.CheckFailed != "" && !slices.Contains(r.RequiredChecks, rule.When.CheckFailed) && !slices.Contains(r.AdvisoryChecks, rule.When.CheckFailed) {
			return fmt.Errorf("rules: rule %s names check %q that the policy does not require or consult", rule.ID, rule.When.CheckFailed)
		}
	}
	return nil
}

func validOutcome(o string) bool { return o == Allow || o == RequireApproval || o == Deny }

// Digest returns the canonical SHA-256 of the rules (RFC 8785 bytes), the
// value stored as rules_digest.
func Digest(r Rules) (string, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	canonical, err := contract.Canonicalize(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func stronger(a, b string) string {
	rank := map[string]int{Allow: 0, RequireApproval: 1, Deny: 2}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// Evaluate applies one policy revision to one input. It never errors: an
// input the policy cannot accept yields DENY with typed reasons.
func Evaluate(route string, revision int64, r Rules, in Input) Decision {
	d := Decision{PolicyVersion: fmt.Sprintf("%s@%d", route, revision), Outcome: Allow, ContextDigest: in.Subject.ContextDigest,
		Reasons: []string{}, Obligations: []string{}, MissingChecks: []string{}}
	if in.Expiry != nil {
		// The decision says which rule set applied and why, first.
		for _, expired := range in.Expiry.Revisions {
			d.Reasons = append(d.Reasons, fmt.Sprintf("%s:%d", ReasonPolicyExpired, expired))
		}
		if in.Expiry.Deny {
			d.Outcome = Deny
			d.Reasons = append(d.Reasons, ReasonExpiryFallback+":DENY")
			return d
		}
		d.Reasons = append(d.Reasons, fmt.Sprintf("%s:REVISION:%d", ReasonExpiryFallback, revision))
	}
	a := in.Assessment
	if r.Intelligence == IntelligenceDisabled {
		d.Reasons = append(d.Reasons, ReasonIntelligenceNotRequired)
		a = nil
	} else {
		d.Binding = bind(in, a)
		switch problem := eligibility(r, in.Subject, a, in.Now); {
		case problem == "":
			if a != nil {
				d.AssessmentID = a.AssessmentID
			}
		case r.Intelligence == IntelligenceRequired:
			// Mandatory input is not usable: the new profile denies.
			d.Reasons = append(d.Reasons, problem)
			d.Outcome = Deny
			d.Binding.ReasonCodes = append(d.Binding.ReasonCodes, problem)
			a = nil
		default:
			// Advisory input is not usable: fallback, reasons kept.
			d.Reasons = append(d.Reasons, problem)
			d.Binding.ReasonCodes = append(d.Binding.ReasonCodes, problem)
			a = nil
		}
		if d.Outcome != Deny {
			for _, c := range r.RequiredChecks {
				switch res, ok := checkOf(a, c); {
				case !ok:
					d.Outcome = Deny
					d.Reasons = append(d.Reasons, ReasonCheckMissing+":"+c)
					d.MissingChecks = append(d.MissingChecks, c)
				case res.Status == CheckUnavailable:
					d.Outcome = Deny
					d.Reasons = append(d.Reasons, ReasonCheckUnavailable+":"+c)
					d.MissingChecks = append(d.MissingChecks, c)
				}
			}
			for _, c := range r.AdvisoryChecks {
				if res, ok := checkOf(a, c); !ok || res.Status == CheckUnavailable {
					d.Reasons = append(d.Reasons, ReasonAdvisoryMissing+":"+c)
					d.MissingChecks = append(d.MissingChecks, c)
					fallback := r.AdvisoryFallback
					if fallback == "" {
						fallback = Allow
					}
					d.Outcome = stronger(d.Outcome, fallback)
				}
			}
		}
		if d.Binding != nil {
			d.Binding.MissingChecks = append([]string{}, d.MissingChecks...)
			if a != nil {
				for c := range a.Checks {
					d.Binding.CompletedChecks = append(d.Binding.CompletedChecks, c)
				}
				sort.Strings(d.Binding.CompletedChecks)
			}
		}
	}
	// Versioned reason rules. A denial from unusable mandatory input stands
	// whatever the rules say; rules can only add reasons and obligations.
	matched := false
	for _, rule := range r.Rules {
		if !matches(rule.When, in.Subject, a) {
			continue
		}
		matched = true
		d.Reasons = append(d.Reasons, ReasonRule+":"+rule.ID)
		d.Outcome = stronger(d.Outcome, rule.Outcome)
		if rule.Obligation != "" && !slices.Contains(d.Obligations, rule.Obligation) {
			d.Obligations = append(d.Obligations, rule.Obligation)
		}
	}
	if !matched {
		d.Reasons = append(d.Reasons, ReasonDefault)
		d.Outcome = stronger(d.Outcome, r.Default)
	}
	if d.Outcome == RequireApproval && len(d.Obligations) == 0 {
		d.Obligations = append(d.Obligations, ObligationIndependentReview)
	}
	if d.Outcome == Deny {
		d.Obligations = []string{} // nothing to satisfy; the action is refused
	}
	return d
}

func bind(in Input, a *Assessment) *AssessmentBinding {
	b := &AssessmentBinding{TenantID: in.Subject.TenantID, RouteID: in.Subject.RouteID, InstructionID: in.Subject.InstructionID,
		ActionDigest: in.Subject.ActionDigest, ContextDigest: in.Subject.ContextDigest, ActionRevision: in.Subject.ActionRevision,
		EvaluatedAt: in.Now, CompletedChecks: []string{}, MissingChecks: []string{}, ReasonCodes: []string{}}
	if a != nil {
		b.ProfileVersion, b.AssessmentID, b.Mode, b.RunStatus, b.ExpiresAt = a.ProfileVersion, a.AssessmentID, a.Mode, a.RunStatus, a.ExpiresAt
	}
	return b
}

// eligibility returns "" when a is usable for the subject under r, or the
// typed reason it is not. Order: missing, wrong subject, wrong profile,
// shadow, failed, stale, context drift.
func eligibility(r Rules, s Subject, a *Assessment, now time.Time) string {
	switch {
	case a == nil:
		return ReasonAssessmentMissing
	case a.TenantID != s.TenantID || a.RouteID != s.RouteID || a.InstructionID != s.InstructionID ||
		a.ActionRevision != s.ActionRevision || a.ActionDigest != s.ActionDigest:
		return ReasonAssessmentWrongSubject
	case r.ProfileVersion != "" && a.ProfileVersion != r.ProfileVersion:
		return ReasonAssessmentWrongProfile
	case a.Mode != ModeEnforce || (len(r.AllowedModes) > 0 && !slices.Contains(r.AllowedModes, a.Mode)):
		return ReasonAssessmentShadow
	case a.RunStatus == RunFailed:
		return ReasonAssessmentFailed
	case !a.ExpiresAt.After(now) || (r.MaxAgeSeconds > 0 && now.Sub(a.ObservedAt) > time.Duration(r.MaxAgeSeconds)*time.Second):
		return ReasonAssessmentStale
	case a.ContextDigest != s.ContextDigest:
		return ReasonContextDrift
	}
	return ""
}

func checkOf(a *Assessment, name string) (CheckResult, bool) {
	if a == nil {
		return CheckResult{}, false
	}
	res, ok := a.Checks[name]
	return res, ok
}

func matches(c Condition, s Subject, a *Assessment) bool {
	if c.empty() {
		return false
	}
	if c.ReasonCode != "" {
		found := false
		if a != nil {
			for _, res := range a.Checks {
				if slices.Contains(res.ReasonCodes, c.ReasonCode) {
					found = true
					break
				}
			}
		}
		if !found {
			return false
		}
	}
	if c.CheckFailed != "" {
		res, ok := checkOf(a, c.CheckFailed)
		if !ok || res.Status != CheckFail {
			return false
		}
	}
	if c.AmountAboveMinor != nil && s.AmountMinor <= *c.AmountAboveMinor {
		return false
	}
	if len(c.SupplierIn) > 0 && !slices.Contains(c.SupplierIn, s.SupplierID) {
		return false
	}
	return true
}

// ReviewDigest is the material review digest an approval must bind to when
// a decision carries an obligation: the exact action, the policy version,
// the assessment consumed and the reasons shown. A changed assessment,
// policy or reason set gives a new digest, so an earlier approval cannot
// satisfy materially changed review facts. It does not include the decision
// row's identity: every evaluation appends a new decision row, and the same
// facts must keep the same digest.
func ReviewDigest(actionDigest, policyVersion, assessmentID string, reasons []string) string {
	sorted := append([]string{}, reasons...)
	sort.Strings(sorted)
	sum := sha256.Sum256([]byte("review:" + actionDigest + "\x00" + policyVersion + "\x00" + assessmentID + "\x00" + strings.Join(sorted, "\x00")))
	return hex.EncodeToString(sum[:])
}

// ReviewDigestOf is ReviewDigest for a decision.
func (d Decision) ReviewDigestOf(actionDigest string) string {
	return ReviewDigest(actionDigest, d.PolicyVersion, d.AssessmentID, d.Reasons)
}
