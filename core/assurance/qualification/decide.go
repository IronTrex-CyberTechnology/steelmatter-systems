package qualification

import (
	"fmt"
	"math/bits"
)

// State is the route state an evaluation yields for a new action.
type State string

// Route states (docs/module-3/gate-0.md "M1 admission and operation transitions").
const (
	Admit      State = "ADMIT"        // current trusted claim, matching scope, capacity available
	Degraded   State = "DEGRADED"     // admit under all original limits; a signal is late but inside its deadline
	WaitOrDeny State = "WAIT_OR_DENY" // a route, owner or pool limit is reached; the qualification stays current
	Paused     State = "PAUSED"       // no new autonomous admission or handoff on this scope
)

// Decision reasons.
const (
	ReasonOK                  = "OK"
	ReasonFence               = "CONTAINMENT_OR_RESTORE_FENCE"
	ReasonClockUntrusted      = "CLOCK_UNTRUSTED"
	ReasonHeadUnknown         = "SCOPE_HEAD_UNKNOWN"
	ReasonHeadExpired         = "SCOPE_HEAD_EXPIRED"
	ReasonRevocationUnknown   = "REVOCATION_STATE_UNKNOWN"
	ReasonEnvelopeRevoked     = "ENVELOPE_REVOKED"
	ReasonArtifactRevoked     = "BOUND_ARTIFACT_REVOKED"
	ReasonKeyRevoked          = "SIGNING_KEY_REVOKED"
	ReasonTrustExpired        = "TRUST_EXPIRED"
	ReasonScopeMismatch       = "SCOPE_MISMATCH"
	ReasonBindingMismatch     = "BINDING_MISMATCH"
	ReasonNotYetValid         = "NOT_YET_VALID"
	ReasonExpired             = "EXPIRED"
	ReasonStaleGeneration     = "STALE_GENERATION"
	ReasonHeadBehind          = "SCOPE_HEAD_BEHIND_ENVELOPE"
	ReasonGenerationConflict  = "GENERATION_PAYLOAD_CONFLICT"
	ReasonProductionClaim     = "PRODUCTION_CLAIM_INSUFFICIENT"
	ReasonAcceptanceMissing   = "CUSTOMER_ACCEPTANCE_UNVERIFIED"
	ReasonPreflightMissing    = "PRODUCTION_PREFLIGHT_MISSING"
	ReasonPreflightFailed     = "PRODUCTION_PREFLIGHT_FAILED"
	ReasonPreflightSuperseded = "PRODUCTION_PREFLIGHT_SUPERSEDED"
	ReasonPreflightMismatch   = "PRODUCTION_PREFLIGHT_MISMATCH"
	ReasonPreflightWrote      = "PRODUCTION_PREFLIGHT_WROTE"
	ReasonObservationMissing  = "OBSERVATION_MISSING"
	ReasonObservationMismatch = "OBSERVATION_FOR_ANOTHER_SCOPE"
	ReasonSignalFailed        = "MANDATORY_SIGNAL_FAILED"
	ReasonStaleObservation    = "OBSERVATION_STALE"
	ReasonPolicyDeadline      = "LOCAL_POLICY_DEADLINE"
	ReasonPoolNotQualified    = "POOL_NOT_QUALIFIED"
	ReasonPoolExposureUnknown = "POOL_EXPOSURE_UNKNOWN"
	ReasonPoolUnitMismatch    = "POOL_UNIT_MISMATCH"
	ReasonSignalDelayed       = "SIGNAL_DELAYED_INSIDE_DEADLINE"
	ReasonRouteSlots          = "ROUTE_IN_FLIGHT_LIMIT"
	ReasonOwnerSlots          = "OWNER_UNCERTAIN_SLOT_LIMIT"
	ReasonPerAction           = "POOL_PER_ACTION_LIMIT"
	ReasonOutstanding         = "POOL_OUTSTANDING_LIMIT"
	ReasonOwnerHeadroom       = "OWNER_UNCERTAINTY_HEADROOM"
)

// Decision is the result of Decide.
type Decision struct {
	State  State  `json:"state"`
	Reason string `json:"reason"`
	Detail string `json:"detail,omitempty"`
	// Deadline (Unix seconds) is when the route pauses unless a new
	// observation, head or envelope arrives; 0 when already paused.
	Deadline int64 `json:"deadline,omitempty"`
	// DeadlineBound names which bound sets Deadline.
	DeadlineBound string `json:"deadline_bound,omitempty"`
}

// Head is the independently retained current scope head.
type Head struct {
	Known         bool   `json:"known"`
	Generation    int64  `json:"generation"`
	PayloadDigest string `json:"payload_digest"`
	ValidUntil    int64  `json:"valid_until,omitempty"` // 0: no separate validity
}

// Revocations is the locally held revocation state. Known is false when the
// current state cannot be verified, which pauses new writes.
type Revocations struct {
	Known          bool     `json:"known"`
	PayloadDigests []string `json:"payload_digests,omitempty"`
	ArtifactSHA256 []string `json:"artifact_sha256,omitempty"`
	KeyIDs         []string `json:"key_ids,omitempty"`
}

// Observation is the last authenticated observer observation accepted for
// the route (see AdvanceObservation).
type Observation struct {
	Present    bool    `json:"present"`
	Subject    Subject `json:"subject"`
	Generation int64   `json:"generation"`
	Sequence   int64   `json:"sequence"`
	ObservedAt int64   `json:"observed_at"`
	// MandatoryFailed: a mandatory check reported a broken invariant.
	MandatoryFailed bool `json:"mandatory_failed,omitempty"`
}

// AdvanceObservation returns the observation that counts after next
// arrives. Within one generation only a later sequence replaces prev:
// receiving the same observation again, or an older one, cannot move the
// freshness clock. An observation of a newer generation of the same subject
// starts that generation's stream; one of an older generation or another
// subject is ignored. Decide accepts an observation only for the exact
// subject and generation of the envelope it evaluates, so an observation of
// one generation never keeps another fresh.
func AdvanceObservation(prev, next Observation) (Observation, bool) {
	if !next.Present {
		return prev, false
	}
	if prev.Present {
		switch {
		case next.Subject != prev.Subject, next.Generation < prev.Generation, next.ObservedAt < prev.ObservedAt:
			return prev, false
		case next.Generation == prev.Generation && next.Sequence <= prev.Sequence:
			return prev, false
		}
	}
	return next, true
}

// Preflight is the zero-write production preflight bound into the report.
type Preflight struct {
	Present    bool    `json:"present"`
	Passed     bool    `json:"passed"`
	Superseded bool    `json:"superseded,omitempty"`
	Subject    Subject `json:"subject"`
	// ReportSHA256 is the signed report the preflight is bound through.
	ReportSHA256 string `json:"report_sha256"`
	ObservedAt   int64  `json:"observed_at"`
	// DestinationWrites counted while the preflight ran; must be zero.
	DestinationWrites int64 `json:"destination_writes"`
}

// PoolExposure is the current exposure of one pool on this route.
type PoolExposure struct {
	Unit  string `json:"unit"`
	Scale int64  `json:"scale"`
	// Outstanding is everything reserved, pending or unresolved on the route.
	Outstanding int64 `json:"outstanding"`
	// OwnerUncertain is the requesting owner's lineage share of it that
	// could become uncertain (all concurrent children together).
	OwnerUncertain int64 `json:"owner_uncertain"`
}

// PoolUse is what the requested action would reserve from one pool.
type PoolUse struct {
	PoolID string `json:"pool_id"`
	Amount int64  `json:"amount"`
}

// Local is the authenticated local state the envelope is intersected with.
type Local struct {
	Subject  Subject  `json:"subject"`
	Bindings Bindings `json:"bindings"`
	Now      int64    `json:"now"`
	// ClockTrusted is false when the local clock cannot be trusted.
	ClockTrusted bool `json:"clock_trusted"`
	// Fence: a mandatory containment or restore fence covers the scope.
	Fence       bool        `json:"fence,omitempty"`
	Head        Head        `json:"head"`
	Revocations Revocations `json:"revocations"`
	Observation Observation `json:"observation"`
	// LocalMaxFreshnessSeconds tightens the signed maximum age (0: none).
	LocalMaxFreshnessSeconds int64 `json:"local_max_freshness_seconds,omitempty"`
	// PolicyDeadline is an applicable local policy deadline (0: none).
	PolicyDeadline int64 `json:"policy_deadline,omitempty"`
	// SignalDelayed: a freshness signal (heartbeat) is late but the last
	// material observation is still the one above.
	SignalDelayed bool `json:"signal_delayed,omitempty"`
	// CustomerAcceptanceSHA256 is the digest of the customer acceptance
	// receipt this deployment has itself verified ("" when none).
	CustomerAcceptanceSHA256 string    `json:"customer_acceptance_sha256,omitempty"`
	Preflight                Preflight `json:"preflight"`
	// Exposure before the requested action; Request is the action.
	InFlight            int64                   `json:"in_flight"`
	OwnerUncertainSlots int64                   `json:"owner_uncertain_slots"`
	Pools               map[string]PoolExposure `json:"pools,omitempty"`
	Request             []PoolUse               `json:"request,omitempty"`
}

func paused(reason, format string, a ...any) Decision {
	return Decision{State: Paused, Reason: reason, Detail: fmt.Sprintf(format, a...)}
}

// Decide evaluates a new admission or an irreversible handoff: the same
// function, on current local facts, at both boundaries. The rows are
// applied in the precedence order of the gate document.
func Decide(v *Verified, l Local) Decision {
	p := v.Payload
	// ---- everything that pauses the scope ----
	switch {
	case l.Fence:
		return paused(ReasonFence, "a mandatory containment or restore fence covers this scope")
	case !l.ClockTrusted:
		return paused(ReasonClockUntrusted, "the local clock is not trusted")
	case !l.Head.Known:
		return paused(ReasonHeadUnknown, "the current scope head is not known")
	case !l.Revocations.Known:
		return paused(ReasonRevocationUnknown, "the current revocation state cannot be verified")
	case in(v.PayloadDigest, l.Revocations.PayloadDigests...):
		return paused(ReasonEnvelopeRevoked, "envelope payload %s is revoked", v.PayloadDigest)
	case in(v.Kid, l.Revocations.KeyIDs...):
		return paused(ReasonKeyRevoked, "signing key %s is revoked", v.Kid)
	}
	for _, d := range []string{p.Bindings.M1Artifact, p.Bindings.M2Artifact, p.Bindings.ConnectorArtifact} {
		if in(d, l.Revocations.ArtifactSHA256...) {
			return paused(ReasonArtifactRevoked, "bound artifact %s is revoked", d)
		}
	}
	if v.TrustNotAfter != 0 && l.Now >= v.TrustNotAfter {
		return paused(ReasonTrustExpired, "the signing key's trust ended at %d", v.TrustNotAfter)
	}
	if p.Subject != l.Subject {
		return paused(ReasonScopeMismatch, "the envelope qualifies %+v; this route is %+v", p.Subject, l.Subject)
	}
	if p.Bindings != l.Bindings {
		return paused(ReasonBindingMismatch, "a deployed artifact, policy, projection or observer contract differs from the qualified one")
	}
	switch {
	case l.Now < p.NotBefore:
		return paused(ReasonNotYetValid, "not valid before %d", p.NotBefore)
	case l.Now >= p.ExpiresAt:
		return paused(ReasonExpired, "expired at %d", p.ExpiresAt)
	case p.Generation < l.Head.Generation:
		return paused(ReasonStaleGeneration, "generation %d is superseded by %d", p.Generation, l.Head.Generation)
	case p.Generation > l.Head.Generation:
		return paused(ReasonHeadBehind, "the retained head is at generation %d, behind this envelope's %d", l.Head.Generation, p.Generation)
	case v.PayloadDigest != l.Head.PayloadDigest:
		return paused(ReasonGenerationConflict, "generation %d is authorised for payload %s, not %s", p.Generation, l.Head.PayloadDigest, v.PayloadDigest)
	case l.Head.ValidUntil != 0 && l.Now >= l.Head.ValidUntil:
		return paused(ReasonHeadExpired, "the scope head's validity ended at %d", l.Head.ValidUntil)
	}
	if p.Subject.Environment == EnvProduction {
		if d := productionEvidence(v, l); d.State == Paused {
			return d
		}
	}
	switch {
	case !l.Observation.Present:
		return paused(ReasonObservationMissing, "no authenticated observation of this route")
	case l.Observation.Subject != p.Subject || l.Observation.Generation != p.Generation:
		return paused(ReasonObservationMismatch, "the last observation is for another subject or generation")
	case l.Observation.MandatoryFailed:
		return paused(ReasonSignalFailed, "a mandatory signal reported a broken invariant")
	case l.Observation.ObservedAt <= 0 || l.Observation.ObservedAt > l.Now:
		return paused(ReasonClockUntrusted, "the observation has no valid past or current timestamp")
	}
	// Freshness: the earliest of expiry, trust and head validity, the last
	// observation plus the tighter maximum age, and the local policy deadline.
	maxAge := p.MaxFreshnessSeconds
	if l.LocalMaxFreshnessSeconds > 0 && l.LocalMaxFreshnessSeconds < maxAge {
		maxAge = l.LocalMaxFreshnessSeconds
	}
	deadline, bound := p.ExpiresAt, ReasonExpired
	tighten := func(at int64, why string) {
		if at != 0 && at < deadline {
			deadline, bound = at, why
		}
	}
	tighten(v.TrustNotAfter, ReasonTrustExpired)
	tighten(l.Head.ValidUntil, ReasonHeadExpired)
	tighten(l.Observation.ObservedAt+maxAge, ReasonStaleObservation)
	tighten(l.PolicyDeadline, ReasonPolicyDeadline)
	if l.Now >= deadline {
		return paused(bound, "the route's deadline %d has passed", deadline)
	}
	// ---- limits: the qualification stays current ----
	limited := func(reason, format string, a ...any) Decision {
		return Decision{State: WaitOrDeny, Reason: reason, Detail: fmt.Sprintf(format, a...), Deadline: deadline, DeadlineBound: bound}
	}
	limits := map[string]PoolLimit{}
	for _, pl := range p.Limits.Pools {
		limits[pl.PoolID] = pl
	}
	seenPools := make(map[string]bool, len(l.Request))
	for _, use := range l.Request {
		lim, ok := limits[use.PoolID]
		if !ok {
			return paused(ReasonPoolNotQualified, "pool %s is used by the action and has no qualified limit", use.PoolID)
		}
		if seenPools[use.PoolID] {
			return paused(ReasonScopeMismatch, "pool %s occurs more than once in this action", use.PoolID)
		}
		seenPools[use.PoolID] = true
		exp, known := l.Pools[use.PoolID]
		if !known {
			return paused(ReasonPoolExposureUnknown, "current exposure is unknown for pool %s", use.PoolID)
		}
		if exp.Unit != lim.Unit || exp.Scale != lim.Scale {
			return paused(ReasonPoolUnitMismatch, "pool %s is %s at scale %d in the registry; the envelope qualifies %s at scale %d", use.PoolID, exp.Unit, exp.Scale, lim.Unit, lim.Scale)
		}
	}
	if l.InFlight < 0 || l.OwnerUncertainSlots < 0 {
		return paused(ReasonScopeMismatch, "negative exposure counters")
	}
	if l.InFlight >= p.Limits.MaxInFlight {
		return limited(ReasonRouteSlots, "%d operations are in flight; the route is qualified for %d", l.InFlight, p.Limits.MaxInFlight)
	}
	if l.OwnerUncertainSlots >= p.Limits.OwnerUncertainSlots {
		return limited(ReasonOwnerSlots, "the owner's lineage holds %d potentially uncertain slots; the route is qualified for %d per owner", l.OwnerUncertainSlots, p.Limits.OwnerUncertainSlots)
	}
	for _, use := range l.Request {
		lim, exp := limits[use.PoolID], l.Pools[use.PoolID]
		if use.Amount < 0 || exp.Outstanding < 0 || exp.OwnerUncertain < 0 {
			return paused(ReasonScopeMismatch, "negative amounts for pool %s", use.PoolID)
		}
		if use.Amount > lim.MaxPerAction {
			return limited(ReasonPerAction, "pool %s: %d exceeds the qualified %d per action", use.PoolID, use.Amount, lim.MaxPerAction)
		}
		if exp.Outstanding > lim.MaxOutstanding || use.Amount > lim.MaxOutstanding-exp.Outstanding {
			return limited(ReasonOutstanding, "pool %s: %d outstanding plus %d exceeds the qualified %d", use.PoolID, exp.Outstanding, use.Amount, lim.MaxOutstanding)
		}
		// The owner's share: floor(max_outstanding * bps / 10000), in
		// 128-bit arithmetic so the product cannot overflow.
		hi, lo := bits.Mul64(uint64(lim.MaxOutstanding), uint64(lim.OwnerUncertainBPS))
		share, _ := bits.Div64(hi, lo, 10000)
		if uint64(exp.OwnerUncertain) > share || uint64(use.Amount) > share-uint64(exp.OwnerUncertain) {
			return limited(ReasonOwnerHeadroom, "pool %s: the owner's lineage would hold %d potentially uncertain; its share is %d", use.PoolID, exp.OwnerUncertain+use.Amount, share)
		}
	}
	if l.SignalDelayed {
		return Decision{State: Degraded, Reason: ReasonSignalDelayed, Detail: "a freshness signal is late; the last material observation is current",
			Deadline: deadline, DeadlineBound: bound}
	}
	return Decision{State: Admit, Reason: ReasonOK, Deadline: deadline, DeadlineBound: bound}
}

// productionEvidence is the additional evidence a production lane needs: a
// production-qualified claim on customer-staging evidence, a customer
// acceptance receipt this deployment has verified, and a dated, passed,
// current zero-write preflight of this exact route bound through the report.
func productionEvidence(v *Verified, l Local) Decision {
	q := v.Payload.Qualification
	switch {
	case q.ClaimClass != ClaimProduction || q.EvidenceLevel != EnvCustomerStaging:
		return paused(ReasonProductionClaim, "production needs a %s claim on %s evidence; this is %s on %s", ClaimProduction, EnvCustomerStaging, q.ClaimClass, q.EvidenceLevel)
	case q.CustomerAcceptance == nil || l.CustomerAcceptanceSHA256 == "" || *q.CustomerAcceptance != l.CustomerAcceptanceSHA256:
		return paused(ReasonAcceptanceMissing, "no verified customer acceptance receipt matches the envelope")
	case !l.Preflight.Present:
		return paused(ReasonPreflightMissing, "no production preflight is recorded for this route")
	case l.Preflight.Superseded:
		return paused(ReasonPreflightSuperseded, "the production preflight was superseded")
	case l.Preflight.Subject != v.Payload.Subject || l.Preflight.ReportSHA256 != q.SignedReport || l.Preflight.ObservedAt > l.Now || l.Preflight.ObservedAt == 0:
		return paused(ReasonPreflightMismatch, "the production preflight is not a dated observation of this route bound to the signed report")
	case l.Preflight.DestinationWrites != 0:
		return paused(ReasonPreflightWrote, "the production preflight counted %d destination writes; it must be zero", l.Preflight.DestinationWrites)
	case !l.Preflight.Passed:
		return paused(ReasonPreflightFailed, "the production preflight failed")
	}
	return Decision{State: Admit}
}
