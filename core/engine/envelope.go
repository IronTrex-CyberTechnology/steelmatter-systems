package engine

// Qualification Envelope v1 at the admission and dispatch boundary (Module
// 3 Gate 0, QE-1 to QE-3; migration 0051). When Config.Envelope is set the
// route needs a current, trusted envelope: the engine verifies the retained
// head's envelope under local trust and evaluates
// qualification.Decide on facts it reads itself, inside the admission
// transaction and again before the settle worker's first send. The decision
// can only refuse: every other Module 1 check still applies and comes first
// in its own place.
//
// What the facts are in this build:
//
//   - subject and bindings: the deployment's own configuration (Config.Envelope);
//   - the head, revocations and the last observation: the tables of
//     migration 0051, read under a lock on the head row, which publication
//     and revocation also take, so each of them is ordered against an
//     admission;
//   - in flight: this route's dispatches that are not final, other than the
//     operation itself;
//   - an owner's lineage: the operation's mandate (every actor and delegate
//     under one mandate is charged together);
//   - pool exposure: HELD capacity allocations of the pools the operation
//     holds, other than its own.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/anchor"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/assurance/qualification"
)

// EnvelopeConfig turns the envelope gate on for this deployment's route.
type EnvelopeConfig struct {
	// Trust is the locally provisioned issuer trust for envelopes.
	Trust qualification.Trust
	// Subject is this deployment's authenticated route identity.
	Subject qualification.Subject
	// Bindings are the digests of the bytes and documents actually deployed.
	Bindings qualification.Bindings
	// LocalMaxFreshness tightens the signed maximum observation age (0: none).
	LocalMaxFreshness time.Duration
	// CustomerAcceptanceSHA256 and Preflight are the production evidence
	// this deployment has verified and recorded itself.
	CustomerAcceptanceSHA256 string
	Preflight                qualification.Preflight
	// Who may change the route's envelope state through the API. Each list
	// names principal IDs of this tenant; an empty list allows nobody.
	// Publishers (operator principals) publish and revoke. Revokers
	// (operator principals) may only revoke: withdrawing is deliberately
	// open to more people than publishing. Observers (observer principals)
	// record observations of the route.
	Publishers []string
	Revokers   []string
	Observers  []string
}

// MayPublishEnvelope, MayRevokeEnvelope and MayObserveEnvelope report
// whether the principal ID is authorised for the act on this route.
func (c *EnvelopeConfig) MayPublishEnvelope(id string) bool {
	return c != nil && inList(c.Publishers, id)
}

// MayRevokeEnvelope: a publisher or a revoker.
func (c *EnvelopeConfig) MayRevokeEnvelope(id string) bool {
	return c != nil && (inList(c.Publishers, id) || inList(c.Revokers, id))
}

// MayObserveEnvelope: a configured observer identity.
func (c *EnvelopeConfig) MayObserveEnvelope(id string) bool {
	return c != nil && inList(c.Observers, id)
}

func inList(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// Boundaries at which the envelope is evaluated.
const (
	BoundaryAdmission = "admission"
	BoundaryHandoff   = "handoff"
)

// PublishQualification makes compact the current envelope of this route. It
// is a compare-and-swap: expectedGeneration is the head the publisher
// reviewed (0: none). The envelope must verify under local trust, name this
// route, carry a newer generation and not be revoked.
func (e *Engine) PublishQualification(ctx context.Context, tenant, by, compact string, expectedGeneration int64) (*qualification.Verified, error) {
	cfg := e.Cfg.Envelope
	if cfg == nil {
		return nil, fault("SERVICE_UNAVAILABLE", "the envelope gate is not configured on this route")
	}
	v, werr := qualification.VerifyWire(compact, cfg.Trust)
	if werr != nil {
		return nil, fault("FORBIDDEN", "QUALIFICATION_INVALID %s: %s", werr.Code, werr.Detail)
	}
	if v.Payload.Subject != cfg.Subject || v.Payload.Subject.TenantID != tenant {
		return nil, fault("FORBIDDEN", "QUALIFICATION_INVALID %s: the envelope qualifies another route", qualification.ReasonScopeMismatch)
	}
	route := cfg.Subject.RouteID
	err := e.inTx(ctx, "", func(tx pgx.Tx) error {
		var current int64
		err := tx.QueryRow(ctx, `SELECT generation FROM steelmatter.qualification_heads WHERE tenant_id = $1 AND route_id = $2 FOR UPDATE`, tenant, route).Scan(&current)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if current != expectedGeneration {
			return fault("REVISION_STALE", "the route's head is at generation %d, not the reviewed %d; publication aborted", current, expectedGeneration)
		}
		// The same generation and payload may be published again: it
		// repeats the witness record after a restore or a lost append and
		// changes nothing else.
		var currentDigest string
		if current > 0 {
			if err := tx.QueryRow(ctx, `SELECT payload_sha256 FROM steelmatter.qualification_heads WHERE tenant_id = $1 AND route_id = $2`, tenant, route).Scan(&currentDigest); err != nil {
				return err
			}
		}
		if v.Payload.Generation < current || (v.Payload.Generation == current && v.PayloadDigest != currentDigest) {
			return fault("REVISION_STALE", "generation %d does not supersede the head's %d", v.Payload.Generation, current)
		}
		rev, err := loadRevocations(ctx, tx, tenant)
		if err != nil {
			return err
		}
		l := qualification.Local{Subject: cfg.Subject, Bindings: v.Payload.Bindings, ClockTrusted: true, Now: v.Payload.NotBefore,
			Head: qualification.Head{Known: true, Generation: v.Payload.Generation, PayloadDigest: v.PayloadDigest}, Revocations: rev}
		if d := qualification.Decide(v, l); d.Reason == qualification.ReasonEnvelopeRevoked || d.Reason == qualification.ReasonArtifactRevoked || d.Reason == qualification.ReasonKeyRevoked {
			return fault("FORBIDDEN", "QUALIFICATION_INVALID %s: %s", d.Reason, d.Detail)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.qualification_heads (tenant_id, route_id, generation, payload_sha256, envelope_jws, published_by)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (tenant_id, route_id) DO UPDATE SET generation = EXCLUDED.generation, payload_sha256 = EXCLUDED.payload_sha256,
			envelope_jws = EXCLUDED.envelope_jws, published_by = EXCLUDED.published_by, published_at = clock_timestamp()`,
			tenant, route, v.Payload.Generation, v.PayloadDigest, compact, by); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO steelmatter.qualification_head_history (tenant_id, route_id, generation, payload_sha256, envelope_jws, published_by)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (tenant_id, route_id, generation) DO NOTHING`, tenant, route, v.Payload.Generation, v.PayloadDigest, compact, by); err != nil {
			return err
		}
		// The independent witness, before the primary commits: a head the
		// witness lacks is never the current head.
		if e.Anchor != nil {
			if _, err := e.Anchor.Append(ctx, anchor.QualificationHead, tenant, anchor.QualificationHeadRef(route), anchor.QualificationHeadRecord{
				Tenant: tenant, RouteID: route, Generation: v.Payload.Generation, PayloadSHA256: v.PayloadDigest, PublishedBy: by}, 0); err != nil {
				return dependency("recovery anchor", err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return v, nil
}

// EnvelopeStatus is the route's envelope state as stored (operator view).
type EnvelopeStatus struct {
	Subject       qualification.Subject     `json:"subject"`
	HeadPublished bool                      `json:"head_published"`
	Generation    int64                     `json:"generation,omitempty"`
	PayloadSHA256 string                    `json:"payload_sha256,omitempty"`
	PublishedBy   string                    `json:"published_by,omitempty"`
	WireValid     bool                      `json:"wire_valid"`
	WireError     string                    `json:"wire_error,omitempty"`
	ExpiresAt     int64                     `json:"expires_at,omitempty"`
	Revocations   qualification.Revocations `json:"revocations"`
	Observation   qualification.Observation `json:"observation"`
	SignalDelayed bool                      `json:"signal_delayed"`
	Witnessed     *anchorHeadView           `json:"witnessed_head,omitempty"`
}

type anchorHeadView struct {
	Generation    int64  `json:"generation"`
	PayloadSHA256 string `json:"payload_sha256"`
}

// QualificationEnvelopeStatus reads the stored head, revocations and last
// observation of this route, and the witnessed head when an anchor is
// configured. It decides nothing: the decision is taken per operation.
func (e *Engine) QualificationEnvelopeStatus(ctx context.Context, tenant string) (*EnvelopeStatus, error) {
	cfg := e.Cfg.Envelope
	if cfg == nil {
		return nil, fault("SERVICE_UNAVAILABLE", "the envelope gate is not configured on this route")
	}
	s := &EnvelopeStatus{Subject: cfg.Subject}
	var compact string
	err := e.Pool.QueryRow(ctx, `SELECT generation, payload_sha256, envelope_jws, published_by FROM steelmatter.qualification_heads WHERE tenant_id = $1 AND route_id = $2`,
		tenant, cfg.Subject.RouteID).Scan(&s.Generation, &s.PayloadSHA256, &compact, &s.PublishedBy)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return nil, unavailable(err)
	default:
		s.HeadPublished = true
		if v, werr := qualification.VerifyWire(compact, cfg.Trust); werr != nil {
			s.WireError = werr.Error()
		} else {
			s.WireValid, s.ExpiresAt = true, v.Payload.ExpiresAt
		}
	}
	if s.Revocations, err = loadRevocations(ctx, e.Pool, tenant); err != nil {
		return nil, unavailable(err)
	}
	if s.Observation, s.SignalDelayed, err = loadObservation(ctx, e.Pool, tenant, cfg.Subject); err != nil {
		return nil, unavailable(err)
	}
	if e.Anchor != nil {
		w, err := e.witnessedQualification(ctx, tenant, cfg.Subject.RouteID, &s.Revocations)
		if err != nil {
			return nil, dependency("recovery anchor", err)
		}
		if w != nil {
			s.Witnessed = &anchorHeadView{Generation: w.Generation, PayloadSHA256: w.PayloadSHA256}
		}
	}
	return s, nil
}

// Revocation kinds.
const (
	RevokeEnvelope = "ENVELOPE" // a canonical payload digest
	RevokeArtifact = "ARTIFACT" // a bound M1, M2 or connector artifact digest
	RevokeKey      = "KEY"      // a signing key's thumbprint
)

// RevokeQualification records a revocation. It takes the lock on every head
// of the tenant first, so it is ordered against each admission and
// handoff decision: one that read the head earlier completed before it; one
// that reads it later sees the revocation. Idempotent.
func (e *Engine) RevokeQualification(ctx context.Context, tenant, by, kind, value, reason string) error {
	if kind != RevokeEnvelope && kind != RevokeArtifact && kind != RevokeKey || value == "" || by == "" || reason == "" {
		return fault("SCHEMA_VIOLATION", "a revocation needs a kind (ENVELOPE, ARTIFACT or KEY), a value, who and why")
	}
	return e.inTx(ctx, "", func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM steelmatter.qualification_heads WHERE tenant_id = $1 ORDER BY route_id FOR UPDATE`, tenant); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO steelmatter.qualification_revocations (tenant_id, kind, value, reason, revoked_by) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, kind, value) DO NOTHING`, tenant, kind, value, reason, by); err != nil {
			return err
		}
		if e.Anchor != nil {
			if _, err := e.Anchor.Append(ctx, anchor.QualificationRevocation, tenant, anchor.QualificationRevocationsRef, anchor.QualificationRevocationRecord{
				Tenant: tenant, Kind: kind, Value: value, Reason: reason, RevokedBy: by}, 0); err != nil {
				return dependency("recovery anchor", err)
			}
		}
		return nil
	})
}

// RecordQualificationObservation offers an authenticated observer
// observation of this route. It is accepted only if it advances the stored
// one (qualification.AdvanceObservation): a replayed or older observation
// changes nothing. It reports whether it was accepted.
func (e *Engine) RecordQualificationObservation(ctx context.Context, tenant, source string, o qualification.Observation, signalDelayed bool) (bool, error) {
	cfg := e.Cfg.Envelope
	if cfg == nil {
		return false, fault("SERVICE_UNAVAILABLE", "the envelope gate is not configured on this route")
	}
	if o.Subject != cfg.Subject || source == "" {
		return false, fault("FORBIDDEN", "the observation is for another route or has no source")
	}
	accepted := false
	err := e.inTx(ctx, "", func(tx pgx.Tx) error {
		accepted = false
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1 || '/qualification-observation/' || $2))`, tenant, cfg.Subject.RouteID); err != nil {
			return err
		}
		prev, _, err := loadObservation(ctx, tx, tenant, cfg.Subject)
		if err != nil {
			return err
		}
		next, ok := qualification.AdvanceObservation(prev, o)
		if !ok {
			return nil
		}
		accepted = true
		_, err = tx.Exec(ctx, `INSERT INTO steelmatter.qualification_observations (tenant_id, route_id, generation, sequence, observed_at, mandatory_failed, signal_delayed, source)
			VALUES ($1, $2, $3, $4, to_timestamp($5), $6, $7, $8) ON CONFLICT (tenant_id, route_id) DO UPDATE SET generation = EXCLUDED.generation, sequence = EXCLUDED.sequence,
			observed_at = EXCLUDED.observed_at, mandatory_failed = EXCLUDED.mandatory_failed, signal_delayed = EXCLUDED.signal_delayed, source = EXCLUDED.source, recorded_at = clock_timestamp()`,
			tenant, cfg.Subject.RouteID, next.Generation, next.Sequence, next.ObservedAt, next.MandatoryFailed, signalDelayed, source)
		return err
	})
	return accepted, err
}

func loadRevocations(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, tenant string) (qualification.Revocations, error) {
	r := qualification.Revocations{}
	rows, err := q.Query(ctx, `SELECT kind, value FROM steelmatter.qualification_revocations WHERE tenant_id = $1`, tenant)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, value string
		if err := rows.Scan(&kind, &value); err != nil {
			return r, err
		}
		switch kind {
		case RevokeEnvelope:
			r.PayloadDigests = append(r.PayloadDigests, value)
		case RevokeArtifact:
			r.ArtifactSHA256 = append(r.ArtifactSHA256, value)
		case RevokeKey:
			r.KeyIDs = append(r.KeyIDs, value)
		}
	}
	r.Known = rows.Err() == nil
	return r, rows.Err()
}

func loadObservation(ctx context.Context, q querier, tenant string, subject qualification.Subject) (qualification.Observation, bool, error) {
	o := qualification.Observation{Subject: subject}
	var delayed bool
	var at float64
	err := q.QueryRow(ctx, `SELECT generation, sequence, extract(epoch FROM observed_at)::double precision, mandatory_failed, signal_delayed
		FROM steelmatter.qualification_observations WHERE tenant_id = $1 AND route_id = $2`, tenant, subject.RouteID).Scan(&o.Generation, &o.Sequence, &at, &o.MandatoryFailed, &delayed)
	if errors.Is(err, pgx.ErrNoRows) {
		return qualification.Observation{}, false, nil
	}
	if err != nil {
		return qualification.Observation{}, false, err
	}
	o.Present, o.ObservedAt = true, int64(at)
	return o, delayed, nil
}

// witnessedQualification reads the route's newest witnessed head (nil: none)
// and adds every witnessed revocation of the tenant to rev.
func (e *Engine) witnessedQualification(ctx context.Context, tenant, route string, rev *qualification.Revocations) (*anchor.QualificationHeadRecord, error) {
	heads, err := e.Anchor.RecordsFor(ctx, tenant, anchor.QualificationHeadRef(route))
	if err != nil {
		return nil, err
	}
	var newest *anchor.QualificationHeadRecord
	for _, r := range heads {
		if r.Type != anchor.QualificationHead {
			continue
		}
		var h anchor.QualificationHeadRecord
		if err := json.Unmarshal(r.Payload, &h); err != nil {
			return nil, err
		}
		if newest == nil || h.Generation >= newest.Generation {
			newest = &h
		}
	}
	revs, err := e.Anchor.RecordsFor(ctx, tenant, anchor.QualificationRevocationsRef)
	if err != nil {
		return nil, err
	}
	for _, r := range revs {
		if r.Type != anchor.QualificationRevocation {
			continue
		}
		var x anchor.QualificationRevocationRecord
		if err := json.Unmarshal(r.Payload, &x); err != nil {
			return nil, err
		}
		switch x.Kind {
		case RevokeEnvelope:
			rev.PayloadDigests = append(rev.PayloadDigests, x.Value)
		case RevokeArtifact:
			rev.ArtifactSHA256 = append(rev.ArtifactSHA256, x.Value)
		case RevokeKey:
			rev.KeyIDs = append(rev.KeyIDs, x.Value)
		}
	}
	return newest, nil
}

// envelopeQuerier is a transaction or the pool.
type envelopeQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

// envelopeDecision evaluates the envelope for one operation at a boundary.
// q is the admission transaction (the head row is share-locked until it
// ends) or the pool. It returns the decision and the verified envelope (nil
// when there is no usable head, which is a PAUSED decision).
func (e *Engine) envelopeDecision(ctx context.Context, q envelopeQuerier, lock bool, tenant, mandateID, opRef string) (qualification.Decision, *qualification.Verified, error) {
	cfg := e.Cfg.Envelope
	paused := func(reason, detail string) (qualification.Decision, *qualification.Verified, error) {
		return qualification.Decision{State: qualification.Paused, Reason: reason, Detail: detail}, nil, nil
	}
	mode := ""
	if lock {
		// Admissions for this route read exposure before inserting their dispatch.
		// Serialize those reads so the next admission sees the committed slot.
		mode = " FOR UPDATE"
	}
	var compact, headDigest string
	var headGen int64
	err := q.QueryRow(ctx, `SELECT generation, payload_sha256, envelope_jws FROM steelmatter.qualification_heads WHERE tenant_id = $1 AND route_id = $2`+mode,
		tenant, cfg.Subject.RouteID).Scan(&headGen, &headDigest, &compact)
	if errors.Is(err, pgx.ErrNoRows) {
		return paused(qualification.ReasonHeadUnknown, "no envelope has been published for this route")
	}
	if err != nil {
		return qualification.Decision{}, nil, err
	}
	v, werr := qualification.VerifyWire(compact, cfg.Trust)
	if werr != nil {
		return paused(werr.Code, "the head's envelope does not verify under local trust: "+werr.Detail)
	}
	l := qualification.Local{Subject: cfg.Subject, Bindings: cfg.Bindings, ClockTrusted: e.checkAnchorClock(ctx) == nil,
		Head: qualification.Head{Known: true, Generation: headGen, PayloadDigest: headDigest}, LocalMaxFreshnessSeconds: int64(cfg.LocalMaxFreshness / time.Second),
		CustomerAcceptanceSHA256: cfg.CustomerAcceptanceSHA256, Preflight: cfg.Preflight, Pools: map[string]qualification.PoolExposure{}}
	var now float64
	if err := q.QueryRow(ctx, `SELECT extract(epoch FROM clock_timestamp())::double precision`).Scan(&now); err != nil {
		return qualification.Decision{}, nil, err
	}
	l.Now = int64(now)
	if l.Revocations, err = loadRevocations(ctx, q, tenant); err != nil {
		return qualification.Decision{}, nil, err
	}
	// With a recovery anchor the witness decides what is current: the
	// primary's head must be the newest head the witness holds, and every
	// witnessed revocation applies even if the primary no longer has it. A
	// restored primary therefore cannot bring back an older head or drop a
	// revocation. An unreadable witness leaves the state unknown.
	if e.Anchor != nil {
		witnessed, werr := e.witnessedQualification(ctx, tenant, cfg.Subject.RouteID, &l.Revocations)
		switch {
		case werr != nil:
			l.Head.Known, l.Revocations.Known = false, false
		case witnessed == nil:
			return paused(qualification.ReasonHeadUnknown, "the independent witness holds no head for this route; publish the current envelope again")
		case witnessed.Generation != headGen || witnessed.PayloadSHA256 != headDigest:
			return paused(qualification.ReasonHeadUnknown, fmt.Sprintf("the independent witness holds generation %d for this route and this database holds %d: the database is older or was restored; publish the current envelope again",
				witnessed.Generation, headGen))
		}
	}
	if l.Observation, l.SignalDelayed, err = loadObservation(ctx, q, tenant, cfg.Subject); err != nil {
		return qualification.Decision{}, nil, err
	}
	// Charge all mandates belonging to this tenant's owner to the same limits.
	var ownerPrincipal string
	if err := q.QueryRow(ctx, `SELECT owner_principal FROM steelmatter.mandates
		WHERE tenant_id = $1 AND mandate_id = $2`, tenant, mandateID).Scan(&ownerPrincipal); err != nil {
		return qualification.Decision{}, nil, err
	}
	if err := q.QueryRow(ctx, `SELECT count(*),
			count(*) FILTER (WHERE m.owner_principal IS NULL OR m.owner_principal = $3)
		FROM steelmatter.dispatches d LEFT JOIN steelmatter.mandates m
			ON m.tenant_id = d.tenant_id AND m.mandate_id = d.mandate_id
		WHERE d.tenant_id = $1 AND d.op_ref <> $2 AND d.status IN ('PENDING', 'UNRESOLVED', 'HELD', 'MISMATCH')`,
		tenant, opRef, ownerPrincipal).Scan(&l.InFlight, &l.OwnerUncertainSlots); err != nil {
		return qualification.Decision{}, nil, err
	}
	limits := map[string]qualification.PoolLimit{}
	for _, pl := range v.Payload.Limits.Pools {
		limits[pl.PoolID] = pl
	}
	rows, err := q.Query(ctx, `SELECT a.pool_id, p.unit, a.quantity,
			COALESCE((SELECT sum(o.quantity) FROM steelmatter.resource_allocations o WHERE o.tenant_id = a.tenant_id AND o.pool_id = a.pool_id AND o.state = 'HELD' AND o.op_ref <> a.op_ref), 0),
			COALESCE((SELECT sum(o.quantity) FROM steelmatter.resource_allocations o LEFT JOIN steelmatter.issuances i ON i.tenant_id = o.tenant_id AND i.operation_id = o.op_ref
				LEFT JOIN steelmatter.mandates m ON m.tenant_id = i.tenant_id AND m.mandate_id = i.mandate_id
				WHERE o.tenant_id = a.tenant_id AND o.pool_id = a.pool_id AND o.state = 'HELD' AND o.op_ref <> a.op_ref AND (m.owner_principal IS NULL OR m.owner_principal = $3)), 0)
		FROM steelmatter.resource_allocations a JOIN steelmatter.resource_pools p ON p.tenant_id = a.tenant_id AND p.pool_id = a.pool_id
		WHERE a.tenant_id = $1 AND a.op_ref = $2 AND p.kind = 'CAPACITY' ORDER BY a.pool_id`, tenant, opRef, ownerPrincipal)
	if err != nil {
		return qualification.Decision{}, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var pool, unit string
		var amount, outstanding, owner int64
		if err := rows.Scan(&pool, &unit, &amount, &outstanding, &owner); err != nil {
			return qualification.Decision{}, nil, err
		}
		// The pool registry has a unit and no scale of its own: the scale
		// is taken as qualified when the unit matches.
		exp := qualification.PoolExposure{Unit: unit, Outstanding: outstanding, OwnerUncertain: owner}
		if lim, ok := limits[pool]; ok && lim.Unit == unit {
			exp.Scale = lim.Scale
		}
		l.Pools[pool] = exp
		l.Request = append(l.Request, qualification.PoolUse{PoolID: pool, Amount: amount})
	}
	if err := rows.Err(); err != nil {
		return qualification.Decision{}, nil, err
	}
	return qualification.Decide(v, l), v, nil
}

// envelopeAdmission is the admission-boundary gate, inside the admission
// transaction. An admitted operation is bound to the generation evaluated.
func (e *Engine) envelopeAdmission(ctx context.Context, tx pgx.Tx, tenant, mandateID, opRef string) error {
	if e.Cfg.Envelope == nil {
		return nil
	}
	d, v, err := e.envelopeDecision(ctx, tx, true, tenant, mandateID, opRef)
	if err != nil {
		return err
	}
	switch d.State {
	case qualification.Admit, qualification.Degraded:
		_, err := tx.Exec(ctx, `INSERT INTO steelmatter.qualification_decisions (tenant_id, op_ref, boundary, generation, payload_sha256, state, reason)
			VALUES ($1, $2, 'admission', $3, $4, $5, $6) ON CONFLICT (tenant_id, op_ref, boundary) DO UPDATE SET generation = EXCLUDED.generation,
			payload_sha256 = EXCLUDED.payload_sha256, state = EXCLUDED.state, reason = EXCLUDED.reason, decided_at = clock_timestamp()`,
			tenant, opRef, v.Payload.Generation, v.PayloadDigest, string(d.State), d.Reason)
		return err
	case qualification.WaitOrDeny:
		return fault("CAPACITY_EXHAUSTED", "QUALIFICATION_LIMIT %s: %s; nothing was admitted", d.Reason, d.Detail)
	default:
		return fault("FORBIDDEN", "QUALIFICATION_PAUSED %s: %s; nothing was admitted", d.Reason, d.Detail)
	}
}

// envelopeHandoff is the dispatch-boundary recheck before the settle
// worker's first send. It reports whether the send may go ahead: the
// current decision must admit, under the generation the admission was bound
// to. A refusal leaves the operation to lookup and fence only, and the
// exposure held.
func (e *Engine) envelopeHandoff(ctx context.Context, tenant, mandateID, opRef string) (bool, error) {
	if e.Cfg.Envelope == nil {
		return true, nil
	}
	d, v, err := e.envelopeDecision(ctx, e.Pool, false, tenant, mandateID, opRef)
	if err != nil {
		return false, classify(err)
	}
	state, reason := d.State, d.Reason
	var gen int64
	var digest string
	if v != nil {
		gen, digest = v.Payload.Generation, v.PayloadDigest
		var bound int64
		err := e.Pool.QueryRow(ctx, `SELECT generation FROM steelmatter.qualification_decisions WHERE tenant_id = $1 AND op_ref = $2 AND boundary = 'admission'`, tenant, opRef).Scan(&bound)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			state, reason = qualification.Paused, "ADMISSION_NOT_BOUND_TO_A_GENERATION"
		case err != nil:
			return false, classify(err)
		case bound != gen && (state == qualification.Admit || state == qualification.Degraded):
			state, reason = qualification.Paused, "GENERATION_CHANGED_SINCE_ADMISSION"
		}
	}
	// The operation's own slot is already counted against the route at
	// admission; a full route does not stop the handoff of admitted work.
	if state == qualification.WaitOrDeny {
		state = qualification.Admit
	}
	if _, err := e.Pool.Exec(ctx, `INSERT INTO steelmatter.qualification_decisions (tenant_id, op_ref, boundary, generation, payload_sha256, state, reason)
		VALUES ($1, $2, 'handoff', $3, $4, $5, $6) ON CONFLICT (tenant_id, op_ref, boundary) DO UPDATE SET generation = EXCLUDED.generation,
		payload_sha256 = EXCLUDED.payload_sha256, state = EXCLUDED.state, reason = EXCLUDED.reason, decided_at = clock_timestamp()`,
		tenant, opRef, gen, digest, string(state), reason); err != nil {
		return false, classify(err)
	}
	return state == qualification.Admit || state == qualification.Degraded, nil
}

// DatabaseNow is the database clock, the one every envelope decision uses.
func (e *Engine) DatabaseNow(ctx context.Context) (time.Time, error) {
	var at time.Time
	if err := e.Pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		return time.Time{}, unavailable(err)
	}
	return at.UTC(), nil
}
