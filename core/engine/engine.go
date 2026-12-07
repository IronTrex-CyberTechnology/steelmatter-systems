// Package engine implements the engine's transactional operations: mandates,
// trusted instructions, amendments, reservations, signed permits, atomic
// admission, cleanup, recovery and the outbox.
//
// Every mutation locks in the global order (docs/contracts/I02-contract.md §8):
//
//	mandates → instructions → action_revisions → issuances → target.suppliers
//
// and rechecks time with clock_timestamp() after the locks. No external call
// (including signing) happens inside a mutation transaction, with one
// deliberate exception for R1 recovery: the append to the recovery anchor,
// which must be durable before the engine commits a dispatch intent or a
// destination outcome. The anchor never calls back into the engine, so its
// stream-head lock cannot form a cycle with the engine's locks.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/anchor"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/keys"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/observer"
)

// Config holds engine settings.
type Config struct {
	// Audience is this destination adapter's audience. Admission rejects
	// permits and actions for any other audience (T06).
	Audience string
	// AdapterID names the synthetic target in results.
	AdapterID string
	// PermitTTL is the permit lifetime, at most 5 minutes; whole seconds.
	PermitTTL time.Duration
	// MaxClockSkew is the allowed app-vs-database clock difference; larger
	// skew blocks issuance and admission (CLOCK_UNHEALTHY).
	MaxClockSkew time.Duration
	// MaxAttempts bounds database retries on serialization/deadlock errors.
	MaxAttempts int
	// RecoveryAge is how old an unsigned issuance must be before the recovery
	// worker signs it (avoids racing an in-flight evaluation).
	RecoveryAge time.Duration
	// RestoreGrace is how old an anchor record must be before the restore
	// check compares it with the engine database, so a dispatch or outcome
	// that is between its anchor append and its engine commit is never
	// mistaken for a restore.
	RestoreGrace time.Duration
	// SendGrace is how long after its send started a PENDING operation is
	// presumed still on the wire: within it a settler that finds nothing at
	// the destination neither sends nor fences (the sender's create may be
	// about to arrive). It must exceed the connector's request timeout.
	// Zero means DefaultSendGrace.
	SendGrace time.Duration
	// ConsistencyWindow is the destination's declared minimum
	// read-after-write consistency window for this route (Gate 0, G0-3):
	// how long after a request was handed off a reading of the destination
	// may still miss its effect. A no-effect release (FENCED) waits until it
	// has passed since the operation's handoff, however positive the block
	// proof is; until then the exposure stays held and the fence is retried.
	// Zero declares a destination whose readings are consistent at once. A
	// not-found reading alone never releases, inside or outside the window.
	ConsistencyWindow time.Duration
	// Envelope, when set, requires a current Qualification Envelope for
	// this route at admission and again at handoff (envelope.go). Nil keeps
	// the route outside envelope enforcement.
	Envelope *EnvelopeConfig
	// RequireSession makes this route refuse an evaluation that names no
	// host session (Module 1 host and session context). SessionDenyLabels
	// are the session labels under which no permit is issued or admitted.
	RequireSession    bool
	SessionDenyLabels []string
	// Version is the build version reported by the adapter assurance endpoint.
	Version string
	// CompanyRef is the destination company R1 dispatches order for (one
	// company per deployment, D7). It is the engine's mapping key, not an
	// Odoo ID; the connector maps it. Dispatch refuses when it is empty.
	CompanyRef string
	// RequireRecoveryAnchor refuses R1 writes when the independent anchor is
	// missing. Real connector deployments enable this; unanchored stubs are
	// permitted only for isolated mechanism tests.
	RequireRecoveryAnchor bool
	// Tenant is the one tenant an R1 deployment serves (R1 decision 6). When
	// set, dispatch, settle, findings, repairs and the recovery endpoints
	// refuse principals of any other tenant. R1 serve requires it.
	Tenant string
	// ObserveOnly runs an R1 deployment without purchasing (R1 decision 10):
	// dispatch is refused and nothing is ever sent to the destination, while
	// the observer, coverage reports, the restore check and the recovery
	// endpoints keep running against it.
	ObserveOnly bool
	// Kinds names the action kinds this deployment may execute (Module 1
	// §5E). Empty means the purchase kind only. A kind is executable only
	// when named here and a connector for it is configured; accepting a
	// kind string in a request never adds a route.
	Kinds []string
	// Offline configures delegated-worker sub-permits (build specification
	// B09). The zero value keeps them off: no sub-permit is issued and no
	// use record is reconciled.
	Offline OfflineConfig
	// Escalation configures the DigiAuth escalation gate before dispatch
	// (*EscalationConfig in escalations.go, where the build carries it).
	// Nil keeps every dispatch on the existing path with no escalation.
	Escalation EscalationPolicy
}

// OfflineConfig is the explicit configuration of offline sub-permits. A
// build without the sub-permit implementation ignores it.
type OfflineConfig struct {
	// Enabled turns sub-permits on for this deployment.
	Enabled bool
	// Kinds are the action kinds whose route declares offline_allowed.
	// Every other kind requires online admission.
	Kinds []string
	// MaxLifetime bounds a sub-permit's lifetime and so the stale-authority
	// window after a revocation or an epoch change.
	MaxLifetime time.Duration
	// ClockTolerance is the allowed difference between a holder's clock and
	// the database clock when a use record's time is checked.
	ClockTolerance time.Duration
	// ReconcileGrace is how long after expiry a use record is still
	// accepted for reconciliation; unused budget is held until then.
	ReconcileGrace time.Duration
}

// ServesTenant refuses a tenant other than the one this deployment serves.
func (e *Engine) ServesTenant(tenant string) error {
	if e.Cfg.Tenant != "" && tenant != e.Cfg.Tenant {
		return fault("FORBIDDEN", "this deployment serves one tenant; %s is not it", tenant)
	}
	return nil
}

// DefaultConfig returns the R0 defaults.
func DefaultConfig() Config {
	return Config{
		Audience:     "synthetic-procurement",
		AdapterID:    "synthetic-procurement",
		PermitTTL:    5 * time.Minute,
		MaxClockSkew: 2 * time.Second,
		MaxAttempts:  3,
		RecoveryAge:  10 * time.Second,
		RestoreGrace: time.Minute,
		SendGrace:    DefaultSendGrace,
		Version:      "dev",
		CompanyRef:   "synthetic-company",
	}
}

// Engine is the transactional core. It uses only the executor database role.
type Engine struct {
	Pool    *pgxpool.Pool
	Trust   *keys.TrustStore
	Signers map[string]contract.Signer // JWS typ → signer
	Cfg     Config
	// Now is the application clock, compared with the database clock.
	Now func() time.Time
	// limitsSQL is the per-server SET LOCAL statement (see limits).
	limitsOnce sync.Once
	limitsSQL  string
	// Observer performs read-only readback (nil disables observation).
	Observer *observer.Observer
	// Connector is the R1 destination connector (D1). Nil disables R1
	// settlement in the workers and the readiness check before dispatch.
	Connector connector.Connector
	// Anchor is the recovery anchor (D5 v3); set it with UseAnchor. Nil keeps
	// R1 working without restore protection (tests and local development).
	Anchor *anchor.Client
	// AnchorClock reads the recovery anchor's clock; nil uses Anchor.Now.
	// Tests replace it to simulate a skewed anchor.
	AnchorClock func(context.Context) (time.Time, error)
	// anchorGen is the anchor write generation this engine dispatches under.
	anchorGen atomic.Int64
	// Installed before startup when this deployment uses a separate recovery journal.
	recoveryWriteCheck atomic.Pointer[func(context.Context, pgx.Tx, string) error]
	// RepairReviewers and RepairConfirmers are the principal IDs allowed to
	// review and confirm HELD repairs (D5 decision).
	RepairReviewers, RepairConfirmers []string
	// cursorSecret authenticates list cursors (readmodels.go); generated once
	// per process, never persisted or exported.
	cursorSecret []byte
	cursorOnce   sync.Once
	// fence is the worker-lease fence (Module 1 B08). Nil is the supported
	// single-writer topology: nothing is leased and nothing below changes.
	fence workerFence
	// drift is the Wave 2 last-write-path guard (settle.go lastWriteGuard,
	// installed with UseDriftGuard where the build carries it). Nil keeps
	// settlement exactly as without it.
	drift lastWriteGuard
}

// EscalationPolicy is the deployment's escalation policy as the engine
// configuration carries it. Its one implementation is *EscalationConfig
// (escalations.go). A build without the DigiAuth bridge has none, so its
// configuration is always nil and nothing is escalated.
type EscalationPolicy interface{ escalationPolicy() }

// workerFence is the worker-lease implementation. A build without it, or a
// deployment that has not enabled it, runs single-writer.
type workerFence interface {
	// hold acquires or renews, in one transaction and in sorted order, the
	// lease of every partition the operation draws on, and returns the
	// fencing tokens. It refuses when another worker holds a live lease.
	hold(ctx context.Context, tenant, mandateID, opRef, purpose string) (any, error)
	// verify compares those tokens inside the transaction that records the
	// admission or outcome, after the mandate lock, and refuses a worker
	// whose lease was lost, taken over or has expired by database time.
	verify(ctx context.Context, tx pgx.Tx, tenant, mandateID, opRef, purpose string, grant any) error
}

// Purposes of a lease check.
const (
	leaseAdmit  = "ADMIT"
	leaseSettle = "SETTLE"
)

// leaseRefusal marks a refusal by the worker-lease fence. It carries a Fault,
// so callers that map faults to responses need no change.
type leaseRefusal struct{ f *Fault }

func (l *leaseRefusal) Error() string { return l.f.Error() }
func (l *leaseRefusal) Unwrap() error { return l.f }

// isLeaseRefusal reports whether err is a worker-lease refusal: this worker
// does not hold the partition now. It is not a fault of the operation.
func isLeaseRefusal(err error) bool {
	var l *leaseRefusal
	return errors.As(err, &l)
}

func (e *Engine) holdLease(ctx context.Context, tenant, mandateID, opRef, purpose string) (any, error) {
	if e.fence == nil {
		return nil, nil
	}
	return e.fence.hold(ctx, tenant, mandateID, opRef, purpose)
}

func (e *Engine) verifyLease(ctx context.Context, tx pgx.Tx, tenant, mandateID, opRef, purpose string, grant any) error {
	if e.fence == nil {
		return nil
	}
	return e.fence.verify(ctx, tx, tenant, mandateID, opRef, purpose, grant)
}

// New validates the configuration and returns an Engine.
func New(pool *pgxpool.Pool, trust *keys.TrustStore, signers map[string]contract.Signer, cfg Config) (*Engine, error) {
	if cfg.PermitTTL <= 0 || cfg.PermitTTL > contract.MaxPermitLifetime || cfg.PermitTTL%time.Second != 0 {
		return nil, fmt.Errorf("permit TTL %s must be whole seconds in (0, 5m]", cfg.PermitTTL)
	}
	if cfg.MaxAttempts < 1 || cfg.MaxAttempts > 3 {
		return nil, errors.New("max attempts must be 1..3")
	}
	if _, ok := signers["SM-OBSERVATION+JWS"]; ok {
		return nil, errors.New("the observation key must not be given to the engine (use contract.SplitObserver)")
	}
	for _, typ := range []string{"SM-MANDATE+JWS", "SM-PERMIT+JWS", "SM-EXECUTION+JWS"} {
		s, ok := signers[typ]
		if !ok {
			return nil, fmt.Errorf("no signing key for %s", typ)
		}
		if k, ok := trust.Lookup(s.Kid); !ok || !k.Allows(typ) {
			return nil, fmt.Errorf("signing key for %s is not trusted for it", typ)
		}
	}
	return &Engine{Pool: pool, Trust: trust, Signers: signers, Cfg: cfg, Now: time.Now}, nil
}

// Fault is a client-visible failure with a stable code from core/httpapi.
type Fault struct {
	Code        string
	Message     string
	OperationID string
}

func (f *Fault) Error() string { return f.Code + ": " + f.Message }

// PublicMessage is the message a client may see (the readiness endpoint
// reports it, NEW-QA-04).
func (f *Fault) PublicMessage() string { return f.Message }

func fault(code, format string, a ...any) *Fault {
	return &Fault{Code: code, Message: fmt.Sprintf(format, a...)}
}

// AsFault returns the Fault in err, if any.
func AsFault(err error) (*Fault, bool) {
	var f *Fault
	ok := errors.As(err, &f)
	return f, ok
}

// newID returns prefix-<24 hex>, matching the Identifier pattern.
func newID(prefix string) string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	return prefix + "-" + hex.EncodeToString(b)
}

// RetryBackoff is the wait before attempt 2 and attempt 3 of a transaction
// that failed with a serialization failure (40001) or deadlock (40P01).
// See docs/contracts/I02-contract.md §8 and TestRetryBackoffSpecification.
var RetryBackoff = []time.Duration{10 * time.Millisecond, 50 * time.Millisecond}

// txLimits bounds every mutation transaction: the whole transaction, each
// statement and idle time (document 02 limits). transaction_timeout exists
// from PostgreSQL 17 (the pinned version); on an older server the engine
// keeps the statement and idle limits, warns once, and TxBudget still bounds
// the whole call from the client side.
var txLimits = `SET LOCAL transaction_timeout = '30s'; SET LOCAL statement_timeout = '30s'; SET LOCAL idle_in_transaction_session_timeout = '30s'`

const txLimitsWithoutTransactionTimeout = `SET LOCAL statement_timeout = '30s'; SET LOCAL idle_in_transaction_session_timeout = '30s'`

// limits returns the SET LOCAL statement for this server, detected once.
func (e *Engine) limits(ctx context.Context) string {
	e.limitsOnce.Do(func() {
		e.limitsSQL = txLimits
		var version int
		if err := e.Pool.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version); err != nil {
			slog.Warn("engine: could not read the server version; assuming the pinned PostgreSQL 17", "err", err)
			return
		}
		if version < 170000 {
			e.limitsSQL = txLimitsWithoutTransactionTimeout
			slog.Warn("engine: PostgreSQL below 17 has no transaction_timeout; statement and idle limits apply and TxBudget bounds the call", "server_version_num", version, "pinned", "17.10")
		}
	})
	return e.limitsSQL
}

// TxBudget bounds one inTx call including retries, so the whole request
// stays under the HTTP write timeout. Each attempt is also bounded to 30 s
// by PostgreSQL's transaction_timeout.
const TxBudget = 30 * time.Second

// inTx runs fn in a READ COMMITTED transaction. Serialization failures and
// deadlocks are retried up to Cfg.MaxAttempts in total; fn must reuse any
// business IDs generated before the call. A Fault returned by fn rolls back
// and is returned unchanged. opID must be an operation ID that already
// exists (or "" if none), because it is returned for lookup.
func (e *Engine) inTx(ctx context.Context, opID string, fn func(tx pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, TxBudget)
	defer cancel()
	backoff := RetryBackoff
	var last error
	for attempt := 0; attempt < e.Cfg.MaxAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return classify(ctx.Err())
			case <-time.After(backoff[attempt-1]):
			}
		}
		err := pgx.BeginTxFunc(ctx, e.Pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			// Bound the whole transaction, each statement and idle time.
			if _, err := tx.Exec(ctx, e.limits(ctx)); err != nil {
				return err
			}
			return fn(tx)
		})
		if err == nil {
			return nil
		}
		if _, ok := AsFault(err); ok {
			return err
		}
		if !retryable(err) {
			return classify(err)
		}
		last = err
	}
	slog.Warn("database retries exhausted", "sqlstate", sqlState(last), "operation_id", opID)
	f := fault("RETRIES_EXHAUSTED", "database retries exhausted")
	f.OperationID = opID
	return f
}

func retryable(err error) bool {
	s := sqlState(err)
	return s == "40001" || s == "40P01"
}

func sqlState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func isUnique(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && (constraint == "" || pgErr.ConstraintName == constraint)
}

// unavailableStates are SQLSTATE classes/codes that mean the authoritative
// database could not serve the request: connection exceptions (08),
// insufficient resources (53), operator intervention (57: cancel, timeout,
// shutdown) and transaction/idle timeouts (25P03, 25P04).
func unavailableState(s string) bool {
	return strings.HasPrefix(s, "08") || strings.HasPrefix(s, "53") || strings.HasPrefix(s, "57") || s == "25P03" || s == "25P04"
}

// classify maps a non-Fault error to a client-visible Fault (F-14):
//   - connectivity, timeouts and cancellation → SERVICE_UNAVAILABLE (retryable).
//     Nothing is allowed from cache; callers retry with the same identities (T27).
//   - anything else (constraint violations, data errors, bugs) → INTERNAL_ERROR,
//     not retryable, logged with its SQLSTATE and constraint so an invariant
//     breach can never look like a transient outage.
func classify(err error) error {
	if err == nil {
		return nil
	}
	if f, ok := AsFault(err); ok && f != errSourceRace {
		return f
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if unavailableState(pgErr.Code) {
			slog.Warn("database unavailable", "sqlstate", pgErr.Code, "err", pgErr.Message)
			return &Fault{Code: "SERVICE_UNAVAILABLE", Message: "authoritative database unavailable"}
		}
		slog.Error("unexpected database error", "sqlstate", pgErr.Code, "constraint", pgErr.ConstraintName,
			"table", pgErr.TableName, "err", pgErr.Message)
		return &Fault{Code: "INTERNAL_ERROR", Message: "unexpected database error"}
	}
	var connErr *pgconn.ConnectError
	if errors.As(err, &connErr) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || isNetErr(err) || pgconn.SafeToRetry(err) || errors.Is(err, errSourceRace) {
		slog.Warn("database unavailable", "err", err)
		return &Fault{Code: "SERVICE_UNAVAILABLE", Message: "authoritative database unavailable"}
	}
	if strings.Contains(err.Error(), "conn closed") || strings.Contains(err.Error(), "failed to deallocate") {
		slog.Warn("database unavailable", "err", err)
		return &Fault{Code: "SERVICE_UNAVAILABLE", Message: "authoritative database unavailable"}
	}
	slog.Error("unexpected internal error", "err", err)
	return &Fault{Code: "INTERNAL_ERROR", Message: "unexpected internal error"}
}

func isNetErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne)
}

// unavailable is kept for call sites outside transactions; it classifies.
func unavailable(err error) error { return classify(err) }

// checkClock compares the database clock with the application clock.
func (e *Engine) checkClock(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) error {
	var db time.Time
	if err := q.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&db); err != nil {
		return err
	}
	if skew := math.Abs(float64(e.Now().Sub(db))); skew > float64(e.Cfg.MaxClockSkew) {
		slog.Warn("clock unhealthy", "skew", time.Duration(skew), "limit", e.Cfg.MaxClockSkew)
		return fault("CLOCK_UNHEALTHY", "clock health check failed")
	}
	return nil
}

// Ready reports whether the engine can admit work: the database answers and
// the clocks agree (used by GET /v1/ready).
func (e *Engine) Ready(ctx context.Context) error {
	if err := e.checkClock(ctx, e.Pool); err != nil {
		return err
	}
	if e.Cfg.RequireRecoveryAnchor {
		// Before the anchor clock, so an unreachable anchor is reported as
		// unavailable rather than as a clock problem.
		if err := e.readyWrites(ctx); err != nil {
			return err
		}
	}
	return e.checkAnchorClock(ctx)
}

// readyWrites names the reason the recovery anchor keeps this backend from
// being ready (NEW-QA-04): the status stays 503, only the message differs.
// The restore reason itself is not shown; /v1/ready is unauthenticated.
func (e *Engine) readyWrites(ctx context.Context) error {
	if e.Anchor == nil {
		return fault("SERVICE_UNAVAILABLE", "recovery anchor not configured")
	}
	on, ws, err := e.writesOn(ctx)
	switch {
	case err != nil:
		return fault("SERVICE_UNAVAILABLE", "recovery anchor unavailable")
	case !on && !ws.Enabled:
		return fault("SERVICE_UNAVAILABLE", "recovery in progress: writes disabled")
	case !on:
		return fault("SERVICE_UNAVAILABLE", "write generation is old: restart this process to adopt generation %d", ws.Generation)
	}
	return nil
}

func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// signer returns the signing key for typ, refusing a key that has been
// retired since startup.
func (e *Engine) signer(typ string) (contract.Signer, error) {
	s, ok := e.Signers[typ]
	if !ok {
		return contract.Signer{}, fault("SERVICE_UNAVAILABLE", "no signing key for %s", typ)
	}
	if k, ok := e.Trust.Lookup(s.Kid); !ok || k.RetiredAt(e.Now()) {
		slog.Error("signing key retired or untrusted", "typ", typ, "kid", s.Kid)
		return contract.Signer{}, fault("SERVICE_UNAVAILABLE", "no current signing key for %s", typ)
	}
	return s, nil
}

// DependencyError is a failure of an external dependency the engine relies
// on (the recovery anchor or the destination), as opposed to a fault in the
// engine itself. The API reports it as 503 SERVICE_UNAVAILABLE, retryable
// (R1-DEF-15): the request changed nothing that a retry cannot repeat, and
// held amounts stay held. A Fault already inside it wins.
type DependencyError struct {
	What string
	Err  error
}

func (d *DependencyError) Error() string { return d.What + ": " + d.Err.Error() }
func (d *DependencyError) Unwrap() error { return d.Err }

func dependency(what string, err error) error {
	if err == nil {
		return nil
	}
	return &DependencyError{What: what, Err: err}
}

// AsDependency returns the DependencyError in err, if any.
func AsDependency(err error) (*DependencyError, bool) {
	var d *DependencyError
	ok := errors.As(err, &d)
	return d, ok
}
