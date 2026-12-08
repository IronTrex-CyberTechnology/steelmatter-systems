// Package restartd is the disposable staging destination for the
// service.restart action kind (Module 1 build §5E): a small orchestrator
// that runs one real worker process per region of a service and restarts it
// on an authorised request. It implements the D1 destination semantics the
// engine's connectors rely on, with the restart job keyed by op_ref:
//
//   - sm_create: one job per op_ref, decided under a per-op_ref lock. The
//     same op_ref and permit digest returns the recorded job (EXISTS); a
//     different digest is MISMATCH; a tombstoned op_ref is REFUSED_FENCED.
//     Out-of-scope requests (unknown or suspended service, changed service
//     or region revision, closed maintenance window, a required other region
//     not serving) are refused before any process is touched, with a BLOCK
//     written to the restore-proof record first.
//   - the restore-proof record (the recovery anchor's destination stream) is
//     written before the restart (CREATE_INTENT) and after it (CREATE_DONE),
//     and is read before every decision, so a restore of this database never
//     lets a second restart through for an op_ref whose first attempt it
//     erased (REFUSED_PRIOR_ATTEMPT).
//   - sm_lookup, sm_fence, sm_readiness, sm_observe and sm_list_since follow
//     the Odoo module's contract (D1 v1.4, D5 v3).
//
// Identities: the executor token may create, fence, look up and ask for
// readiness; the observer token may only look up, observe, list and read
// the service and region revisions; the admin token defines services and
// regions and injects operator events. A transport failure after a request
// was sent is never reported as "not sent": the job may have run.
package restartd

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/actionkind"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
)

// Tokens are the three bearer tokens the service accepts.
type Tokens struct {
	Executor, Observer, Admin string
}

// Config configures a Server.
type Config struct {
	Pool        *pgxpool.Pool
	Proof       connector.RestoreProof
	Destination string // the company (destination) reference this staging service serves
	Supervisor  *Supervisor
	Tokens      Tokens
	Now         func() time.Time
	Log         *slog.Logger
}

// Server is the staging destination.
type Server struct {
	cfg Config
}

// New validates cfg and returns a Server.
func New(cfg Config) (*Server, error) {
	if cfg.Pool == nil || cfg.Proof == nil || cfg.Supervisor == nil || cfg.Destination == "" {
		return nil, errors.New("restartd: Pool, Proof, Supervisor and Destination are required")
	}
	if cfg.Tokens.Executor == "" || cfg.Tokens.Observer == "" || cfg.Tokens.Admin == "" || cfg.Tokens.Executor == cfg.Tokens.Observer ||
		cfg.Tokens.Admin == cfg.Tokens.Observer || cfg.Tokens.Admin == cfg.Tokens.Executor {
		return nil, errors.New("restartd: three distinct tokens are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Server{cfg: cfg}, nil
}

// createTimeout bounds one sm_create independently of the caller: stopping
// the old worker (up to 5 s), starting and health-checking the new one
// (HealthTimeout, 10 s by default) and the database work around them.
const createTimeout = time.Minute

type identity int

const (
	anon identity = iota
	executor
	observer
	admin
)

func (s *Server) identify(r *http.Request) identity {
	scheme, tok, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" {
		return anon
	}
	eq := func(a, b string) bool { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
	switch {
	case eq(tok, s.cfg.Tokens.Admin):
		return admin
	case eq(tok, s.cfg.Tokens.Executor):
		return executor
	case eq(tok, s.cfg.Tokens.Observer):
		return observer
	}
	return anon
}

// Handler routes the JSON API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	route := func(method string, allowed []identity, fn func(context.Context, json.RawMessage) (any, error)) {
		mux.HandleFunc("POST /v1/"+method, func(w http.ResponseWriter, r *http.Request) {
			id := s.identify(r)
			ok := false
			for _, a := range allowed {
				ok = ok || a == id
			}
			if !ok {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "UNAUTHENTICATED"})
				return
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "BAD_BODY"})
				return
			}
			out, err := fn(r.Context(), body)
			if err != nil {
				// The error text (SQL, Go types, paths) stays in the log.
				s.cfg.Log.Error("restartd", "method", method, "err", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "DESTINATION_ERROR"})
				return
			}
			writeJSON(w, http.StatusOK, out)
		})
	}
	route("sm_create", []identity{executor}, s.create)
	route("sm_lookup", []identity{executor, observer}, s.lookup)
	route("sm_fence", []identity{executor}, s.fence)
	route("sm_readiness", []identity{executor}, s.readiness)
	route("sm_observe", []identity{observer}, s.observe)
	route("sm_list_since", []identity{observer}, s.listSince)
	route("sm_service", []identity{observer}, s.service)
	route("sm_region", []identity{observer}, s.region)
	route("admin_define_service", []identity{admin}, s.adminDefineService)
	route("admin_set_serving", []identity{admin}, s.adminSetServing)
	route("admin_bump_revision", []identity{admin}, s.adminBumpRevision)
	route("admin_health", []identity{admin}, s.adminHealth)
	route("admin_stop_region", []identity{admin}, s.adminStopRegion)
	route("admin_start_region", []identity{admin}, s.adminStartRegion)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]bool{"ok": true}) })
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ---- requests ----

type createReq struct {
	OpRef          string          `json:"op_ref"`
	PermitDigest   string          `json:"permit_digest"`
	ExpectedMinSeq int64           `json:"expected_min_seq"`
	CompanyRef     string          `json:"company_ref"`
	Kind           string          `json:"kind"`
	Material       json.RawMessage `json:"material"`
}

type opReq struct {
	OpRef          string `json:"op_ref"`
	ExpectedMinSeq int64  `json:"expected_min_seq"`
}

type jobRow struct {
	opRef, state, jobID, permitDigest, companyRef, jobState string
	material, record                                        []byte
	seq                                                     int64
}

func (s *Server) head(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (int64, string, error) {
	var head int64
	var inc string
	err := q.QueryRow(ctx, `SELECT COALESCE((SELECT max(seq) FROM restartd.journal), 0), (SELECT incarnation FROM restartd.instance)`).Scan(&head, &inc)
	return head, inc, err
}

func (s *Server) loadJob(ctx context.Context, tx pgx.Tx, opRef string) (*jobRow, error) {
	var r jobRow
	var jobID, jobState *string
	err := tx.QueryRow(ctx, `SELECT op_ref, state, job_id, permit_digest, company_ref, material, record, job_state, seq FROM restartd.jobs WHERE op_ref = $1 FOR UPDATE`, opRef).
		Scan(&r.opRef, &r.state, &jobID, &r.permitDigest, &r.companyRef, &r.material, &r.record, &jobState, &r.seq)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if jobID != nil {
		r.jobID = *jobID
	}
	if jobState != nil {
		r.jobState = *jobState
	}
	return &r, nil
}

func (r *jobRow) order() *connector.Order {
	if r == nil || r.state != "created" {
		return nil
	}
	return &connector.Order{ID: r.jobID, State: r.jobState, CompanyRef: r.companyRef, PermitDigest: r.permitDigest, Currency: contract.Currency,
		Kind: actionkind.ServiceRestart, Record: append(json.RawMessage(nil), r.record...), Lines: []connector.Line{}}
}

// result assembles a connector.Result with the restore-proof flags, like
// the Odoo module and the stub do.
func (s *Server) result(ctx context.Context, tx pgx.Tx, opRef, call string, o connector.Outcome, row *jobRow) (connector.Result, error) {
	head, inc, err := s.head(ctx, tx)
	if err != nil {
		return connector.Result{}, err
	}
	r := connector.Result{OpRef: opRef, Call: call, Outcome: o, Seq: head, Incarnation: inc, OdooTxTime: s.cfg.Now().UTC(),
		ConnectorReceivedAt: s.cfg.Now().UTC(), Source: "restartd/" + call}
	if p, perr := s.cfg.Proof.Proof(ctx, opRef); perr == nil {
		r.BlockCommitted, r.PriorCreate = connector.Flag(p.Blocked), connector.Flag(p.CreateIntent)
		if p.CreateDone != nil && (row == nil || row.order() == nil) {
			o := *p.CreateDone
			r.CreateDone, r.Destination, r.Reason = true, &o, "JOB_ERASED_CREATE_DONE"
		}
	}
	if row != nil {
		r.Seq = row.seq
		if o := row.order(); o != nil {
			r.Destination = o
		}
	}
	return r, nil
}

func unavailable(opRef, call, reason string) connector.Result {
	return connector.Result{OpRef: opRef, Call: call, Outcome: connector.Unavailable, Reason: reason}
}

func (s *Server) nextSeq(ctx context.Context, tx pgx.Tx, opRef, event, jobID string, detail any) (int64, error) {
	var seq int64
	b, _ := json.Marshal(detail)
	err := tx.QueryRow(ctx, `INSERT INTO restartd.journal (seq, op_ref, event, job_id, detail) VALUES (nextval('restartd.journal_seq'), $1, $2, NULLIF($3, ''), $4::jsonb) RETURNING seq`,
		opRef, event, jobID, b).Scan(&seq)
	return seq, err
}

// refuse writes BLOCK first, then the refused row, then answers.
func (s *Server) refuse(ctx context.Context, tx pgx.Tx, req createReq, outcome connector.Outcome, reason, blockReason string) (connector.Result, error) {
	if err := s.cfg.Proof.RecordBlock(ctx, req.OpRef, blockReason); err != nil {
		return unavailable(req.OpRef, "execute", "ANCHOR_UNAVAILABLE"), nil
	}
	seq, err := s.nextSeq(ctx, tx, req.OpRef, "refused", "", map[string]string{"reason": reason})
	if err != nil {
		return connector.Result{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO restartd.jobs (op_ref, state, permit_digest, company_ref, seq) VALUES ($1, 'refused', $2, $3, $4)`,
		req.OpRef, req.PermitDigest, req.CompanyRef, seq); err != nil {
		return connector.Result{}, err
	}
	row, err := s.loadJob(ctx, tx, req.OpRef)
	if err != nil {
		return connector.Result{}, err
	}
	r, err := s.result(ctx, tx, req.OpRef, "execute", outcome, row)
	r.Reason = reason
	return r, err
}

type scope struct {
	action         contract.RestartAction
	serviceRev     int64
	serviceStatus  string
	environment    string
	regionRev      int64
	regionServing  bool
	otherRegions   []string
	otherServing   bool
	reason         string // readiness reason, "" when in scope
	refusalOutcome connector.Outcome
}

// checkScope decides, before any process is touched, whether the action is
// within this destination's configured scope now. It reads the service and
// region definitions under share locks.
func (s *Server) checkScope(ctx context.Context, tx pgx.Tx, companyRef, kind string, material []byte) (*scope, error) {
	sc := &scope{refusalOutcome: connector.RefusedOutOfScope}
	if companyRef != s.cfg.Destination {
		sc.reason = "COMPANY_OUT_OF_SCOPE"
		return sc, nil
	}
	if kind != actionkind.ServiceRestart {
		sc.reason = "KIND_OUT_OF_SCOPE"
		return sc, nil
	}
	v, verr := contract.Validate(contract.KindRestartAction, material)
	if verr != nil {
		sc.reason = "MATERIAL_INVALID"
		return sc, nil
	}
	sc.action = *v.(*contract.RestartAction)
	a := sc.action
	err := tx.QueryRow(ctx, `SELECT revision, status, environment FROM restartd.services WHERE service = $1 FOR SHARE`, a.Service).Scan(&sc.serviceRev, &sc.serviceStatus, &sc.environment)
	if errors.Is(err, pgx.ErrNoRows) {
		sc.reason = connector.ReasonMappingMissing
		return sc, nil
	}
	if err != nil {
		return nil, err
	}
	if sc.serviceStatus != "ACTIVE" {
		sc.reason = "SERVICE_SUSPENDED"
		return sc, nil
	}
	if sc.environment != a.Environment {
		sc.reason = "ENVIRONMENT_MISMATCH"
		return sc, nil
	}
	if sc.serviceRev != a.ServiceRevision {
		sc.reason, sc.refusalOutcome = connector.ReasonSupplierChanged, connector.RefusedSupplierStale
		return sc, nil
	}
	err = tx.QueryRow(ctx, `SELECT revision, serving FROM restartd.regions WHERE service = $1 AND region = $2 FOR SHARE`, a.Service, a.Region).Scan(&sc.regionRev, &sc.regionServing)
	if errors.Is(err, pgx.ErrNoRows) {
		sc.reason = connector.ReasonMappingMissing
		return sc, nil
	}
	if err != nil {
		return nil, err
	}
	if sc.regionRev != a.RegionRevision {
		sc.reason, sc.refusalOutcome = connector.ReasonDeliveryChanged, connector.RefusedSupplierStale
		return sc, nil
	}
	now := s.cfg.Now().UTC()
	from, _ := contract.ParseTimestamp(a.WindowFrom)
	until, _ := contract.ParseTimestamp(a.WindowUntil)
	if now.Before(from) || !now.Before(until) {
		sc.reason = "WINDOW_CLOSED"
		return sc, nil
	}
	if !s.cfg.Supervisor.Health(ctx, a.Service, a.Region).Running {
		sc.reason = "TARGET_NOT_RUNNING"
		return sc, nil
	}
	rows, err := tx.Query(ctx, `SELECT region, serving FROM restartd.regions WHERE service = $1 AND region <> $2 ORDER BY region`, a.Service, a.Region)
	if err != nil {
		return nil, err
	}
	sc.otherServing = true
	for rows.Next() {
		var region string
		var serving bool
		if err := rows.Scan(&region, &serving); err != nil {
			rows.Close()
			return nil, err
		}
		sc.otherRegions = append(sc.otherRegions, region)
		if !serving {
			sc.otherServing = false
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if sc.otherServing {
		for _, region := range sc.otherRegions {
			if h := s.cfg.Supervisor.Health(ctx, a.Service, region); !h.Running || !h.Healthy {
				sc.otherServing = false
			}
		}
	}
	if a.RequireOtherRegionServing && (len(sc.otherRegions) == 0 || !sc.otherServing) {
		sc.reason = connector.ReasonPreconditionFailed
		return sc, nil
	}
	return sc, nil
}

// create is sm_create.
func (s *Server) create(ctx context.Context, body json.RawMessage) (any, error) {
	var req createReq
	if err := json.Unmarshal(body, &req); err != nil || req.OpRef == "" {
		return connector.Result{OpRef: req.OpRef, Call: "execute", Outcome: connector.RefusedOutOfScope, Reason: "BAD_REQUEST"}, nil
	}
	// The destination decides and records a create on its own: once the
	// restart has begun, the caller going away (engine crash, shutdown, a
	// dropped connection) must not abort it half way, which would stop the
	// old process, kill the new one and roll back the job. A failed restart
	// is still a recorded job in state FAILED.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), createTimeout)
	defer cancel()
	var out connector.Result
	var started *startedJob
	err := s.inTx(ctx, req.OpRef, func(tx pgx.Tx) error {
		head, _, err := s.head(ctx, tx)
		if err != nil {
			return err
		}
		if req.ExpectedMinSeq > head {
			out, err = s.result(ctx, tx, req.OpRef, "execute", connector.RefusedRestoreSuspected, nil)
			return err
		}
		p, perr := s.cfg.Proof.Proof(ctx, req.OpRef)
		if perr != nil {
			out = unavailable(req.OpRef, "execute", "ANCHOR_UNAVAILABLE")
			return nil
		}
		row, err := s.loadJob(ctx, tx, req.OpRef)
		if err != nil {
			return err
		}
		if p.Blocked {
			if row == nil {
				seq, err := s.nextSeq(ctx, tx, req.OpRef, "fenced", "", map[string]string{"reason": "restore-proof block"})
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO restartd.jobs (op_ref, state, permit_digest, company_ref, seq) VALUES ($1, 'fenced', $2, $3, $4)`, req.OpRef, req.PermitDigest, req.CompanyRef, seq); err != nil {
					return err
				}
				row, _ = s.loadJob(ctx, tx, req.OpRef)
			}
			out, err = s.result(ctx, tx, req.OpRef, "execute", connector.RefusedFenced, row)
			return err
		}
		if row != nil {
			switch row.state {
			case "fenced", "refused":
				out, err = s.result(ctx, tx, req.OpRef, "execute", connector.RefusedFenced, row)
			case "created":
				// JSONB normalizes object layout. Compare the complete validated
				// material so a reused permit digest cannot mask a changed request.
				_, storedDigest, serr := contract.CanonicalDigest(contract.KindRestartAction, row.material)
				if serr != nil {
					return fmt.Errorf("stored restart material: %w", serr)
				}
				_, suppliedDigest, verr := contract.CanonicalDigest(contract.KindRestartAction, req.Material)
				if req.Kind == actionkind.ServiceRestart && row.companyRef == req.CompanyRef &&
					row.permitDigest == req.PermitDigest && verr == nil && storedDigest == suppliedDigest {
					out, err = s.result(ctx, tx, req.OpRef, "execute", connector.Exists, row)
				} else {
					out, err = s.result(ctx, tx, req.OpRef, "execute", connector.Mismatch, row)
				}
			}
			return err
		}
		if p.CreateIntent {
			// An earlier attempt was erased (a restore) or never committed:
			// never restart again for this op_ref.
			out, err = s.refuse(ctx, tx, req, connector.RefusedPriorAttempt, "PRIOR_ATTEMPT", "prior attempt")
			return err
		}
		sc, err := s.checkScope(ctx, tx, req.CompanyRef, req.Kind, req.Material)
		if err != nil {
			return err
		}
		if sc.reason != "" {
			out, err = s.refuse(ctx, tx, req, sc.refusalOutcome, sc.reason, "out of scope: "+sc.reason)
			return err
		}
		// Written before the restart; if it fails nothing is restarted and
		// the answer is UNAVAILABLE.
		if err := s.cfg.Proof.RecordCreateIntent(ctx, req.OpRef, req.PermitDigest); err != nil {
			out = unavailable(req.OpRef, "execute", "ANCHOR_UNAVAILABLE")
			return nil
		}
		// Recorded before the process is touched (RT-SDET-F01): a RUNNING
		// job commits here, so from the moment a restart can happen the
		// destination says it was started. Its outcome is written after the
		// restart, retried until the database takes it.
		a := sc.action
		started = &startedJob{opRef: req.OpRef, service: a.Service, region: a.Region,
			rec: actionkind.RestartObserved{Service: a.Service, ServiceRevision: sc.serviceRev, Region: a.Region, RegionRevision: sc.regionRev,
				Environment: sc.environment, JobID: fmt.Sprintf("job-%s", strings.TrimPrefix(req.OpRef, "op-")), State: actionkind.RestartRunning}}
		recJSON, _ := json.Marshal(started.rec)
		seq, err := s.nextSeq(ctx, tx, req.OpRef, "created", started.rec.JobID, map[string]any{"state": started.rec.State})
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO restartd.jobs (op_ref, state, job_id, permit_digest, company_ref, material, record, job_state, seq)
			VALUES ($1, 'created', $2, $3, $4, $5::jsonb, $6::jsonb, $7, $8)`,
			req.OpRef, started.rec.JobID, req.PermitDigest, req.CompanyRef, req.Material, recJSON, started.rec.State, seq)
		return err
	})
	if err != nil {
		return nil, err
	}
	if started == nil {
		return out, nil
	}

	res, rerr := s.cfg.Supervisor.Restart(ctx, started.service, started.region)
	started.rec.OldPID, started.rec.NewPID = int64(res.OldPID), int64(res.NewPID)
	started.rec.State = "FAILED"
	if rerr == nil {
		started.rec.State, started.rec.Healthy = actionkind.RestartSucceeded, res.Healthy
	} else {
		s.cfg.Log.Error("restart failed", "op_ref", started.opRef, "service", started.service, "region", started.region, "err", rerr)
	}
	if err := s.finish(ctx, started); err != nil {
		// The restart happened (or failed) but its outcome is not written
		// yet: keep trying in the background. Until then the job reads
		// RUNNING, never "not executed", and the engine keeps its hold.
		s.cfg.Log.Error("restart outcome not recorded yet; retrying", "op_ref", started.opRef, "state", started.rec.State, "err", err)
		go s.finishLater(started)
		return nil, err
	}
	err = s.inTx(ctx, started.opRef, func(tx pgx.Tx) error {
		row, err := s.loadJob(ctx, tx, started.opRef)
		if err != nil {
			return err
		}
		out, err = s.result(ctx, tx, started.opRef, "execute", connector.Created, row)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// startedJob is a restart whose RUNNING job is committed.
type startedJob struct {
	opRef, service, region string
	rec                    actionkind.RestartObserved
}

// finish writes a started job's outcome and, best-effort, its CREATE_DONE.
func (s *Server) finish(ctx context.Context, j *startedJob) error {
	recJSON, _ := json.Marshal(j.rec)
	tag, err := s.cfg.Pool.Exec(ctx, `UPDATE restartd.jobs SET record = $2::jsonb, job_state = $3, finished_at = clock_timestamp()
		WHERE op_ref = $1 AND state = 'created' AND job_state = $4`, j.opRef, recJSON, j.rec.State, actionkind.RestartRunning)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		if row, lerr := s.readJob(ctx, j.opRef); lerr == nil {
			if o := row.order(); o != nil {
				_ = s.cfg.Proof.RecordCreateDone(ctx, j.opRef, *o) // best-effort
			}
		}
	}
	return nil
}

// finishLater retries finish until the database takes the outcome.
func (s *Server) finishLater(j *startedJob) {
	for wait := 500 * time.Millisecond; ; wait = min(2*wait, 10*time.Second) {
		time.Sleep(wait)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := s.finish(ctx, j)
		cancel()
		if err == nil {
			s.cfg.Log.Info("restart outcome recorded after a retry", "op_ref", j.opRef, "state", j.rec.State)
			return
		}
	}
}

// readJob reads one job outside a lock.
func (s *Server) readJob(ctx context.Context, opRef string) (*jobRow, error) {
	var row *jobRow
	err := pgx.BeginTxFunc(ctx, s.cfg.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		row, err = s.loadJob(ctx, tx, opRef)
		return err
	})
	return row, err
}

// FailInterrupted closes the RUNNING jobs a previous process left behind
// (it stopped between starting a restart and recording its outcome): the
// outcome is unknown, so the job is FAILED, never SUCCEEDED, and the engine
// holds the operation for an operator. Call it once at start-up, before
// serving.
func (s *Server) FailInterrupted(ctx context.Context) (int64, error) {
	tag, err := s.cfg.Pool.Exec(ctx, `UPDATE restartd.jobs SET job_state = 'FAILED', finished_at = clock_timestamp(),
		record = jsonb_set(record, '{state}', '"FAILED"')
		WHERE state = 'created' AND job_state = $1`, actionkind.RestartRunning)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// inTx runs fn in one transaction holding the per-op_ref advisory lock.
func (s *Server) inTx(ctx context.Context, opRef string, fn func(tx pgx.Tx) error) error {
	tx, err := s.cfg.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, opRef); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Server) lookup(ctx context.Context, body json.RawMessage) (any, error) {
	var req opReq
	if err := json.Unmarshal(body, &req); err != nil || req.OpRef == "" {
		return unavailable(req.OpRef, "lookup", "BAD_REQUEST"), nil
	}
	var out connector.Result
	err := s.inTx(ctx, req.OpRef, func(tx pgx.Tx) error {
		row, err := s.loadJob(ctx, tx, req.OpRef)
		if err != nil {
			return err
		}
		switch {
		case row == nil:
			if p, perr := s.cfg.Proof.Proof(ctx, req.OpRef); perr == nil && p.CreateDone != nil {
				out, err = s.result(ctx, tx, req.OpRef, "lookup", connector.Found, nil) // job erased; CREATE_DONE establishes it
			} else {
				out, err = s.result(ctx, tx, req.OpRef, "lookup", connector.NotFoundNow, nil)
			}
		case row.state != "created":
			out, err = s.result(ctx, tx, req.OpRef, "lookup", connector.Fenced, row)
		default:
			out, err = s.result(ctx, tx, req.OpRef, "lookup", connector.Found, row)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Server) fence(ctx context.Context, body json.RawMessage) (any, error) {
	var req opReq
	if err := json.Unmarshal(body, &req); err != nil || req.OpRef == "" {
		return connector.Result{OpRef: req.OpRef, Call: "fence", Outcome: connector.Unknown, Reason: "BAD_REQUEST"}, nil
	}
	var out connector.Result
	err := s.inTx(ctx, req.OpRef, func(tx pgx.Tx) error {
		head, _, err := s.head(ctx, tx)
		if err != nil {
			return err
		}
		if req.ExpectedMinSeq > head {
			out, err = s.result(ctx, tx, req.OpRef, "fence", connector.RefusedRestoreSuspected, nil)
			return err
		}
		p, perr := s.cfg.Proof.Proof(ctx, req.OpRef)
		if perr != nil {
			out = unavailable(req.OpRef, "fence", "ANCHOR_UNAVAILABLE")
			return nil
		}
		row, err := s.loadJob(ctx, tx, req.OpRef)
		if err != nil {
			return err
		}
		block := func(outcome connector.Outcome) error {
			if err := s.cfg.Proof.RecordBlock(ctx, req.OpRef, "fenced"); err != nil {
				out = unavailable(req.OpRef, "fence", "BLOCK_WRITE_FAILED")
				out.BlockCommitted = connector.Flag(false)
				return nil
			}
			if row == nil {
				seq, err := s.nextSeq(ctx, tx, req.OpRef, "fenced", "", nil)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO restartd.jobs (op_ref, state, seq) VALUES ($1, 'fenced', $2)`, req.OpRef, seq); err != nil {
					return err
				}
				row, _ = s.loadJob(ctx, tx, req.OpRef)
			}
			out, err = s.result(ctx, tx, req.OpRef, "fence", outcome, row)
			return err
		}
		switch {
		case row == nil && p.CreateDone != nil:
			return block(connector.Exists)
		case row == nil:
			return block(connector.Fenced)
		case row.state == "created":
			out, err = s.result(ctx, tx, req.OpRef, "fence", connector.Exists, row)
			return err
		default:
			return block(connector.Fenced)
		}
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Server) readiness(ctx context.Context, body json.RawMessage) (any, error) {
	var req createReq
	if err := json.Unmarshal(body, &req); err != nil {
		return connector.Result{Call: "readiness", Outcome: connector.NotReady, Reason: "BAD_REQUEST"}, nil
	}
	var out connector.Result
	err := s.inTx(ctx, "readiness:"+req.OpRef, func(tx pgx.Tx) error {
		sc, err := s.checkScope(ctx, tx, req.CompanyRef, req.Kind, req.Material)
		if err != nil {
			return err
		}
		head, inc, err := s.head(ctx, tx)
		if err != nil {
			return err
		}
		out = connector.Result{OpRef: req.OpRef, Call: "readiness", Outcome: connector.Ready, Seq: head, Incarnation: inc, Source: "restartd/readiness"}
		if sc.reason != "" {
			out.Outcome, out.Reason = connector.NotReady, sc.reason
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Server) observe(ctx context.Context, body json.RawMessage) (any, error) {
	var req createReq
	if err := json.Unmarshal(body, &req); err != nil || req.OpRef == "" {
		return connector.Result{OpRef: req.OpRef, Call: "observe", Outcome: connector.NotFound, Reason: "BAD_REQUEST"}, nil
	}
	var out connector.Result
	err := s.inTx(ctx, "observe:"+req.OpRef, func(tx pgx.Tx) error {
		var row jobRow
		var jobID, jobState *string
		err := tx.QueryRow(ctx, `SELECT op_ref, state, job_id, permit_digest, company_ref, material, record, job_state, seq FROM restartd.jobs WHERE op_ref = $1`, req.OpRef).
			Scan(&row.opRef, &row.state, &jobID, &row.permitDigest, &row.companyRef, &row.material, &row.record, &jobState, &row.seq)
		head, inc, herr := s.head(ctx, tx)
		if herr != nil {
			return herr
		}
		out = connector.Result{OpRef: req.OpRef, Call: "observe", Seq: head, Incarnation: inc, Source: "restartd/observer"}
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && row.state != "created") {
			out.Outcome = connector.NotFound
			return nil
		}
		if err != nil {
			return err
		}
		if jobID != nil {
			row.jobID = *jobID
		}
		if jobState != nil {
			row.jobState = *jobState
		}
		o := row.order()
		out.Destination = o
		k, _ := actionkind.Default.Lookup(actionkind.ServiceRestart)
		c, cerr := k.Compare(req.Material, row.record)
		switch {
		case cerr != nil || len(row.record) == 0:
			out.Outcome = connector.InsufficientEvidence
		case c.Match && o.CompanyRef == req.CompanyRef && o.PermitDigest == req.PermitDigest:
			out.Outcome = connector.Match
		default:
			out.Outcome = connector.Mismatch
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Server) listSince(ctx context.Context, body json.RawMessage) (any, error) {
	var req struct {
		CheckpointSeq int64 `json:"checkpoint_seq"`
		Limit         int   `json:"limit"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	if req.Limit <= 0 || req.Limit > 1000 {
		req.Limit = 1000
	}
	rows, err := s.cfg.Pool.Query(ctx, `SELECT j.seq, COALESCE(j.op_ref, ''), j.event, COALESCE(j.job_id, ''), COALESCE(b.state, ''), COALESCE(b.permit_digest, '')
		FROM restartd.journal j LEFT JOIN restartd.jobs b ON b.op_ref = j.op_ref WHERE j.seq > $1 ORDER BY j.seq LIMIT $2`, req.CheckpointSeq, req.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	page := connector.ListPage{Rows: []connector.ListRow{}, NextCheckpoint: req.CheckpointSeq}
	for rows.Next() {
		var r connector.ListRow
		var state string
		if err := rows.Scan(&r.Seq, &r.OpRef, &r.Event, &r.OrderID, &state, &r.PermitDigest); err != nil {
			return nil, err
		}
		r.State = state
		r.Tombstoned = state == "fenced" || state == "refused"
		page.Rows = append(page.Rows, r)
		page.NextCheckpoint = r.Seq
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	page.HeadSeq, page.Incarnation, err = s.head(ctx, s.cfg.Pool)
	return page, err
}

func (s *Server) service(ctx context.Context, body json.RawMessage) (any, error) {
	var req struct {
		Service string `json:"service"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	var out struct {
		Service  string `json:"service"`
		Revision int64  `json:"revision"`
		Status   string `json:"status"`
		Found    bool   `json:"found"`
	}
	out.Service = req.Service
	err := s.cfg.Pool.QueryRow(ctx, `SELECT revision, status FROM restartd.services WHERE service = $1`, req.Service).Scan(&out.Revision, &out.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	out.Found = true
	return out, nil
}

func (s *Server) region(ctx context.Context, body json.RawMessage) (any, error) {
	var req struct {
		Service string `json:"service"`
		Region  string `json:"region"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	var out struct {
		Service  string `json:"service"`
		Region   string `json:"region"`
		Revision int64  `json:"revision"`
		Serving  bool   `json:"serving"`
		Found    bool   `json:"found"`
	}
	out.Service, out.Region = req.Service, req.Region
	// A bare region (no service) resolves only when exactly one service has
	// it; an ambiguous region is unmapped.
	err := s.cfg.Pool.QueryRow(ctx, `SELECT revision, serving FROM restartd.regions WHERE ($1 = '' OR service = $1) AND region = $2
		AND (SELECT count(*) FROM restartd.regions r2 WHERE ($1 = '' OR r2.service = $1) AND r2.region = $2) = 1`, req.Service, req.Region).Scan(&out.Revision, &out.Serving)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	out.Found = true
	return out, nil
}

// ---- admin (operator) ----

func (s *Server) adminDefineService(ctx context.Context, body json.RawMessage) (any, error) {
	var req struct {
		Service     string   `json:"service"`
		Environment string   `json:"environment"`
		Regions     []string `json:"regions"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Service == "" || len(req.Regions) == 0 {
		return nil, errors.New("service and regions are required")
	}
	if _, err := s.cfg.Pool.Exec(ctx, `INSERT INTO restartd.services (service, environment) VALUES ($1, $2) ON CONFLICT (service) DO NOTHING`, req.Service, req.Environment); err != nil {
		return nil, err
	}
	out := map[string]any{"service": req.Service, "regions": map[string]any{}}
	for _, region := range req.Regions {
		if _, err := s.cfg.Pool.Exec(ctx, `INSERT INTO restartd.regions (service, region) VALUES ($1, $2) ON CONFLICT DO NOTHING`, req.Service, region); err != nil {
			return nil, err
		}
		pid, port, err := s.cfg.Supervisor.Start(ctx, req.Service, region)
		if err != nil {
			return nil, err
		}
		out["regions"].(map[string]any)[region] = map[string]any{"pid": pid, "port": port}
	}
	return out, nil
}

func (s *Server) adminSetServing(ctx context.Context, body json.RawMessage) (any, error) {
	var req struct {
		Service string `json:"service"`
		Region  string `json:"region"`
		Serving bool   `json:"serving"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	tag, err := s.cfg.Pool.Exec(ctx, `UPDATE restartd.regions SET serving = $3 WHERE service = $1 AND region = $2`, req.Service, req.Region, req.Serving)
	if err != nil {
		return nil, err
	}
	return map[string]any{"updated": tag.RowsAffected()}, nil
}

func (s *Server) adminBumpRevision(ctx context.Context, body json.RawMessage) (any, error) {
	var req struct {
		Service string `json:"service"`
		Region  string `json:"region"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	var rev int64
	if req.Region == "" {
		err := s.cfg.Pool.QueryRow(ctx, `UPDATE restartd.services SET revision = revision + 1 WHERE service = $1 RETURNING revision`, req.Service).Scan(&rev)
		return map[string]any{"service": req.Service, "revision": rev}, err
	}
	err := s.cfg.Pool.QueryRow(ctx, `UPDATE restartd.regions SET revision = revision + 1 WHERE service = $1 AND region = $2 RETURNING revision`, req.Service, req.Region).Scan(&rev)
	return map[string]any{"service": req.Service, "region": req.Region, "revision": rev}, err
}

func (s *Server) adminHealth(ctx context.Context, body json.RawMessage) (any, error) {
	var req struct {
		Service string `json:"service"`
		Region  string `json:"region"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	return s.cfg.Supervisor.Health(ctx, req.Service, req.Region), nil
}

func (s *Server) adminStopRegion(_ context.Context, body json.RawMessage) (any, error) {
	var req struct {
		Service string `json:"service"`
		Region  string `json:"region"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	s.cfg.Supervisor.Stop(req.Service, req.Region)
	return map[string]bool{"stopped": true}, nil
}

func (s *Server) adminStartRegion(ctx context.Context, body json.RawMessage) (any, error) {
	var req struct {
		Service string `json:"service"`
		Region  string `json:"region"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	pid, port, err := s.cfg.Supervisor.Start(ctx, req.Service, req.Region)
	if err != nil {
		return nil, err
	}
	return map[string]any{"pid": pid, "port": port}, nil
}
