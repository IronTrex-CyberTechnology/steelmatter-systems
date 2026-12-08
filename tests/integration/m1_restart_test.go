//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/actionkind"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/anchor"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector/restart"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/dbtest"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/destinations/restart/restartd"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/tools/lossproxy"
)

// Module 1 build §5E: the service.restart kind through the normal API
// against a real, disposable staging destination (cmd/smrestartd): one real
// worker process per region, restarted by an authorised job keyed by
// op_ref, with the recovery anchor's destination stream as its
// restore-proof record and the lost-reply proxy in front of it.

var (
	restartdOnce sync.Once
	restartdBin  string
	restartdErr  error
)

func restartdBinary(t *testing.T) string {
	t.Helper()
	restartdOnce.Do(func() {
		dir, err := os.MkdirTemp("", "smrestartd-")
		if err != nil {
			restartdErr = err
			return
		}
		restartdBin = filepath.Join(dir, "smrestartd")
		out, err := exec.Command("go", "build", "-o", restartdBin, "../../cmd/smrestartd").CombinedOutput()
		if err != nil {
			restartdErr = fmt.Errorf("build smrestartd: %v\n%s", err, out)
		}
	})
	if restartdErr != nil {
		t.Fatal(restartdErr)
	}
	return restartdBin
}

// restartLab is an engine wired to a smrestartd staging destination.
type restartLab struct {
	e      *env
	ah     *dbtest.AnchorHarness
	ac     *anchor.Client
	db     *restartd.Database
	pool   *pgxpool.Pool
	sup    *restartd.Supervisor
	srv    *restartd.Server
	dest   *httptest.Server
	proxy  *lossproxy.Proxy
	via    *httptest.Server
	conn   *restart.Connector
	tokens restartd.Tokens
}

const (
	restartService = "api"
	restartEnv     = "staging"
)

func withRestartDestination(t *testing.T, e *env) *restartLab {
	t.Helper()
	ctx := context.Background()
	bin := restartdBinary(t)
	adminURL := os.Getenv(dbtest.EnvAdminURL)
	suffix := make([]byte, 5)
	_, _ = rand.Read(suffix)
	db, err := restartd.Provision(ctx, adminURL, "sm_restartd_"+hex.EncodeToString(suffix))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restartd.Drop(context.Background(), adminURL, db) })
	pool, err := pgxpool.New(ctx, db.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	ah := dbtest.NewAnchor(t)
	lab := &restartLab{e: e, ah: ah, ac: &anchor.Client{Pool: ah.Engine}, db: db, pool: pool,
		tokens: restartd.Tokens{Executor: "exec-" + hex.EncodeToString(suffix), Observer: "obs-" + hex.EncodeToString(suffix), Admin: "adm-" + hex.EncodeToString(suffix)}}
	e.eng.Cfg.RestoreGrace = 0
	if _, err := e.eng.UseAnchor(ctx, lab.ac); err != nil {
		t.Fatal(err)
	}
	e.eng.RepairReviewers, e.eng.RepairConfirmers = []string{"repairReviewer"}, []string{"repairConfirmer"}
	lab.sup = restartd.NewSupervisor(bin)
	lab.sup.Stderr = os.Stderr
	t.Cleanup(lab.sup.Close)
	srv, err := restartd.New(restartd.Config{Pool: pool, Proof: &anchor.DestStream{Pool: ah.Dest, Destination: e.eng.Cfg.CompanyRef},
		Destination: e.eng.Cfg.CompanyRef, Supervisor: lab.sup, Tokens: lab.tokens})
	if err != nil {
		t.Fatal(err)
	}
	lab.srv = srv
	lab.dest = httptest.NewServer(srv.Handler())
	t.Cleanup(lab.dest.Close)
	lab.proxy, err = lossproxy.New(lab.dest.URL)
	if err != nil {
		t.Fatal(err)
	}
	lab.via = httptest.NewServer(lab.proxy)
	t.Cleanup(lab.via.Close)
	lab.conn, err = restart.New(restart.Config{URL: lab.via.URL, ExecutorToken: lab.tokens.Executor, ObserverToken: lab.tokens.Observer, Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	e.eng.Connector = lab.conn
	e.eng.Cfg.Kinds = []string{actionkind.ServiceRestart}
	lab.admin("admin_define_service", map[string]any{"service": restartService, "environment": restartEnv, "regions": []string{"east", "west"}})
	return lab
}

// admin calls the staging service's operator API directly (not through the proxy).
func (l *restartLab) admin(method string, body map[string]any) map[string]any {
	l.e.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, l.dest.URL+"/v1/"+method, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+l.tokens.Admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		l.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 200 {
		l.e.t.Fatalf("restartd %s: %d %v", method, resp.StatusCode, out)
	}
	return out
}

// pid is the live process ID of a region's worker (0 when none runs).
func (l *restartLab) pid(region string) int {
	l.e.t.Helper()
	h := l.admin("admin_health", map[string]any{"service": restartService, "region": region})
	pid, _ := h["pid"].(float64)
	return int(pid)
}

// restarts counts the restart jobs the destination has ever run.
func (l *restartLab) restarts() int {
	l.e.t.Helper()
	var n int
	if err := l.pool.QueryRow(context.Background(), `SELECT count(*) FROM restartd.journal WHERE event = 'created'`).Scan(&n); err != nil {
		l.e.t.Fatal(err)
	}
	return n
}

func (l *restartLab) mandate(limitMinor int64) string {
	l.e.t.Helper()
	st, body := l.e.call("POST", "/v1/mandates", "owner-a", map[string]any{
		"actor_ids": []string{"agent-a", "agent-b"}, "audience": audience, "supplier_ids": []string{restartService}, "delivery_ids": []string{"east", "west"},
		"currency": "INR", "limit_minor": limitMinor, "expires_at": time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05Z")})
	requireStatus(l.e.t, "create mandate", st, body, 201, "")
	if op := body["mandate"].(map[string]any)["operation"]; op != actionkind.ServiceRestart {
		l.e.t.Fatalf("restart authority signs operation %v", op)
	}
	m := body["mandate_id"]
	if m == nil {
		m = body["mandate"].(map[string]any)["mandate_id"]
	}
	return m.(string)
}

func restartBody(record, mandateID, region string, requireOther bool) map[string]any {
	now := time.Now().UTC()
	return map[string]any{"source_system": source, "source_record_id": record, "mandate_id": mandateID, "kind": actionkind.ServiceRestart,
		"restart": map[string]any{"service": restartService, "environment": restartEnv, "region": region,
			"window_from": now.Add(-time.Hour).Format("2006-01-02T15:04:05Z"), "window_until": now.Add(time.Hour).Format("2006-01-02T15:04:05Z"),
			"require_other_region_serving": requireOther}}
}

func (l *restartLab) instruction(record, mandateID, region string, requireOther bool) map[string]any {
	l.e.t.Helper()
	st, body := l.e.call("POST", "/v1/instructions", "issuer-a", restartBody(record, mandateID, region, requireOther))
	requireStatus(l.e.t, "create restart instruction", st, body, 201, "")
	return body
}

func (l *restartLab) permitFor(who, instruction string) permitted {
	l.e.t.Helper()
	st, body := l.e.evaluate(who, instruction, 1)
	if (st != 201 && st != 200) || body["decision"] != "PERMIT_ISSUED" {
		l.e.t.Fatalf("evaluate restart: %d %v", st, body)
	}
	permit := body["permit"].(map[string]any)
	return permitted{instruction: instruction, action: body["action"].(map[string]any), jws: body["permit_jws"].(string),
		permitID: permit["permit_id"].(string), operation: permit["operation_id"].(string)}
}

func (l *restartLab) settleVia(op string) map[string]any {
	l.e.t.Helper()
	st, body := l.e.call("POST", "/v1/dispatches/"+op+"/settle", "operator-a", nil)
	requireStatus(l.e.t, "settle "+op, st, body, 200, "")
	return body
}

// snapshot and restore the staging database (a destination restore).
func (l *restartLab) snapshot() string {
	l.e.t.Helper()
	ctx := context.Background()
	snap := l.db.Name + "_snap"
	admin := l.e.clusterAdmin()
	defer admin.Close(ctx)
	l.pool.Reset()
	if _, err := admin.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, l.db.Name); err != nil {
		l.e.t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{snap}.Sanitize()+" TEMPLATE "+pgx.Identifier{l.db.Name}.Sanitize()); err != nil {
		l.e.t.Fatalf("snapshot: %v", err)
	}
	l.e.t.Cleanup(func() {
		c := l.e.clusterAdmin()
		defer c.Close(context.Background())
		_, _ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+pgx.Identifier{snap}.Sanitize()+" WITH (FORCE)")
	})
	return snap
}

func (l *restartLab) restore(snap string) {
	l.e.t.Helper()
	ctx := context.Background()
	admin := l.e.clusterAdmin()
	defer admin.Close(ctx)
	l.pool.Reset()
	name := pgx.Identifier{l.db.Name}.Sanitize()
	for _, sql := range []string{"DROP DATABASE " + name + " WITH (FORCE)", "CREATE DATABASE " + name + " TEMPLATE " + pgx.Identifier{snap}.Sanitize()} {
		if _, err := admin.Exec(ctx, sql); err != nil {
			l.e.t.Fatalf("restore: %v\n%s", err, sql)
		}
	}
}

// connectorAction is the exact action the engine would send for p.
func (l *restartLab) connectorAction(p permitted) connector.Action {
	l.e.t.Helper()
	raw, _ := json.Marshal(p.action)
	canonical, err := contract.Canonicalize(raw)
	if err != nil {
		l.e.t.Fatal(err)
	}
	v, verr := contract.Verify(p.jws, contract.KindPermit, l.e.eng.Trust)
	if verr != nil {
		l.e.t.Fatal(verr)
	}
	return connector.Action{OpRef: p.operation, ActionRevision: 1, CompanyRef: l.e.eng.Cfg.CompanyRef, SupplierRef: restartService, Currency: contract.Currency,
		PermitDigest: v.Digest, Kind: actionkind.ServiceRestart, Material: canonical, Lines: []connector.Line{}}
}

// TestM1RestartWorkflowEndToEnd: instruction, policy decision, shared slot
// limit under concurrency, dispatch, a lost reply that cannot cause a second
// restart, destination readback and the full signed evidence export verified
// offline; then the duplicate-request qualification at the destination.
func TestM1RestartWorkflowEndToEnd(t *testing.T) {
	e := newEnv(t)
	lab := withRestartDestination(t, e)
	ctx := context.Background()
	e.policyAdmin("policy-admin")
	st, body := e.publish("policy-admin", 0, disabledRules())
	requireStatus(t, "publish", st, body, 201, "")
	m := lab.mandate(1_000_000)
	e.assign(m, "agent-a")
	st, body = e.pool("owner-a", map[string]any{"pool_id": "restart-api", "kind": "SLOTS", "unit": "slot", "capacity": 1, "bindings": []map[string]any{{"mandate_id": m}}})
	requireStatus(t, "one active restart per service", st, body, 201, "")

	// The kind is published as enabled on this deployment; purchasing is not routable here.
	st, kinds := e.call("GET", "/v1/action-kinds", "observer-a", nil)
	requireStatus(t, "action kinds", st, kinds, 200, "")
	enabled := map[string]bool{}
	for _, k := range kinds["kinds"].([]any) {
		d := k.(map[string]any)
		enabled[d["id"].(string)] = d["enabled"] == true
	}
	if !enabled[actionkind.ServiceRestart] || enabled[actionkind.PurchaseOrderIssue] {
		t.Fatalf("enabled kinds %v", enabled)
	}
	st, body = e.call("POST", "/v1/instructions", "issuer-a", instructionBody("po-on-restart", m))
	requireStatus(t, "purchase on a restart deployment", st, body, 422, "ADAPTER_UNSUPPORTED")

	east := lab.instruction("rst-east", m, "east", true)
	west := lab.instruction("rst-west", m, "west", true)
	act := east["action"].(map[string]any)
	if act["kind"] != actionkind.ServiceRestart || act["service"] != restartService || act["region"] != "east" || fmt.Sprint(act["service_revision"]) != "1" || fmt.Sprint(act["region_revision"]) != "1" {
		t.Fatalf("restart action %v", act)
	}
	if _, purchase := act["supplier_id"]; purchase {
		t.Fatal("a restart action carries purchase fields")
	}
	st, review := e.review("agent-a", east["instruction_id"].(string))
	requireStatus(t, "review", st, review, 200, "")
	if mat := review["material"].(map[string]any); mat["kind"] != actionkind.ServiceRestart || mat["restart"].(map[string]any)["region"] != "east" || fmt.Sprint(mat["amount_minor"]) != "0" {
		t.Fatalf("review material %v", mat)
	}

	// Shared concurrency limit: two eligible restarts of the same service
	// contend for one slot; exactly one gets a permit, the other a typed
	// refusal with nothing reserved.
	results := e.evaluateConcurrently([]string{"agent-a", "agent-a"}, []string{east["instruction_id"].(string), west["instruction_id"].(string)})
	if tl := tally(results); tl["PERMIT_ISSUED"] != 1 || tl["DENY:CAPACITY_EXHAUSTED"] != 1 {
		t.Fatalf("concurrent restarts: %v", results)
	}
	winner, loser := east, west
	if results[0] != "PERMIT_ISSUED" {
		winner, loser = west, east
	}
	p := lab.permitFor("agent-a", winner["instruction_id"].(string)) // the identical retry returns the same permit
	requirePool(t, "slot held", e.poolView("restart-api"), 1, 0, 0)
	st, body = e.evaluate("agent-a", loser["instruction_id"].(string), 1)
	requireDeny(t, "second restart waits", st, body, "CAPACITY_EXHAUSTED")
	if pl := jwsPayload(t, p.jws); fmt.Sprint(pl["amount_minor"]) != "0" || pl["action_digest"] != winner["action_digest"] {
		t.Fatalf("restart permit %v", pl)
	}
	requireBuckets(t, "nothing held in money", e.buckets(m), buckets{Available: 1_000_000})
	region := winner["action"].(map[string]any)["region"].(string)
	pidBefore := lab.pid(region)
	if pidBefore == 0 {
		t.Fatal("no worker running")
	}

	// A restart action cannot go through the synthetic purchasing adapter.
	st, body = e.admit("agent-a", p.action, p.jws)
	requireStatus(t, "synthetic admission of a restart", st, body, 422, "ADAPTER_UNSUPPORTED")

	// Dispatch: readiness is READY (service and region revisions current,
	// window open, the other region serving). The reply to the create is
	// lost; the job ran once.
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "dispatch", st, body, 201, "")
	if err := lab.proxy.Add(lossproxy.Fault{Mode: lossproxy.DropReply, Method: "sm_create", OpRef: p.operation}); err != nil {
		t.Fatal(err)
	}
	if r := lab.settleVia(p.operation); r["execution"] != engine.DispatchUnresolved {
		t.Fatalf("lost reply: %v", r)
	}
	if n := lab.restarts(); n != 1 {
		t.Fatalf("%d restarts after a lost reply", n)
	}
	pidAfter := lab.pid(region)
	if pidAfter == 0 || pidAfter == pidBefore {
		t.Fatalf("the restart did not replace the process (%d -> %d)", pidBefore, pidAfter)
	}
	requirePool(t, "lost outcome keeps the slot", e.poolView("restart-api"), 1, 0, 0)
	events := lab.proxy.Events(p.operation)
	if len(events) == 0 || events[len(events)-1].Action != string(lossproxy.DropReply) || events[len(events)-1].UpstreamOutcome != string(connector.Created) {
		t.Fatalf("proxy events %+v", events)
	}
	// The next settle looks the job up: no second restart, exposure resolved.
	if r := lab.settleVia(p.operation); r["execution"] != engine.DispatchCommitted {
		t.Fatalf("after lost reply: %v", r)
	}
	if n := lab.restarts(); n != 1 || lab.pid(region) != pidAfter {
		t.Fatalf("a second restart happened (%d jobs, pid %d)", n, lab.pid(region))
	}
	requirePool(t, "slot released on the proven end", e.poolView("restart-api"), 0, 0, 1)
	st, body = e.evaluate("agent-a", loser["instruction_id"].(string), 1)
	requireStatus(t, "the waiting restart may now proceed", st, body, 201, "")

	// Evidence: execution and observation records over the job, the control
	// record with the slot allocation, all verified offline.
	b := assertR1Evidence(t, e, p)
	ex, err := contract.Verify(b["records"].(map[string]any)["execution_jws"].(string), contract.KindExecution, e.eng.Trust)
	if err != nil {
		t.Fatal(err)
	}
	if ep := ex.Value.(*contract.Execution); ep.AmountMinor != 0 || !strings.HasPrefix(ep.TargetOrderID, "job-") {
		t.Fatalf("execution record %+v", ep)
	}
	c := e.controlOf(b)
	if c.ActionKind != actionkind.ServiceRestart || len(c.Pools) != 1 || c.Pools[0].PoolID != "restart-api" || c.Pools[0].Kind != "SLOTS" || c.Pools[0].State != "RELEASED" ||
		c.Outcome.AmountMinor != 0 || c.Policy == nil {
		t.Fatalf("control record %+v pools %+v", c, c.Pools)
	}
	r := e.verifyWithCLI(b)
	if r["action"].(map[string]any)["payload"] != "VALID" || r["action"].(map[string]any)["digest"] != b["links"].(map[string]any)["action_digest"] ||
		controls(r)["status"] != "BOUND" || r["linkage"].(map[string]any)["status"] != "COMPLETE" {
		t.Fatalf("verifier: action %v controls %v linkage %v", r["action"], r["controls"], r["linkage"])
	}
	st, detail := e.detail("operator-a", p.operation)
	requireStatus(t, "detail", st, detail, 200, "")
	if mat := detail["material"].(map[string]any); mat["kind"] != actionkind.ServiceRestart || mat["restart"].(map[string]any)["service"] != restartService {
		t.Fatalf("detail material %v", mat)
	}
	if detail["destination_order"] == nil || !strings.HasPrefix(detail["destination_order"].(string), "job-") {
		t.Fatalf("detail destination %v", detail["destination_order"])
	}

	// Duplicate-request qualification at the destination: the same op_ref
	// and digest returns the recorded job, a different digest for the same
	// op_ref is a MISMATCH; neither restarts anything.
	a := lab.connectorAction(p)
	res, xerr := lab.conn.Execute(ctx, a)
	if xerr != nil || res.Outcome != connector.Exists || res.Destination == nil || !strings.HasPrefix(res.Destination.ID, "job-") {
		t.Fatalf("duplicate request: %+v %v", res, xerr)
	}
	forged := a
	forged.PermitDigest = strings.Repeat("0", 64)
	if res, err := lab.conn.Execute(ctx, forged); err != nil || res.Outcome != connector.Mismatch {
		t.Fatalf("changed duplicate: %+v %v", res, err)
	}
	forged = a
	forged.Material = []byte(strings.Replace(string(a.Material), `"environment":"staging"`, `"environment":"other"`, 1))
	if res, err := lab.conn.Execute(ctx, forged); err != nil || res.Outcome != connector.Mismatch {
		t.Fatalf("same digest with changed action material: %+v %v", res, err)
	}
	forged = a
	forged.CompanyRef = "another-destination"
	if res, err := lab.conn.Execute(ctx, forged); err != nil || res.Outcome != connector.Mismatch {
		t.Fatalf("same digest with changed destination: %+v %v", res, err)
	}
	if n := lab.restarts(); n != 1 || lab.pid(region) != pidAfter {
		t.Fatalf("duplicates restarted the service (%d jobs)", n)
	}
	// The observer identity cannot create or fence.
	ro, roErr := restart.New(restart.Config{URL: lab.via.URL, ObserverToken: lab.tokens.Observer, ReadOnly: true})
	if roErr != nil {
		t.Fatal(roErr)
	}
	if _, err := ro.Execute(ctx, a); err == nil {
		t.Fatal("a read-only connector executed")
	}
	if page, err := ro.List(ctx, 0, 100); err != nil || len(page.Rows) != 1 || page.Rows[0].OpRef != p.operation || page.Rows[0].State != "created" {
		t.Fatalf("journal %+v %v", page, err)
	}
	if err := anchor.Verify(ctx, lab.ah.Engine); err != nil {
		t.Fatal(err)
	}
}

// TestM1RestartPreconditionsAndRevisions: the destination's scope decides
// before anything is sent: a required other region not serving, a changed
// service or region revision after authorisation, a closed window; the
// mandate decides the service and region scope; a deployment without the
// kind refuses it at creation.
func TestM1RestartPreconditionsAndRevisions(t *testing.T) {
	e := newEnv(t)
	lab := withRestartDestination(t, e)
	m := lab.mandate(1_000_000)
	e.assign(m, "agent-a")

	// Other region down: readiness refuses, nothing is dispatched, the
	// permit stays usable.
	east := lab.instruction("rst-pre-1", m, "east", true)
	p := lab.permitFor("agent-a", east["instruction_id"].(string))
	lab.admin("admin_stop_region", map[string]any{"service": restartService, "region": "west"})
	st, body := e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "other region not serving", st, body, 422, "ADAPTER_UNSUPPORTED")
	requireMessageContains(t, "other region not serving", body, connector.ReasonPreconditionFailed)
	if n := e.count(`SELECT count(*) FROM steelmatter.dispatches`); n != 0 {
		t.Fatal("a refused readiness recorded a dispatch")
	}
	if lab.restarts() != 0 {
		t.Fatal("a refused readiness restarted something")
	}
	lab.admin("admin_start_region", map[string]any{"service": restartService, "region": "west"})
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "dispatch once the other region serves", st, body, 201, "")
	if r := lab.settleVia(p.operation); r["execution"] != engine.DispatchCommitted {
		t.Fatalf("settle: %v", r)
	}

	// A service definition changed after authorisation: the destination
	// reports it at readiness and the engine refuses; after re-syncing, a
	// fresh instruction revision carries the new revision.
	east2 := lab.instruction("rst-pre-2", m, "east", false)
	p2 := lab.permitFor("agent-a", east2["instruction_id"].(string))
	lab.admin("admin_bump_revision", map[string]any{"service": restartService})
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p2))
	requireStatus(t, "service changed after authorisation", st, body, 409, "SUPPLIER_REVISION_STALE")
	st, body = e.call("POST", "/v1/instructions/"+east2["instruction_id"].(string)+"/revisions", "issuer-a",
		map[string]any{"amendment_id": "amd-rst-1", "expected_action_revision": 1, "kind": actionkind.ServiceRestart, "restart": restartBody("x", m, "east", false)["restart"]})
	requireStatus(t, "amend after the service changed", st, body, 201, "")
	if fmt.Sprint(body["action"].(map[string]any)["service_revision"]) != "2" {
		t.Fatalf("amended action %v", body["action"])
	}
	st, body = e.call("POST", "/v1/instructions/"+east2["instruction_id"].(string)+"/revisions", "issuer-a",
		map[string]any{"amendment_id": "amd-rst-2", "expected_action_revision": 2, "proposed_action": instructionBody("x", m)["proposed_action"]})
	requireStatus(t, "an amendment cannot change the kind", st, body, 400, "SCHEMA_VIOLATION")

	// A region definition changed: refused the same way.
	east3 := lab.instruction("rst-pre-3", m, "east", false)
	p3 := lab.permitFor("agent-a", east3["instruction_id"].(string))
	lab.admin("admin_bump_revision", map[string]any{"service": restartService, "region": "east"})
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p3))
	requireStatus(t, "region changed after authorisation", st, body, 409, "DELIVERY_REVISION_STALE")

	// A closed maintenance window is out of scope at the destination.
	closed := restartBody("rst-pre-4", m, "west", false)
	past := time.Now().UTC().Add(-2 * time.Hour)
	closed["restart"].(map[string]any)["window_from"] = past.Format("2006-01-02T15:04:05Z")
	closed["restart"].(map[string]any)["window_until"] = past.Add(time.Hour).Format("2006-01-02T15:04:05Z")
	st, body = e.call("POST", "/v1/instructions", "issuer-a", closed)
	requireStatus(t, "closed window instruction", st, body, 201, "")
	p4 := lab.permitFor("agent-a", body["instruction_id"].(string))
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p4))
	requireStatus(t, "closed window", st, body, 422, "ADAPTER_UNSUPPORTED")
	requireMessageContains(t, "closed window", body, "WINDOW_CLOSED")

	// Mandate scope: a region or service outside the mandate is denied at evaluation.
	narrow := e.call2("POST", "/v1/mandates", "owner-a", map[string]any{
		"actor_ids": []string{"agent-a"}, "audience": audience, "supplier_ids": []string{restartService}, "delivery_ids": []string{"east"},
		"currency": "INR", "limit_minor": 1, "expires_at": time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05Z")})
	e.assign(narrow, "agent-a")
	outside := lab.instruction("rst-pre-5", narrow, "west", false)
	st, body = e.evaluate("agent-a", outside["instruction_id"].(string), 1)
	requireDeny(t, "region outside the mandate", st, body, "DELIVERY_NOT_PERMITTED")
	st, body = e.call("POST", "/v1/instructions", "issuer-a", map[string]any{"source_system": source, "source_record_id": "rst-pre-6", "mandate_id": m,
		"kind": actionkind.ServiceRestart, "restart": map[string]any{"service": "no-such-service", "environment": restartEnv, "region": "east",
			"window_from": "2026-01-01T00:00:00Z", "window_until": "2026-01-01T01:00:00Z", "require_other_region_serving": false}})
	requireStatus(t, "unknown service", st, body, 422, "SUPPLIER_UNAVAILABLE")
	st, body = e.call("POST", "/v1/instructions", "issuer-a", map[string]any{"source_system": source, "source_record_id": "rst-pre-7", "mandate_id": m,
		"kind": actionkind.ServiceRestart, "restart": map[string]any{"service": restartService, "environment": restartEnv, "region": "north",
			"window_from": "2026-01-01T00:00:00Z", "window_until": "2026-01-01T01:00:00Z", "require_other_region_serving": false}})
	requireStatus(t, "unknown region", st, body, 422, "ADAPTER_UNSUPPORTED")
	st, body = e.call("POST", "/v1/instructions", "issuer-a", map[string]any{"source_system": source, "source_record_id": "rst-pre-8", "mandate_id": m,
		"kind": actionkind.ServiceRestart, "restart": map[string]any{"service": restartService, "environment": restartEnv, "region": "east",
			"window_from": "2026-01-01T00:00:00Z", "window_until": "2026-01-01T01:00:00Z", "require_other_region_serving": false, "service_revision": 7}})
	requireStatus(t, "server-owned revision proposed", st, body, 400, "UNKNOWN_FIELD")
	st, body = e.call("POST", "/v1/instructions", "issuer-a", map[string]any{"source_system": source, "source_record_id": "rst-pre-9", "mandate_id": m,
		"kind": actionkind.ServiceRestart, "proposed_action": instructionBody("x", m)["proposed_action"]})
	requireStatus(t, "restart kind with purchase material", st, body, 400, "SCHEMA_VIOLATION")

	// A deployment that has not enabled the kind refuses it at creation.
	plain := newR1Env(t)
	pm := plain.mandate(mandateOpts{suppliers: []string{restartService}})
	plain.assign(pm, "agent-a")
	st, body = plain.call("POST", "/v1/instructions", "issuer-a", restartBody("rst-pre-10", pm, "east", false))
	requireStatus(t, "kind not enabled", st, body, 422, "ADAPTER_UNSUPPORTED")
	requireMessageContains(t, "kind not enabled", body, "KIND_NOT_ENABLED")
}

// call2 creates a mandate from an explicit body and returns its ID.
func (e *env) call2(method, path, who string, body map[string]any) string {
	e.t.Helper()
	st, out := e.call(method, path, who, body)
	requireStatus(e.t, "create mandate", st, out, 201, "")
	if m, ok := out["mandate"].(map[string]any); ok {
		return m["mandate_id"].(string)
	}
	return out["mandate_id"].(string)
}

// TestM1RestartDestinationRestoreNeverRestartsTwice: the staging database
// is restored to before a restart whose reply was lost and whose
// best-effort CREATE_DONE record was lost too. The destination's row is
// gone, the restore-proof CREATE_INTENT is not: the fence blocks over the
// prior attempt, the operation is HELD, the slot stays unavailable, and a
// re-sent create is refused. The process is restarted exactly once.
func TestM1RestartDestinationRestoreNeverRestartsTwice(t *testing.T) {
	e := newEnv(t)
	lab := withRestartDestination(t, e)
	ctx := context.Background()
	m := lab.mandate(1_000_000)
	e.assign(m, "agent-a")
	st, body := e.pool("owner-a", map[string]any{"pool_id": "restart-api", "kind": "SLOTS", "unit": "slot", "capacity": 1, "bindings": []map[string]any{{"mandate_id": m}}})
	requireStatus(t, "slot pool", st, body, 201, "")
	east := lab.instruction("rst-restore-1", m, "east", false)
	p := lab.permitFor("agent-a", east["instruction_id"].(string))
	snap := lab.snapshot()
	pidBefore := lab.pid("east")
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "dispatch", st, body, 201, "")
	if err := lab.proxy.Add(lossproxy.Fault{Mode: lossproxy.DropReply, Method: "sm_create", OpRef: p.operation}); err != nil {
		t.Fatal(err)
	}
	if r := lab.settleVia(p.operation); r["execution"] != engine.DispatchUnresolved {
		t.Fatalf("lost reply: %v", r)
	}
	pidAfter := lab.pid("east")
	if lab.restarts() != 1 || pidAfter == pidBefore {
		t.Fatal("the restart did not run once")
	}

	// The destination is restored to before the job; its best-effort
	// CREATE_DONE record never made it.
	lab.restore(snap)
	if lab.restarts() != 0 {
		t.Fatal("restore kept the job")
	}
	// (Modelled by an administrator removing it; the anchor itself is
	// append-only for every role.)
	tx, err := lab.ah.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM anchor.destination_records WHERE op_ref = $1 AND record_type = 'CREATE_DONE'`, p.operation); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// A re-sent create (a delayed retry arriving after the restore) finds
	// the CREATE_INTENT without a job: refused as a prior attempt, blocked.
	res, err := lab.conn.Execute(ctx, lab.connectorAction(p))
	if err != nil || res.Outcome != connector.RefusedPriorAttempt || !res.BlockedOverPriorCreate() {
		t.Fatalf("re-sent create after the restore: %+v %v", res, err)
	}
	if lab.pid("east") != pidAfter || lab.restarts() != 0 {
		t.Fatal("a second restart happened")
	}
	r := lab.settleVia(p.operation)
	if r["execution"] != engine.DispatchHeld {
		t.Fatalf("after a destination restore: %v", r)
	}
	requirePool(t, "held outcome keeps the slot", e.poolView("restart-api"), 1, 0, 0)
	west := lab.instruction("rst-restore-2", m, "west", false)
	st, body = e.evaluate("agent-a", west["instruction_id"].(string), 1)
	requireDeny(t, "the slot is still unavailable", st, body, "CAPACITY_EXHAUSTED")
	if res, err := lab.conn.Execute(ctx, lab.connectorAction(p)); err != nil || res.Outcome != connector.RefusedFenced {
		t.Fatalf("create after the block: %+v %v", res, err)
	}
	if lab.pid("east") != pidAfter {
		t.Fatal("a second restart happened")
	}
	if r := lab.settleVia(p.operation); r["execution"] != engine.DispatchHeld {
		t.Fatalf("held stays held: %v", r)
	}
	st, detail := e.detail("operator-a", p.operation)
	requireStatus(t, "detail", st, detail, 200, "")
	if detail["execution"] != engine.DispatchHeld {
		t.Fatalf("detail %v", detail["execution"])
	}
}

// TestM1RestartEngineRestoreRebuildsFromIntent: the engine database is
// restored to before a committed restart. The anchor's intent, which names
// the kind, rebuilds the dispatch; the destination's job confirms it; the
// process was restarted once.
func TestM1RestartEngineRestoreRebuildsFromIntent(t *testing.T) {
	e := newEnv(t)
	lab := withRestartDestination(t, e)
	ctx := context.Background()
	m := lab.mandate(1_000_000)
	e.assign(m, "agent-a")
	east := lab.instruction("rst-eng-1", m, "east", false)
	p := lab.permitFor("agent-a", east["instruction_id"].(string))
	snap := e.snapshotEngine()
	st, body := e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "dispatch", st, body, 201, "")
	if r := lab.settleVia(p.operation); r["execution"] != engine.DispatchCommitted {
		t.Fatalf("settle: %v", r)
	}
	pid := lab.pid("east")
	e.restoreEngine(snap)
	rep, err := e.eng.CheckRestore(ctx, lab.conn)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.WritesDisabled || !hasSignal(rep, engine.SignalEngineMissingOperation) {
		t.Fatalf("restore not detected: %+v", rep)
	}
	rec, err := e.eng.ReconcileRestore(ctx, lab.conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Recreated) != 1 || len(rec.Problems) != 0 || e.dispatchStatus(p.operation) != engine.DispatchCommitted {
		t.Fatalf("reconcile %+v, status %s", rec, e.dispatchStatus(p.operation))
	}
	if lab.restarts() != 1 || lab.pid("east") != pid {
		t.Fatal("reconciliation restarted the service again")
	}
	var canonical []byte
	if err := e.h.Admin.QueryRow(ctx, `SELECT action_canonical FROM steelmatter.dispatches WHERE op_ref = $1`, p.operation).Scan(&canonical); err != nil {
		t.Fatal(err)
	}
	var head struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal(canonical, &head) != nil || head.Kind != actionkind.ServiceRestart {
		t.Fatalf("rebuilt dispatch is not a restart: %s", canonical)
	}
	gate, err := e.eng.TryResume(ctx, lab.conn)
	if err != nil {
		t.Fatal(err)
	}
	if !gate.Resumed {
		t.Fatalf("gate %+v", gate)
	}
	assertR1Evidence(t, e, p)
	if err := anchor.Verify(ctx, lab.ah.Engine); err != nil {
		t.Fatal(err)
	}
}

func TestM1RestartChecksDestinationEnvironmentAndCredentials(t *testing.T) {
	e := newEnv(t)
	lab := withRestartDestination(t, e)
	for _, pair := range []string{"admin-executor", "admin-observer", "executor-observer"} {
		t.Run(pair, func(t *testing.T) {
			tokens := lab.tokens
			switch pair {
			case "admin-executor":
				tokens.Admin = tokens.Executor
			case "admin-observer":
				tokens.Admin = tokens.Observer
			case "executor-observer":
				tokens.Executor = tokens.Observer
			}
			_, err := restartd.New(restartd.Config{Pool: lab.pool, Supervisor: lab.sup, Tokens: tokens,
				Destination: e.eng.Cfg.CompanyRef, Proof: &anchor.DestStream{Pool: lab.ah.Dest, Destination: e.eng.Cfg.CompanyRef}})
			if err == nil {
				t.Fatal("accepted credentials shared by two roles")
			}
		})
	}

	t.Run("authorization header requires bearer scheme", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, lab.dest.URL+"/v1/admin_health", strings.NewReader(`{"service":"api","region":"east"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", lab.tokens.Admin)
		resp, err := lab.dest.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("bare credential returned HTTP %d", resp.StatusCode)
		}
	})

	t.Run("stopped target cannot be started by a restart permit", func(t *testing.T) {
		m := lab.mandate(1_000_000)
		e.assign(m, "agent-a")
		inst := lab.instruction("rst-stopped", m, "east", false)
		a := lab.connectorAction(lab.permitFor("agent-a", inst["instruction_id"].(string)))
		lab.admin("admin_stop_region", map[string]any{"service": restartService, "region": "east"})
		defer lab.admin("admin_start_region", map[string]any{"service": restartService, "region": "east"})
		r, err := lab.conn.Execute(t.Context(), a)
		if err != nil || r.Outcome != connector.RefusedOutOfScope || lab.pid("east") != 0 {
			t.Fatalf("stopped worker was restarted: %+v %v", r, err)
		}
	})

	t.Run("wrong environment", func(t *testing.T) {
		m := lab.mandate(1_000_000)
		e.assign(m, "agent-a")
		req := restartBody("rst-wrong-environment", m, "east", false)
		req["restart"].(map[string]any)["environment"] = "production"
		st, body := e.call("POST", "/v1/instructions", "issuer-a", req)
		requireStatus(t, "create instruction", st, body, 201, "")
		p := lab.permitFor("agent-a", body["instruction_id"].(string))
		a := lab.connectorAction(p)
		pid := lab.pid("east")
		ready, err := lab.conn.Readiness(t.Context(), a)
		if err != nil || ready.Outcome != connector.NotReady || ready.Reason != "ENVIRONMENT_MISMATCH" {
			t.Errorf("readiness accepted another environment: %+v %v", ready, err)
		}
		result, err := lab.conn.Execute(t.Context(), a)
		if err != nil || result.Outcome != connector.RefusedOutOfScope || result.Reason != "ENVIRONMENT_MISMATCH" {
			t.Errorf("create accepted another environment: %+v %v", result, err)
		}
		if n := lab.restarts(); n != 0 || lab.pid("east") != pid {
			t.Fatalf("wrong environment changed a worker: jobs=%d", n)
		}
	})
}

func TestM1PurchaseAuthorityCannotRestartAService(t *testing.T) {
	e := newEnv(t)
	lab := withRestartDestination(t, e)
	e.eng.Cfg.Kinds = []string{actionkind.PurchaseOrderIssue, actionkind.ServiceRestart}
	st, body := e.call("POST", "/v1/mandates", "owner-a", map[string]any{
		"kind": actionkind.PurchaseOrderIssue, "actor_ids": []string{"agent-a"}, "audience": audience,
		"supplier_ids": []string{restartService}, "delivery_ids": []string{"east"}, "currency": "INR",
		"limit_minor": 1_000_000, "expires_at": stamp(time.Hour)})
	requireStatus(t, "purchase mandate on mixed route", st, body, 201, "")
	m := body["mandate"].(map[string]any)["mandate_id"].(string)
	e.assign(m, "agent-a")
	st, body = e.call("POST", "/v1/instructions", "issuer-a", restartBody("wrong-kind-mandate", m, "east", false))
	requireStatus(t, "purchase-only mandate refuses a restart", st, body, 403, "FORBIDDEN")
	if lab.restarts() != 0 || e.count(`SELECT count(*) FROM steelmatter.instructions`) != 0 {
		t.Fatal("cross-kind request produced an instruction or effect")
	}
}
