//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/actionkind"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector/restart"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
)

// Regressions for the independent QA of the service-restart preview
// (pull request 24): PR24-D02, D03, D05 and D06. PR24-D01 is covered at the
// supervisor (destinations/restart/restartd/supervisor_test.go).

// countingConnector counts the creates the engine sends, and can hold the
// first one on the wire until released.
type countingConnector struct {
	*restart.Connector
	mu      sync.Mutex
	creates int
	hold    chan struct{} // the first Execute waits on it when set
	held    chan struct{} // closed once the first Execute is waiting
}

func (c *countingConnector) Execute(ctx context.Context, a connector.Action) (connector.Result, error) {
	c.mu.Lock()
	c.creates++
	first := c.creates == 1
	c.mu.Unlock()
	if first && c.hold != nil {
		close(c.held)
		<-c.hold
	}
	return c.Connector.Execute(ctx, a)
}

func (c *countingConnector) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.creates
}

// RT-QA-F01: a settle racing the first send must not send the create again.
// One settler owns the PENDING-to-sent transition; the other reconciles.
// Likewise a PENDING operation whose send already started (the sender died
// before recording the reply) is reconciled by lookup, never sent again.
func TestM1RestartRacingSettleNeverResends(t *testing.T) {
	e := newEnv(t)
	lab := withRestartDestination(t, e)
	e.policyAdmin("policy-admin")
	st, body := e.publish("policy-admin", 0, disabledRules())
	requireStatus(t, "publish", st, body, 201, "")
	m := lab.mandate(1_000_000)
	e.assign(m, "agent-a")

	t.Run("concurrent settlers", func(t *testing.T) {
		p := lab.permitFor("agent-a", lab.instruction("rst-race", m, "east", false)["instruction_id"].(string))
		st, body := e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
		requireStatus(t, "dispatch", st, body, 201, "")
		c := &countingConnector{Connector: lab.conn, hold: make(chan struct{}), held: make(chan struct{})}
		before := lab.restarts()
		first := make(chan error, 1)
		go func() { _, err := e.eng.Settle(context.Background(), tenant, p.operation, c); first <- err }()
		<-c.held // the first settler's create is on the wire
		_, _ = e.eng.Settle(context.Background(), tenant, p.operation, c)
		close(c.hold)
		if err := <-first; err != nil {
			t.Fatalf("first settle: %v", err)
		}
		if n := c.count(); n != 1 {
			t.Errorf("sm_create sent %d times for one operation", n)
		}
		r, err := e.eng.Settle(context.Background(), tenant, p.operation, c)
		if err != nil || r.Execution != engine.DispatchCommitted {
			t.Fatalf("after the race: %+v %v", r, err)
		}
		if n := c.count(); n != 1 || lab.restarts()-before != 1 {
			t.Fatalf("creates %d, restarts %d", n, lab.restarts()-before)
		}
	})

	t.Run("send started, reply never recorded", func(t *testing.T) {
		p := lab.permitFor("agent-a", lab.instruction("rst-started", m, "west", false)["instruction_id"].(string))
		st, body := e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
		requireStatus(t, "dispatch", st, body, 201, "")
		// The sender recorded the send marker, sent the create and died
		// before it could record the reply.
		if _, err := lab.conn.Execute(context.Background(), lab.connectorAction(p)); err != nil {
			t.Fatal(err)
		}
		if _, err := e.eng.Pool.Exec(context.Background(), `UPDATE steelmatter.dispatches SET last_outcome = $3 WHERE tenant_id = $1 AND op_ref = $2`,
			tenant, p.operation, engine.OutcomeSendStarted); err != nil {
			t.Fatal(err)
		}
		before := lab.restarts()
		c := &countingConnector{Connector: lab.conn}
		r, err := e.eng.Settle(context.Background(), tenant, p.operation, c)
		if err != nil || r.Execution != engine.DispatchCommitted {
			t.Fatalf("settle after a started send: %+v %v", r, err)
		}
		if n := c.count(); n != 0 || lab.restarts() != before {
			t.Fatalf("a started send was sent again: creates %d, restarts %d", n, lab.restarts()-before)
		}
	})

	t.Run("started send that never arrived", func(t *testing.T) {
		p := lab.permitFor("agent-a", lab.instruction("rst-lost-send", m, "east", false)["instruction_id"].(string))
		st, body := e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
		requireStatus(t, "dispatch", st, body, 201, "")
		mark := func(age string) {
			if _, err := e.eng.Pool.Exec(context.Background(), `UPDATE steelmatter.dispatches SET last_outcome = $3, updated_at = clock_timestamp() - $4::interval
				WHERE tenant_id = $1 AND op_ref = $2`, tenant, p.operation, engine.OutcomeSendStarted, age); err != nil {
				t.Fatal(err)
			}
		}
		before := lab.restarts()
		c := &countingConnector{Connector: lab.conn}
		// Within the grace the create may still arrive: no send, no fence.
		mark("1 second")
		if r, err := e.eng.Settle(context.Background(), tenant, p.operation, c); err != nil || r.Execution != engine.DispatchPending {
			t.Fatalf("fresh started send: %+v %v", r, err)
		}
		// Once stale, nothing is there: the fence settles it; still no send.
		mark("1 hour")
		if r, err := e.eng.Settle(context.Background(), tenant, p.operation, c); err != nil || r.Execution != engine.DispatchFenced {
			t.Fatalf("stale started send: %+v %v", r, err)
		}
		if n := c.count(); n != 0 || lab.restarts() != before {
			t.Fatalf("creates %d, restarts %d", n, lab.restarts()-before)
		}
	})
}

// destCall posts body to the staging destination as token and returns the
// status and raw reply.
func (l *restartLab) destCall(method, token string, body any) (int, []byte) {
	l.e.t.Helper()
	var rdr io.Reader
	switch b := body.(type) {
	case string:
		rdr = strings.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rdr = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(http.MethodPost, l.dest.URL+"/v1/"+method, rdr)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		l.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// PR24-D06: the executor identity has exactly the four calls the README
// gives it; the service and region reads belong to the observer.
func TestM1RestartExecutorCannotReadServiceOrRegion(t *testing.T) {
	e := newEnv(t)
	lab := withRestartDestination(t, e)
	for _, c := range []struct {
		method string
		body   map[string]any
	}{
		{"sm_service", map[string]any{"service": restartService}},
		{"sm_region", map[string]any{"service": restartService, "region": "east"}},
	} {
		if st, raw := lab.destCall(c.method, lab.tokens.Executor, c.body); st != http.StatusUnauthorized {
			t.Errorf("executor %s: HTTP %d %s", c.method, st, raw)
		}
		if st, raw := lab.destCall(c.method, lab.tokens.Observer, c.body); st != http.StatusOK {
			t.Errorf("observer %s: HTTP %d %s", c.method, st, raw)
		}
	}
}

// PR24-D05: an internal failure is answered with a code only; the error
// text (SQL, Go types, paths) stays in the destination's log.
func TestM1RestartDestinationErrorsCarryNoInternalDetail(t *testing.T) {
	e := newEnv(t)
	lab := withRestartDestination(t, e)
	st, raw := lab.destCall("sm_list_since", lab.tokens.Observer, `{"checkpoint_seq":"not-a-number","limit":10}`)
	if st != http.StatusInternalServerError {
		t.Fatalf("HTTP %d %s", st, raw)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("non-JSON reply %s", raw)
	}
	if len(body) != 1 || body["error"] != "DESTINATION_ERROR" {
		t.Fatalf("reply carries more than the error code: %s", raw)
	}
}

// RT-SDET-F01: the destination's database goes away while a restart is
// running and stays away longer than the create may wait. The restart that
// really happened must still be recorded once the database is back, the
// destination must never report it as not executed, and the engine must
// commit it: no fence, no second restart.
func TestM1RestartRecordedAfterDestinationDatabaseOutage(t *testing.T) {
	e := newEnv(t)
	lab := withRestartDestination(t, e)
	slow := filepath.Join(t.TempDir(), "slow-worker")
	if err := os.WriteFile(slow, []byte(fmt.Sprintf("#!/bin/sh\n/bin/sleep 1\nexec %q \"$@\"\n", restartdBinary(t))), 0o700); err != nil {
		t.Fatal(err)
	}
	lab.sup.Bin = slow
	e.policyAdmin("policy-admin")
	st, body := e.publish("policy-admin", 0, disabledRules())
	requireStatus(t, "publish", st, body, 201, "")
	m := lab.mandate(1_000_000)
	e.assign(m, "agent-a")
	p := lab.permitFor("agent-a", lab.instruction("rst-db-outage", m, "east", false)["instruction_id"].(string))
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "dispatch", st, body, 201, "")
	pidBefore := lab.pid("east")

	admin := e.clusterAdmin()
	defer admin.Close(context.Background())
	db := pgx.Identifier{lab.db.Name}.Sanitize()
	outage := func(on bool) {
		t.Helper()
		if _, err := admin.Exec(context.Background(), fmt.Sprintf("ALTER DATABASE %s ALLOW_CONNECTIONS %t", db, !on)); err != nil {
			t.Fatal(err)
		}
		if on {
			if _, err := admin.Exec(context.Background(), `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, lab.db.Name); err != nil {
				t.Fatal(err)
			}
		}
	}
	defer func() {
		_, _ = admin.Exec(context.Background(), fmt.Sprintf("ALTER DATABASE %s ALLOW_CONNECTIONS true", db))
	}()

	settled := make(chan struct{})
	go func() { defer close(settled); _, _ = e.eng.Settle(context.Background(), tenant, p.operation, lab.conn) }()
	time.Sleep(400 * time.Millisecond) // the old worker is stopped; the new one is starting
	outage(true)
	<-settled // the create could not be recorded while the database was away
	time.Sleep(2 * time.Second)
	outage(false)

	var state string
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		state = ""
		_ = lab.pool.QueryRow(context.Background(), `SELECT COALESCE(job_state, '') FROM restartd.jobs WHERE op_ref = $1`, p.operation).Scan(&state)
		if state == "SUCCEEDED" {
			break
		}
	}
	if state != "SUCCEEDED" {
		t.Fatalf("job after the outage: %q (want SUCCEEDED: the restart happened)", state)
	}
	if r, err := lab.conn.Lookup(context.Background(), p.operation); err != nil || r.Outcome != connector.Found {
		t.Fatalf("destination lookup after the outage: %+v %v", r, err)
	}
	var r *engine.DispatchResult
	var err error
	for i := 0; i < 20; i++ {
		if r, err = e.eng.Settle(context.Background(), tenant, p.operation, lab.conn); err == nil && r.Execution == engine.DispatchCommitted {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil || r.Execution != engine.DispatchCommitted {
		t.Fatalf("engine after the outage: %+v %v", r, err)
	}
	if n := lab.restarts(); n != 1 {
		t.Fatalf("%d restart jobs", n)
	}
	if pid := lab.pid("east"); pid == 0 || pid == pidBefore {
		t.Fatalf("region east: pid %d (before %d)", pid, pidBefore)
	}
}

// RT-SDET-F01: a restart whose outcome was never recorded because
// smrestartd itself stopped (the job still RUNNING) is not left in progress
// forever: on the next start smrestartd records it FAILED, the restart is
// not run again, and the engine does not count it as a success.
func TestM1RestartInterruptedJobRecordedFailedOnStart(t *testing.T) {
	e := newEnv(t)
	lab := withRestartDestination(t, e)
	e.policyAdmin("policy-admin")
	st, body := e.publish("policy-admin", 0, disabledRules())
	requireStatus(t, "publish", st, body, 201, "")
	m := lab.mandate(1_000_000)
	e.assign(m, "agent-a")
	p := lab.permitFor("agent-a", lab.instruction("rst-interrupted", m, "east", false)["instruction_id"].(string))
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "dispatch", st, body, 201, "")
	if _, err := e.eng.Settle(context.Background(), tenant, p.operation, lab.conn); err != nil {
		t.Fatal(err)
	}
	// As if smrestartd had stopped between starting the restart and
	// recording its outcome.
	if _, err := lab.pool.Exec(context.Background(), `UPDATE restartd.jobs SET job_state = $2, finished_at = NULL,
		record = jsonb_set(record, '{state}', to_jsonb($2::text)) WHERE op_ref = $1`, p.operation, actionkind.RestartRunning); err != nil {
		t.Fatal(err)
	}
	n, err := lab.srv.FailInterrupted(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("FailInterrupted: %d %v", n, err)
	}
	if n, err := lab.srv.FailInterrupted(context.Background()); err != nil || n != 0 {
		t.Fatalf("second FailInterrupted: %d %v", n, err)
	}
	var state, recState string
	if err := lab.pool.QueryRow(context.Background(), `SELECT job_state, record->>'state' FROM restartd.jobs WHERE op_ref = $1`, p.operation).Scan(&state, &recState); err != nil {
		t.Fatal(err)
	}
	if state != "FAILED" || recState != "FAILED" {
		t.Fatalf("interrupted job: job_state %q record %q", state, recState)
	}
	if n := lab.restarts(); n != 1 {
		t.Fatalf("%d restart jobs", n)
	}
}

// PR24-D02: the engine going away while the destination is restarting must
// not leave the region without a worker and without a job. The destination
// finishes the restart and records it whatever happens to the caller.
func TestM1RestartCompletesAndRecordsWhenTheCallerGoesAway(t *testing.T) {
	e := newEnv(t)
	lab := withRestartDestination(t, e)
	// A worker that takes a second to start, so the caller is gone while the
	// new process is still coming up.
	slow := filepath.Join(t.TempDir(), "slow-worker")
	if err := os.WriteFile(slow, []byte(fmt.Sprintf("#!/bin/sh\n/bin/sleep 1\nexec %q \"$@\"\n", restartdBinary(t))), 0o700); err != nil {
		t.Fatal(err)
	}
	lab.sup.Bin = slow

	m := lab.mandate(1_000_000)
	e.assign(m, "agent-a")
	inst := lab.instruction("rst-caller-gone", m, "east", false)
	a := lab.connectorAction(lab.permitFor("agent-a", inst["instruction_id"].(string)))
	pidBefore := lab.pid("east")
	if pidBefore == 0 {
		t.Fatal("no worker running")
	}
	direct, err := restart.New(restart.Config{URL: lab.dest.URL, ExecutorToken: lab.tokens.Executor, ObserverToken: lab.tokens.Observer, Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if r, err := direct.Execute(ctx, a); err == nil && r.Outcome == connector.Created {
		t.Fatalf("the caller was expected to give up before the reply: %+v", r)
	}

	deadline := time.Now().Add(20 * time.Second)
	var state string
	for time.Now().Before(deadline) {
		_ = lab.pool.QueryRow(context.Background(), `SELECT COALESCE(job_state, '') FROM restartd.jobs WHERE op_ref = $1`, a.OpRef).Scan(&state)
		if state != "" && state != "RUNNING" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if state != "SUCCEEDED" {
		t.Fatalf("job after the caller went away: %q (want SUCCEEDED)", state)
	}
	if n := lab.restarts(); n != 1 {
		t.Fatalf("%d restart jobs", n)
	}
	if pid := lab.pid("east"); pid == 0 || pid == pidBefore {
		t.Fatalf("region east after the restart: pid %d (before %d)", pid, pidBefore)
	}
	// The recorded job is what a re-sent create finds: no second restart.
	r, err := direct.Execute(context.Background(), a)
	if err != nil || r.Outcome != connector.Exists || lab.restarts() != 1 {
		t.Fatalf("re-sent create: %+v %v (jobs %d)", r, err, lab.restarts())
	}
}

// openAPISchema compiles one component schema of api/openapi.yaml.
func openAPISchema(t *testing.T, name string) *jsonschema.Schema {
	t.Helper()
	path, err := filepath.Abs("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	u := "file://" + filepath.ToSlash(path)
	if err := c.AddResource(u, inst); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(u + "#/components/schemas/" + name)
	if err != nil {
		t.Fatalf("compile %s: %v", name, err)
	}
	return s
}

func requireOpenAPI(t *testing.T, schema, what string, raw []byte) {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if err := openAPISchema(t, schema).Validate(v); err != nil {
		t.Errorf("%s does not match %s: %v", what, schema, err)
	}
}

// PR24-D03: the restart responses of the three read views validate against
// the closed contract (amount_minor is 0 and there is no supplier for a
// restart).
func TestM1RestartResponsesMatchOpenAPI(t *testing.T) {
	e := newEnv(t)
	lab := withRestartDestination(t, e)
	e.policyAdmin("policy-admin")
	st, body := e.publish("policy-admin", 0, disabledRules())
	requireStatus(t, "publish", st, body, 201, "")
	m := lab.mandate(1_000_000)
	e.assign(m, "agent-a")
	inst := lab.instruction("rst-contract", m, "east", false)
	id := inst["instruction_id"].(string)
	p := lab.permitFor("agent-a", id)
	st, body = e.call("POST", "/v1/dispatches", "agent-a", dispatchBody(p))
	requireStatus(t, "dispatch", st, body, 201, "")
	lab.settleVia(p.operation)

	st, raw := e.callRaw("GET", "/v1/instructions/"+id+"/review", "owner-a", nil)
	if st != 200 {
		t.Fatalf("review: %d %s", st, raw)
	}
	requireOpenAPI(t, "ReviewView", "GET /v1/instructions/{id}/review", raw)

	st, raw = e.callRaw("GET", "/v1/dispatches/"+p.operation+"/detail", "operator-a", nil)
	if st != 200 {
		t.Fatalf("detail: %d %s", st, raw)
	}
	requireOpenAPI(t, "DispatchDetail", "GET /v1/dispatches/{op_ref}/detail", raw)

	st, raw = e.callRaw("GET", "/v1/dispatches", "operator-a", nil)
	if st != 200 {
		t.Fatalf("list: %d %s", st, raw)
	}
	requireOpenAPI(t, "DispatchList", "GET /v1/dispatches", raw)

	// The kind-specific rules still bind: a purchase without its supplier
	// and a restart without its material are outside the contract.
	material := openAPISchema(t, "MaterialView")
	for what, v := range map[string]string{
		"purchase without supplier": `{"kind":"purchase_order.issue","operation":"purchase_order.issue","currency":"INR","lines":[],"amount_minor":100}`,
		"restart without material":  `{"kind":"service.restart","operation":"service.restart","currency":"INR","lines":[],"amount_minor":0}`,
	} {
		inst, err := jsonschema.UnmarshalJSON(strings.NewReader(v))
		if err != nil {
			t.Fatal(err)
		}
		if material.Validate(inst) == nil {
			t.Errorf("MaterialView accepted a %s", what)
		}
	}
}
