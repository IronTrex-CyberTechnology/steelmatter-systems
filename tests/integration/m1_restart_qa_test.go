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
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector/restart"
)

// Regressions for the independent QA of the service-restart preview
// (pull request 24): PR24-D02, D03, D05 and D06. PR24-D01 is covered at the
// supervisor (destinations/restart/restartd/supervisor_test.go).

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
		if state != "" {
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
