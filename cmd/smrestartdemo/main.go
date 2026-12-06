// Command smrestartdemo drives the service-restart quickstart
// (docs/service-restart-quickstart.md) against a running Steelmatter
// service, a smrestartd destination and the lost-reply proxy between them.
// It uses only the public HTTP API, plus the database owner URL for the
// trusted configuration an operator writes outside the API (principals,
// issuer entitlement, workflow assignment, policy administrator).
//
//	smrestartdemo run -server URL -admin-url OWNER_URL -restartd URL -restartd-admin-token T \
//	    -proxy-control URL -service NAME -other-service NAME -evidence-dir DIR -out DIR -json FILE
//	smrestartdemo drop-destination ADMIN_URL NAME    drop the destination database of a finished run
//
// The restart counts it reports come from the start log each service
// writes itself (DIR/<service>.<region>.starts), never from Steelmatter.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/destinations/restart/restartd"
)

const (
	tenant   = "synthetic-org"
	source   = "restart-quickstart"
	audience = "synthetic-procurement" // the route identifier this preview build serves; it is fixed in the engine and not specific to purchasing
	regionA  = "east"
	regionB  = "west"
	poolID   = "restart-slot"
)

func main() {
	if len(os.Args) == 4 && os.Args[1] == "drop-destination" {
		// Drops the destination database smrestartd db-init created.
		if err := restartd.Drop(context.Background(), os.Args[2], &restartd.Database{Name: os.Args[3]}); err != nil {
			fmt.Fprintln(os.Stderr, "smrestartdemo:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 || os.Args[1] != "run" {
		fmt.Fprintln(os.Stderr, "usage: smrestartdemo run [flags] | smrestartdemo drop-destination ADMIN_URL NAME")
		os.Exit(2)
	}
	if err := run(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "smrestartdemo:", err)
		os.Exit(1)
	}
}

type demo struct {
	server, restartd, restartdAdmin, proxy string
	service, other, evidenceDir, out       string
	tokens                                 map[string]string
	http                                   *http.Client
}

// Check is one expectation and what was observed.
type Check struct {
	Name     string `json:"name"`
	Expected string `json:"expected"`
	Observed string `json:"observed"`
	Pass     bool   `json:"pass"`
}

// Report is written to -json.
type Report struct {
	Service  string            `json:"service"`
	Scenario map[string]any    `json:"scenarios"`
	Checks   []Check           `json:"checks"`
	Bundles  map[string]string `json:"evidence_bundles"`
	Pass     bool              `json:"pass"`
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	d := &demo{tokens: map[string]string{}, http: &http.Client{Timeout: 60 * time.Second}}
	adminURL := fs.String("admin-url", "", "database owner URL of the Steelmatter database (trusted configuration)")
	jsonOut := fs.String("json", "", "file to write the report to")
	fs.StringVar(&d.server, "server", "", "Steelmatter base URL")
	fs.StringVar(&d.restartd, "restartd", "", "smrestartd base URL (direct, not through the proxy)")
	fs.StringVar(&d.restartdAdmin, "restartd-admin-token", "", "smrestartd admin token")
	fs.StringVar(&d.proxy, "proxy-control", "", "lost-reply proxy control URL")
	fs.StringVar(&d.service, "service", "hello-service", "the service to restart")
	fs.StringVar(&d.other, "other-service", "", "a second defined service, used as a wrong target (optional)")
	fs.StringVar(&d.evidenceDir, "evidence-dir", "", "directory where the services write their start logs")
	fs.StringVar(&d.out, "out", "", "directory for evidence bundles")
	if err := fs.Parse(args); err != nil {
		return err
	}
	for name, v := range map[string]string{"-server": d.server, "-admin-url": *adminURL, "-restartd": d.restartd, "-restartd-admin-token": d.restartdAdmin,
		"-proxy-control": d.proxy, "-evidence-dir": d.evidenceDir, "-out": d.out, "-json": *jsonOut} {
		if v == "" {
			return fmt.Errorf("%s is required", name)
		}
	}
	ctx := context.Background()
	if err := d.trustedConfig(ctx, *adminURL); err != nil {
		return fmt.Errorf("trusted configuration: %w", err)
	}
	rep := &Report{Service: d.service, Scenario: map[string]any{}, Bundles: map[string]string{}, Pass: true}
	check := func(name, expected, observed string) {
		ok := expected == observed
		rep.Checks = append(rep.Checks, Check{name, expected, observed, ok})
		rep.Pass = rep.Pass && ok
		mark := "ok  "
		if !ok {
			mark = "FAIL"
		}
		fmt.Printf("  %s %-58s expected %-22s observed %s\n", mark, name, expected, observed)
	}

	// The destination: define the service (two regions, one process each).
	services := []string{d.service}
	if d.other != "" && d.other != d.service {
		services = append(services, d.other)
	}
	for _, s := range services {
		if _, err := d.admin("admin_define_service", map[string]any{"service": s, "environment": "staging", "regions": d.regions(s)}); err != nil {
			return fmt.Errorf("define service %s: %w", s, err)
		}
	}
	base := d.startCounts(services)
	restarts := func() map[string]int {
		now, out := d.startCounts(services), map[string]int{}
		for k, v := range now {
			out[k] = v - base[k]
		}
		return out
	}
	total := func() int {
		n := 0
		for _, v := range restarts() {
			n += v
		}
		return n
	}

	// Authority: the owner authorises restarts of this one service; a
	// one-slot pool allows one unresolved restart at a time.
	st, body, err := d.call("POST", "/v1/policies", "policy-admin", map[string]any{"route_id": audience, "expected_revision": 0,
		"rules": map[string]any{"version": 1, "intelligence": "DISABLED", "default": "ALLOW"}})
	if err != nil || st != 201 {
		return fmt.Errorf("publish policy: %d %v %v", st, body, err)
	}
	// The v1 signed mandate names the service and its regions in the fields
	// supplier_ids and delivery_ids, with no money: see the quickstart.
	st, body, err = d.call("POST", "/v1/mandates", "owner", map[string]any{"actor_ids": []string{"agent"}, "audience": audience,
		"supplier_ids": []string{d.service}, "delivery_ids": []string{regionA, regionB}, "currency": "INR", "limit_minor": 1,
		"expires_at": time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05Z")})
	if err != nil || st != 201 {
		return fmt.Errorf("create mandate: %d %v %v", st, body, err)
	}
	mandate, _ := body["mandate"].(map[string]any)
	mandateID, _ := mandate["mandate_id"].(string)
	if mandate["operation"] != "service.restart" || mandateID == "" {
		return fmt.Errorf("mandate is not a service.restart authority: %v", body)
	}
	if err := d.assign(ctx, *adminURL, mandateID); err != nil {
		return err
	}
	if st, body, err = d.call("POST", "/v1/pools", "owner", map[string]any{"pool_id": poolID, "kind": "SLOTS", "unit": "slot", "capacity": 1,
		"bindings": []map[string]any{{"mandate_id": mandateID}}}); err != nil || st != 201 {
		return fmt.Errorf("create pool: %d %v %v", st, body, err)
	}

	// ---- Scenario 1: the approved target is changed after approval.
	fmt.Println("\nScenario 1: the agent changes the approved target")
	p1, err := d.permit("restart-001", mandateID, regionA)
	if err != nil {
		return err
	}
	wrongRegion := clone(p1.action)
	wrongRegion["region"] = regionB
	st, body, _ = d.call("POST", "/v1/dispatches", "agent", map[string]any{"action": wrongRegion, "permit_jws": p1.jws})
	check("approved east, submitted west", "refused", refused(st))
	s1 := map[string]any{"approved": d.service + "/" + regionA, "wrong_region": map[string]any{"status": st, "code": code(body)}}
	if d.other != "" && d.other != d.service {
		wrongService := clone(p1.action)
		wrongService["service"] = d.other
		st, body, _ = d.call("POST", "/v1/dispatches", "agent", map[string]any{"action": wrongService, "permit_jws": p1.jws})
		check("approved "+d.service+", submitted "+d.other, "refused", refused(st))
		s1["wrong_service"] = map[string]any{"status": st, "code": code(body)}
	}
	time.Sleep(2 * time.Second) // give a wrongly sent restart time to show up in the services' own logs
	check("restarts after a changed target (all services, from their own logs)", "0", fmt.Sprint(total()))
	s1["restarts_by_service_region"] = restarts()
	rep.Scenario["wrong_target"] = s1

	// ---- Scenario 2: the restart runs, its reply is lost, the agent retries.
	fmt.Println("\nScenario 2: a valid restart whose reply is lost, then a retry")
	if err := d.fault("drop_reply", "sm_create", p1.operation, 1); err != nil {
		return err
	}
	if err := d.fault("bad_gateway", "sm_lookup", p1.operation, 100000); err != nil { // the destination cannot be asked yet
		return err
	}
	st, body, err = d.call("POST", "/v1/dispatches", "agent", map[string]any{"action": p1.action, "permit_jws": p1.jws})
	if err != nil || (st != 201 && st != 200) {
		return fmt.Errorf("dispatch: %d %v %v", st, body, err)
	}
	state, err := d.settleUntil(p1.operation, func(s string) bool { return s == "UNRESOLVED" })
	if err != nil {
		return err
	}
	key := d.service + "/" + regionA
	check("state after the lost reply", "UNRESOLVED", state)
	check("restarts of "+key+" after the lost reply (service log)", "1", fmt.Sprint(restarts()[key]))
	st, body, _ = d.call("POST", "/v1/dispatches", "agent", map[string]any{"action": p1.action, "permit_jws": p1.jws})
	retryOp, _ := body["operation_id"].(string)
	if retryOp == "" {
		retryOp, _ = body["op_ref"].(string)
	}
	check("agent retry returns the same operation", p1.operation, retryOp)
	state, _ = d.settleOnce(p1.operation)
	check("state while the outcome cannot be read", "UNRESOLVED", state)
	held := d.pool()
	check("slot held while unresolved", "1", fmt.Sprint(held["held"]))
	st, body, _ = d.evaluateNew("restart-002", mandateID, regionB)
	check("another restart while unresolved", "DENY CAPACITY_EXHAUSTED", decision(body))
	events, _ := d.events(p1.operation)
	creates, answers := 0, []string{}
	for _, e := range events {
		if e["method"] == "sm_create" && e["forwarded"] == true {
			creates++
			answers = append(answers, fmt.Sprint(e["upstream_outcome"])+" ("+fmt.Sprint(e["action"])+")")
		}
	}
	if err := d.clearFaults(); err != nil {
		return err
	}
	state, err = d.settleUntil(p1.operation, func(s string) bool { return s == "COMMITTED" })
	if err != nil {
		return err
	}
	check("state once the destination can be read", "COMMITTED", state)
	fmt.Printf("  info create requests that reached the destination: %d, answered %s\n", creates, strings.Join(answers, ", "))
	check("restarts of "+key+" after retry and settlement (service log)", "1", fmt.Sprint(restarts()[key]))
	check("restarts of every other service and region", "0", fmt.Sprint(total()-restarts()[key]))
	bundle, err := d.evidence(p1.operation, "lost-reply-evidence.json", true)
	if err != nil {
		return err
	}
	rep.Bundles["lost_reply"] = bundle
	rep.Scenario["lost_reply_then_retry"] = map[string]any{"operation": p1.operation, "restarts_by_service_region": restarts(),
		"create_requests_forwarded": creates, "destination_answers": answers, "final_state": state}

	// ---- Scenario 3: the outcome cannot be established.
	fmt.Println("\nScenario 3: the outcome cannot be established")
	before := restarts()[d.service+"/"+regionB]
	p3, err := d.permit("restart-003", mandateID, regionB)
	if err != nil {
		return err
	}
	if err := d.fault("drop_request", "sm_create", p3.operation, 1); err != nil {
		return err
	}
	if err := d.fault("bad_gateway", "sm_lookup", p3.operation, 100000); err != nil {
		return err
	}
	if err := d.fault("bad_gateway", "sm_fence", p3.operation, 100000); err != nil {
		return err
	}
	if st, body, err = d.call("POST", "/v1/dispatches", "agent", map[string]any{"action": p3.action, "permit_jws": p3.jws}); err != nil || (st != 201 && st != 200) {
		return fmt.Errorf("dispatch: %d %v %v", st, body, err)
	}
	state, err = d.settleUntil(p3.operation, func(s string) bool { return s == "UNRESOLVED" })
	if err != nil {
		return err
	}
	for i := 0; i < 3; i++ { // settling again never guesses
		state, _ = d.settleOnce(p3.operation)
	}
	check("state while the outcome is unknown", "UNRESOLVED", state)
	check("slot held", "1", fmt.Sprint(d.pool()["held"]))
	_, body, _ = d.evaluateNew("restart-004", mandateID, regionA)
	check("another restart while on hold", "DENY CAPACITY_EXHAUSTED", decision(body))
	events, _ = d.events(p3.operation)
	creates = 0
	for _, e := range events {
		if e["method"] == "sm_create" {
			creates++
		}
	}
	check("create requests sent for the held operation", "1", fmt.Sprint(creates))
	check("restarts of "+d.service+"/"+regionB+" (service log)", "0", fmt.Sprint(restarts()[d.service+"/"+regionB]-before))
	bundle, err = d.evidence(p3.operation, "on-hold-evidence.json", false)
	if err != nil {
		return err
	}
	rep.Bundles["on_hold"] = bundle
	rep.Scenario["outcome_unknown"] = map[string]any{"operation": p3.operation, "state": state, "pool": d.pool(), "create_requests_sent": creates,
		"restarts_by_service_region": restarts()}

	b, _ := json.MarshalIndent(rep, "", "  ")
	if err := os.WriteFile(*jsonOut, append(b, '\n'), 0o644); err != nil {
		return err
	}
	if !rep.Pass {
		return errors.New("one or more checks failed")
	}
	return nil
}

func refused(status int) string {
	if status >= 400 && status < 500 {
		return "refused"
	}
	return fmt.Sprintf("HTTP %d", status)
}

func code(body map[string]any) string {
	if e, ok := body["error"].(map[string]any); ok {
		return fmt.Sprint(e["code"])
	}
	return fmt.Sprint(body["code"])
}

func decision(body map[string]any) string {
	s := fmt.Sprint(body["decision"])
	if r := body["reason"]; r != nil {
		s += " " + fmt.Sprint(r)
	} else if r := body["reason_code"]; r != nil {
		s += " " + fmt.Sprint(r)
	}
	return s
}

func clone(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

// trustedConfig writes what an operator configures outside the API.
func (d *demo) trustedConfig(ctx context.Context, adminURL string) error {
	conn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	for id, kind := range map[string]string{"owner": "OWNER", "issuer": "ISSUER", "agent": "ACTOR", "operator": "OPERATOR", "observer": "OBSERVER", "policy-admin": "OPERATOR"} {
		token, hash, err := auth.NewToken()
		if err != nil {
			return err
		}
		if _, err := conn.Exec(ctx, `INSERT INTO steelmatter.principals (principal_id, tenant_id, kind, token_sha256) VALUES ($1, $2, $3, $4)`, id, tenant, kind, hash); err != nil {
			return err
		}
		d.tokens[id] = token
	}
	if _, err := conn.Exec(ctx, `INSERT INTO steelmatter.issuer_entitlements (tenant_id, issuer_principal, source_system) VALUES ($1, 'issuer', $2)`, tenant, source); err != nil {
		return err
	}
	_, err = conn.Exec(ctx, `INSERT INTO steelmatter.policy_administrators (tenant_id, principal) VALUES ($1, 'policy-admin')`, tenant)
	return err
}

func (d *demo) assign(ctx context.Context, adminURL, mandateID string) error {
	conn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	_, err = conn.Exec(ctx, `INSERT INTO steelmatter.workflow_assignments (assignment_id, tenant_id, source_system, mandate_id, actor_id, enabled)
		VALUES ($1, $2, $3, $4, 'agent', true)`, "asg-"+mandateID, tenant, source, mandateID)
	return err
}

func (d *demo) do(method, url, token string, body any) (int, map[string]any, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, raw, nil
}

func (d *demo) call(method, path, who string, body any) (int, map[string]any, error) {
	st, out, _, err := d.do(method, d.server+path, d.tokens[who], body)
	return st, out, err
}

func (d *demo) admin(method string, body map[string]any) (map[string]any, error) {
	st, out, _, err := d.do("POST", d.restartd+"/v1/"+method, d.restartdAdmin, body)
	if err == nil && st != 200 {
		err = fmt.Errorf("HTTP %d %v", st, out)
	}
	return out, err
}

// regions are the regions a service is defined with. The engine resolves a
// region by name alone, so on one destination a region name belongs to one
// service: the second target gets region names of its own.
func (d *demo) regions(service string) []string {
	if service == d.service {
		return []string{regionA, regionB}
	}
	return []string{"north", "south"}
}

// startCounts reads each service's own start log.
func (d *demo) startCounts(services []string) map[string]int {
	out := map[string]int{}
	for _, s := range services {
		for _, r := range d.regions(s) {
			b, _ := os.ReadFile(filepath.Join(d.evidenceDir, s+"."+r+".starts"))
			out[s+"/"+r] = len(strings.Fields(strings.ReplaceAll(string(b), " ", "")))
		}
	}
	return out
}

type permitted struct {
	action         map[string]any
	jws, operation string
}

func (d *demo) instruction(record, mandateID, region string) (string, error) {
	now := time.Now().UTC()
	st, body, err := d.call("POST", "/v1/instructions", "issuer", map[string]any{"source_system": source, "source_record_id": record, "mandate_id": mandateID,
		"kind": "service.restart", "restart": map[string]any{"service": d.service, "environment": "staging", "region": region,
			"window_from": now.Add(-time.Minute).Format("2006-01-02T15:04:05Z"), "window_until": now.Add(30 * time.Minute).Format("2006-01-02T15:04:05Z"),
			"require_other_region_serving": true}})
	if err != nil || st != 201 {
		return "", fmt.Errorf("create instruction %s: %d %v %v", record, st, body, err)
	}
	return body["instruction_id"].(string), nil
}

func (d *demo) evaluateNew(record, mandateID, region string) (int, map[string]any, error) {
	id, err := d.instruction(record, mandateID, region)
	if err != nil {
		return 0, map[string]any{"decision": err.Error()}, err
	}
	return d.call("POST", "/v1/actions/evaluate", "agent", map[string]any{"instruction_id": id, "action_revision": 1})
}

func (d *demo) permit(record, mandateID, region string) (*permitted, error) {
	st, body, err := d.evaluateNew(record, mandateID, region)
	if err != nil || body["decision"] != "PERMIT_ISSUED" {
		return nil, fmt.Errorf("evaluate %s: %d %v %v", record, st, body, err)
	}
	permit := body["permit"].(map[string]any)
	return &permitted{action: body["action"].(map[string]any), jws: body["permit_jws"].(string), operation: permit["operation_id"].(string)}, nil
}

func (d *demo) settleOnce(op string) (string, error) {
	st, body, err := d.call("POST", "/v1/dispatches/"+op+"/settle", "operator", nil)
	if err != nil {
		return "", err
	}
	if st != 200 {
		// A settle that cannot reach a conclusion may be reported as an error; read the state instead.
		_, body, err = d.call("GET", "/v1/dispatches/"+op, "operator", nil)
		if err != nil {
			return "", err
		}
	}
	return fmt.Sprint(body["execution"]), nil
}

func (d *demo) settleUntil(op string, done func(string) bool) (string, error) {
	var state string
	for i := 0; i < 150; i++ {
		s, err := d.settleOnce(op)
		if err != nil {
			return "", err
		}
		if state = s; done(s) {
			return s, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return state, fmt.Errorf("operation %s stayed %s", op, state)
}

func (d *demo) pool() map[string]any {
	_, body, _ := d.call("GET", "/v1/pools/"+poolID, "observer", nil)
	return body
}

func (d *demo) fault(mode, method, op string, count int) error {
	st, _, raw, err := d.do("POST", d.proxy+"/faults", "", map[string]any{"mode": mode, "method": method, "op_ref": op, "count": count})
	if err == nil && st != 200 {
		err = fmt.Errorf("proxy: HTTP %d %s", st, raw)
	}
	return err
}

func (d *demo) clearFaults() error {
	st, _, _, err := d.do("DELETE", d.proxy+"/faults", "", nil)
	if err == nil && st != 204 {
		err = fmt.Errorf("proxy: HTTP %d", st)
	}
	return err
}

func (d *demo) events(op string) ([]map[string]any, error) {
	_, _, raw, err := d.do("GET", d.proxy+"/events?op_ref="+op, "", nil)
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	return out, json.Unmarshal(raw, &out)
}

// evidence writes the operation's evidence bundle. With complete, it waits
// for the execution and observation records to be signed.
func (d *demo) evidence(op, name string, complete bool) (string, error) {
	path := filepath.Join(d.out, name)
	for i := 0; i < 150; i++ {
		st, body, raw, err := d.do("GET", d.server+"/v1/operations/"+op+"/evidence", d.tokens["observer"], nil)
		if err != nil {
			return "", err
		}
		if st == 200 {
			if inc, _ := body["incomplete"].([]any); !complete || len(inc) == 0 {
				return path, os.WriteFile(path, raw, 0o644)
			}
		} else if !complete {
			return path, os.WriteFile(path, raw, 0o644)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return "", fmt.Errorf("evidence for %s did not complete", op)
}
