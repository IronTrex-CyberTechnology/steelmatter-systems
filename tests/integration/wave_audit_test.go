//go:build integration && failpoints

package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
)

// Offline audit qualification. These tests do not add a new verifier. They
// run the existing public offline audit CLI
// (packages/verifier/src/cli.ts verify --fail-on ...) on signed evidence
// receipts exported by the real API. The fixtures are disposable: a fresh
// per-test database and anchor (dbtest), synthetic keys and the in-memory stub
// destination. Nothing goes over the network beyond the local test database.

// auditCLI runs the public audit CLI in its normal "verify" mode with
// --fail-on. It returns the process exit code and the parsed JSON report. Exit
// code 2 means a usage or input error and always fails the test.
func (e *env) auditCLI(bundle map[string]any, failOn string) (int, map[string]any) {
	e.t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		e.t.Fatal("node is required for the offline audit CLI")
	}
	b, err := json.Marshal(bundle)
	if err != nil {
		e.t.Fatal(err)
	}
	path := filepath.Join(e.t.TempDir(), "receipt.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		e.t.Fatal(err)
	}
	cmd := exec.Command(node, "../../packages/verifier/src/cli.ts", "verify",
		"--trust", filepath.Join(e.keysDir, "trust-store.json"), "--bundle", path, "--format", "json", "--fail-on", failOn)
	out, err := cmd.Output()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			e.t.Fatal(err)
		}
		code = ee.ExitCode()
		if code != 1 {
			e.t.Fatalf("audit CLI exit %d (usage/input error)\n%s", code, ee.Stderr)
		}
	}
	var report map[string]any
	if err := json.Unmarshal(out, &report); err != nil {
		e.t.Fatalf("audit CLI output: %v\n%s", err, out)
	}
	return code, report
}

// cloneBundle deep-copies an exported receipt so each tamper case starts from
// the untouched original.
func cloneBundle(t *testing.T, b map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// rewritePayload changes the signed payload of one JWS in a receipt without
// re-signing. It fails the test unless the edit actually changed the payload.
func rewritePayload(t *testing.T, b map[string]any, field string, edit func(string) string) {
	t.Helper()
	recs := b["records"].(map[string]any)
	parts := strings.Split(recs[field].(string), ".")
	if len(parts) != 3 {
		t.Fatalf("%s is not a compact JWS", field)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	forged := edit(string(payload))
	if forged == string(payload) {
		t.Fatalf("%s: tamper edit did not change the payload", field)
	}
	recs[field] = parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(forged)) + "." + parts[2]
}

func auditStatus(r map[string]any, dim string) any { return r[dim].(map[string]any)["status"] }

// refreshReadback makes the next observer pass due and runs it once.
func refreshReadback(t *testing.T, e *env, op string) {
	t.Helper()
	e.admin(`UPDATE steelmatter.r1_observations SET recorded_at=clock_timestamp()-interval '2 minutes' WHERE operation_id=$1`, op)
	if n, err := e.eng.ObserveR1Due(context.Background()); err != nil || n != 1 {
		t.Fatalf("readback count %d: %v", n, err)
	}
}

// The write lands but its reply is lost (timeout), and the follow-up lookups
// fail before reaching the destination (retries). The operation settles to
// exactly one destination write. The audit CLI reports that one write as a
// complete, matching, signed chain. Later, an administrator changes the order
// at the destination. The CLI then blocks: its exit code is non-zero under
// --fail-on observation, and nothing new is written or refunded.
func TestWaveAuditFixture(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	p := e.permitted()
	mustDispatch(t, e, p)

	a.s.DropNextReplies(p.operation, 1) // create applies; reply lost
	requireExecution(t, "timeout after write", e.settle(p.operation, a.s), engine.DispatchUnresolved)
	a.s.FailNextCalls(p.operation, 2) // two retries never reach the destination
	for i := 0; i < 2; i++ {
		requireExecution(t, "retry "+strconv.Itoa(i+1), e.settle(p.operation, a.s), engine.DispatchUnresolved)
		requireBuckets(t, "held during retries", e.buckets(p.mandate), r1Unresolved)
	}
	requireExecution(t, "lookup finds the write", e.settle(p.operation, a.s), engine.DispatchCommitted)
	requireExecution(t, "settled again", e.settle(p.operation, a.s), engine.DispatchCommitted)
	requireBuckets(t, "committed once", e.buckets(p.mandate), r1Committed)
	if n := a.s.Creates(); n != 1 {
		t.Fatalf("destination creates %d; want one write", n)
	}
	look, err := a.s.Lookup(context.Background(), p.operation)
	if err != nil || look.Destination == nil || look.Destination.ID == "" {
		t.Fatalf("destination order: %+v %v", look, err)
	}

	bundle := assertR1Evidence(t, e, p) // signs, observes and exports the receipt
	if n := e.count(`SELECT count(*) FROM steelmatter.r1_executions`); n != 1 {
		t.Fatalf("execution records after signing: got %d, want 1", n)
	}
	code, r := e.auditCLI(bundle, "integrity,issuer,profile,linkage,chronology,observation")
	if code != 0 {
		t.Fatalf("audit CLI rejected a clean receipt: %v", r)
	}
	if r["operation_id"] != p.operation || auditStatus(r, "linkage") != "COMPLETE" || auditStatus(r, "chronology") != "CONSISTENT" ||
		auditStatus(r, "observation") != "MATCH" || r["observation"].(map[string]any)["observed_matches_action"] != true {
		t.Fatalf("audit report for the single write: %v", r)
	}
	for _, kind := range []string{"mandate", "permit", "execution", "observation"} {
		if rec := record(r, kind); rec["integrity"] != "VALID" || rec["issuer"] != "TRUSTED" {
			t.Fatalf("%s receipt: %v", kind, rec)
		}
	}
	// The one observed write is the destination's one order.
	recs := bundle["records"].(map[string]any)
	ex, verr := contract.Verify(recs["execution_jws"].(string), contract.KindExecution, e.eng.Trust)
	if verr != nil {
		t.Fatal(verr)
	}
	ob, verr := contract.Verify(recs["observation_jws"].(string), contract.KindObservation, e.eng.Trust)
	if verr != nil {
		t.Fatal(verr)
	}
	xr, obs := ex.Value.(*contract.Execution), ob.Value.(*contract.Observation)
	if xr.OperationID != p.operation || xr.TargetOrderID != look.Destination.ID || obs.TargetOrderID != look.Destination.ID || obs.Status != "MATCH" {
		t.Fatalf("receipt order %q/%q, destination order %q, observation %s", xr.TargetOrderID, obs.TargetOrderID, look.Destination.ID, obs.Status)
	}

	// Changed target: an administrator edits the committed order.
	if !a.s.EditOrder(p.operation, func(o *connector.Order) { o.Lines[0].UnitPriceMinor++; o.AmountMinor += o.Lines[0].Quantity }) {
		t.Fatal("edit at destination")
	}
	refreshReadback(t, e, p.operation)
	st, changed := e.call("GET", "/v1/operations/"+p.operation+"/evidence", "observer-a", nil)
	requireStatus(t, "evidence after change", st, changed, 200, "")
	code, r = e.auditCLI(changed, "integrity,issuer,linkage,observation")
	if code != 1 {
		t.Fatalf("audit CLI did not block a changed target (exit %d): %v", code, r)
	}
	if auditStatus(r, "observation") != "MISMATCH" || r["observation"].(map[string]any)["observed_matches_action"] != false {
		t.Fatalf("changed target not reported: %v", r["observation"])
	}
	// Only the observation dimension blocks; the receipts are still authentic.
	if code, r = e.auditCLI(changed, "integrity,issuer,linkage"); code != 0 || auditStatus(r, "linkage") != "COMPLETE" {
		t.Fatalf("authentic receipts after change: exit %d %v", code, r)
	}
	requireBuckets(t, "no refund or new write", e.buckets(p.mandate), r1Committed)
	if a.s.Creates() != 1 {
		t.Fatalf("destination creates %d after change", a.s.Creates())
	}
}

// Receipts edited after signing are rejected by the audit CLI. The untouched
// receipt is checked first so the test cannot pass vacuously.
func TestWaveAuditTamper(t *testing.T) {
	e := newR1Env(t)
	a := withAnchor(t, e)
	p := e.permitted()
	mustDispatch(t, e, p)
	requireExecution(t, "commit", e.settle(p.operation, a.s), engine.DispatchCommitted)
	clean := assertR1Evidence(t, e, p)
	const gate = "integrity,issuer,profile,linkage,observation"
	if code, r := e.auditCLI(clean, gate); code != 0 || auditStatus(r, "observation") != "MATCH" {
		t.Fatalf("control receipt not accepted: exit %d %v", code, r)
	}

	amount := regexp.MustCompile(`"amount_minor":(\d+)`)
	t.Run("execution amount", func(t *testing.T) {
		b := cloneBundle(t, clean)
		rewritePayload(t, b, "execution_jws", func(s string) string {
			return amount.ReplaceAllStringFunc(s, func(m string) string {
				n, _ := strconv.ParseInt(amount.FindStringSubmatch(m)[1], 10, 64)
				return `"amount_minor":` + strconv.FormatInt(n-1, 10)
			})
		})
		code, r := e.auditCLI(b, gate)
		if rec := record(r, "execution"); code != 1 || rec["integrity"] != "INVALID" || rec["code"] != "JWS_SIGNATURE_INVALID" {
			t.Fatalf("forged execution accepted: exit %d %v", code, rec)
		}
		if auditStatus(r, "linkage") == "COMPLETE" {
			t.Fatal("linkage complete despite a forged execution")
		}
	})
	t.Run("permit signature", func(t *testing.T) {
		b := cloneBundle(t, clean)
		recs := b["records"].(map[string]any)
		parts := strings.Split(recs["permit_jws"].(string), ".")
		sig := []byte(parts[2])
		sig[10] = map[bool]byte{true: 'B', false: 'A'}[sig[10] == 'A']
		recs["permit_jws"] = parts[0] + "." + parts[1] + "." + string(sig)
		code, r := e.auditCLI(b, gate)
		if rec := record(r, "permit"); code != 1 || rec["integrity"] != "INVALID" || rec["code"] != "JWS_SIGNATURE_INVALID" {
			t.Fatalf("permit with a broken signature accepted: exit %d %v", code, rec)
		}
	})
	t.Run("hidden destination change", func(t *testing.T) {
		// A real change is observed as MISMATCH. Then the receipt is edited to
		// claim MATCH.
		if !a.s.EditOrder(p.operation, func(o *connector.Order) { o.AmountMinor++ }) {
			t.Fatal("edit at destination")
		}
		refreshReadback(t, e, p.operation)
		_, b := e.call("GET", "/v1/operations/"+p.operation+"/evidence", "observer-a", nil)
		if code, r := e.auditCLI(b, gate); code != 1 || auditStatus(r, "observation") != "MISMATCH" {
			t.Fatalf("real change not reported: exit %d %v", code, r["observation"])
		}
		rewritePayload(t, b, "observation_jws", func(s string) string {
			if strings.Count(s, `"status":"MISMATCH"`) != 1 {
				t.Fatalf("observation payload: %s", s)
			}
			return strings.Replace(s, `"status":"MISMATCH"`, `"status":"MATCH"`, 1)
		})
		code, r := e.auditCLI(b, gate)
		if rec := record(r, "observation"); code != 1 || rec["integrity"] != "INVALID" || rec["code"] != "JWS_SIGNATURE_INVALID" {
			t.Fatalf("forged observation accepted: exit %d %v", code, rec)
		}
	})
	if a.s.Creates() != 1 {
		t.Fatalf("destination creates %d after tamper checks", a.s.Creates())
	}
}
