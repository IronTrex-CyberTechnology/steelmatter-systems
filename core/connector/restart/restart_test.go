package restart

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/actionkind"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
)

func TestConfigRules(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no host":              {URL: "http://", ObserverToken: "o", ExecutorToken: "e"},
		"plain http off-host":  {URL: "http://staging.example:18080", ObserverToken: "o", ExecutorToken: "e"},
		"no observer token":    {URL: "http://127.0.0.1:18080", ExecutorToken: "e"},
		"same tokens":          {URL: "http://127.0.0.1:18080", ObserverToken: "x", ExecutorToken: "x"},
		"read-only with write": {URL: "http://127.0.0.1:18080", ObserverToken: "o", ExecutorToken: "e", ReadOnly: true},
		"no executor token":    {URL: "http://127.0.0.1:18080", ObserverToken: "o"},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(Config{URL: "http://localhost:18080", ObserverToken: "o", ExecutorToken: "e"}); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{URL: "https://staging.example", ObserverToken: "o", ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
}

// A read-only connector sends nothing for a write and uses the observer
// token for reads; a transport failure is UNKNOWN for a write and
// UNAVAILABLE for a lookup, never "not sent".
func TestIdentitiesAndFailureRule(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Path+" "+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if strings.HasSuffix(r.URL.Path, "sm_lookup") {
			_ = json.NewEncoder(w).Encode(connector.Result{OpRef: "op-1", Call: "lookup", Outcome: connector.NotFoundNow})
			return
		}
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	ro, err := New(Config{URL: srv.URL, ObserverToken: "obs", ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	a := connector.Action{OpRef: "op-1", Kind: actionkind.ServiceRestart, Material: json.RawMessage(`{}`)}
	if _, err := ro.Execute(ctx, a); err == nil {
		t.Fatal("read-only executed")
	}
	if _, err := ro.Fence(ctx, "op-1", 0); err == nil {
		t.Fatal("read-only fenced")
	}
	if r, err := ro.Lookup(ctx, "op-1"); err != nil || r.Outcome != connector.NotFoundNow {
		t.Fatalf("lookup %+v %v", r, err)
	}
	if len(calls) != 1 || calls[0] != "/v1/sm_lookup obs" {
		t.Fatalf("calls %v", calls)
	}
	rw, err := New(Config{URL: srv.URL, ObserverToken: "obs", ExecutorToken: "exec"})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := rw.Execute(ctx, a); err != nil || r.Outcome != connector.Unknown {
		t.Fatalf("execute on a failing destination: %+v %v", r, err)
	}
	if r, err := rw.Fence(ctx, "op-1", 0); err != nil || r.Outcome != connector.Unknown {
		t.Fatalf("fence on a failing destination: %+v %v", r, err)
	}
	if r, err := rw.Readiness(ctx, a); err != nil || r.Outcome != connector.NotReady || r.Reason != connector.ReasonDestinationUnavailable {
		t.Fatalf("readiness on a failing destination: %+v %v", r, err)
	}
	if r, err := rw.Execute(ctx, connector.Action{OpRef: "op-2"}); err != nil || r.Outcome != connector.Unknown || r.Reason != "KIND_OUT_OF_SCOPE" {
		t.Fatalf("purchase action to the restart connector: %+v %v", r, err)
	}
	if calls[len(calls)-1] != "/v1/sm_readiness exec" || calls[len(calls)-2] != "/v1/sm_fence exec" {
		t.Fatalf("executor identity not used for writes: %v", calls)
	}
}

func TestRestartConnectorDoesNotFollowRedirects(t *testing.T) {
	var hits int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		_ = json.NewEncoder(w).Encode(connector.Result{OpRef: "op-1", Call: "execute", Outcome: connector.Created})
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/unexpected", http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	for _, client := range []*http.Client{nil, origin.Client()} {
		c, err := New(Config{URL: origin.URL, ExecutorToken: "exec", ObserverToken: "obs", HTTPClient: client})
		if err != nil {
			t.Fatal(err)
		}
		r, err := c.Execute(t.Context(), connector.Action{OpRef: "op-1", Kind: actionkind.ServiceRestart, Material: json.RawMessage(`{}`)})
		if err != nil || r.Outcome != connector.Unknown || hits != 0 {
			t.Fatalf("redirected write: outcome %s, second destination received %d requests, error %v", r.Outcome, hits, err)
		}
		if client != nil && client.CheckRedirect != nil {
			t.Fatal("connector changed the caller's HTTP client")
		}
	}
}

func TestRestartRejectsUnboundReplies(t *testing.T) {
	for _, bad := range []connector.Result{
		{Call: "readiness", Outcome: connector.Ready},
		{OpRef: "other", Call: "readiness", Outcome: connector.Ready},
		{OpRef: "wanted", Call: "execute", Outcome: connector.Ready},
		{OpRef: "wanted", Call: "readiness"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(bad)
		}))
		c, err := New(Config{URL: srv.URL, ExecutorToken: "exec", ObserverToken: "obs"})
		if err != nil {
			t.Fatal(err)
		}
		r, err := c.Readiness(t.Context(), connector.Action{OpRef: "wanted", Kind: actionkind.ServiceRestart})
		srv.Close()
		if err != nil || r.Outcome != connector.NotReady {
			t.Fatalf("unbound response %+v yielded %+v, %v", bad, r, err)
		}
	}
}
