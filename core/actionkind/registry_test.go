package actionkind

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
)

func purchaseJSON(t *testing.T) []byte {
	t.Helper()
	untaxed, tax, delivery := int64(8_000_000), int64(0), int64(1)
	a := contract.Action{SchemaVersion: contract.SchemaVersion, CryptoProfile: contract.CryptoProfile, TenantID: "t1", InstructionID: "inst-1",
		ActionRevision: 1, ActorID: "agent-a", Audience: "synthetic-procurement", Operation: PurchaseOrderIssue, SupplierID: "supplier-a", SupplierRevision: 1,
		DeliveryID: "warehouse-a", Currency: contract.Currency, Lines: []contract.Line{{ItemID: "item-a", Quantity: 2, UnitPriceMinor: 4_000_000}},
		AmountMinor: 8_000_000, AmountUntaxedMinor: &untaxed, TaxMinor: &tax, DeliveryRevision: &delivery}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func restartJSON() []byte {
	raw, _ := json.Marshal(RestartAction{SchemaVersion: "1", CryptoProfile: contract.CryptoProfile, Kind: ServiceRestart, TenantID: "t1", InstructionID: "inst-1", ActionRevision: 1,
		ActorID: "agent-a", Audience: "cloud-ops", Service: "api", ServiceRevision: 1, Environment: "prod", Region: "east", RegionRevision: 1, WindowFrom: "2026-11-07T10:00:00Z",
		WindowUntil: "2026-11-07T11:00:00Z", RequireOtherRegionServing: true})
	return raw
}

// The purchase encoder is the contract encoder, byte for byte.
func TestPurchaseEncoderIsByteCompatible(t *testing.T) {
	k, ok := Default.Lookup(PurchaseOrderIssue)
	if !ok {
		t.Fatal("purchase kind not registered")
	}
	raw := purchaseJSON(t)
	canonical, digest, err := k.Encode(raw)
	if err != nil {
		t.Fatal(err)
	}
	wantCanonical, wantDigest, err := contract.CanonicalDigest(contract.KindAction, raw)
	if err != nil {
		t.Fatal(err)
	}
	if string(canonical) != string(wantCanonical) || digest != wantDigest {
		t.Fatalf("purchase encoder differs from the contract encoder")
	}
}

// A restart with the same identities as a purchase has another digest domain
// and schema; a purchase permission never authorises a restart.
func TestKindsAreSeparated(t *testing.T) {
	p, _ := Default.Lookup(PurchaseOrderIssue)
	r, _ := Default.Lookup(ServiceRestart)
	if p.DigestKind == r.DigestKind || p.SchemaID == r.SchemaID {
		t.Fatal("kinds share a digest domain or schema")
	}
	if _, pd, err := p.Encode(purchaseJSON(t)); err != nil {
		t.Fatal(err)
	} else if _, rd, err := r.Encode(restartJSON()); err != nil {
		t.Fatal(err)
	} else if pd == rd {
		t.Fatal("digests collide")
	}
	if Authorises(PurchaseOrderIssue, ServiceRestart) || Authorises("", ServiceRestart) || !Authorises(PurchaseOrderIssue, PurchaseOrderIssue) {
		t.Fatal("authorisation across kinds")
	}
	if _, _, err := p.Encode(restartJSON()); err == nil {
		t.Fatal("the purchase encoder accepted a restart payload")
	}
	if _, _, err := r.Encode(purchaseJSON(t)); err == nil {
		t.Fatal("the restart encoder accepted a purchase payload")
	}
	// Registration refuses a kind sharing a domain with another.
	reg := &Registry{}
	if err := reg.Register(Purchase()); err != nil {
		t.Fatal(err)
	}
	dup := Restart()
	dup.ID = "other"
	dup.DigestKind = string(contract.KindAction)
	if err := reg.Register(dup); err == nil {
		t.Fatal("a kind sharing the purchase digest domain was registered")
	}
	if err := reg.Register(Purchase()); err == nil {
		t.Fatal("duplicate registration accepted")
	}
}

func TestRestartEncoderIsDeterministicAndStrict(t *testing.T) {
	r, _ := Default.Lookup(ServiceRestart)
	raw := restartJSON()
	_, d1, err := r.Encode(raw)
	if err != nil {
		t.Fatal(err)
	}
	// Key order does not matter; a material change does.
	reordered := []byte(`{"window_until":"2026-11-07T11:00:00Z","window_from":"2026-11-07T10:00:00Z","tenant_id":"t1","service":"api","schema_version":"1",
		"require_other_region_serving":true,"region":"east","kind":"service.restart","instruction_id":"inst-1","environment":"prod","audience":"cloud-ops",
		"actor_id":"agent-a","action_revision":1,"crypto_profile":"SM-JWS-ES256-1","service_revision":1,"region_revision":1}`)
	if _, d2, err := r.Encode(reordered); err != nil || d2 != d1 {
		t.Fatalf("reordered keys changed the digest: %v %s %s", err, d1, d2)
	}
	changed := strings.Replace(string(raw), `"region":"east"`, `"region":"west"`, 1)
	if _, d3, err := r.Encode([]byte(changed)); err != nil || d3 == d1 {
		t.Fatalf("a changed region kept the digest: %v", err)
	}
	for name, bad := range map[string]string{
		"unknown field": strings.Replace(string(raw), `"region":"east"`, `"region":"east","email":"x@example.com"`, 1),
		"missing field": strings.Replace(string(raw), `"region":"east",`, ``, 1),
		"window order":  strings.Replace(string(raw), `"window_until":"2026-11-07T11:00:00Z"`, `"window_until":"2026-11-07T09:00:00Z"`, 1),
		"wrong kind":    strings.Replace(string(raw), `"kind":"service.restart"`, `"kind":"purchase_order.issue"`, 1),
		"duplicate key": strings.Replace(string(raw), `"region":"east"`, `"region":"east","region":"west"`, 1),
	} {
		if _, _, err := r.Encode([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestComparatorsJudgeMaterialFacts(t *testing.T) {
	p, _ := Default.Lookup(PurchaseOrderIssue)
	observed := `{"state":"purchase","supplier_ref":"supplier-a","supplier_revision":1,"delivery_ref":"warehouse-a","delivery_revision":1,"currency":"INR",
		"amount_minor":8000000,"amount_untaxed_minor":8000000,"tax_minor":0,"lines":[{"item_ref":"item-a","quantity":2,"unit_price_minor":4000000}]}`
	c, err := p.Compare(purchaseJSON(t), []byte(observed))
	if err != nil || !c.Match {
		t.Fatalf("matching order: %+v %v", c, err)
	}
	// Same total, different supplier: a changed purchase (M1-T03).
	c, _ = p.Compare(purchaseJSON(t), []byte(strings.Replace(observed, `"supplier_ref":"supplier-a"`, `"supplier_ref":"supplier-b"`, 1)))
	if c.Match || len(c.Differences) != 1 || c.Differences[0] != "supplier_id" {
		t.Fatalf("supplier substitution: %+v", c)
	}
	c, _ = p.Compare(purchaseJSON(t), []byte(strings.Replace(observed, `"state":"purchase"`, `"state":"draft"`, 1)))
	if c.Match {
		t.Fatal("a draft order matched")
	}
	r, _ := Default.Lookup(ServiceRestart)
	c, err = r.Compare(restartJSON(), []byte(`{"service":"api","service_revision":1,"region":"east","region_revision":1,"environment":"prod","job_id":"j1","state":"SUCCEEDED","healthy":true,"old_pid":10,"new_pid":11}`))
	if err != nil || !c.Match {
		t.Fatalf("restart match: %+v %v", c, err)
	}
	c, _ = r.Compare(restartJSON(), []byte(`{"service":"api","service_revision":1,"region":"east","region_revision":1,"environment":"prod","job_id":"j1","state":"SUCCEEDED","healthy":false,"old_pid":10,"new_pid":11}`))
	if c.Match || c.Differences[0] != "healthy" {
		t.Fatalf("unhealthy restart matched: %+v", c)
	}
	c, _ = r.Compare(restartJSON(), []byte(`{"service":"api","service_revision":1,"region":"west","region_revision":1,"environment":"prod","job_id":"j1","state":"RUNNING","healthy":true,"old_pid":10,"new_pid":11}`))
	if c.Match || len(c.Differences) != 2 {
		t.Fatalf("wrong region and running: %+v", c)
	}
}

func TestDescribeReportsQualification(t *testing.T) {
	ds := Default.Describe([]string{PurchaseOrderIssue}, nil)
	if len(ds) != len(Default.IDs()) || len(ds) < 2 {
		t.Fatalf("%d kinds described, %d registered", len(ds), len(Default.IDs()))
	}
	byID := map[string]Description{}
	for _, d := range ds {
		byID[d.ID] = d
	}
	if p := byID[PurchaseOrderIssue]; !p.Enabled || p.Qualification != QualificationQualified || !p.Capability.ProvesNoEffect {
		t.Fatalf("purchase %+v", p)
	}
	if r := byID[ServiceRestart]; r.Enabled || r.Qualification != QualificationNotQualified || r.Capability.AutoRetry || r.Resources.Monetary {
		t.Fatalf("restart %+v", r)
	}
	for _, d := range Default.Describe(nil, []string{PurchaseOrderIssue}) {
		want := QualificationNotQualified
		if d.ID == PurchaseOrderIssue {
			want = QualificationObserveOnly
		}
		if d.Qualification != want || d.Enabled {
			t.Fatalf("observe-only %+v", d)
		}
	}
}

func TestRestartSuccessRequiresObservedJobAndReplacement(t *testing.T) {
	// A healthy replacement is required even when no peer-region check was requested.
	action := []byte(strings.Replace(string(restartJSON()), `"require_other_region_serving":true`, `"require_other_region_serving":false`, 1))
	for name, change := range map[string]func(*RestartObserved){
		"missing environment": func(o *RestartObserved) { o.Environment = "" },
		"missing job":         func(o *RestartObserved) { o.JobID = "" },
		"missing old process": func(o *RestartObserved) { o.OldPID = 0 },
		"missing new process": func(o *RestartObserved) { o.NewPID = 0 },
		"same process":        func(o *RestartObserved) { o.NewPID = o.OldPID },
		"unhealthy":           func(o *RestartObserved) { o.Healthy = false },
	} {
		t.Run(name, func(t *testing.T) {
			o := RestartObserved{Service: "api", ServiceRevision: 1, Region: "east", RegionRevision: 1,
				Environment: "prod", JobID: "j1", State: RestartSucceeded, Healthy: true, OldPID: 10, NewPID: 11}
			change(&o)
			raw, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			c, err := CompareRestart(action, raw)
			if err != nil || c.Match {
				t.Fatalf("incomplete or contradictory restart evidence: %+v, %v", c, err)
			}
		})
	}
}
