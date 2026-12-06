//go:build integration

package integration

// Wave v1 receipt qualification: the public SM-JWS-ES256-1 verifier entry
// points (contract.Verify and the standalone verifier CLI) accept the pinned
// golden and evidence vectors under caller-supplied trust only, and reject
// any change to signed payload bytes. Offline: no database, network or key
// generation; the private keys behind the vectors were discarded.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/keys"
)

const (
	waveV1GoldenPath   = "../../fixtures/vectors/golden-v1.json"
	waveV1EvidencePath = "../../fixtures/vectors/evidence-v1.json"
	// Present in every signed packet payload; the mutation keeps the payload
	// schema-valid and canonical so only the signature can reject it.
	waveV1Field    = `"tenant_id":"synthetic-org"`
	waveV1Mutation = `"tenant_id":"synthetic-orh"`
)

type waveV1Golden struct {
	VectorSet     string          `json:"vector_set"`
	CryptoProfile string          `json:"crypto_profile"`
	TrustStore    json.RawMessage `json:"trust_store"`
	JWSPositive   []struct {
		Name          string        `json:"name"`
		Kind          contract.Kind `json:"kind"`
		Kid           string        `json:"kid"`
		JWS           string        `json:"jws"`
		PayloadDigest string        `json:"payload_digest"`
	} `json:"jws_positive"`
}

type waveV1Evidence struct {
	FixtureSet string          `json:"fixture_set"`
	TrustStore json.RawMessage `json:"trust_store"`
	Cases      []struct {
		Name   string         `json:"name"`
		Bundle map[string]any `json:"bundle"`
	} `json:"cases"`
}

func waveV1Load(t *testing.T) (*waveV1Golden, *keys.TrustStore, *waveV1Evidence, *keys.TrustStore) {
	t.Helper()
	var g waveV1Golden
	var ev waveV1Evidence
	for path, dst := range map[string]any{waveV1GoldenPath: &g, waveV1EvidencePath: &ev} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber() // keep bundle numbers byte-exact for the CLI
		if err := d.Decode(dst); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	if g.VectorSet != "steelmatter-golden-v1" || g.CryptoProfile != "SM-JWS-ES256-1" || len(g.JWSPositive) != 4 {
		t.Fatalf("golden vectors not the pinned v1 set: %s %s %d", g.VectorSet, g.CryptoProfile, len(g.JWSPositive))
	}
	if ev.FixtureSet != "steelmatter-evidence-v1" || len(ev.Cases) == 0 {
		t.Fatalf("evidence vectors not the pinned v1 set: %s", ev.FixtureSet)
	}
	gt, err := keys.ParseTrustStore(g.TrustStore)
	if err != nil {
		t.Fatal(err)
	}
	et, err := keys.ParseTrustStore(ev.TrustStore)
	if err != nil {
		t.Fatal(err)
	}
	return &g, gt, &ev, et
}

// waveV1CompleteBundle returns a deep copy of the pinned "complete" chain.
func waveV1CompleteBundle(t *testing.T, ev *waveV1Evidence) map[string]any {
	t.Helper()
	for _, c := range ev.Cases {
		if c.Name == "complete" {
			b, _ := json.Marshal(c.Bundle)
			d := json.NewDecoder(bytes.NewReader(b))
			d.UseNumber()
			var out map[string]any
			if err := d.Decode(&out); err != nil {
				t.Fatal(err)
			}
			return out
		}
	}
	t.Fatal(`evidence vectors have no "complete" case`)
	return nil
}

// waveV1CLIEnv reuses verifyWithCLI with the vectors' trust store as the
// caller-supplied anchor; the CLI never fetches keys.
func waveV1CLIEnv(t *testing.T, ev *waveV1Evidence) *env {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "trust-store.json"), ev.TrustStore, 0o600); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, keysDir: dir}
}

// waveV1Mutate changes one signed payload byte sequence, keeping the header
// and signature segments intact.
func waveV1Mutate(t *testing.T, jws string) string {
	t.Helper()
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %d segments", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(payload), waveV1Field) != 1 {
		t.Fatalf("payload lacks %s; mutation would be vacuous", waveV1Field)
	}
	mutated := strings.Replace(string(payload), waveV1Field, waveV1Mutation, 1)
	out := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(mutated)) + "." + parts[2]
	if out == jws {
		t.Fatal("mutation produced the original JWS")
	}
	return out
}

func TestWaveV1ReceiptAcceptsOriginal(t *testing.T) {
	g, goldenTrust, ev, evidenceTrust := waveV1Load(t)

	// Library entry point: each pinned ES256 golden record verifies under the
	// caller-supplied golden trust store with the pinned digest and signer.
	for _, c := range g.JWSPositive {
		t.Run("library/"+c.Name, func(t *testing.T) {
			v, verr := contract.Verify(c.JWS, c.Kind, goldenTrust)
			if verr != nil {
				t.Fatalf("genuine %s rejected: %v", c.Kind, verr)
			}
			if v.Kind != c.Kind || v.Kid != c.Kid || v.Digest != c.PayloadDigest {
				t.Fatalf("got kind %s kid %s digest %s; want %s %s %s", v.Kind, v.Kid, v.Digest, c.Kind, c.Kid, c.PayloadDigest)
			}
			if v.SignedKey.Kid != c.Kid {
				t.Fatalf("attributed to %s; want %s", v.SignedKey.Kid, c.Kid)
			}
			// Trust is caller-supplied: a different anchor set does not accept it.
			if _, verr := contract.Verify(c.JWS, c.Kind, evidenceTrust); verr == nil || verr.Code != contract.CodeJWSKeyUntrusted {
				t.Fatalf("verified without its signer in the supplied trust store: %v", verr)
			}
		})
	}

	// CLI entry point: the pinned evidence chain verifies end to end.
	t.Run("cli/complete", func(t *testing.T) {
		r := waveV1CLIEnv(t, ev).verifyWithCLI(waveV1CompleteBundle(t, ev))
		for _, kind := range []string{"mandate", "permit", "execution", "observation"} {
			rec := record(r, kind)
			if rec["integrity"] != "VALID" || rec["issuer"] != "TRUSTED" || rec["profile"] != "SUPPORTED" || rec["payload"] != "VALID" {
				t.Fatalf("%s: %v", kind, rec)
			}
		}
		if r["linkage"].(map[string]any)["status"] != "COMPLETE" ||
			r["observation"].(map[string]any)["status"] != "MATCH" ||
			r["observation"].(map[string]any)["observed_matches_action"] != true {
			t.Fatalf("linkage %v observation %v", r["linkage"], r["observation"])
		}
	})
}

func TestWaveV1ReceiptRejectsMutation(t *testing.T) {
	g, goldenTrust, ev, _ := waveV1Load(t)

	for _, c := range g.JWSPositive {
		t.Run("library/"+c.Name, func(t *testing.T) {
			forged := waveV1Mutate(t, c.JWS)
			v, verr := contract.Verify(forged, c.Kind, goldenTrust)
			if verr == nil || verr.Code != contract.CodeJWSSignatureInvalid || v != nil {
				t.Fatalf("mutated %s: got %v; want %s", c.Kind, verr, contract.CodeJWSSignatureInvalid)
			}
		})
	}

	t.Run("cli/complete-execution-mutated", func(t *testing.T) {
		bundle := waveV1CompleteBundle(t, ev)
		recs := bundle["records"].(map[string]any)
		recs["execution_jws"] = waveV1Mutate(t, recs["execution_jws"].(string))
		r := waveV1CLIEnv(t, ev).verifyWithCLI(bundle)
		if rec := record(r, "execution"); rec["integrity"] != "INVALID" || rec["code"] != "JWS_SIGNATURE_INVALID" {
			t.Fatalf("mutated execution: %v", rec)
		}
		for _, kind := range []string{"mandate", "permit", "observation"} {
			if rec := record(r, kind); rec["integrity"] != "VALID" {
				t.Fatalf("untouched %s: %v", kind, rec)
			}
		}
		if r["linkage"].(map[string]any)["status"] == "COMPLETE" {
			t.Fatal("linkage complete despite a mutated record")
		}
	})
}
