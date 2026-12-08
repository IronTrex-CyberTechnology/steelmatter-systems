package main

// The Qualification Envelope gate of this deployment's route (Module 3 Gate
// 0, QE-1 to QE-3).
//
// STEELMATTER_ENVELOPE_CONFIG names a JSON file. When it is set, serve and
// the operator commands turn the gate on: the route then needs a current,
// trusted envelope at admission and at handoff. Unset, the route is outside
// envelope enforcement, as before.
//
//	{
//	  "trust":    {"keys": [{"issuer": "...", "purposes": ["qualification"], "jwk": {...}, "tenants": ["..."], "environments": ["SANDBOX"]}]},
//	  "subject":  {"tenant_id": "...", "deployment_id": "...", "environment": "SANDBOX", "route_id": "...", "destination_id": "...", "action_kind": "...", "lane": "AUTONOMOUS"},
//	  "bindings": {"m1_artifact_sha256": "...", "m2_artifact_sha256": "...", "connector_artifact_sha256": "...", "policy_sha256": "...",
//	               "projection_contract_sha256": "...", "observed_projection_sha256": "...", "observer_contract_sha256": "..."},
//	  "local_max_freshness_seconds": 0,
//	  "customer_acceptance_sha256": "",
//	  "preflight": {"present": false, ...},
//	  "publishers": ["operator principal IDs who may publish and revoke through the API"],
//	  "revokers":   ["operator principal IDs who may only revoke"],
//	  "observers":  ["observer principal IDs who may record observations"]
//	}
//
// The trust in this file is the deployment's own: it is never taken from an
// envelope. Operator commands (they print JSON):
//
//	steelmatter envelope -operator ID status
//	steelmatter envelope -operator ID publish -file ENVELOPE.jws -expect N     compare-and-swap against head generation N (0: none)
//	steelmatter envelope -operator ID revoke -kind ENVELOPE|ARTIFACT|KEY -value V -reason TEXT
//	steelmatter envelope -operator ID observe -generation N -sequence N -source NAME [-failed] [-delayed]

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/assurance/qualification"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
)

type envelopeFile struct {
	Trust                    qualification.Trust     `json:"trust"`
	Subject                  qualification.Subject   `json:"subject"`
	Bindings                 qualification.Bindings  `json:"bindings"`
	LocalMaxFreshnessSeconds int64                   `json:"local_max_freshness_seconds"`
	CustomerAcceptanceSHA256 string                  `json:"customer_acceptance_sha256"`
	Preflight                qualification.Preflight `json:"preflight"`
	// Principal IDs allowed to change the envelope state through the API.
	Publishers []string `json:"publishers"`
	Revokers   []string `json:"revokers"`
	Observers  []string `json:"observers"`
}

// envelopeConfigFromEnv reads STEELMATTER_ENVELOPE_CONFIG. It returns nil
// when the variable is unset. A file that cannot be read or is incomplete
// is an error: a deployment that asks for the gate never starts without it.
func envelopeConfigFromEnv(getenv func(string) string) (*engine.EnvelopeConfig, error) {
	path := getenv("STEELMATTER_ENVELOPE_CONFIG")
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("STEELMATTER_ENVELOPE_CONFIG: %w", err)
	}
	var f envelopeFile
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("STEELMATTER_ENVELOPE_CONFIG %s: %w", path, err)
	}
	s := f.Subject
	switch {
	case len(f.Trust.Keys) == 0:
		return nil, fmt.Errorf("STEELMATTER_ENVELOPE_CONFIG %s: no trusted issuer key", path)
	case s.TenantID == "" || s.DeploymentID == "" || s.Environment == "" || s.RouteID == "" || s.DestinationID == "" || s.ActionKind == "" || s.Lane == "":
		return nil, fmt.Errorf("STEELMATTER_ENVELOPE_CONFIG %s: the subject is incomplete", path)
	case f.Bindings == (qualification.Bindings{}):
		return nil, fmt.Errorf("STEELMATTER_ENVELOPE_CONFIG %s: no bindings", path)
	case f.LocalMaxFreshnessSeconds < 0:
		return nil, fmt.Errorf("STEELMATTER_ENVELOPE_CONFIG %s: local_max_freshness_seconds is negative", path)
	}
	if tenant := getenv("STEELMATTER_TENANT"); tenant != "" && tenant != s.TenantID {
		return nil, fmt.Errorf("STEELMATTER_ENVELOPE_CONFIG %s: the subject's tenant %s is not STEELMATTER_TENANT %s", path, s.TenantID, tenant)
	}
	return &engine.EnvelopeConfig{Trust: f.Trust, Subject: f.Subject, Bindings: f.Bindings, LocalMaxFreshness: time.Duration(f.LocalMaxFreshnessSeconds) * time.Second,
		CustomerAcceptanceSHA256: f.CustomerAcceptanceSHA256, Preflight: f.Preflight,
		Publishers: f.Publishers, Revokers: f.Revokers, Observers: f.Observers}, nil
}

func envelopeCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("envelope", flag.ContinueOnError)
	operator := fs.String("operator", "", "operator principal acting")
	if err := fs.Parse(args); err != nil {
		return err
	}
	usage := errors.New("usage: steelmatter envelope -operator ID status | publish -file F -expect N | revoke -kind K -value V -reason TEXT | observe -generation N -sequence N -source NAME [-failed] [-delayed]")
	if fs.NArg() < 1 {
		return usage
	}
	p, err := operatorPrincipal(*operator)
	if err != nil {
		return err
	}
	eng, closeAll, err := operatorEngine(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	if eng.Cfg.Envelope == nil {
		return errors.New("STEELMATTER_ENVELOPE_CONFIG is not set: the envelope gate is off on this route")
	}
	sub := flag.NewFlagSet(fs.Arg(0), flag.ContinueOnError)
	switch fs.Arg(0) {
	case "status":
		s, err := eng.QualificationEnvelopeStatus(ctx, p.Tenant)
		if err != nil {
			return err
		}
		return printJSON(s)
	case "publish":
		file := sub.String("file", "", "file holding the compact envelope")
		expect := sub.Int64("expect", -1, "the head generation that was reviewed (0: none)")
		if err := sub.Parse(fs.Args()[1:]); err != nil || *file == "" || *expect < 0 {
			return usage
		}
		raw, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		v, err := eng.PublishQualification(ctx, p.Tenant, p.ID, strings.TrimSpace(string(raw)), *expect)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"published": true, "generation": v.Payload.Generation, "payload_sha256": v.PayloadDigest, "kid": v.Kid, "claim_id": v.Payload.ClaimID})
	case "revoke":
		kind := sub.String("kind", "", "ENVELOPE (payload digest), ARTIFACT (bound artifact digest) or KEY (signing key thumbprint)")
		value := sub.String("value", "", "what is revoked")
		reason := sub.String("reason", "", "why")
		if err := sub.Parse(fs.Args()[1:]); err != nil || *kind == "" || *value == "" || *reason == "" {
			return usage
		}
		if err := eng.RevokeQualification(ctx, p.Tenant, p.ID, *kind, *value, *reason); err != nil {
			return err
		}
		return printJSON(map[string]any{"revoked": true, "kind": *kind, "value": *value})
	case "observe":
		generation := sub.Int64("generation", 0, "the envelope generation observed")
		sequence := sub.Int64("sequence", 0, "the observer's sequence number")
		source := sub.String("source", "", "the authenticated observer identity")
		failed := sub.Bool("failed", false, "a mandatory signal reported a broken invariant")
		delayed := sub.Bool("delayed", false, "a freshness signal is late; the last material observation is unchanged")
		if err := sub.Parse(fs.Args()[1:]); err != nil || *generation < 1 || *sequence < 1 || *source == "" {
			return usage
		}
		ok, err := eng.RecordQualificationObservation(ctx, p.Tenant, *source, qualification.Observation{Present: true, Subject: eng.Cfg.Envelope.Subject,
			Generation: *generation, Sequence: *sequence, ObservedAt: time.Now().Unix(), MandatoryFailed: *failed}, *delayed)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"accepted": ok, "generation": *generation, "sequence": *sequence})
	}
	return usage
}
