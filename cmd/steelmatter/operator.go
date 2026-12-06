package main

// Operator subcommands for the Module 1 acceptance cases that are decided
// outside the request path:
//
//	steelmatter meter [-rebuild]                         M1-T21: compare the usage projection with the records (optionally rebuild it first)
//	steelmatter qualification -operator ID status        M1-T22: the coverage claim against the destination's current fingerprint
//	steelmatter qualification -operator ID record -run REF   record the destination fingerprint after a qualification run
//	steelmatter offboard -operator ID -owner ID -reason TEXT  M1-T23: retire the route with a named recovery owner
//	steelmatter offboarding-status -operator ID          the retirement record with the exposure as it stands
//
// They read the same environment as serve (database, keys, connector,
// tenant, anchor) and print JSON. They never take the backend's instance
// lock: they run beside a serving backend.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/anchor"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
)

// operatorEngine builds an engine for an operator command from the serve
// environment, without the HTTP server, workers or instance lock.
func operatorEngine(ctx context.Context) (*engine.Engine, func(), error) {
	dsn, err := requireEnv("STEELMATTER_DATABASE_URL")
	if err != nil {
		return nil, nil, err
	}
	keysDir := os.Getenv("STEELMATTER_KEYS_DIR")
	if keysDir == "" {
		keysDir = ".local/keys"
	}
	trust, signers, err := contract.LoadKeyring(keysDir)
	if err != nil {
		return nil, nil, fmt.Errorf("keyring: %w", err)
	}
	engineSigners, _, _ := contract.SplitObserver(signers)
	pool, err := newPool(ctx, dsn)
	if err != nil {
		return nil, nil, err
	}
	closers := []func(){pool.Close}
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}
	cfg := engine.DefaultConfig()
	cfg.Version = version
	if cfg.Envelope, err = envelopeConfigFromEnv(os.Getenv); err != nil {
		pool.Close()
		return nil, nil, err
	}
	eng, err := engine.New(pool, trust, engineSigners, cfg)
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	if company := os.Getenv("STEELMATTER_COMPANY_REF"); company != "" {
		eng.Cfg.CompanyRef = company
	}
	eng.Cfg.Tenant = os.Getenv("STEELMATTER_TENANT")
	observeOnly := os.Getenv("STEELMATTER_OBSERVE_ONLY") == "true"
	eng.Cfg.ObserveOnly = observeOnly
	conn, connKind, err := connectorFromEnv(os.Getenv, observeOnly)
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	eng.Connector = conn
	if kinds := kindsFor(connKind); len(kinds) > 0 {
		eng.Cfg.Kinds = kinds
	}
	if anchorDSN := os.Getenv("STEELMATTER_ANCHOR_URL"); anchorDSN != "" {
		anchorPool, err := newPool(ctx, anchorDSN)
		if err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("anchor database config: %w", err)
		}
		closers = append(closers, anchorPool.Close)
		if _, err := eng.UseAnchor(ctx, &anchor.Client{Pool: anchorPool}); err != nil {
			closeAll()
			return nil, nil, fmt.Errorf("recovery anchor: %w", err)
		}
	}
	return eng, closeAll, nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func operatorPrincipal(id string) (auth.Principal, error) {
	if id == "" {
		return auth.Principal{}, errors.New("-operator is required: the operator principal acting")
	}
	tenant := os.Getenv("STEELMATTER_TENANT")
	if tenant == "" {
		return auth.Principal{}, errors.New("STEELMATTER_TENANT is required")
	}
	return auth.Principal{ID: id, Tenant: tenant, Kind: auth.Operator}, nil
}

func meterCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meter", flag.ContinueOnError)
	rebuild := fs.Bool("rebuild", false, "rebuild the usage projection from the records before comparing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	eng, closeAll, err := operatorEngine(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	if *rebuild {
		if _, err := eng.RebuildUsageProjection(ctx); err != nil {
			return err
		}
	}
	r, err := eng.Meter(ctx)
	if err != nil {
		return err
	}
	return printJSON(r)
}

func qualificationCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("qualification", flag.ContinueOnError)
	operator := fs.String("operator", "", "operator principal")
	run := fs.String("run", "", "qualification run reference (CI run id and source commit), for record")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || (fs.Arg(0) != "status" && fs.Arg(0) != "record") {
		return errors.New("usage: steelmatter qualification -operator ID [-run REF] status|record")
	}
	eng, closeAll, err := operatorEngine(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	if fs.Arg(0) == "status" {
		s, err := eng.Qualification(ctx)
		if err != nil {
			return err
		}
		return printJSON(s)
	}
	p, err := operatorPrincipal(*operator)
	if err != nil {
		return err
	}
	rec, err := eng.RecordQualification(ctx, p, *run)
	if err != nil {
		return err
	}
	return printJSON(rec)
}

func offboardCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("offboard", flag.ContinueOnError)
	operator := fs.String("operator", "", "operator principal acting")
	owner := fs.String("owner", "", "recovery owner: an enabled operator principal of the tenant")
	reason := fs.String("reason", "", "why the route is retired")
	if err := fs.Parse(args); err != nil {
		return err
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
	report, created, err := eng.Offboard(ctx, p, engine.OffboardRequest{RecoveryOwner: *owner, Reason: *reason})
	if err != nil {
		return err
	}
	if !created {
		fmt.Fprintln(os.Stderr, "steelmatter: the route was already retired; showing its record")
	}
	return printJSON(report)
}

func offboardingStatusCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("offboarding-status", flag.ContinueOnError)
	operator := fs.String("operator", "", "operator principal")
	if err := fs.Parse(args); err != nil {
		return err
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
	report, err := eng.OffboardingStatus(ctx, p)
	if err != nil {
		return err
	}
	if report == nil {
		return printJSON(map[string]any{"route_id": eng.Cfg.Audience, "retired": false})
	}
	return printJSON(report)
}
