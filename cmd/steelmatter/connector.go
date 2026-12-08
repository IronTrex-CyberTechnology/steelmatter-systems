package main

import (
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector/odoo"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/connector/restart"
)

// connectorFromEnv chooses the R1 destination connector for serve:
//
//	STEELMATTER_CONNECTOR=none (default)  no destination: R1 settlement and the restore check do not run
//	STEELMATTER_CONNECTOR=odoo            the Odoo 18 connector (core/connector/odoo), configured by
//	  STEELMATTER_ODOO_URL                 base URL (plain http only for a loopback host)
//	  STEELMATTER_ODOO_DB                  Odoo database name
//	  STEELMATTER_ODOO_EXECUTOR_LOGIN      default sm_executor
//	  STEELMATTER_ODOO_EXECUTOR_PASSWORD   required; refused when observeOnly
//	  STEELMATTER_ODOO_OBSERVER_LOGIN      default sm_observer
//	  STEELMATTER_ODOO_OBSERVER_PASSWORD   required; a different login from the executor
//	  STEELMATTER_ODOO_TIMEOUT_SECONDS     per call, default 30
//
// With observeOnly (STEELMATTER_OBSERVE_ONLY=true, C-07) the connector is
// read-only: it holds only the observer login, and serve refuses to start
// if any executor setting is present, so no Odoo write credential is loaded.
//
// The stub connector is for tests only and is never offered here.
func connectorFromEnv(getenv func(string) string, observeOnly bool) (connector.Connector, string, error) {
	switch kind := getenv("STEELMATTER_CONNECTOR"); kind {
	case "", "none":
		return nil, "none", nil
	case "odoo":
		if observeOnly {
			for _, name := range []string{"STEELMATTER_ODOO_EXECUTOR_LOGIN", "STEELMATTER_ODOO_EXECUTOR_PASSWORD"} {
				if getenv(name) != "" {
					return nil, "", fmt.Errorf("%s must not be set with STEELMATTER_OBSERVE_ONLY=true: observe-only never writes to Odoo", name)
				}
			}
		}
		cfg := odoo.Config{
			URL:      getenv("STEELMATTER_ODOO_URL"),
			Database: getenv("STEELMATTER_ODOO_DB"),
			Executor: odoo.Credentials{Login: orDefault(getenv("STEELMATTER_ODOO_EXECUTOR_LOGIN"), "sm_executor"),
				Password: getenv("STEELMATTER_ODOO_EXECUTOR_PASSWORD")},
			Observer: odoo.Credentials{Login: orDefault(getenv("STEELMATTER_ODOO_OBSERVER_LOGIN"), "sm_observer"),
				Password: getenv("STEELMATTER_ODOO_OBSERVER_PASSWORD")},
			Timeout:  30 * time.Second,
			Instance: "odoo",
			ReadOnly: observeOnly,
		}
		required := map[string]string{"STEELMATTER_ODOO_URL": cfg.URL, "STEELMATTER_ODOO_DB": cfg.Database,
			"STEELMATTER_ODOO_EXECUTOR_PASSWORD": cfg.Executor.Password, "STEELMATTER_ODOO_OBSERVER_PASSWORD": cfg.Observer.Password}
		if observeOnly {
			cfg.Executor = odoo.Credentials{}
			delete(required, "STEELMATTER_ODOO_EXECUTOR_PASSWORD")
		}
		for name, v := range required {
			if v == "" {
				return nil, "", fmt.Errorf("%s is required with STEELMATTER_CONNECTOR=odoo", name)
			}
		}
		if !observeOnly && cfg.Executor.Login == cfg.Observer.Login {
			return nil, "", fmt.Errorf("the Odoo executor and observer must be different logins")
		}
		if v := getenv("STEELMATTER_ODOO_TIMEOUT_SECONDS"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return nil, "", fmt.Errorf("STEELMATTER_ODOO_TIMEOUT_SECONDS must be a positive integer")
			}
			cfg.Timeout = time.Duration(n) * time.Second
		}
		c, err := odoo.New(cfg)
		if err != nil {
			return nil, "", fmt.Errorf("odoo connector: %w", err)
		}
		return c, "odoo", nil
	case "restart":
		// The service.restart route against an orchestrator that speaks the
		// destinations/restart contract.
		cfg := restart.Config{URL: getenv("STEELMATTER_RESTART_URL"), ObserverToken: getenv("STEELMATTER_RESTART_OBSERVER_TOKEN"),
			ExecutorToken: getenv("STEELMATTER_RESTART_EXECUTOR_TOKEN"), ReadOnly: observeOnly, Timeout: 30 * time.Second, Instance: "restart"}
		if observeOnly && cfg.ExecutorToken != "" {
			return nil, "", fmt.Errorf("STEELMATTER_RESTART_EXECUTOR_TOKEN must not be set with STEELMATTER_OBSERVE_ONLY=true: observe-only never writes to the orchestrator")
		}
		c, err := restart.New(cfg)
		if err != nil {
			return nil, "", fmt.Errorf("restart connector: %w", err)
		}
		return c, "restart", nil
	default:
		// Further routes register themselves (connectorRoutes); a build
		// without one refuses its name.
		if route, ok := connectorRoutes[kind]; ok {
			c, err := route.build(getenv, observeOnly)
			if err != nil {
				return nil, "", err
			}
			return c, kind, nil
		}
		return nil, "", fmt.Errorf("STEELMATTER_CONNECTOR must be one of none, odoo, restart%s, not %q", registeredRoutes(), kind)
	}
}

// connectorRoute is a destination route beyond the Odoo reference: how to
// build its connector from the environment and the action kinds the engine
// enables with it.
type connectorRoute struct {
	kinds []string
	build func(getenv func(string) string, observeOnly bool) (connector.Connector, error)
}

// kindsFor names the action kinds the engine enables with a connector.
// Empty means the default (purchasing).
func kindsFor(connKind string) []string {
	if connKind == "restart" {
		return []string{"service.restart"}
	}
	return connectorRoutes[connKind].kinds
}

func registeredRoutes() string {
	names := make([]string, 0, len(connectorRoutes))
	for name := range connectorRoutes {
		names = append(names, name)
	}
	sort.Strings(names)
	out := ""
	for _, name := range names {
		out += ", " + name
	}
	return out
}

// connectorRoutes holds the routes this build includes, by
// STEELMATTER_CONNECTOR value. Each registers itself from its own file.
var connectorRoutes = map[string]connectorRoute{}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
