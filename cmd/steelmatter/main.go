// Command steelmatter runs the Steelmatter R0 reference service and its
// database administration tasks.
//
//	steelmatter serve      run the HTTP service and workers (STEELMATTER_DATABASE_URL, STEELMATTER_OBSERVER_URL, STEELMATTER_HTTP_ADDR,
//	                       STEELMATTER_KEYS_DIR, STEELMATTER_PERMIT_TTL_SECONDS, STEELMATTER_WORKER_INTERVAL_MS,
//	                       STEELMATTER_RECOVERY_AGE_SECONDS, STEELMATTER_CONSISTENCY_WINDOW_SECONDS, STEELMATTER_ENVELOPE_CONFIG,
//	                       STEELMATTER_RATE_LIMIT_PER_MINUTE, STEELMATTER_RATE_LIMIT_BURST)
//	steelmatter principal-add -tenant T -id ID -kind KIND
//	                       create a synthetic principal and print its token once (STEELMATTER_DB_ADMIN_URL)
//	steelmatter issuer-entitle -tenant T -issuer ID -source SYSTEM
//	steelmatter workflow-assign -tenant T -source SYSTEM -mandate ID -actor ID
//	steelmatter synthetic-supplier-add -tenant T -supplier ID
//	                       trusted configuration, written as the database owner
//	                       (STEELMATTER_DB_ADMIN_URL), never through the API: which issuer may
//	                       send instructions for a source system, which actor works a mandate,
//	                       and a supplier of the built-in synthetic destination
//	steelmatter migrate    apply migrations (STEELMATTER_DB_ADMIN_URL: owner URL for the target database)
//	steelmatter db-init    create a database, its roles and schema (STEELMATTER_ADMIN_URL: cluster admin URL)
//	steelmatter db-drop -name NAME   drop a db-init database and its roles (STEELMATTER_ADMIN_URL)
//	steelmatter anchor-init          create a local recovery anchor database and its three roles (STEELMATTER_ADMIN_URL)
//	steelmatter anchor-drop -name NAME   drop a local anchor-init database and its roles (STEELMATTER_ADMIN_URL)
//	steelmatter anchor-upgrade       update an existing anchor's functions in place (STEELMATTER_ANCHOR_ADMIN_URL)
//
// serve also reads STEELMATTER_CONNECTOR (none, odoo or restart, with the
// STEELMATTER_ODOO_* and STEELMATTER_RESTART_* settings in connector.go, and
// any further route this build registers), STEELMATTER_REQUIRE_SESSION
// (true: authorise only work that names its host session) and
// STEELMATTER_SESSION_DENY_LABELS (comma-separated session labels under
// which nothing is authorised; default untrusted), STEELMATTER_ANCHOR_URL (the
// anchor's engine-writer URL; without it R1 runs with no restore
// protection), STEELMATTER_COMPANY_REF (must equal the Odoo company's
// sm_ref and the module's STEELMATTER_DESTINATION),
// STEELMATTER_REPAIR_REVIEWERS and STEELMATTER_REPAIR_CONFIRMERS
// (comma-separated principal IDs, D5), STEELMATTER_TENANT (the one tenant an
// R1 deployment serves; required with a connector, R1 decision 6) and
// STEELMATTER_OBSERVE_ONLY (true: observe the destination, never purchase;
// R1 decision 10).
//
//	steelmatter assurance  Module 3 offline tools (verify-report, verify-presentation, lint-manifest, render-report, trust-init, model-check, replay)
//	steelmatter version    print the build version
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/anchor"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/api"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/auth"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/contract"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/db"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/engine"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/failpoint"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/observer"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/server"
)

// version is set at build time by scripts/package.
var version = "dev"

const baseline = "0.6"

// Default per-principal quota. The packet specifies 429 but no number; these
// are local R0 defaults, generous for the demo and tests, pending a team decision.
const (
	defaultRatePerMinute = 1200
	defaultRateBurst     = 200
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(ctx)
	case "migrate":
		err = migrate(ctx)
	case "schema":
		err = schemaCmd(ctx)
	case "principal-add":
		err = principalAdd(ctx, os.Args[2:])
	case "issuer-entitle", "workflow-assign", "synthetic-supplier-add":
		err = trustedConfig(ctx, os.Args[1], os.Args[2:])
	case "db-drop":
		err = dbDrop(ctx, os.Args[2:])
	case "db-init":
		err = dbInit(ctx, os.Args[2:])
	case "anchor-init":
		err = anchorInit(ctx, os.Args[2:])
	case "anchor-drop":
		err = anchorDrop(ctx, os.Args[2:])
	case "anchor-upgrade":
		var u string
		if u, err = requireEnv("STEELMATTER_ANCHOR_ADMIN_URL"); err == nil {
			err = anchor.Upgrade(ctx, u)
		}
	case "meter":
		err = meterCmd(ctx, os.Args[2:])
	case "qualification":
		err = qualificationCmd(ctx, os.Args[2:])
	case "envelope":
		err = envelopeCmd(ctx, os.Args[2:])
	case "offboard":
		err = offboardCmd(ctx, os.Args[2:])
	case "offboarding-status":
		err = offboardingStatusCmd(ctx, os.Args[2:])
	case "version":
		fmt.Println(version)
	default:
		if fn, ok := subcommands[os.Args[1]]; ok {
			os.Exit(fn(ctx, os.Args[2:]))
		}
		if run, ok := extensionCommands[os.Args[1]]; ok {
			err = run(ctx, os.Args[2:])
			break
		}
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "steelmatter:", err)
		os.Exit(1)
	}
}

// Optional subcommands and serve hooks contributed by modules compiled into
// this binary (Module 3 registers "assurance" and its API from its own
// files), so a build without those files is unchanged.
var (
	subcommands = map[string]func(ctx context.Context, args []string) int{}
	serveHooks  []func(pool *pgxpool.Pool, authn *auth.Authenticator) (func(*http.ServeMux), error)
	// engineHooks receive the built engine and return an optional mount and
	// an optional worker loop.
	engineHooks []func(pool *pgxpool.Pool, authn *auth.Authenticator, eng *engine.Engine) (func(*http.ServeMux), func(context.Context, time.Duration), error)
)

// extensionCommands are subcommands a build adds from its own files.
var extensionCommands = map[string]func(ctx context.Context, args []string) error{}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: steelmatter serve | migrate | schema | db-init [-name NAME] [-env-out PATH] | anchor-init [-name NAME] [-env-out PATH] | anchor-upgrade | principal-add -tenant T -id ID -kind KIND | issuer-entitle -tenant T -issuer ID -source SYSTEM | workflow-assign -tenant T -source SYSTEM -mandate ID -actor ID | synthetic-supplier-add -tenant T -supplier ID | meter [-rebuild] | qualification -operator ID [-run REF] status|record | offboard -operator ID -owner ID -reason TEXT | offboarding-status -operator ID | assurance verify-report|verify-presentation|lint-manifest|render-report|trust-init|model-check|replay ... | version")
}

func requireEnv(name string) (string, error) {
	v := os.Getenv(name)
	if v == "" {
		return "", fmt.Errorf("%s is not set", name)
	}
	return v, nil
}

func envInt(name string, def int) (int, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", name)
	}
	return n, nil
}

// serveConfig holds further engine settings a build reads from the
// environment; each registers itself from its own file.
var serveConfig []func(getenv func(string) string, eng *engine.Engine) error

func serve(parent context.Context) error {
	// A lost single-backend lock stops the service (cause returned).
	ctx, stop := context.WithCancelCause(parent)
	defer stop(nil)
	dsn, err := requireEnv("STEELMATTER_DATABASE_URL")
	if err != nil {
		return err
	}
	addr := os.Getenv("STEELMATTER_HTTP_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	keysDir := os.Getenv("STEELMATTER_KEYS_DIR")
	if keysDir == "" {
		keysDir = ".local/keys"
	}
	cfg := engine.DefaultConfig()
	cfg.Version = version
	ttl, err := envInt("STEELMATTER_PERMIT_TTL_SECONDS", int(cfg.PermitTTL/time.Second))
	if err != nil {
		return err
	}
	cfg.PermitTTL = time.Duration(ttl) * time.Second
	recovery, err := envInt("STEELMATTER_RECOVERY_AGE_SECONDS", int(cfg.RecoveryAge/time.Second))
	if err != nil {
		return err
	}
	cfg.RecoveryAge = time.Duration(recovery) * time.Second
	// The destination's declared minimum read-after-write consistency window
	// (Gate 0, G0-3). A no-effect release waits for it; 0 declares none.
	window, err := envInt("STEELMATTER_CONSISTENCY_WINDOW_SECONDS", int(cfg.ConsistencyWindow/time.Second))
	if err != nil {
		return err
	}
	cfg.ConsistencyWindow = time.Duration(window) * time.Second
	// The Qualification Envelope gate (envelope.go): on when configured.
	if cfg.Envelope, err = envelopeConfigFromEnv(os.Getenv); err != nil {
		return err
	}
	interval, err := envInt("STEELMATTER_WORKER_INTERVAL_MS", 1000)
	if err != nil || interval == 0 {
		return fmt.Errorf("STEELMATTER_WORKER_INTERVAL_MS must be a positive integer")
	}

	// Per-principal quota (429). 0 for either value disables it.
	perMinute, err := envInt("STEELMATTER_RATE_LIMIT_PER_MINUTE", defaultRatePerMinute)
	if err != nil {
		return err
	}
	burst, err := envInt("STEELMATTER_RATE_LIMIT_BURST", defaultRateBurst)
	if err != nil {
		return err
	}
	limiter := api.NewLimiter(int64(perMinute), int64(burst))

	trust, signers, err := contract.LoadKeyring(keysDir)
	if err != nil {
		return fmt.Errorf("keyring: %w", err)
	}
	pool, err := newPool(ctx, dsn)
	if err != nil {
		return fmt.Errorf("database config: %w", err)
	}
	defer pool.Close()
	// Decision 7: the running backend never uses owner credentials.
	if err := engine.CheckBackendRole(ctx, pool); err != nil {
		return err
	}
	// The database must have applied exactly this release's migrations.
	if err := db.CheckLedgerStamp(ctx, pool); err != nil {
		return err
	}
	// One active backend per deployment: refuse before touching anything a
	// running backend depends on.
	if err := holdInstance(ctx, stop, "engine database", pool); err != nil {
		return err
	}
	engineSigners, obsSigner, ok := contract.SplitObserver(signers)
	if !ok {
		return errors.New("no signing key for SM-OBSERVATION+JWS")
	}
	eng, err := engine.New(pool, trust, engineSigners, cfg)
	if err != nil {
		return err
	}
	// The observer reads with its own read-only role and signs with the
	// observation key only.
	observerDSN, err := requireEnv("STEELMATTER_OBSERVER_URL")
	if err != nil {
		return err
	}
	observerPool, err := newPool(ctx, observerDSN)
	if err != nil {
		return fmt.Errorf("observer database config: %w", err)
	}
	defer observerPool.Close()
	if err := observer.CheckSeparation(ctx, observerPool, pool); err != nil {
		return fmt.Errorf("observer separation: %w", err)
	}
	eng.Observer = &observer.Observer{Pool: observerPool, Signer: obsSigner, ObserverID: "steelmatter-observer"}
	if company := os.Getenv("STEELMATTER_COMPANY_REF"); company != "" {
		eng.Cfg.CompanyRef = company
	}
	eng.RepairReviewers = splitList(os.Getenv("STEELMATTER_REPAIR_REVIEWERS"))
	eng.RepairConfirmers = splitList(os.Getenv("STEELMATTER_REPAIR_CONFIRMERS"))
	switch v := os.Getenv("STEELMATTER_OBSERVE_ONLY"); v {
	case "", "false":
	case "true":
		eng.Cfg.ObserveOnly = true
	default:
		return fmt.Errorf("STEELMATTER_OBSERVE_ONLY must be true or false, not %q", v)
	}
	conn, connKind, err := connectorFromEnv(os.Getenv, eng.Cfg.ObserveOnly)
	if err != nil {
		return err
	}
	eng.Connector = conn
	if kinds := kindsFor(connKind); len(kinds) > 0 {
		eng.Cfg.Kinds = kinds
	}
	switch v := os.Getenv("STEELMATTER_REQUIRE_SESSION"); v {
	case "", "false":
	case "true":
		eng.Cfg.RequireSession = true
	default:
		return fmt.Errorf("STEELMATTER_REQUIRE_SESSION must be true or false, not %q", v)
	}
	if v, set := os.LookupEnv("STEELMATTER_SESSION_DENY_LABELS"); set {
		eng.Cfg.SessionDenyLabels = splitList(v)
		if eng.Cfg.SessionDenyLabels == nil {
			eng.Cfg.SessionDenyLabels = []string{}
		}
	}
	for _, configure := range serveConfig {
		if err := configure(os.Getenv, eng); err != nil {
			return err
		}
	}
	eng.Cfg.RequireRecoveryAnchor = conn != nil
	eng.Cfg.Tenant = os.Getenv("STEELMATTER_TENANT")
	if conn != nil && eng.Cfg.Tenant == "" {
		return errors.New("STEELMATTER_TENANT is required with an R1 destination connector: one tenant and one company per deployment")
	}
	for _, option := range serveOptions {
		done, err := option(os.Getenv, eng)
		if err != nil {
			return err
		}
		if done != nil {
			defer done()
		}
	}
	slog.Info("R1 destination connector", "kind", connKind, "company_ref", eng.Cfg.CompanyRef, "tenant", eng.Cfg.Tenant,
		"observe_only", eng.Cfg.ObserveOnly)
	if anchorDSN := os.Getenv("STEELMATTER_ANCHOR_URL"); anchorDSN != "" {
		anchorPool, err := newPool(ctx, anchorDSN)
		if err != nil {
			return fmt.Errorf("anchor database config: %w", err)
		}
		defer anchorPool.Close()
		if err := engine.CheckNotOwner(ctx, anchorPool, "STEELMATTER_ANCHOR_URL", "anchor"); err != nil {
			return err
		}
		if err := holdInstance(ctx, stop, "recovery anchor", anchorPool); err != nil {
			return err
		}
		ws, err := eng.UseAnchor(ctx, &anchor.Client{Pool: anchorPool})
		if err != nil {
			return fmt.Errorf("recovery anchor: %w", err)
		}
		slog.Info("recovery anchor connected", "writes_enabled", ws.Enabled, "generation", ws.Generation, "reason", ws.Reason)
	} else if conn != nil {
		return errors.New("STEELMATTER_ANCHOR_URL is required with an R1 destination connector")
	}
	if conn != nil {
		gate, err := eng.InitializeRecovery(ctx, conn)
		if err != nil {
			return fmt.Errorf("startup recovery barrier: %w", err)
		}
		slog.Info("startup recovery gate", "passed", gate.Passed, "checks", gate.Checks)
	}
	authn := &auth.Authenticator{Pool: pool}
	var mounts []func(*http.ServeMux)
	for _, hook := range serveHooks {
		mount, err := hook(pool, authn)
		if err != nil {
			return err
		}
		if mount != nil {
			mounts = append(mounts, mount)
		}
	}
	var hookWorkers []func(context.Context, time.Duration)
	for _, hook := range engineHooks {
		mount, workers, err := hook(pool, authn, eng)
		if err != nil {
			return err
		}
		if mount != nil {
			mounts = append(mounts, mount)
		}
		if workers != nil {
			hookWorkers = append(hookWorkers, workers)
		}
	}

	srv := &http.Server{
		Addr: addr,
		Handler: server.New(server.Info{Version: version, Baseline: baseline}, server.ReadyFunc(eng.Ready), func(mux *http.ServeMux) {
			api.RegisterWith(mux, eng, authn, api.Options{Limiter: limiter})
			for _, mount := range mounts {
				mount(mux)
			}
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      server.RequestTimeout + 5*time.Second, // room to write the envelope after the request deadline
		MaxHeaderBytes:    16 << 10,
	}
	workerCtx, stopWorkers := context.WithCancel(ctx)
	defer stopWorkers()
	go eng.RunWorkers(workerCtx, time.Duration(interval)*time.Millisecond, engine.UsageSink{E: eng}, func(name string, err error) {
		slog.Warn("worker error", "worker", name, "err", err)
	})
	for _, w := range hookWorkers {
		go w(workerCtx, time.Duration(interval)*time.Millisecond)
	}

	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	slog.Info("steelmatter listening", "addr", addr, "version", version, "failpoints", failpoint.Enabled)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	if cause := context.Cause(ctx); cause != nil && parent.Err() == nil {
		return cause // the single-backend lock was lost
	}
	return nil
}

// serveOptions are optional serve settings a build adds from its own files.
// Each reads its own environment variables, configures the engine and may
// return a function to run when serve stops.
var serveOptions []func(getenv func(string) string, eng *engine.Engine) (func(), error)

// holdInstance takes the single-backend lock in pool for the life of serve.
// If its connection is lost, serve stops: another backend may then start.
func holdInstance(ctx context.Context, stop context.CancelCauseFunc, what string, pool *pgxpool.Pool) error {
	in, err := engine.AcquireInstance(ctx, map[string]*pgxpool.Pool{what: pool})
	if err != nil {
		return err
	}
	go func() {
		defer in.Close()
		select {
		case err := <-in.Lost():
			slog.Error("stopping: single-backend lock lost", "store", what, "err", err)
			stop(err)
		case <-ctx.Done():
		}
	}()
	return nil
}

// dbDrop removes a database created by db-init together with its login roles.
func dbDrop(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("db-drop", flag.ContinueOnError)
	name := fs.String("name", "", "database name to drop")
	if err := fs.Parse(args); err != nil {
		return err
	}
	adminURL, err := requireEnv("STEELMATTER_ADMIN_URL")
	if err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-name is required")
	}
	return db.Drop(ctx, adminURL, &db.Database{Name: *name, ExecutorRole: *name + "_executor", ObserverRole: *name + "_observer"})
}

// anchorInit creates a local recovery anchor (D5 v3, option 1: a separate
// PostgreSQL, tested locally, no paid hosting). Its backups must never be
// restored together with the engine's or Odoo's.
func anchorInit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("anchor-init", flag.ContinueOnError)
	name := fs.String("name", "steelmatter_anchor_dev", "anchor database name to create")
	envOut := fs.String("env-out", ".local/anchor.env", "file to write connection URLs to (mode 0600)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	adminURL, err := requireEnv("STEELMATTER_ADMIN_URL")
	if err != nil {
		return err
	}
	if _, err := os.Stat(*envOut); err == nil {
		return fmt.Errorf("%s already exists; remove it and drop the anchor to re-initialise", *envOut)
	}
	d, err := anchor.Provision(ctx, adminURL, *name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*envOut), 0o700); err != nil {
		return err
	}
	content := fmt.Sprintf("# Local recovery anchor %s. Contains generated passwords; never commit. Back it up separately from the\n"+
		"# engine database and Odoo, and never restore it together with them.\n"+
		"STEELMATTER_ANCHOR_URL='%s'\nSTEELMATTER_ANCHOR_DEST_URL='%s'\nSTEELMATTER_ANCHOR_OBSERVER_URL='%s'\nSTEELMATTER_ANCHOR_ADMIN_URL='%s'\n",
		d.Name, d.EngineURL, d.DestURL, d.ObserverURL, d.AdminURL)
	if err := os.WriteFile(*envOut, []byte(content), 0o600); err != nil {
		return err
	}
	fmt.Printf("created anchor %s with roles %s, %s and %s; URLs written to %s\n", d.Name, d.EngineRole, d.DestRole, d.ObserverRole, *envOut)
	return nil
}

// anchorDrop removes a local anchor created by anchor-init.
func anchorDrop(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("anchor-drop", flag.ContinueOnError)
	name := fs.String("name", "", "anchor database name to drop")
	if err := fs.Parse(args); err != nil {
		return err
	}
	adminURL, err := requireEnv("STEELMATTER_ADMIN_URL")
	if err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-name is required")
	}
	return anchor.Drop(ctx, adminURL, &anchor.Database{Name: *name, EngineRole: *name + "_engine", DestRole: *name + "_dest", ObserverRole: *name + "_observer"})
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// newPool opens a pool whose sessions bound every statement, including reads
// outside transactions (F-21).
func newPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "30s"
	cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "30s"
	return pgxpool.NewWithConfig(ctx, cfg)
}

func principalAdd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("principal-add", flag.ContinueOnError)
	tenant := fs.String("tenant", "synthetic-org", "tenant id")
	id := fs.String("id", "", "principal id")
	kind := fs.String("kind", "", "OWNER, ISSUER, ACTOR, OBSERVER, OPERATOR, ASSESSOR or HOST")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dsn, err := requireEnv("STEELMATTER_DB_ADMIN_URL")
	if err != nil {
		return err
	}
	token, hash, err := auth.NewToken()
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `INSERT INTO steelmatter.principals (principal_id, tenant_id, kind, token_sha256) VALUES ($1, $2, $3, $4)`,
		*id, *tenant, *kind, hash); err != nil {
		return err
	}
	fmt.Println(token) // shown once; only its SHA-256 is stored
	return nil
}

// trustedConfig writes one row of trusted configuration as the database
// owner. The service's own role can only read these tables: who is trusted
// is decided outside the API. Every command checks what it refers to and is
// safe to repeat.
func trustedConfig(ctx context.Context, cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	tenant := fs.String("tenant", "synthetic-org", "tenant id")
	issuer := fs.String("issuer", "", "issuer principal id (issuer-entitle)")
	source := fs.String("source", "", "source system (issuer-entitle, workflow-assign)")
	mandate := fs.String("mandate", "", "mandate id (workflow-assign)")
	actor := fs.String("actor", "", "actor principal id (workflow-assign)")
	supplier := fs.String("supplier", "", "supplier id of the synthetic destination (synthetic-supplier-add)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dsn, err := requireEnv("STEELMATTER_DB_ADMIN_URL")
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	principal := func(id, kind string) error {
		var got, in string
		var enabled bool
		err := conn.QueryRow(ctx, `SELECT kind, tenant_id, enabled FROM steelmatter.principals WHERE principal_id = $1`, id).Scan(&got, &in, &enabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("principal %q does not exist (principal-add)", id)
		}
		if err != nil {
			return err
		}
		if got != kind || in != *tenant || !enabled {
			return fmt.Errorf("principal %q must be an enabled %s of tenant %q (it is %s of %q, enabled %v)", id, kind, *tenant, got, in, enabled)
		}
		return nil
	}
	switch cmd {
	case "issuer-entitle":
		if *issuer == "" || *source == "" {
			return errors.New("issuer-entitle needs -issuer and -source")
		}
		if err := principal(*issuer, "ISSUER"); err != nil {
			return err
		}
		if _, err := conn.Exec(ctx, `INSERT INTO steelmatter.issuer_entitlements (tenant_id, issuer_principal, source_system) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, *tenant, *issuer, *source); err != nil {
			return err
		}
		fmt.Printf("issuer %s may send instructions for source system %s in tenant %s\n", *issuer, *source, *tenant)
	case "workflow-assign":
		if *source == "" || *mandate == "" || *actor == "" {
			return errors.New("workflow-assign needs -source, -mandate and -actor")
		}
		if err := principal(*actor, "ACTOR"); err != nil {
			return err
		}
		var exists bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM steelmatter.mandates WHERE tenant_id = $1 AND mandate_id = $2)`, *tenant, *mandate).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("mandate %q does not exist in tenant %q", *mandate, *tenant)
		}
		if _, err := conn.Exec(ctx, `INSERT INTO steelmatter.workflow_assignments (assignment_id, tenant_id, source_system, mandate_id, actor_id, enabled) VALUES ($1, $2, $3, $4, $5, true)
			ON CONFLICT (assignment_id) DO UPDATE SET enabled = true`, "asg-"+*mandate+"-"+*actor+"-"+*source, *tenant, *source, *mandate, *actor); err != nil {
			return err
		}
		fmt.Printf("actor %s works mandate %s for source system %s in tenant %s\n", *actor, *mandate, *source, *tenant)
	case "synthetic-supplier-add":
		if *supplier == "" {
			return errors.New("synthetic-supplier-add needs -supplier")
		}
		if _, err := conn.Exec(ctx, `INSERT INTO target.suppliers (tenant_id, supplier_id, revision, status) VALUES ($1, $2, 1, 'ACTIVE') ON CONFLICT DO NOTHING`, *tenant, *supplier); err != nil {
			return err
		}
		fmt.Printf("supplier %s is active in the synthetic destination of tenant %s\n", *supplier, *tenant)
	}
	return nil
}

func migrate(ctx context.Context) error {
	dsn, err := requireEnv("STEELMATTER_DB_ADMIN_URL")
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	applied, err := db.Migrate(ctx, conn)
	if err != nil {
		return err
	}
	fmt.Printf("applied %d migration(s)\n", len(applied))
	for _, a := range applied {
		fmt.Println("  ", a)
	}
	return nil
}

// schemaCmd prints, as JSON, the migrations the database has applied and how
// they compare with this binary: pending (run migrate first), unknown (the
// database was migrated by a newer release) and modified. It exits non-zero
// when the binary and the database disagree, so an upgrade or rollback
// procedure can check compatibility before the service is started.
func schemaCmd(ctx context.Context) error {
	dsn, err := requireEnv("STEELMATTER_DB_ADMIN_URL")
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	st, err := db.Status(ctx, conn)
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(struct {
		Binary string `json:"binary"`
		*db.SchemaStatus
	}{version, st}, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	if len(st.Pending)+len(st.Unknown)+len(st.Modified) > 0 {
		return fmt.Errorf("schema and binary differ: %d pending, %d unknown, %d modified", len(st.Pending), len(st.Unknown), len(st.Modified))
	}
	return nil
}

func dbInit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("db-init", flag.ContinueOnError)
	name := fs.String("name", "steelmatter_dev", "database name to create")
	envOut := fs.String("env-out", ".local/dev.env", "file to write connection URLs to (mode 0600)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	adminURL, err := requireEnv("STEELMATTER_ADMIN_URL")
	if err != nil {
		return err
	}
	if _, err := os.Stat(*envOut); err == nil {
		return fmt.Errorf("%s already exists; remove it and drop the database to re-initialise", *envOut)
	}
	d, err := db.Provision(ctx, adminURL, *name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*envOut), 0o700); err != nil {
		return err
	}
	content := fmt.Sprintf("# Synthetic development database %s. Contains generated passwords; never commit.\n"+
		"STEELMATTER_DATABASE_URL='%s'\nSTEELMATTER_OBSERVER_URL='%s'\nSTEELMATTER_DB_ADMIN_URL='%s'\n",
		d.Name, d.ExecutorURL, d.ObserverURL, d.AdminURL)
	if err := os.WriteFile(*envOut, []byte(content), 0o600); err != nil {
		return err
	}
	fmt.Printf("created database %s with roles %s and %s; URLs written to %s\n", d.Name, d.ExecutorRole, d.ObserverRole, *envOut)
	return nil
}
