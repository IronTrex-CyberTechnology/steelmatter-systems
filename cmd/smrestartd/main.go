// Command smrestartd is the disposable staging destination for the
// service.restart action kind (destinations/restart). It is for the
// Module 1 qualification of the restart connector and for local
// demonstrations; it holds no Steelmatter credential and no production data.
//
//	smrestartd serve     run the HTTP API and the worker supervisor
//	                       SMRESTARTD_DATABASE_URL     the staging database (smrestartd db-init prints it)
//	                       SMRESTARTD_ANCHOR_DEST_URL  the recovery anchor's destination-writer URL (restore-proof record)
//	                       SMRESTARTD_DESTINATION      the destination (company) reference the engine dispatches with
//	                       SMRESTARTD_EXECUTOR_TOKEN, SMRESTARTD_OBSERVER_TOKEN, SMRESTARTD_ADMIN_TOKEN
//	                       SMRESTARTD_HTTP_ADDR        default 127.0.0.1:18080 (loopback only)
//	                       SMRESTARTD_WORKER_BIN       the worker binary; default this executable
//	smrestartd worker -service S -region R
//	                     one real worker process: listens on a loopback port it prints as "port=N" and answers GET /healthz
//	smrestartd db-init -name NAME   create the staging database (SMRESTARTD_ADMIN_URL: cluster admin URL) and print SMRESTARTD_DATABASE_URL
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/IronTrex-CyberTechnology/steelmatter-systems/core/anchor"
	"github.com/IronTrex-CyberTechnology/steelmatter-systems/destinations/restart/restartd"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "smrestartd:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: smrestartd serve | worker -service S -region R | db-init -name NAME")
	}
	switch args[0] {
	case "serve":
		return serve()
	case "worker":
		return worker(args[1:])
	case "db-init":
		return dbInit(args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func requireEnv(name string) (string, error) {
	v := os.Getenv(name)
	if v == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	return v, nil
}

func serve() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	dsn, err := requireEnv("SMRESTARTD_DATABASE_URL")
	if err != nil {
		return err
	}
	anchorDSN, err := requireEnv("SMRESTARTD_ANCHOR_DEST_URL")
	if err != nil {
		return err
	}
	dest, err := requireEnv("SMRESTARTD_DESTINATION")
	if err != nil {
		return err
	}
	var tokens restartd.Tokens
	for name, dst := range map[string]*string{"SMRESTARTD_EXECUTOR_TOKEN": &tokens.Executor, "SMRESTARTD_OBSERVER_TOKEN": &tokens.Observer, "SMRESTARTD_ADMIN_TOKEN": &tokens.Admin} {
		if *dst, err = requireEnv(name); err != nil {
			return err
		}
	}
	addr := os.Getenv("SMRESTARTD_HTTP_ADDR")
	if addr == "" {
		addr = "127.0.0.1:18080"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("SMRESTARTD_HTTP_ADDR must be a loopback address; the staging service is never exposed")
	}
	bin := os.Getenv("SMRESTARTD_WORKER_BIN")
	if bin == "" {
		if bin, err = os.Executable(); err != nil {
			return err
		}
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	anchorPool, err := pgxpool.New(ctx, anchorDSN)
	if err != nil {
		return err
	}
	defer anchorPool.Close()
	sup := restartd.NewSupervisor(bin)
	sup.Stderr = os.Stderr
	defer sup.Close()
	srv, err := restartd.New(restartd.Config{Pool: pool, Proof: &anchor.DestStream{Pool: anchorPool, Destination: dest}, Destination: dest,
		Supervisor: sup, Tokens: tokens, Log: slog.Default()})
	if err != nil {
		return err
	}
	hs := &http.Server{Addr: addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	slog.Info("smrestartd serving", "addr", addr, "destination", dest)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return hs.Shutdown(sctx)
	}
}

// worker is one real service process: it answers its health check until
// it is signalled to stop. A restart stops this process and starts another.
func worker(args []string) error {
	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	service := fs.String("service", "", "service name")
	region := fs.String("region", "", "region name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *service == "" || *region == "" {
		return errors.New("worker needs -service and -region")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	started := time.Now().UTC()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"service": *service, "region": *region, "pid": os.Getpid(), "started_at": started.Format(time.RFC3339)})
	})
	hs := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	fmt.Printf("port=%d\n", ln.Addr().(*net.TCPAddr).Port)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return hs.Shutdown(sctx)
	}
}

func dbInit(args []string) error {
	fs := flag.NewFlagSet("db-init", flag.ContinueOnError)
	name := fs.String("name", "smrestartd", "database name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	adminURL, err := requireEnv("SMRESTARTD_ADMIN_URL")
	if err != nil {
		return err
	}
	d, err := restartd.Provision(context.Background(), adminURL, *name)
	if err != nil {
		return err
	}
	fmt.Printf("SMRESTARTD_DATABASE_URL='%s'\n", d.URL)
	return nil
}
