package restartd

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary doubles as a supervised service: a launcher script runs it
// with helperEnv set, and TestMain turns it into a worker that records its
// environment, listens on a loopback port and exits on SIGTERM.
const (
	helperEnv      = "RESTARTD_TEST_HELPER"
	helperOutEnv   = "RESTARTD_TEST_OUT"
	helperDelayEnv = "RESTARTD_TEST_DELAY_MS"
	// helperProbeEnv names a file the worker tries to read; the worker
	// records, in <pid>.probe, what it could reach of its supervisor.
	helperProbeEnv = "RESTARTD_TEST_PROBE"
)

// probeResult is what a supervised worker could reach of its supervisor.
type probeResult struct {
	ParentEnviron bool // read the supervisor's process environment
	SecretFile    bool // read a 0600 file of the supervisor's user
	SignalParent  bool // could signal the supervisor
}

func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "1" {
		os.Exit(helperWorker())
	}
	os.Exit(m.Run())
}

func helperWorker() int {
	if ms, _ := strconv.Atoi(os.Getenv(helperDelayEnv)); ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	b, _ := json.Marshal(os.Environ())
	if err := os.WriteFile(filepath.Join(os.Getenv(helperOutEnv), strconv.Itoa(os.Getpid())+".env"), b, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if secret := os.Getenv(helperProbeEnv); secret != "" {
		var r probeResult
		_, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", os.Getppid()))
		r.ParentEnviron = err == nil
		_, err = os.ReadFile(secret)
		r.SecretFile = err == nil
		r.SignalParent = syscall.Kill(os.Getppid(), 0) == nil
		b, _ := json.Marshal(r)
		if err := os.WriteFile(filepath.Join(os.Getenv(helperOutEnv), strconv.Itoa(os.Getpid())+".probe"), b, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	}()
	fmt.Printf("port=%d\n", ln.Addr().(*net.TCPAddr).Port)
	<-ctx.Done()
	return 0
}

// helperSupervisor returns a supervisor whose workers are the test binary,
// started through a launcher that sets only the helper's own variables.
func helperSupervisor(t *testing.T, delay time.Duration) (*Supervisor, string) {
	t.Helper()
	return helperSupervisorProbing(t, delay, "")
}

// helperSupervisorProbing is helperSupervisor with workers that try to read
// probe (a file) and their supervisor's environment.
func helperSupervisorProbing(t *testing.T, delay time.Duration, probe string) (*Supervisor, string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "env")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	launcher := filepath.Join(dir, "worker")
	script := fmt.Sprintf("#!/bin/sh\nexec /usr/bin/env %s=1 %s=%q %s=%d %s=%q %q -test.run='^$' \"$@\"\n",
		helperEnv, helperOutEnv, out, helperDelayEnv, delay.Milliseconds(), helperProbeEnv, probe, self)
	if err := os.WriteFile(launcher, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	s := NewSupervisor(launcher)
	s.Stderr = os.Stderr
	t.Cleanup(s.Close)
	return s, out
}

func workerEnvOf(t *testing.T, out string, pid int) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(out, strconv.Itoa(pid)+".env"))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	if err := json.Unmarshal(b, &lines); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for _, l := range lines {
		k, v, _ := strings.Cut(l, "=")
		env[k] = v
	}
	return env
}

// PR24-D01: a supervised service must not inherit the destination's
// credentials, its database URLs or any Steelmatter setting. It gets its
// own identity (service, region) and the quickstart's evidence directory.
func TestWorkersReceiveNoDestinationOrSteelmatterCredentials(t *testing.T) {
	secrets := map[string]string{
		"SMRESTARTD_ADMIN_TOKEN":      "adm-secret",
		"SMRESTARTD_EXECUTOR_TOKEN":   "exec-secret",
		"SMRESTARTD_OBSERVER_TOKEN":   "obs-secret",
		"SMRESTARTD_DATABASE_URL":     "postgres://dest:secret@127.0.0.1/dest",
		"SMRESTARTD_ANCHOR_DEST_URL":  "postgres://anchor:secret@127.0.0.1/anchor",
		"SMRESTARTD_HTTP_ADDR":        "127.0.0.1:18080",
		"STEELMATTER_ADMIN_URL":       "postgres://postgres:secret@127.0.0.1/postgres",
		"STEELMATTER_DATABASE_URL":    "postgres://engine:secret@127.0.0.1/engine",
		"UNRELATED_PARENT_CREDENTIAL": "secret",
	}
	for k, v := range secrets {
		t.Setenv(k, v)
	}
	evidence := t.TempDir()
	t.Setenv("SMRESTART_EVIDENCE_DIR", evidence)
	t.Setenv("SMRESTART_SERVICES_DIR", t.TempDir())

	s, out := helperSupervisor(t, 0)
	pid, _, err := s.Start(context.Background(), "svc-a", "east")
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.Restart(context.Background(), "svc-a", "east")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []int{pid, res.NewPID} {
		env := workerEnvOf(t, out, p)
		for k := range env {
			if strings.HasPrefix(k, "SMRESTARTD_") || strings.HasPrefix(k, "STEELMATTER_") {
				t.Errorf("worker %d inherited %s", p, k)
			}
		}
		for k, v := range env {
			for _, secret := range secrets {
				if strings.Contains(v, secret) {
					t.Errorf("worker %d inherited a parent secret in %s", p, k)
					break
				}
			}
		}
		if env["SMRESTART_SERVICE"] != "svc-a" || env["SMRESTART_REGION"] != "east" {
			t.Errorf("worker %d identity: service=%q region=%q", p, env["SMRESTART_SERVICE"], env["SMRESTART_REGION"])
		}
		if env["SMRESTART_EVIDENCE_DIR"] != evidence {
			t.Errorf("worker %d evidence dir %q", p, env["SMRESTART_EVIDENCE_DIR"])
		}
		if env["PATH"] == "" {
			t.Errorf("worker %d has no PATH", p)
		}
	}
}

// PR24-D02: once the old process is stopped, the caller going away must not
// leave the region without a worker. The new process is started and checked
// to completion regardless of the caller's context.
func TestRestartCompletesWhenTheCallerGoesAway(t *testing.T) {
	s, _ := helperSupervisor(t, 400*time.Millisecond)
	oldPID, _, err := s.Start(context.Background(), "svc-a", "east")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	res, err := s.Restart(ctx, "svc-a", "east")
	if err != nil {
		t.Fatalf("restart abandoned when the caller went away: %v", err)
	}
	h := s.Health(context.Background(), "svc-a", "east")
	if !h.Running || !h.Healthy || h.PID == 0 || h.PID == oldPID || h.PID != res.NewPID {
		t.Fatalf("region after restart: %+v (old pid %d, result %+v)", h, oldPID, res)
	}
}

// RT-COORD-F01: a worker account must actually separate services from
// smrestartd: never root, never smrestartd's own user or primary group.
func TestWorkerUserRefusesAccountsThatDoNotSeparate(t *testing.T) {
	for _, c := range []struct {
		name     string
		w        WorkerUser
		uid, gid int
		ok       bool
	}{
		{"root", WorkerUser{Name: "root"}, 0, 0, false},
		{"own user", WorkerUser{Name: "me", UID: 501, GID: 600}, 501, 20, false},
		{"own group", WorkerUser{Name: "svc", UID: 600, GID: 20}, 501, 20, false},
		{"root group", WorkerUser{Name: "svc", UID: 600, GID: 0}, 0, 0, false},
		{"separate, supervisor root", WorkerUser{Name: "svc", UID: 600, GID: 600}, 0, 0, true},
		{"separate, supervisor unprivileged", WorkerUser{Name: "svc", UID: 600, GID: 600}, 501, 20, true},
	} {
		if err := c.w.check(c.uid, c.gid); (err == nil) != c.ok {
			t.Errorf("%s: check = %v, want ok=%v", c.name, err, c.ok)
		}
	}
}

// RT-COORD-F01: a worker running as a separate user gets that user's home
// and not smrestartd's temporary directory.
func TestWorkerEnvUsesTheWorkerUsersHome(t *testing.T) {
	t.Setenv("HOME", "/home/smrestartd")
	t.Setenv("TMPDIR", "/home/smrestartd/tmp")
	env := strings.Join(workerEnv("svc", "east", &WorkerUser{Name: "svc", UID: 600, GID: 600, Home: "/home/svc"}), "\n")
	if !strings.Contains(env, "HOME=/home/svc\n") || strings.Contains(env, "smrestartd") {
		t.Fatalf("worker env:\n%s", env)
	}
}
