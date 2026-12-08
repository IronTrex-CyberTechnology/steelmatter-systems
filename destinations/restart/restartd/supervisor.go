package restartd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Supervisor runs one real worker process per (service, region) and
// restarts it on request: the old process is stopped, a new one started,
// and the new one must answer its health check before the restart counts.
// A restart that did not change the process is not a restart.
type Supervisor struct {
	// Bin is the worker binary (smrestartd) run as "worker -service S -region R".
	Bin string
	// HealthTimeout bounds the wait for a fresh process to become healthy.
	HealthTimeout time.Duration
	// Stdout and Stderr receive the workers' output (nil discards it).
	Stderr *os.File
	// Worker, when set, is the separate account workers run as. Without it
	// workers run as smrestartd's own user and are not isolated from its
	// credentials; cmd/smrestartd refuses that unless told it is a local demo.
	Worker *WorkerUser

	mu    sync.Mutex
	procs map[string]*worker
}

type worker struct {
	service, region string
	cmd             *exec.Cmd
	port            int
	pid             int
	startedAt       time.Time
	done            chan struct{}
	mu              sync.Mutex // serialises restarts of one worker
}

func key(service, region string) string { return service + "/" + region }

// NewSupervisor returns a supervisor for bin.
func NewSupervisor(bin string) *Supervisor {
	return &Supervisor{Bin: bin, HealthTimeout: 10 * time.Second, procs: map[string]*worker{}}
}

// Start starts the worker for (service, region) if it is not running and
// returns its process ID and health port.
func (s *Supervisor) Start(ctx context.Context, service, region string) (pid, port int, err error) {
	s.mu.Lock()
	w := s.procs[key(service, region)]
	if w == nil {
		w = &worker{service: service, region: region}
		s.procs[key(service, region)] = w
	}
	s.mu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cmd != nil && w.alive() {
		return w.pid, w.port, nil
	}
	if err := s.spawn(ctx, w); err != nil {
		return 0, 0, err
	}
	return w.pid, w.port, nil
}

// workerEnvPassthrough lists the only parent variables a worker receives,
// besides its own identity (SMRESTART_SERVICE, SMRESTART_REGION): what a
// process needs to run, and the quickstart's service directory and
// evidence directory. Everything else, in particular the destination's
// tokens and database URLs (SMRESTARTD_*) and any Steelmatter setting
// (STEELMATTER_*), stays with smrestartd: a supervised service must not be
// able to act as the destination or reach its databases.
var workerEnvPassthrough = []string{"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ", "SMRESTART_SERVICES_DIR", "SMRESTART_EVIDENCE_DIR"}

func workerEnv(service, region string, as *WorkerUser) []string {
	env := make([]string, 0, len(workerEnvPassthrough)+2)
	for _, name := range workerEnvPassthrough {
		v, ok := os.LookupEnv(name)
		switch {
		case as != nil && name == "HOME":
			v, ok = as.Home, as.Home != ""
		case as != nil && name == "TMPDIR":
			ok = false // smrestartd's temporary directory is not the worker's
		}
		if ok {
			env = append(env, name+"="+v)
		}
	}
	return append(env, "SMRESTART_SERVICE="+service, "SMRESTART_REGION="+region)
}

// spawn runs under w.mu.
func (s *Supervisor) spawn(ctx context.Context, w *worker) error {
	cmd := exec.Command(s.Bin, "worker", "-service", w.service, "-region", w.region)
	cmd.Env = workerEnv(w.service, w.region, s.Worker)
	if s.Worker != nil {
		cmd.SysProcAttr = s.Worker.sysProcAttr()
		cmd.Dir = "/"
	}
	cmd.Stderr = s.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start worker %s/%s: %w", w.service, w.region, err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	// The worker prints "port=N" once it listens.
	portc := make(chan int, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "port=") {
				if p, err := strconv.Atoi(strings.TrimPrefix(sc.Text(), "port=")); err == nil {
					portc <- p
					break
				}
			}
		}
		// Keep draining so the child never blocks on stdout.
		for sc.Scan() {
		}
	}()
	select {
	case p := <-portc:
		w.cmd, w.port, w.pid, w.startedAt, w.done = cmd, p, cmd.Process.Pid, time.Now(), done
	case <-done:
		return fmt.Errorf("worker %s/%s exited before listening", w.service, w.region)
	case <-time.After(s.HealthTimeout):
		_ = cmd.Process.Kill()
		return fmt.Errorf("worker %s/%s did not report a port", w.service, w.region)
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		return ctx.Err()
	}
	if !s.waitHealthy(ctx, w) {
		_ = cmd.Process.Kill()
		<-done
		w.cmd = nil
		return fmt.Errorf("worker %s/%s (pid %d) did not become healthy", w.service, w.region, w.pid)
	}
	return nil
}

func (w *worker) alive() bool {
	if w.cmd == nil {
		return false
	}
	select {
	case <-w.done:
		return false
	default:
		return true
	}
}

// Health is the worker's current health: alive and answering.
type Health struct {
	Running bool      `json:"running"`
	Healthy bool      `json:"healthy"`
	PID     int       `json:"pid,omitempty"`
	Since   time.Time `json:"since,omitempty"`
}

// Health reports the live state of (service, region).
func (s *Supervisor) Health(ctx context.Context, service, region string) Health {
	s.mu.Lock()
	w := s.procs[key(service, region)]
	s.mu.Unlock()
	if w == nil {
		return Health{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.alive() {
		return Health{}
	}
	return Health{Running: true, Healthy: probe(ctx, w), PID: w.pid, Since: w.startedAt}
}

func probe(ctx context.Context, w *worker) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/healthz", w.port), nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (s *Supervisor) waitHealthy(ctx context.Context, w *worker) bool {
	deadline := time.Now().Add(s.HealthTimeout)
	for time.Now().Before(deadline) {
		if probe(ctx, w) {
			return true
		}
		if !w.alive() {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
	return false
}

// RestartResult is what one restart did.
type RestartResult struct {
	OldPID  int
	NewPID  int
	Healthy bool
	Took    time.Duration
}

// Restart stops the running worker and starts a fresh one. It returns an
// error, and leaves the region without a worker, when the new process does
// not become healthy: the destination then reports the job FAILED, never
// SUCCEEDED.
func (s *Supervisor) Restart(ctx context.Context, service, region string) (RestartResult, error) {
	s.mu.Lock()
	w := s.procs[key(service, region)]
	s.mu.Unlock()
	if w == nil {
		return RestartResult{}, errors.New("no worker for " + key(service, region))
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	start := time.Now()
	res := RestartResult{OldPID: w.pid}
	if !w.alive() {
		return res, errors.New("worker is not running: " + key(service, region))
	}
	_ = w.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-w.done:
	case <-time.After(5 * time.Second):
		_ = w.cmd.Process.Kill()
		<-w.done
	}
	w.cmd = nil
	// The old process is gone: from here the restart finishes (or fails on
	// its own HealthTimeout) whether or not the caller is still waiting.
	// Abandoning it would leave the region with no worker and no record.
	if err := s.spawn(context.WithoutCancel(ctx), w); err != nil {
		return res, err
	}
	res.NewPID, res.Healthy, res.Took = w.pid, true, time.Since(start)
	return res, nil
}

// Stop stops the worker for (service, region) without starting another
// (an operator taking a region out of service).
func (s *Supervisor) Stop(service, region string) {
	s.mu.Lock()
	w := s.procs[key(service, region)]
	s.mu.Unlock()
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.alive() {
		_ = w.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-w.done:
		case <-time.After(5 * time.Second):
			_ = w.cmd.Process.Kill()
			<-w.done
		}
	}
	w.cmd = nil
}

// Close stops every worker.
func (s *Supervisor) Close() {
	s.mu.Lock()
	keys := make([]string, 0, len(s.procs))
	for k := range s.procs {
		keys = append(keys, k)
	}
	s.mu.Unlock()
	for _, k := range keys {
		parts := strings.SplitN(k, "/", 2)
		s.Stop(parts[0], parts[1])
	}
}
