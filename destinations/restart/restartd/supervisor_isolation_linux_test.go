//go:build linux

package restartd

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

// RT-COORD-F01: with a worker user, a supervised service cannot read
// smrestartd's environment (its tokens and database URLs), cannot read a
// 0600 file of smrestartd's user (a key), and cannot signal smrestartd;
// and an authorised restart still works. It needs root, to switch users:
//
//	GOOS=linux CGO_ENABLED=0 go test -c -o restartd.test ./destinations/restart/restartd
//	docker run --rm -v "$PWD:/w:ro" alpine:3.22 /w/restartd.test -test.run Isolat -test.v
//
// RESTARTD_TEST_WORKER_USER picks the account (default nobody).
func TestWorkersAsSeparateUserAreIsolatedFromSmrestartd(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to run workers as another user")
	}
	name := os.Getenv("RESTARTD_TEST_WORKER_USER")
	if name == "" {
		name = "nobody"
	}
	as, err := LookupWorkerUser(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SMRESTARTD_ADMIN_TOKEN", "adm-secret")
	secret := filepath.Join(t.TempDir(), "restartd.key.pem")
	if err := os.WriteFile(secret, []byte("private key"), 0o600); err != nil {
		t.Fatal(err)
	}

	s, out := helperSupervisorProbing(t, 0, secret)
	// The worker user must be able to run the launcher and the test binary
	// and write its records; nothing else of the supervisor's is opened up.
	self, _ := os.Executable()
	for _, p := range []string{filepath.Dir(filepath.Dir(s.Bin)), filepath.Dir(s.Bin), s.Bin, self} {
		if fi, err := os.Stat(p); err == nil && fi.Mode().Perm()&0o005 == 0o005 {
			continue
		}
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chown(out, int(as.UID), int(as.GID)); err != nil {
		t.Fatal(err)
	}
	s.Worker = as

	pid, _, err := s.Start(context.Background(), "svc-a", "east")
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.Restart(context.Background(), "svc-a", "east")
	if err != nil {
		t.Fatalf("authorised restart as %s: %v", as.Name, err)
	}
	if res.NewPID == pid || !res.Healthy {
		t.Fatalf("restart did not replace the process: %+v (old %d)", res, pid)
	}
	for _, p := range []int{pid, res.NewPID} {
		b, err := os.ReadFile(filepath.Join(out, strconv.Itoa(p)+".probe"))
		if err != nil {
			t.Fatal(err)
		}
		var r probeResult
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		if r.ParentEnviron || r.SecretFile || r.SignalParent {
			t.Errorf("worker %d as %s reached smrestartd: %+v", p, as.Name, r)
		}
		st, err := os.Stat(filepath.Join("/proc", strconv.Itoa(res.NewPID)))
		if err == nil && p == res.NewPID {
			if uid := st.Sys().(*syscall.Stat_t).Uid; uid != as.UID {
				t.Errorf("worker %d runs as uid %d, want %d", p, uid, as.UID)
			}
		}
	}
}
