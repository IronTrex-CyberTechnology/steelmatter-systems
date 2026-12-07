package restartd

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// WorkerUser is the operating-system account supervised services run as.
//
// A service that runs as the same user as smrestartd can read smrestartd's
// environment (its tokens and database URLs, through ps or /proc) and every
// file that user can read (the destination's and Steelmatter's keys), and
// with those it can act as the destination. Running services as a separate,
// unprivileged account closes that: the kernel refuses another user's
// process environment and 0600 files. smrestartd needs to be started as
// root (or with CAP_SETUID and CAP_SETGID, and CAP_KILL to stop a service
// that runs as another user) to switch to it.
type WorkerUser struct {
	Name string
	UID  uint32
	GID  uint32
	Home string
}

// LookupWorkerUser resolves name (a user name or a numeric UID) and refuses
// an account that would not separate the services from smrestartd: root,
// or smrestartd's own user.
func LookupWorkerUser(name string) (*WorkerUser, error) {
	u, err := user.Lookup(name)
	if err != nil {
		if u, err = user.LookupId(name); err != nil {
			return nil, fmt.Errorf("worker user %q: %w", name, err)
		}
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("worker user %q: non-numeric uid %q", name, u.Uid)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("worker user %q: non-numeric gid %q", name, u.Gid)
	}
	w := &WorkerUser{Name: u.Username, UID: uint32(uid), GID: uint32(gid), Home: u.HomeDir}
	return w, w.check(os.Getuid(), os.Getgid())
}

func (w *WorkerUser) check(selfUID, selfGID int) error {
	switch {
	case w.UID == 0:
		return errors.New("worker user must not be root: services would have every privilege smrestartd has")
	case int(w.UID) == selfUID:
		return fmt.Errorf("worker user %s is smrestartd's own user: services could read its tokens and keys", w.Name)
	case w.GID == 0 || int(w.GID) == selfGID && selfGID != 0:
		return fmt.Errorf("worker user %s shares smrestartd's primary group: use a group of its own", w.Name)
	}
	return nil
}

// sysProcAttr runs a worker as w, with no supplementary groups, in a
// process group of its own.
func (w *WorkerUser) sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: w.UID, Gid: w.GID, Groups: []uint32{}}, Setpgid: true}
}
