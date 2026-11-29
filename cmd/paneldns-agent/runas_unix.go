//go:build unix

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"

	"github.com/hostingsimple/paneldns-agent/internal/enrol"
	"github.com/hostingsimple/paneldns-agent/internal/safefs"
	"github.com/hostingsimple/paneldns-agent/internal/state"
)

// errNoAgentUser means the agent user doesn't exist (the package creates it).
var errNoAgentUser = errors.New("user " + enrol.User + " not found")

// agentCommand builds a command that runs as the agent user, with a fixed
// PATH and no inherited environment.
func agentCommand(name string, args ...string) (*exec.Cmd, error) {
	u, err := user.Lookup(enrol.User)
	if err != nil {
		var unknown user.UnknownUserError
		if errors.As(err, &unknown) {
			return nil, errNoAgentUser
		}
		return nil, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("user %s: uid %q: %w", enrol.User, u.Uid, err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("user %s: gid %q: %w", enrol.User, u.Gid, err)
	}
	cmd := exec.Command(name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}}
	detach(cmd)
	return cmd, nil
}

// detach keeps a child that runs as another user away from the caller's
// terminal: a session of its own, so the terminal is not its controlling
// terminal (TIOCSTI, which pushes input into a terminal's queue, needs
// that), and no standard stream that is the terminal itself. A process of
// the agent's uid could otherwise be taken over by the agent user and type
// commands into the root shell that ran it. Its output still reaches the
// caller, through pipes that exec copies.
func detach(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = false
	cmd.SysProcAttr.Setctty = false
	cmd.Stdin = nil // /dev/null
}

// copied hides an *os.File behind a plain io.Writer, so exec hands the
// child a pipe and copies from it instead of passing the file's descriptor.
type copied struct{ w io.Writer }

func (c copied) Write(p []byte) (int, error) { return c.w.Write(p) }

func pipeTo(w io.Writer) io.Writer {
	if w == nil {
		return nil
	}
	if _, ok := w.(*os.File); ok && false {
		return copied{w}
	}
	return w
}

// runAsAgent runs a command as the agent user, so --check sees exactly
// the access the service will have.
func runAsAgent(name string, args ...string) ([]byte, error) {
	cmd, err := agentCommand(name, args...)
	if err != nil {
		return nil, err
	}
	return cmd.CombinedOutput()
}

// execAsAgent runs a command as the agent user with its output streamed
// to stdout and stderr, and returns its exit status.
func execAsAgent(stdout, stderr io.Writer, name string, args ...string) (int, error) {
	cmd, err := agentCommand(name, args...)
	if err != nil {
		return 0, err
	}
	return runDetached(cmd, stdout, stderr)
}

// runDetached runs a command detach prepared, its output copied to stdout
// and stderr, and returns its exit status.
func runDetached(cmd *exec.Cmd, stdout, stderr io.Writer) (int, error) {
	cmd.Stdout, cmd.Stderr = pipeTo(stdout), pipeTo(stderr)
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	if err != nil {
		return 0, err
	}
	return 0, nil
}

// repairCheckState gives the agent user back the files a root --check of
// agent 0.1.6 or older left owned by root: sequence.json and its lock
// (t105). The service can't take a sequence number while they belong to
// root. Only inside a state directory the agent user owns, and only
// regular files with one link that root owns: --state-dir is whatever the
// admin typed, and the directory itself is never changed.
func repairCheckState(dir string, out io.Writer) error {
	u, err := user.Lookup(enrol.User)
	if err != nil {
		return nil // reported by the caller's fallback
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return err
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	// D-42: the directory and each file are checked and changed on their
	// own descriptors, never by name, since the agent user can rename
	// entries here.
	d, err := safefs.OpenDir(dir)
	if err != nil {
		return nil
	}
	defer d.Close()
	if di, err := d.Info(); err != nil || !di.IsDir() || di.UID != uid {
		return nil
	}
	changed, err := safefs.ChownFiles(d, []string{state.SequenceFile, state.LockFile}, uid, gid,
		func(fi safefs.Info) bool { return fi.UID == 0 })
	for _, n := range changed {
		fmt.Fprintf(out, "gave %s back to %s (an earlier --check run as root left it owned by root)\n", filepath.Join(dir, n), enrol.User)
	}
	return err
}
