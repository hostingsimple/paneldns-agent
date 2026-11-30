//go:build unix

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/enrol"
	"github.com/hostingsimple/paneldns-agent/internal/safefs"
	"github.com/hostingsimple/paneldns-agent/internal/state"
	"github.com/hostingsimple/paneldns-agent/internal/syspath"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

// errNoAgentUser means the agent user doesn't exist (the package creates it).
var errNoAgentUser = errors.New("user " + enrol.User + " not found")

// agentCommand builds a command that runs as the agent user inside the
// agent service's sandbox (agentsandbox.go): systemd-run with the unit's
// sandbox settings, a fixed PATH and no inherited environment. It is never
// run outside that sandbox: without systemd-run or the unit it refuses.
func agentCommand(name string, args ...string) (*exec.Cmd, error) {
	if _, err := lookupUser(enrol.User); err != nil {
		var unknown user.UnknownUserError
		if errors.As(err, &unknown) {
			return nil, errNoAgentUser
		}
		return nil, err
	}
	run, err := findSystemdRun()
	if err != nil {
		return nil, fmt.Errorf("%w: systemd-run not found (%v); the check runs only inside the agent's sandbox", errNoSandbox, err)
	}
	cat, err := runSystemctl("cat", AgentUnit)
	if err != nil {
		return nil, fmt.Errorf("%w: systemctl cat %s: %v: %s", errNoSandbox, AgentUnit, err, strings.TrimSpace(string(cat)))
	}
	ver, _ := runSystemctl("--version")
	props, err := sandboxProperties(string(cat), systemdMajor(string(ver)))
	if err != nil {
		return nil, err
	}
	argv := sandboxArgv(run, props, name, args...)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.Dir = "/"
	detach(cmd)
	return cmd, nil
}

// lookupUser is user.Lookup (a seam for tests).
var lookupUser = user.Lookup

// findSystemdRun finds systemd-run in the system directories (a seam for
// tests).
var findSystemdRun = func() (string, error) { return syspath.Find("systemd-run") }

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
	cmd.SysProcAttr.Setsid = true
	cmd.SysProcAttr.Setctty = false
	cmd.Stdin = nil // /dev/null
}

// pipeTo is where a child's output goes: never w's descriptor itself (an
// *os.File, the admin's terminal), since termSafe is a plain io.Writer, so
// exec hands the child a pipe and copies from it; and with the control
// characters a terminal acts on made visible on the way (termSafe).
func pipeTo(w io.Writer) io.Writer {
	if w == nil {
		return nil
	}
	return newTermSafe(w)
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

// readZoneTimeout bounds the agent's zone read for the write-back helper:
// the transient unit's RuntimeMaxSec=, and the helper's wait for it.
const readZoneTimeout = 5 * time.Minute

// agentZoneReader is the write-back helper's zone read (D-44): read-zone
// as the agent user in the agent service's sandbox, never root reading
// zone files. Without that sandbox the edit can't be checked and is not
// made.
var agentZoneReader = func(configPath string) func(ctx context.Context, zone string) (*zonefile.Canonical, error) {
	return func(ctx context.Context, zone string) (*zonefile.Canonical, error) {
		if !zoneArgRe.MatchString(zone) || len(zone) > 253 {
			return nil, errors.New("not a zone name the agent reads")
		}
		self, err := os.Executable()
		if err != nil {
			return nil, err
		}
		cmd, err := agentCommand(self, "read-zone", "--config", configPath, zone)
		if err != nil {
			return nil, fmt.Errorf("the agent's zone read can't be started: %s", childMessage([]byte(err.Error())))
		}
		// The transient unit ends itself after the timeout too, should
		// systemd-run be stopped first.
		cmd.Args = append([]string{cmd.Args[0], "-p", fmt.Sprintf("RuntimeMaxSec=%d", int(readZoneTimeout.Seconds()))}, cmd.Args[1:]...)
		stdout := &cappedBuffer{limit: maxReadZoneOutput}
		stderr := &cappedBuffer{limit: 16 << 10}
		cmd.Stdout, cmd.Stderr = stdout, stderr
		if err := cmd.Start(); err != nil {
			return nil, fmt.Errorf("the agent's zone read can't be started: %s", childMessage([]byte(err.Error())))
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		timer := time.NewTimer(readZoneTimeout + 10*time.Second)
		defer timer.Stop()
		select {
		case err = <-done:
		case <-ctx.Done():
			cmd.Process.Kill()
			<-done
			return nil, ctx.Err()
		case <-timer.C:
			cmd.Process.Kill()
			<-done
			return nil, errors.New("the agent's zone read took too long")
		}
		if stdout.over {
			return nil, errors.New("the agent's zone read gave more than a zone")
		}
		return parseReadZone(stdout.Bytes(), stderr.Bytes(), err)
	}
}
