//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"testing"
)

// TestAgentChildDetached: the child --check (and enrol's self-check) starts
// as the agent user runs in a session of its own, so the admin's terminal
// is not its controlling terminal, and its standard output is a pipe even
// when the caller's is a file or terminal: never the caller's descriptor.
func TestAgentChildDetached(t *testing.T) {
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	cmd := exec.Command("/bin/sh", "-c", `echo "$$ $(cut -d' ' -f6 /proc/$$/stat) $(readlink /proc/$$/fd/1)"`)
	detach(cmd)
	code, err := runDetached(cmd, out, out)
	if err != nil || code != 0 {
		t.Fatalf("run: %d %v", code, err)
	}
	b, _ := os.ReadFile(out.Name())
	f := strings.Fields(string(b))
	if len(f) != 3 {
		t.Fatalf("child printed %q", b)
	}
	pid, _ := strconv.Atoi(f[0])
	sid, _ := strconv.Atoi(f[1])
	if sid != pid {
		t.Errorf("child session %d, want its own (%d): it shares the caller's terminal session", sid, pid)
	}
	if !strings.HasPrefix(f[2], "pipe:") {
		t.Errorf("child's stdout is %s, want a pipe: it got the caller's descriptor", f[2])
	}
}

// TestAgentChildOutputCleaned: escape sequences a child of the agent's uid
// prints (it may be compromised; its text comes from zones and PanelDNS)
// never reach the caller's terminal as such.
func TestAgentChildOutputCleaned(t *testing.T) {
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	cmd := exec.Command("/bin/sh", "-c", `printf 'ok \033]52;c;aGk=\007 \033[2J done\n'`)
	detach(cmd)
	if code, err := runDetached(cmd, out, out); err != nil || code != 0 {
		t.Fatalf("run: %d %v", code, err)
	}
	b, _ := os.ReadFile(out.Name())
	if strings.ContainsAny(string(b), "\x1b\x07") || string(b) != "ok ?]52;c;aGk=? ?[2J done\n" {
		t.Errorf("child output reached the caller as %q", b)
	}
}

// TestAgentCommandUsesSandbox (R2-3): the agent-user child is started by
// systemd-run with the agent unit's sandbox, never directly; without
// systemd-run, or without the unit, it is refused, not run unsandboxed.
func TestAgentCommandUsesSandbox(t *testing.T) {
	oldUser, oldFind, oldCtl := lookupUser, findSystemdRun, runSystemctl
	t.Cleanup(func() { lookupUser, findSystemdRun, runSystemctl = oldUser, oldFind, oldCtl })
	lookupUser = func(string) (*user.User, error) {
		return &user.User{Uid: "990", Gid: "990", Username: "paneldns-agent"}, nil
	}
	cat := catOf(t)
	runSystemctl = func(args ...string) ([]byte, error) {
		switch {
		case len(args) == 2 && args[0] == "cat" && args[1] == AgentUnit:
			return []byte(cat), nil
		case len(args) == 1 && args[0] == "--version":
			return []byte("systemd 252 (252.5-2)\n"), nil
		}
		return nil, errors.New("unexpected systemctl " + strings.Join(args, " "))
	}
	findSystemdRun = func() (string, error) { return "/usr/bin/systemd-run", nil }
	cmd, err := agentCommand("/usr/bin/paneldns-agent", "--check")
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Path != "/usr/bin/systemd-run" || cmd.SysProcAttr.Credential != nil {
		t.Fatalf("child started as %s (credential %v), not through systemd-run", cmd.Path, cmd.SysProcAttr.Credential)
	}
	args := strings.Join(cmd.Args, " ")
	for _, want := range []string{"-p User=paneldns-agent", "-p NoNewPrivileges=yes", "-p ProtectSystem=strict", "-p IPAddressDeny=127.0.0.0/8", "--pipe", "--wait", "-- /usr/bin/paneldns-agent --check"} {
		if !strings.Contains(args, want) {
			t.Errorf("systemd-run args lack %q: %s", want, args)
		}
	}
	if !cmd.SysProcAttr.Setsid {
		t.Error("systemd-run not in a session of its own")
	}

	findSystemdRun = func() (string, error) { return "", errors.New("not found") }
	if cmd, err := agentCommand("/usr/bin/paneldns-agent", "--check"); cmd != nil || !errors.Is(err, errNoSandbox) {
		t.Fatalf("without systemd-run: %v %v, want a refusal", cmd, err)
	}
	findSystemdRun = func() (string, error) { return "/usr/bin/systemd-run", nil }
	runSystemctl = func(args ...string) ([]byte, error) {
		return []byte("No files found for paneldns-agent.service."), errors.New("exit status 1")
	}
	if cmd, err := agentCommand("/usr/bin/paneldns-agent", "--check"); cmd != nil || !errors.Is(err, errNoSandbox) {
		t.Fatalf("without the unit: %v %v, want a refusal", cmd, err)
	}
}

// D-44: the write-back helper reads a zone only through the agent's
// sandbox; without it (no systemd-run) the read fails, it never falls back
// to reading as root. A zone name that isn't one is refused before
// anything starts.
func TestAgentZoneReaderNeedsSandbox(t *testing.T) {
	oldUser, oldFind := lookupUser, findSystemdRun
	t.Cleanup(func() { lookupUser, findSystemdRun = oldUser, oldFind })
	lookupUser = func(string) (*user.User, error) {
		return &user.User{Uid: "990", Gid: "990", Username: "paneldns-agent"}, nil
	}
	started := false
	findSystemdRun = func() (string, error) { started = true; return "", errors.New("not found") }
	read := agentZoneReader("/etc/paneldns-agent.conf")
	if _, err := read(context.Background(), "-p"); err == nil || started {
		t.Fatalf("bad zone name: %v (started %v)", err, started)
	}
	c, err := read(context.Background(), "mapped.example")
	if err == nil || c != nil || !strings.Contains(err.Error(), "can't be started") {
		t.Fatalf("without systemd-run: %v %v", c, err)
	}
}
