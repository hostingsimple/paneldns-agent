//go:build linux

package main

import (
	"os"
	"os/exec"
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
