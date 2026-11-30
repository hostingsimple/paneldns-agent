package main

import (
	"bufio"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/hostingsimple/paneldns-agent/internal/enrol"
)

// The agent-user child of a root command (--check as root, enrol's
// self-check) runs inside the agent service's own sandbox (second review):
// a transient unit started with systemd-run, given every sandbox setting of
// paneldns-agent.service and its drop-ins as systemctl cat shows them. A
// process of the agent's uid outside that sandbox could be taken over by
// the agent user (through /proc/PID/mem where ptrace is not restricted) and
// would have none of the unit's limits: no address deny list, a writable
// file system, setuid programs. Without systemd-run, or without the unit,
// the child is not started at all.

// AgentUnit is the service whose sandbox the child gets.
const AgentUnit = "paneldns-agent.service"

// errNoSandbox means the child can't be put in the agent's sandbox.
var errNoSandbox = errors.New("the agent service's sandbox is not available")

// sandboxKeys are the [Service] settings passed on to the child's unit.
// Anything else (ExecStart, Restart, StateDirectory, which would change
// the directory's owner) is not.
var sandboxKeys = map[string]bool{
	"User": true, "Group": true, "UMask": true,
	"ProtectSystem": true, "ProtectHome": true, "PrivateTmp": true, "PrivateDevices": true,
	"PrivateNetwork": true, "PrivateUsers": true,
	"ReadWritePaths": true, "ReadOnlyPaths": true, "InaccessiblePaths": true,
	"NoNewPrivileges": true, "CapabilityBoundingSet": true, "AmbientCapabilities": true,
	"RestrictSUIDSGID": true, "LockPersonality": true, "MemoryDenyWriteExecute": true,
	"RestrictRealtime": true, "RestrictNamespaces": true, "RemoveIPC": true,
	"ProtectKernelTunables": true, "ProtectKernelModules": true, "ProtectKernelLogs": true,
	"ProtectControlGroups": true, "ProtectClock": true, "ProtectHostname": true,
	"ProtectProc": true, "ProcSubset": true,
	"SystemCallArchitectures": true, "SystemCallFilter": true, "SystemCallErrorNumber": true,
	"RestrictAddressFamilies": true, "IPAddressDeny": true, "IPAddressAllow": true,
	"MemoryMax": true, "TasksMax": true, "Nice": true, "IOSchedulingClass": true,
}

// sinceVersion are the settings older systemd doesn't know: a unit file
// ignores them there, but systemd-run refuses an unknown property, so they
// are left out on those versions, as the service itself goes without them.
var sinceVersion = map[string]int{
	"ProtectHostname": 242, "ProtectKernelLogs": 244, "ProtectClock": 245,
	"ProtectProc": 247, "ProcSubset": 247,
}

// requiredSandbox must be in the unit for the child to start: without them
// it would not be the service's sandbox.
var requiredSandbox = []string{"User", "NoNewPrivileges", "ProtectSystem", "IPAddressDeny"}

// sandboxProperties reads `systemctl cat` output (the unit and its drop-ins,
// in the order systemd applies them) and returns the child's properties as
// KEY=VALUE, in order, for systemd systemdVersion (0: unknown, all kept).
func sandboxProperties(cat string, systemdVersion int) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	section := ""
	sc := bufio.NewScanner(strings.NewReader(cat))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		if section != "[Service]" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !sandboxKeys[k] {
			continue
		}
		if min := sinceVersion[k]; min > 0 && systemdVersion > 0 && systemdVersion < min {
			continue
		}
		// A value that would not survive as one systemd-run argument.
		if strings.ContainsAny(v, "\n\r\x00") {
			return nil, fmt.Errorf("%s: %s has a value systemd-run can't take", AgentUnit, k)
		}
		out = append(out, k+"="+v)
		seen[k] = true
	}
	for _, k := range requiredSandbox {
		if !seen[k] {
			return nil, fmt.Errorf("%w: %s has no %s= (systemctl cat %s)", errNoSandbox, AgentUnit, k, AgentUnit)
		}
	}
	for _, p := range out {
		if p == "NoNewPrivileges=no" {
			return nil, fmt.Errorf("%w: %s sets NoNewPrivileges=no", errNoSandbox, AgentUnit)
		}
	}
	if last := lastValue(out, "User"); last != enrol.User {
		return nil, fmt.Errorf("%w: %s runs as %q, not %s", errNoSandbox, AgentUnit, last, enrol.User)
	}
	return out, nil
}

func lastValue(props []string, key string) string {
	v := ""
	for _, p := range props {
		if k, val, _ := strings.Cut(p, "="); k == key {
			v = val
		}
	}
	return v
}

// systemdMajor reads the version from `systemctl --version` ("systemd 252
// (252.5-2)"); 0 when it can't.
func systemdMajor(out string) int {
	f := strings.Fields(out)
	if len(f) < 2 || f[0] != "systemd" {
		return 0
	}
	n, err := strconv.Atoi(f[1])
	if err != nil {
		return 0
	}
	return n
}

// sandboxArgv is the systemd-run command line that runs name args as the
// agent user in the agent's sandbox: waits for it, connects its output to
// systemd-run's (pipes, from runDetached), passes on its exit status, and
// removes the unit afterwards.
func sandboxArgv(systemdRun string, props []string, name string, args ...string) []string {
	argv := []string{systemdRun, "--quiet", "--wait", "--pipe", "--collect",
		"--description=paneldns-agent child in the agent's sandbox"}
	for _, p := range props {
		argv = append(argv, "-p", p)
	}
	argv = append(argv, "--", name)
	return append(argv, args...)
}
