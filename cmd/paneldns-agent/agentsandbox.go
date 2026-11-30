package main

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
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

// sinceVersion are the settings systemd-run (the client side of a transient
// unit, src/shared/bus-unit-util.c, which refuses any other with "Unknown
// assignment") first takes, by systemd version. A unit file merely ignores
// them on older systemd, so they are left out there, as the service itself
// goes without them. Checked against bus-unit-util.c at each tag and NEWS:
//
//	RestrictSUIDSGID   242  NEWS "CHANGES WITH 242"; absent from v239-v241
//	LockPersonality    242  upstream has it from v239, but RHEL 8's 239
//	                        (redhat-plumbers/systemd-rhel8, rhel-8.10.0,
//	                        bus-unit-util.c) backported RestrictSUIDSGID
//	                        without a comma, joining the two names into one,
//	                        so its systemd-run takes neither (measured in CI:
//	                        "Unknown assignment: LockPersonality=yes" on Alma
//	                        and Rocky 8); upstream 240 and 241 have it, so
//	                        leaving it out there too is only cautious
//	ProtectHostname    242  NEWS "CHANGES WITH 242"; absent from v239-v241
//	ProtectKernelLogs  244  NEWS "CHANGES WITH 244"; absent from v243
//	ProtectClock       245  NEWS "CHANGES WITH 245"; absent from v244
//	ProtectProc        247  NEWS "CHANGES WITH 247"; absent from v246
//	ProcSubset         247  NEWS "CHANGES WITH 247"; absent from v246
//
// Every other key in sandboxKeys is in bus-unit-util.c from v239 on, also
// in RHEL 8's.
var sinceVersion = map[string]int{
	"RestrictSUIDSGID": 242, "LockPersonality": 242, "ProtectHostname": 242, "ProtectKernelLogs": 244, "ProtectClock": 245,
	"ProtectProc": 247, "ProcSubset": 247,
}

// oldestSystemd is the oldest systemd the package supports (D-38).
const oldestSystemd = 239

// requiredSandbox must be in the unit for the child to start: without them
// it would not be the service's sandbox.
var requiredSandbox = []string{"User", "NoNewPrivileges", "ProtectSystem", "IPAddressDeny"}

// ipShortcuts are the names IPAddressAllow= and IPAddressDeny= take besides
// prefixes (systemd.resource-control(5)). systemd-run takes them only as the
// whole value, and systemd 239's systemd-run takes one prefix per value, so
// every word is passed as one value of its own, names as their prefixes.
var ipShortcuts = map[string][]string{
	"any":        {"0.0.0.0/0", "::/0"},
	"localhost":  {"127.0.0.0/8", "::1/128"},
	"link-local": {"169.254.0.0/16", "fe80::/64"},
	"multicast":  {"224.0.0.0/4", "ff00::/8"},
}

// ipValues splits an IPAddressAllow=/IPAddressDeny= value into one prefix
// per value. An empty value (a reset) stays one empty value.
func ipValues(k, v string) ([]string, error) {
	words := strings.Fields(v)
	if len(words) == 0 {
		return []string{k + "="}, nil
	}
	var out []string
	for _, w := range words {
		if ps, ok := ipShortcuts[w]; ok {
			for _, p := range ps {
				out = append(out, k+"="+p)
			}
			continue
		}
		pf, err := netip.ParsePrefix(w)
		if err != nil {
			a, aerr := netip.ParseAddr(w)
			if aerr != nil {
				return nil, fmt.Errorf("%w: %s: %s=%s is not an address, prefix or one of any, localhost, link-local, multicast", errNoSandbox, AgentUnit, k, w)
			}
			pf = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, k+"="+pf.String())
	}
	return out, nil
}

// unitLines yields a unit text's lines with continuations ("\\" at the
// end of a line) joined, as systemd reads them.
func unitLines(text string) []string {
	var out []string
	cur := ""
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		l := strings.TrimRight(sc.Text(), " \t\r")
		if strings.HasSuffix(l, "\\") && !strings.HasPrefix(strings.TrimSpace(cur+l), "#") {
			cur += strings.TrimSuffix(l, "\\") + " "
			continue
		}
		out = append(out, cur+l)
		cur = ""
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// sandboxProperties reads `systemctl cat` output (the unit and its drop-ins,
// in the order systemd applies them) and returns the child's properties as
// KEY=VALUE, in order, as systemd-run of systemdVersion takes them.
func sandboxProperties(cat string, systemdVersion int) ([]string, error) {
	if systemdVersion < oldestSystemd {
		return nil, fmt.Errorf("%w: systemd's version is unknown or older than %d", errNoSandbox, oldestSystemd)
	}
	var out []string
	seen := map[string]bool{}
	section := ""
	for _, line := range unitLines(cat) {
		line = strings.TrimSpace(line)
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
		if min := sinceVersion[k]; min > 0 && systemdVersion < min {
			continue
		}
		// A value that would not survive as one systemd-run argument, or a
		// specifier (%h, %S): a unit file expands it, a transient unit's
		// property is taken as it is.
		if strings.ContainsAny(v, "\n\r\x00") || strings.Contains(v, "%") {
			return nil, fmt.Errorf("%w: %s: %s=%s has a value systemd-run can't take as the unit file means it", errNoSandbox, AgentUnit, k, v)
		}
		if k == "IPAddressAllow" || k == "IPAddressDeny" {
			vs, err := ipValues(k, v)
			if err != nil {
				return nil, err
			}
			out = append(out, vs...)
		} else {
			out = append(out, k+"="+v)
		}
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
