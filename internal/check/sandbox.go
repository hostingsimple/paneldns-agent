package check

import (
	"strconv"
	"strings"
)

// MinSystemd is the oldest systemd that applies the units' sandbox (D-38):
// systemd 239 (RHEL 8) has ProtectSystem=strict (232), the @system-service
// system call group (239), IPAddressDeny= (235) and StateDirectory= (235).
// systemd 219 (RHEL 7) ignores most of them, and with the group name unknown
// its system call allow-list holds almost nothing, so the agent can't run.
const MinSystemd = 239

// systemdVersion reads the number from `systemctl --version`'s first line
// ("systemd 239 (239-82.el8)"); 0 when there is none.
func systemdVersion(out string) int {
	line, _, _ := strings.Cut(out, "\n")
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != "systemd" {
		return 0
	}
	// Leading digits only: some builds print "259.9" or "257~rc1".
	digits := f[1]
	if i := strings.IndexFunc(digits, func(c rune) bool { return c < '0' || c > '9' }); i >= 0 {
		digits = digits[:i]
	}
	n, err := strconv.Atoi(digits)
	if err != nil {
		return 0
	}
	return n
}

// checkSandbox reports what this host's systemd can enforce of the agent
// unit's sandbox (D-38). The package refuses a systemd older than
// MinSystemd; this catches tarball installs, and a server whose cgroup
// setup turns IPAddressDeny= into a no-op, which systemd only logs once.
func checkSandbox(r *Result, env Env) {
	if env.SystemdVersion == nil {
		return
	}
	out, err := env.SystemdVersion()
	v := systemdVersion(out)
	if v == 0 {
		r.add("service", Info, "systemd version unknown (%v)", err)
		return
	}
	if v < MinSystemd {
		r.add("service", Fail, "systemd %d is older than %d: it ignores most of the unit's sandbox (ProtectSystem=strict, IPAddressDeny=, the system call filter) and the service can't start; the agent needs RHEL 8, Debian 11, Ubuntu 20.04 or later", v, MinSystemd)
		return
	}
	if env.CgroupUnified == nil {
		r.add("service", OK, "systemd %d", v)
		return
	}
	unified, err := env.CgroupUnified()
	switch {
	case err != nil:
		r.add("service", Info, "systemd %d; cgroup hierarchy unknown (%v), so IPAddressDeny= may not apply", v, err)
	case !unified:
		r.add("service", Warn, "systemd %d with cgroup v1 only (the RHEL 8 default): systemd can't attach its IP firewall, so the unit's IPAddressDeny= is ignored and nothing outside the agent stops it reaching loopback (rndc), link-local (cloud metadata) and private addresses; the agent's own address guard still refuses them (below, D-39). To enforce it in the kernel too, boot with cgroup v2: grubby --update-kernel=ALL --args=systemd.unified_cgroup_hierarchy=1, then reboot", v)
	default:
		r.add("service", OK, "systemd %d, cgroup v2: the unit's IP address filter applies", v)
	}
}

// checkGuard reports the in-process address guard (D-39): the agent itself
// refuses connections to the unit's denied ranges except what the unit's
// IPAddressAllow= allows, so the rule holds where systemd's firewall
// doesn't apply.
func checkGuard(r *Result, env Env) {
	g := env.Guard
	if g == nil {
		return
	}
	var allowed []string
	all := false
	for _, p := range g.Allowed() {
		allowed = append(allowed, p.String())
		if p.Bits() == 0 {
			all = true
		}
	}
	const refuses = "address guard active in the agent (D-39): its connections to loopback, link-local, multicast, private and shared addresses are refused"
	switch {
	case all:
		r.add("service", Warn, "%s, but IPAddressAllow= allows every address (%s, in %s), so nothing is refused", refuses, strings.Join(allowed, " "), strings.Join(g.From, ", "))
	case len(allowed) == 0:
		r.add("service", OK, "%s; the unit allows none of them back", refuses)
	default:
		r.add("service", OK, "%s except %s (IPAddressAllow= in %s)", refuses, strings.Join(allowed, " "), strings.Join(g.From, ", "))
	}
	for _, w := range g.Warnings {
		r.add("service", Warn, "address guard: %s", w)
	}
}
