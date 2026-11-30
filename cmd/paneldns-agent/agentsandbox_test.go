package main

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// catOf is what `systemctl cat paneldns-agent.service` prints on a server
// with the packaged unit and the drop-ins enrol writes.
func catOf(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "systemd", AgentUnit))
	if err != nil {
		t.Fatal(err)
	}
	return "# /usr/lib/systemd/system/paneldns-agent.service\n" + strings.ReplaceAll(string(b), "\r\n", "\n") +
		"\n# /etc/systemd/system/paneldns-agent.service.d/10-paneldns-network.conf\n[Service]\nIPAddressAllow=127.0.0.53 10.0.0.2\n" +
		"\n# /etc/systemd/system/paneldns-agent.service.d/20-paneldns-home.conf\n[Service]\nProtectHome=read-only\n"
}

// TestSandboxPropertiesFollowTheUnit (R2-3): the child gets every sandbox
// setting of the packaged unit, in order, and the drop-ins' after them
// (so ProtectHome=read-only wins over yes, as in the service), and nothing
// that isn't sandbox (ExecStart, Restart, StateDirectory).
func TestSandboxPropertiesFollowTheUnit(t *testing.T) {
	props, err := sandboxProperties(catOf(t), 252)
	if err != nil {
		t.Fatal(err)
	}
	svc := unitSettings(t, AgentUnit)
	for k, vs := range svc {
		if !sandboxKeys[k] || k == "IPAddressAllow" || k == "IPAddressDeny" {
			continue // translated (TestSandboxIPValues)
		}
		for _, v := range vs {
			if !slices.Contains(props, k+"="+v) {
				t.Errorf("%s=%s from the unit is not passed to the child", k, v)
			}
		}
	}
	for _, must := range []string{"User=paneldns-agent", "NoNewPrivileges=yes", "ProtectSystem=strict",
		"PrivateTmp=yes", "CapabilityBoundingSet=", "MemoryMax=128M"} {
		if !slices.Contains(props, must) {
			t.Errorf("missing %s", must)
		}
	}
	for _, want := range []string{"IPAddressDeny=127.0.0.0/8", "IPAddressDeny=::1/128", "IPAddressDeny=169.254.0.0/16",
		"IPAddressDeny=fe80::/64", "IPAddressDeny=224.0.0.0/4", "IPAddressDeny=ff00::/8", "IPAddressDeny=10.0.0.0/8",
		"IPAddressDeny=fc00::/7", "IPAddressAllow=127.0.0.53/32", "IPAddressAllow=10.0.0.2/32"} {
		if !slices.Contains(props, want) {
			t.Errorf("missing %s", want)
		}
	}
	if lastValue(props, "ProtectHome") != "read-only" {
		t.Errorf("the home drop-in doesn't win: ProtectHome=%q", lastValue(props, "ProtectHome"))
	}
	for _, p := range props {
		k, _, _ := strings.Cut(p, "=")
		if k == "ExecStart" || k == "Restart" || k == "StateDirectory" || k == "Type" {
			t.Errorf("not a sandbox setting: %s", p)
		}
	}
	argv := sandboxArgv("/usr/bin/systemd-run", props, "/usr/bin/paneldns-agent", "--check", "--json")
	for _, a := range []string{"--wait", "--pipe", "--collect", "--quiet"} {
		if !slices.Contains(argv, a) {
			t.Errorf("systemd-run without %s", a)
		}
	}
	i := slices.Index(argv, "--")
	if argv[0] != "/usr/bin/systemd-run" || i < 0 || !slices.Equal(argv[i+1:], []string{"/usr/bin/paneldns-agent", "--check", "--json"}) {
		t.Errorf("argv %q", argv)
	}
}

// TestSandboxPropertiesOnOldSystemd: settings systemd 239 (EL8) doesn't
// know are left out there, as the service goes without them, since
// systemd-run would refuse them; the rest stays.
func TestSandboxPropertiesOnOldSystemd(t *testing.T) {
	props, err := sandboxProperties(catOf(t), 239)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range props {
		k, _, _ := strings.Cut(p, "=")
		if sinceVersion[k] > 239 {
			t.Errorf("%s passed on systemd 239", p)
		}
	}
	if !slices.Contains(props, "NoNewPrivileges=yes") || !slices.Contains(props, "ProtectSystem=strict") {
		t.Errorf("props %q", props)
	}
	if systemdMajor("systemd 239 (239-78.el8)\n+PAM +AUDIT") != 239 || systemdMajor("garbage") != 0 {
		t.Error("systemdMajor")
	}
}

// TestSandboxRefusals: without the unit's essentials the child is not
// started at all, never outside the sandbox.
func TestSandboxRefusals(t *testing.T) {
	cat := catOf(t)
	for name, text := range map[string]string{
		"no unit":            "",
		"no NoNewPrivileges": strings.ReplaceAll(cat, "NoNewPrivileges=yes", ""),
		"NNP off by drop-in": cat + "\n[Service]\nNoNewPrivileges=no\n",
		"other user":         cat + "\n[Service]\nUser=root\n",
		"no IPAddressDeny":   strings.ReplaceAll(cat, "IPAddressDeny=", "X-IPAddressDeny="),
	} {
		if _, err := sandboxProperties(text, 252); !errors.Is(err, errNoSandbox) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
}

// v239Client are the properties systemd 239's systemd-run takes of the
// ones the child may get, as RHEL 8 ships it (redhat-plumbers/systemd-rhel8
// bus-unit-util.c: upstream v239 less LockPersonality, which a backport
// broke); anything else there is "Unknown assignment" (CI on Alma and
// Rocky 8: RestrictSUIDSGID=yes, then LockPersonality=yes).
var v239Client = map[string]bool{
	"AmbientCapabilities": true, "CapabilityBoundingSet": true, "Group": true, "IOSchedulingClass": true,
	"IPAddressAllow": true, "IPAddressDeny": true, "InaccessiblePaths": true,
	"MemoryDenyWriteExecute": true, "MemoryMax": true, "Nice": true, "NoNewPrivileges": true,
	"PrivateDevices": true, "PrivateNetwork": true, "PrivateTmp": true, "PrivateUsers": true,
	"ProtectControlGroups": true, "ProtectHome": true, "ProtectKernelModules": true,
	"ProtectKernelTunables": true, "ProtectSystem": true, "ReadOnlyPaths": true, "ReadWritePaths": true,
	"RemoveIPC": true, "RestrictAddressFamilies": true, "RestrictNamespaces": true,
	"RestrictRealtime": true, "SystemCallArchitectures": true, "SystemCallErrorNumber": true,
	"SystemCallFilter": true, "TasksMax": true, "UMask": true, "User": true,
}

// TestSandboxGateMatchesSystemd239: on systemd 239 only properties its
// systemd-run knows are passed; every key the child may get is either one
// of those or gated to the version that added it.
func TestSandboxGateMatchesSystemd239(t *testing.T) {
	props, err := sandboxProperties(catOf(t), 239)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range props {
		k, _, _ := strings.Cut(p, "=")
		if !v239Client[k] {
			t.Errorf("passed to systemd 239's systemd-run, which refuses it: %s", p)
		}
	}
	for k := range sandboxKeys {
		if !v239Client[k] && sinceVersion[k] <= 239 {
			t.Errorf("%s is not in systemd 239's systemd-run and has no version gate", k)
		}
	}
	at := func(v int) []string {
		p, err := sandboxProperties(catOf(t), v)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if slices.Contains(at(241), "RestrictSUIDSGID=yes") || !slices.Contains(at(242), "RestrictSUIDSGID=yes") {
		t.Error("RestrictSUIDSGID is not gated at 242")
	}
	if !slices.Contains(at(252), "ProtectClock=yes") || slices.Contains(at(244), "ProtectClock=yes") {
		t.Error("ProtectClock is not gated at 245")
	}
	if _, err := sandboxProperties(catOf(t), 0); !errors.Is(err, errNoSandbox) {
		t.Errorf("unknown systemd version: %v, want a refusal", err)
	}
}

// TestSandboxIPValues: systemd-run takes the names any, localhost,
// link-local and multicast only as a whole value, and 239's one prefix per
// value (CI: "Failed to parse IP address prefix: localhost" on Alma and
// Rocky 9), so every word becomes a value of its own, names as their
// prefixes (systemd.resource-control(5)).
func TestSandboxIPValues(t *testing.T) {
	for _, v := range []int{239, 252} {
		props, err := sandboxProperties(catOf(t), v)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, p := range props {
			k, val, _ := strings.Cut(p, "=")
			if k != "IPAddressDeny" && k != "IPAddressAllow" {
				continue
			}
			n++
			if _, err := netip.ParsePrefix(val); err != nil {
				t.Errorf("systemd %d: %s is not one prefix", v, p)
			}
		}
		if n != 13 {
			t.Errorf("systemd %d: only %d address values", v, n)
		}
	}
	got, err := ipValues("IPAddressAllow", "any 192.0.2.1 2001:db8::/32")
	if err != nil || !slices.Equal(got, []string{"IPAddressAllow=0.0.0.0/0", "IPAddressAllow=::/0", "IPAddressAllow=192.0.2.1/32", "IPAddressAllow=2001:db8::/32"}) {
		t.Errorf("ipValues: %q %v", got, err)
	}
	if got, err := ipValues("IPAddressDeny", ""); err != nil || !slices.Equal(got, []string{"IPAddressDeny="}) {
		t.Errorf("reset: %q %v", got, err)
	}
	if _, err := ipValues("IPAddressDeny", "localhost example.com"); !errors.Is(err, errNoSandbox) {
		t.Errorf("a host name: %v, want a refusal", err)
	}
}

// TestSandboxUnitSyntax: a continued line is read whole, as systemd reads
// it; a specifier (%h), which a transient unit would not expand, is
// refused rather than passed literally.
func TestSandboxUnitSyntax(t *testing.T) {
	cat := catOf(t) + "\n[Service]\nInaccessiblePaths=-/etc/a.key \\\n  -/etc/b.key\n"
	props, err := sandboxProperties(cat, 252)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(props, "InaccessiblePaths=-/etc/a.key    -/etc/b.key") {
		t.Errorf("continued line not joined: %q", props[len(props)-1])
	}
	if _, err := sandboxProperties(catOf(t)+"\n[Service]\nReadOnlyPaths=%h/zones\n", 252); !errors.Is(err, errNoSandbox) {
		t.Errorf("specifier: %v, want a refusal", err)
	}
}
