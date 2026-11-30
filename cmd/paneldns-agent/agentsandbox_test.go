package main

import (
	"errors"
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
		if !sandboxKeys[k] {
			continue
		}
		for _, v := range vs {
			if !slices.Contains(props, k+"="+v) {
				t.Errorf("%s=%s from the unit is not passed to the child", k, v)
			}
		}
	}
	for _, must := range []string{"User=paneldns-agent", "NoNewPrivileges=yes", "ProtectSystem=strict",
		"PrivateTmp=yes", "CapabilityBoundingSet=", "IPAddressAllow=127.0.0.53 10.0.0.2", "MemoryMax=128M"} {
		if !slices.Contains(props, must) {
			t.Errorf("missing %s", must)
		}
	}
	if !strings.HasPrefix(lastValue(props, "IPAddressDeny"), "localhost link-local") {
		t.Errorf("IPAddressDeny=%q", lastValue(props, "IPAddressDeny"))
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
