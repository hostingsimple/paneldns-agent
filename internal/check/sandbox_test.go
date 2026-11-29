package check

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/hostingsimple/paneldns-agent/internal/netguard"
)

func TestSystemdVersion(t *testing.T) {
	for in, want := range map[string]int{
		"systemd 239 (239-82.el8_10.20)\n+PAM +AUDIT": 239,
		"systemd 252 (252-79.el9_9.1.alma.1)":         252,
		"systemd 219\n+PAM +AUDIT +SELINUX":           219,
		"systemd 259.9 (259.9-0ubuntu0.1)":            259,
		"":                                            0,
		"Failed to connect to bus":                    0,
	} {
		if got := systemdVersion(in); got != want {
			t.Errorf("systemdVersion(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestCheckSandbox(t *testing.T) {
	tests := []struct {
		name    string
		version string
		unified bool
		err     error
		status  Status
		want    string
	}{
		{"EL9", "systemd 252 (252-79.el9_9)", true, nil, OK, "systemd 252, cgroup v2: the unit's IP address filter applies"},
		{"EL8 with cgroup v1", "systemd 239 (239-82.el8)", false, nil, Warn, "IPAddressDeny= is ignored"},
		{"EL8 with cgroup v2", "systemd 239 (239-82.el8)", true, nil, OK, "systemd 239, cgroup v2"},
		{"EL7", "systemd 219\n+PAM", true, nil, Fail, "systemd 219 is older than 239"},
		{"cgroup unknown", "systemd 252", false, errors.New("no /sys"), Info, "cgroup hierarchy unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := baseEnv(t)
			env.SystemdVersion = func() (string, error) { return tt.version, nil }
			env.CgroupUnified = func() (bool, error) { return tt.unified, tt.err }
			r := Run(context.Background(), env)
			if got := messages(r, tt.status); !strings.Contains(got, tt.want) {
				t.Fatalf("%s messages lack %q:\n%s", tt.status, tt.want, got)
			}
		})
	}
	t.Run("no systemd", func(t *testing.T) {
		env := baseEnv(t)
		env.SystemdVersion = func() (string, error) { return "", errors.New("systemctl not found") }
		r := Run(context.Background(), env)
		if got := messages(r, Info); !strings.Contains(got, "systemd version unknown") {
			t.Fatalf("info lacks the unknown version:\n%s", got)
		}
		if r.Failed() && strings.Contains(messages(r, Fail), "systemd") {
			t.Fatalf("an unknown systemd must not fail --check")
		}
	})
}

// D-39: --check says the in-process guard is active, next to the cgroup v1
// warning that systemd's own filter doesn't apply.
func TestCheckGuard(t *testing.T) {
	env := baseEnv(t)
	env.SystemdVersion = func() (string, error) { return "systemd 239 (239-82.el8)", nil }
	env.CgroupUnified = func() (bool, error) { return false, nil }
	g := netguard.New(netip.MustParsePrefix("127.0.0.53/32"), netip.MustParsePrefix("10.0.0.2/32"))
	g.From = []string{"/etc/systemd/system/paneldns-agent.service.d/10-paneldns-network.conf"}
	env.Guard = g
	r := Run(context.Background(), env)
	if got := messages(r, Warn); !strings.Contains(got, "IPAddressDeny= is ignored") || !strings.Contains(got, "address guard still refuses them") {
		t.Fatalf("cgroup v1 warning:\n%s", got)
	}
	if got := messages(r, OK); !strings.Contains(got, "address guard active in the agent") || !strings.Contains(got, "except 127.0.0.53/32 10.0.0.2/32 (IPAddressAllow= in /etc/systemd/system/paneldns-agent.service.d/10-paneldns-network.conf)") {
		t.Fatalf("guard line:\n%s", got)
	}

	env.Guard = netguard.New()
	if got := messages(Run(context.Background(), env), OK); !strings.Contains(got, "the unit allows none of them back") {
		t.Fatalf("empty allow list:\n%s", got)
	}
	allowAll := netguard.New(netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
	allowAll.Warnings = []string{"x.conf: IPAddressAllow=bogus ignored"}
	env.Guard = allowAll
	if got := messages(Run(context.Background(), env), Warn); !strings.Contains(got, "allows every address") || !strings.Contains(got, "bogus") {
		t.Fatalf("allow any:\n%s", got)
	}
}
