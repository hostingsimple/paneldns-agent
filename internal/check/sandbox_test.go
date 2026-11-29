package check

import (
	"context"
	"errors"
	"strings"
	"testing"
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
