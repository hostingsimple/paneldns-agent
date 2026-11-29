//go:build linux

package main

import "syscall"

// cgroup2Magic is CGROUP2_SUPER_MAGIC from linux/magic.h.
const cgroup2Magic = 0x63677270

// cgroupUnified reports whether systemd's unified (v2) cgroup hierarchy is
// mounted: at /sys/fs/cgroup (unified mode) or /sys/fs/cgroup/unified
// (hybrid mode). systemd attaches its IP firewall (IPAddressDeny=) only
// there; with cgroup v1 alone (RHEL 8's default) it skips it (D-38).
func cgroupUnified() (bool, error) {
	var firstErr error
	for _, p := range []string{"/sys/fs/cgroup", "/sys/fs/cgroup/unified"} {
		var st syscall.Statfs_t
		if err := syscall.Statfs(p, &st); err != nil {
			if firstErr == nil && p == "/sys/fs/cgroup" {
				firstErr = err
			}
			continue
		}
		if uint32(st.Type) == cgroup2Magic {
			return true, nil
		}
	}
	return false, firstErr
}
