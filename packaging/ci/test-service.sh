#!/bin/sh
# Runs inside a container whose PID 1 is systemd (CI packages job, EL8 and EL9):
# installs the snapshot rpm and starts the units, so systemd applies their sandbox.
# Nothing is enrolled, so the agent itself must be what stops (exit status 1 and
# "not enrolled"), not systemd setting up the sandbox (exit status 2xx, such as
# 226/NAMESPACE or 218/CAPABILITIES). Then each unit's ExecStart is swapped for a
# probe that reports the sandbox it got (D-38).
#
#   test-service.sh /dist
#
# The container runs on the CI runner's kernel with cgroup v2, so IPAddressDeny=
# applies here even with systemd 239; on a RHEL 8 host left at cgroup v1 it
# doesn't (paneldns-agent --check warns).
set -eu

dist="$1"
pkg="$(ls "$dist"/paneldns-agent-*."$(uname -m)".rpm | head -n 1)"
fail() { echo "FAIL: $*" >&2; exit 1; }
show() { systemctl show "$1" -p "$2" --value; }

# PID 1 may still be starting.
i=0
until systemctl is-system-running >/dev/null 2>&1 || [ "$(systemctl is-system-running 2>/dev/null)" = degraded ]; do
	i=$((i + 1)); [ "$i" -lt 30 ] || fail "systemd did not come up: $(systemctl is-system-running 2>&1)"
	sleep 1
done
echo "== $(systemctl --version | head -n 1), cgroup $(stat -fc %T /sys/fs/cgroup)"
rpm -i "$pkg"

# wait_log UNIT REGEX: until the unit's journal has a line matching REGEX.
wait_log() {
	i=0
	until journalctl -u "$1" --no-pager -o cat | grep -q -- "$2"; do
		i=$((i + 1)); [ "$i" -lt 30 ] || { journalctl -u "$1" --no-pager -o cat | tail -n 20; fail "$1: no log line matching $2"; }
		sleep 1
	done
}

echo "== paneldns-agent.service: the sandbox is set up and the agent runs"
systemctl start paneldns-agent.service
# The agent's exit is logged by systemd after the agent's own message.
wait_log paneldns-agent.service 'Main process exited'
code="$(show paneldns-agent.service ExecMainCode)" status="$(show paneldns-agent.service ExecMainStatus)"
systemctl stop paneldns-agent.service
journalctl -u paneldns-agent.service --no-pager -o cat | tail -n 5
[ "$code" = 1 ] && [ "$status" = 1 ] || fail "paneldns-agent exited code=$code status=$status (2xx: systemd could not set up the sandbox)"
journalctl -u paneldns-agent.service --no-pager -o cat | grep -q 'not enrolled' || fail "the agent's own message is missing"

echo "== paneldns-agent-acl.service: the sandbox is set up and fix-acls runs"
systemctl start paneldns-agent-acl.service 2>/dev/null || true
code="$(show paneldns-agent-acl.service ExecMainCode)" status="$(show paneldns-agent-acl.service ExecMainStatus)"
journalctl -u paneldns-agent-acl.service --no-pager -o cat | tail -n 4
[ "$code" = 1 ] && [ "$status" = 1 ] || fail "paneldns-agent-acl exited code=$code status=$status"
journalctl -u paneldns-agent-acl.service --no-pager -o cat | grep -q '^fix-acls: ' || fail "fix-acls' own message is missing"

echo "== paneldns-agent-acl.path starts"
systemctl start paneldns-agent-acl.path
[ "$(systemctl is-active paneldns-agent-acl.path)" = active ] || fail "path unit not active"
systemctl stop paneldns-agent-acl.path

# The root helpers of D-36 and D-37 (both switched off in the shipped config):
# their sandbox must set up on systemd 239 too, and each helper says it did nothing.
echo "== paneldns-agent-accounts.service: the sandbox is set up and export-accounts runs"
systemctl start paneldns-agent-accounts.service 2>/dev/null || true
code="$(show paneldns-agent-accounts.service ExecMainCode)" status="$(show paneldns-agent-accounts.service ExecMainStatus)"
journalctl -u paneldns-agent-accounts.service --no-pager -o cat | tail -n 4
[ "$code" = 1 ] && [ "$status" = 0 ] || fail "paneldns-agent-accounts exited code=$code status=$status"
journalctl -u paneldns-agent-accounts.service --no-pager -o cat | grep -q '^export-accounts: ACCOUNT_EMAILS is off' || fail "export-accounts' own message is missing"

echo "== paneldns-agent-writeback.service: the sandbox is set up and apply-writebacks runs"
systemctl start paneldns-agent-writeback.service 2>/dev/null || true
code="$(show paneldns-agent-writeback.service ExecMainCode)" status="$(show paneldns-agent-writeback.service ExecMainStatus)"
journalctl -u paneldns-agent-writeback.service --no-pager -o cat | tail -n 4
[ "$code" = 1 ] && [ "$status" = 0 ] || fail "paneldns-agent-writeback exited code=$code status=$status"
journalctl -u paneldns-agent-writeback.service --no-pager -o cat | grep -q '^apply-writebacks: 0 edits handled' || fail "apply-writebacks' own message is missing"

echo "== paneldns-agent-writeback.path and paneldns-agent-accounts.timer start"
systemctl start paneldns-agent-writeback.path paneldns-agent-accounts.timer
[ "$(systemctl is-active paneldns-agent-writeback.path)" = active ] || fail "write-back path unit not active"
[ "$(systemctl is-active paneldns-agent-accounts.timer)" = active ] || fail "accounts timer not active"
systemctl stop paneldns-agent-writeback.path paneldns-agent-accounts.timer

# probe UNIT: replace ExecStart with /ci/sandbox-probe.sh and print what it reports.
probe() {
	d="/etc/systemd/system/$1.d"
	mkdir -p "$d"
	printf '[Service]\nExecStart=\nExecStart=/bin/bash /ci/sandbox-probe.sh\nRestart=no\n' > "$d/99-ci-probe.conf"
	systemctl daemon-reload
	systemctl start "$1" || true
	wait_log "$1" '^probe-end$'
	journalctl -u "$1" --no-pager -o cat | sed -n '/^probe-begin$/,/^probe-end$/p' | tee /tmp/probe.txt
	rm -f "$d/99-ci-probe.conf"
	rmdir "$d" 2>/dev/null || true
	systemctl daemon-reload
	grep -q '^probe-end$' /tmp/probe.txt || fail "$1: probe did not finish"
}
want() { grep -qx -- "$1" /tmp/probe.txt || fail "$2"; }

echo "== the agent's sandbox"
# A key the unit must make inaccessible (InaccessiblePaths=-/etc/rndc.key).
echo 'key "rndc-key" { secret "x"; };' > /etc/rndc.key
chmod 0644 /etc/rndc.key
systemctl reset-failed paneldns-agent.service 2>/dev/null || true
probe paneldns-agent.service
want 'user paneldns-agent' "not running as paneldns-agent"
want 'NoNewPrivs 1' "NoNewPrivileges not applied"
want 'Seccomp 2' "no system call filter"
want 'CapBnd 0000000000000000' "capability bounding set not empty"
want 'write /etc denied' "/etc writable (ProtectSystem=strict not applied)"
want 'write /usr denied' "/usr writable"
want 'write state ok' "state directory not writable"
want 'list /home denied' "/home visible (ProtectHome=yes not applied)"
want 'read rndc.key denied' "/etc/rndc.key readable (InaccessiblePaths= not applied)"
want 'tcp 127.0.0.1:9 blocked' "loopback reachable (IPAddressDeny= not applied)"
# Link-local is reported, not asserted: whether the runner's metadata service answers
# varies, so only loopback (refused at once when not filtered) is a reliable test.

echo "== the ACL watcher's sandbox"
systemctl reset-failed paneldns-agent-acl.service 2>/dev/null || true
probe paneldns-agent-acl.service
want 'user root' "fix-acls not running as root"
want 'CapBnd 000000000000001c' "capability bounding set is not CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID"
want 'write /etc denied' "/etc writable"
want 'unix socket denied' "AF_UNIX allowed: the root service could reach systemd (RestrictAddressFamilies= not applied)"

echo "== the accounts helper's sandbox"
systemctl reset-failed paneldns-agent-accounts.service 2>/dev/null || true
probe paneldns-agent-accounts.service
want 'user root' "export-accounts not running as root"
want 'CapBnd 0000000000000005' "capability bounding set is not CAP_DAC_READ_SEARCH CAP_CHOWN"
want 'write /etc denied' "/etc writable"
want 'unix socket denied' "AF_UNIX allowed: the accounts helper could reach systemd (RestrictAddressFamilies= not applied)"

echo "== the write-back helper's sandbox"
systemctl reset-failed paneldns-agent-writeback.service 2>/dev/null || true
probe paneldns-agent-writeback.service
want 'user root' "apply-writebacks not running as root"
# whmapi1 talks to cPanel's services on this server: loopback is allowed (a closed
# port refuses at once), everything else is denied (D-36).
want 'tcp 127.0.0.1:9 refused' "loopback not reachable for whmapi1 (IPAddressAllow=localhost not applied)"

rm -f /etc/rndc.key
rpm -e paneldns-agent
echo "OK: services on $(. /etc/os-release && echo "$PRETTY_NAME")"
