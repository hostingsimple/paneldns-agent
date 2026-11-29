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
# A oneshot that succeeds is unloaded at once, so its ExecMain* properties are gone:
# the start's own result says whether the sandbox was set up (2xx fails the start).
systemctl start paneldns-agent-accounts.service || fail "paneldns-agent-accounts failed to start: $(journalctl -u paneldns-agent-accounts.service --no-pager -o cat | tail -n 5)"
wait_log paneldns-agent-accounts.service '^export-accounts: ACCOUNT_EMAILS is off'
journalctl -u paneldns-agent-accounts.service --no-pager -o cat | tail -n 4

echo "== paneldns-agent-writeback.service: the sandbox is set up and apply-writebacks runs"
# A oneshot that succeeds is unloaded at once, so its ExecMain* properties are gone:
# the start's own result says whether the sandbox was set up (2xx fails the start).
systemctl start paneldns-agent-writeback.service || fail "paneldns-agent-writeback failed to start: $(journalctl -u paneldns-agent-writeback.service --no-pager -o cat | tail -n 5)"
wait_log paneldns-agent-writeback.service '^apply-writebacks: 0 edits handled'
journalctl -u paneldns-agent-writeback.service --no-pager -o cat | tail -n 4

echo "== paneldns-agent-writeback.path and paneldns-agent-accounts.timer start"
systemctl start paneldns-agent-writeback.path paneldns-agent-accounts.timer
[ "$(systemctl is-active paneldns-agent-writeback.path)" = active ] || fail "write-back path unit not active"
[ "$(systemctl is-active paneldns-agent-accounts.timer)" = active ] || fail "accounts timer not active"
systemctl stop paneldns-agent-writeback.path paneldns-agent-accounts.timer

# The agent user, for the checks of what it can read and write (as the agent's own
# unit runs it: its uid and group, nothing else).
auid="$(id -u paneldns-agent)" agid="$(id -g paneldns-agent)"
as_agent() { setpriv --reuid="$auid" --regid="$agid" --clear-groups -- "$@"; }
st=/var/lib/paneldns-agent

echo "== the write-back helper takes the agent's spooled edit and leaves the result for the agent (D-36)"
# An edit as the agent spools it: a regular file it owns in writeback/inbox. WRITEBACK is
# off, so the helper never makes it, but it must still read it, remove it, and write a
# result to writeback/outbox that the agent can read and remove.
inbox="$st/writeback/inbox" outbox="$st/writeback/outbox"
printf '{"id":7,"nonce":"0123456789abcdef0123456789abcdef","zone":"mapped.example","owner":"alice","action":"create","name":"x","type":"A","new":{"name":"x","type":"A","content":"192.0.2.1","ttl":300},"expires_at":%s}' \
	"$(( $(date +%s) + 3600 ))" > /tmp/wb-7.json
chmod 0644 /tmp/wb-7.json
as_agent sh -c 'umask 077 && mkdir -p "$1" && cp /tmp/wb-7.json "$1/7.json.tmp" && mv "$1/7.json.tmp" "$1/7.json"' sh "$inbox" \
	|| fail "the agent user could not spool an edit"
systemctl start paneldns-agent-writeback.service || fail "paneldns-agent-writeback failed: $(journalctl -u paneldns-agent-writeback.service --no-pager -o cat | tail -n 5)"
wait_log paneldns-agent-writeback.service '^apply-writebacks: 1 edits handled'
journalctl -u paneldns-agent-writeback.service --no-pager -o cat | tail -n 3
[ ! -e "$inbox/7.json" ] || fail "the spooled edit is still in the inbox"
[ "$(stat -c %U "$outbox/7.json")" = paneldns-agent ] || fail "result owned by $(stat -c '%U:%G' "$outbox/7.json"), not the agent user"
as_agent cat "$outbox/7.json" | grep -q '"status":"failed"' || fail "the agent user can't read the result: $(ls -la "$outbox")"
as_agent rm "$outbox/7.json" || fail "the agent user can't remove the result"

echo "== the accounts helper writes the export, and the agent user can read it but not change it (D-37, D-41)"
# A cPanel server as export-accounts sees it: the panel's directory and an account file,
# root's and 0600 as cPanel writes them.
mkdir -p /usr/local/cpanel /var/cpanel/users
printf 'PLAN=gold\nCONTACTEMAIL=Alice@Example.com\nIP=192.0.2.1\n' > /var/cpanel/users/alice
chmod 0600 /var/cpanel/users/alice
sed -i 's/^ACCOUNT_EMAILS=[a-z]*/ACCOUNT_EMAILS=yes/' /etc/paneldns-agent.conf
grep -q '^ACCOUNT_EMAILS=yes' /etc/paneldns-agent.conf || fail "test edit not applied"
systemctl start paneldns-agent-accounts.service || fail "paneldns-agent-accounts could not write the export: $(journalctl -u paneldns-agent-accounts.service --no-pager -o cat | tail -n 5)"
wait_log paneldns-agent-accounts.service '^export-accounts: 1 accounts'
journalctl -u paneldns-agent-accounts.service --no-pager -o cat | tail -n 3
acc="$st/accounts" exp="$st/accounts/account-emails.json"
[ "$(stat -c '%a %U %G' "$acc")" = "750 root paneldns-agent" ] || fail "accounts directory: $(stat -c '%a %U %G' "$acc")"
[ "$(stat -c '%a %U %G' "$exp")" = "640 root paneldns-agent" ] || fail "export: $(stat -c '%a %U %G' "$exp")"
[ "$(as_agent cat "$exp")" = '{"alice":"alice@example.com"}' ] || fail "the agent user can't read the export: $(as_agent cat "$exp" 2>&1)"
! as_agent sh -c ': >> "$1"' sh "$exp" 2>/dev/null || fail "the agent user can write the export"
! as_agent touch "$acc/planted" 2>/dev/null || fail "the agent user can create files in $acc"
[ ! -e "$st/account-emails.json" ] || fail "an export at the 0.1.9 path"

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
want 'write accounts denied' "the agent can write the accounts helper's directory"
want 'read accounts ok' "the agent can't read the accounts export in its own sandbox"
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
want 'CapBnd 0000000000000004' "capability bounding set is not CAP_DAC_READ_SEARCH alone"
want 'write /etc denied' "/etc writable"
want 'write state denied' "the accounts helper can write the agent's state directory (ReadWritePaths= wider than accounts/)"
want 'write accounts ok' "the accounts helper can't write its own directory"
want 'unix socket denied' "AF_UNIX allowed: the accounts helper could reach systemd (RestrictAddressFamilies= not applied)"

echo "== the write-back helper's sandbox"
systemctl reset-failed paneldns-agent-writeback.service 2>/dev/null || true
probe paneldns-agent-writeback.service
want 'user root' "apply-writebacks not running as root"
# whmapi1 talks to cPanel's services on this server: loopback is allowed (a closed
# port refuses at once), everything else is denied (D-36).
want 'tcp 127.0.0.1:9 refused' "loopback not reachable for whmapi1 (IPAddressAllow=localhost not applied)"

rm -f /etc/rndc.key /tmp/wb-7.json
rm -rf /usr/local/cpanel /var/cpanel
rpm -e paneldns-agent
echo "OK: services on $(. /etc/os-release && echo "$PRETTY_NAME")"
