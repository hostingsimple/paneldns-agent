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

echo "== paneldns-agent-owners.service: the sandbox is set up and export-owners runs (D-47)"
# Not a CyberPanel server: the helper removes the export, says so and succeeds.
systemctl start paneldns-agent-owners.service || fail "paneldns-agent-owners failed to start: $(journalctl -u paneldns-agent-owners.service --no-pager -o cat | tail -n 5)"
wait_log paneldns-agent-owners.service '^export-owners: nothing to export on'
journalctl -u paneldns-agent-owners.service --no-pager -o cat | tail -n 2

echo "== paneldns-agent-writeback.service: the sandbox is set up and apply-writebacks runs"
# A oneshot that succeeds is unloaded at once, so its ExecMain* properties are gone:
# the start's own result says whether the sandbox was set up (2xx fails the start).
systemctl start paneldns-agent-writeback.service || fail "paneldns-agent-writeback failed to start: $(journalctl -u paneldns-agent-writeback.service --no-pager -o cat | tail -n 5)"
wait_log paneldns-agent-writeback.service '^apply-writebacks: WRITEBACK is off'
journalctl -u paneldns-agent-writeback.service --no-pager -o cat | tail -n 4

echo "== paneldns-agent-zones.service: the sandbox is set up and export-zones runs (D-45)"
# No named.conf yet: the helper says so in the list and in its own message, and fails
# with its own exit status (1), not systemd's (2xx).
systemctl start paneldns-agent-zones.service 2>/dev/null && fail "export-zones succeeded without a named.conf"
code="$(show paneldns-agent-zones.service ExecMainCode)" status="$(show paneldns-agent-zones.service ExecMainStatus)"
journalctl -u paneldns-agent-zones.service --no-pager -o cat | tail -n 4
[ "$code" = 1 ] && [ "$status" = 1 ] || fail "paneldns-agent-zones exited code=$code status=$status (2xx: systemd could not set up the sandbox)"
journalctl -u paneldns-agent-zones.service --no-pager -o cat | grep -q '^export-zones: error: reading /etc/named.conf' || fail "export-zones' own message is missing"
systemctl reset-failed paneldns-agent-zones.service 2>/dev/null || true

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
inbox="$st/writeback/inbox" outbox="$st/writeback/outbox"
# spool ID: an edit as the agent spools it, a regular file it owns in writeback/inbox.
spool() {
	printf '{"id":%s,"nonce":"0123456789abcdef0123456789abcdef","zone":"mapped.example","owner":"alice","action":"create","name":"x","type":"A","new":{"name":"x","type":"A","content":"192.0.2.1","ttl":300},"expires_at":%s}' \
		"$1" "$(( $(date +%s) + 3600 ))" > "/tmp/wb-$1.json"
	chmod 0644 "/tmp/wb-$1.json"
	as_agent sh -c 'umask 077 && mkdir -p "$1" && cp "/tmp/wb-$2.json" "$1/$2.json.tmp" && mv "$1/$2.json.tmp" "$1/$2.json"' sh "$inbox" "$1" \
		|| fail "the agent user could not spool edit $1"
}
start_writeback() {
	systemctl start paneldns-agent-writeback.service || fail "paneldns-agent-writeback failed: $(journalctl -u paneldns-agent-writeback.service --no-pager -o cat | tail -n 5)"
}

echo "== WRITEBACK off: the helper removes a spooled edit unread and writes no result (D-36, D-42)"
spool 7
start_writeback
wait_log paneldns-agent-writeback.service '^apply-writebacks: WRITEBACK is off .*; 1 spooled edits removed unread'
[ ! -e "$inbox/7.json" ] || fail "the spooled edit is still in the inbox"
[ ! -e "$outbox/7.json" ] || fail "a result was written with WRITEBACK off"

echo "== WRITEBACK on: the helper checks the edit again and leaves the result for the agent"
sed -i 's/^WRITEBACK=[a-z]*/WRITEBACK=yes/' /etc/paneldns-agent.conf
grep -q '^WRITEBACK=yes' /etc/paneldns-agent.conf || fail "test edit not applied"
spool 8
start_writeback
wait_log paneldns-agent-writeback.service '^apply-writebacks: 1 edits handled'
journalctl -u paneldns-agent-writeback.service --no-pager -o cat | tail -n 3
[ ! -e "$inbox/8.json" ] || fail "the spooled edit is still in the inbox"
[ "$(stat -c %U "$outbox/8.json")" = paneldns-agent ] || fail "result owned by $(stat -c '%U:%G' "$outbox/8.json"), not the agent user"
as_agent cat "$outbox/8.json" | grep -q '"status":"failed"' || fail "the agent user can't read the result: $(ls -la "$outbox")"
as_agent rm "$outbox/8.json" || fail "the agent user can't remove the result"
# The helper's own record of the ids it made and today's counts (review L-2): root's alone.
[ "$(stat -c '%a %U' /var/lib/paneldns-agent-writeback)" = "700 root" ] || fail "the helper's record directory: $(stat -c '%a %U' /var/lib/paneldns-agent-writeback 2>&1)"

echo "== the helper never writes through a link the agent user planted (D-42)"
# Root's file, and the agent's links to it at the result's names.
printf 'root file\n' > /etc/paneldns-ci-victim
chmod 0644 /etc/paneldns-ci-victim
as_agent ln -s /etc/paneldns-ci-victim "$outbox/9.json.tmp" || fail "could not plant the link"
as_agent ln -s /etc/paneldns-ci-victim "$outbox/9.json" || fail "could not plant the link"
spool 9
start_writeback
wait_log paneldns-agent-writeback.service '^apply-writebacks: 1 edits handled'
[ "$(cat /etc/paneldns-ci-victim)" = 'root file' ] || fail "root's file was overwritten through the agent's link: $(cat /etc/paneldns-ci-victim)"
[ "$(stat -c '%U %a' /etc/paneldns-ci-victim)" = 'root 644' ] || fail "root's file changed owner or mode: $(stat -c '%U %a' /etc/paneldns-ci-victim)"
[ -f "$outbox/9.json" ] && [ ! -L "$outbox/9.json" ] || fail "the result is not a plain file in the outbox"
as_agent rm "$outbox/9.json"

echo "== the helper never lists or removes through a linked inbox (D-42)"
mkdir -p /var/lib/paneldns-ci-victim
printf '{}' > /var/lib/paneldns-ci-victim/settings.json
as_agent sh -c 'mv "$1" "$1.real" && ln -s /var/lib/paneldns-ci-victim "$1"' sh "$inbox" || fail "could not swap the inbox"
systemctl start paneldns-agent-writeback.service 2>/dev/null && fail "the helper used a linked inbox"
[ -e /var/lib/paneldns-ci-victim/settings.json ] || fail "the helper removed a file through the linked inbox"
as_agent sh -c 'rm "$1" && mv "$1.real" "$1"' sh "$inbox"
systemctl reset-failed paneldns-agent-writeback.service 2>/dev/null || true
sed -i 's/^WRITEBACK=[a-z]*/WRITEBACK=no/' /etc/paneldns-agent.conf
rm -rf /etc/paneldns-ci-victim /var/lib/paneldns-ci-victim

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

echo "== an upgrade never follows a link the agent user left at accounts/ (D-41, D-42)"
# Possible where the agent runs without its unit's read-only bind of accounts/ (a tarball
# install, or before the directory existed): the agent owns the state directory around it.
mkdir -p /var/lib/paneldns-ci-victim
chmod 0700 /var/lib/paneldns-ci-victim
as_agent sh -c 'mv "$1" "$1.x" && ln -s /var/lib/paneldns-ci-victim "$1"' sh "$acc" || fail "could not swap accounts/"
rpm -U --replacepkgs "$pkg" || fail "reinstall (postinstall) failed"
[ "$(stat -c '%a %U %G' /var/lib/paneldns-ci-victim)" = "700 root root" ] || fail "postinstall followed the link: target is now $(stat -c '%a %U %G' /var/lib/paneldns-ci-victim)"
[ -d "$acc" ] && [ ! -L "$acc" ] || fail "accounts/ is not a real directory after postinstall"
[ "$(stat -c '%a %U %G' "$acc")" = "750 root paneldns-agent" ] || fail "accounts directory after postinstall: $(stat -c '%a %U %G' "$acc")"
rm -rf "$acc.x"

echo "== the accounts helper's unit never changes a link's target at accounts/ (D-42)"
# systemd 239 and 252 follow such a link for StateDirectory=, so the unit doesn't use it.
as_agent sh -c 'rm -rf "$1.y"; mv "$1" "$1.y" && ln -s /var/lib/paneldns-ci-victim "$1"' sh "$acc" || fail "could not swap accounts/"
systemctl start paneldns-agent-accounts.service >/dev/null 2>&1 && fail "the accounts helper wrote through a link at accounts/"
[ "$(stat -c '%a %U %G' /var/lib/paneldns-ci-victim)" = "700 root root" ] || fail "the accounts helper's start changed the link's target: $(stat -c '%a %U %G' /var/lib/paneldns-ci-victim)"
[ -z "$(ls -A /var/lib/paneldns-ci-victim)" ] || fail "the accounts helper wrote into the link's target: $(ls -A /var/lib/paneldns-ci-victim)"
systemctl reset-failed paneldns-agent-accounts.service 2>/dev/null || true
rm -f "$acc"
mv "$acc.y" "$acc"
rm -rf /var/lib/paneldns-ci-victim
# prepare-state replaced accounts/ above, so the export is written again for the probes below.
systemctl start paneldns-agent-accounts.service || fail "the accounts helper failed after the link tests: $(journalctl -u paneldns-agent-accounts.service --no-pager -o cat | tail -n 5)"
[ "$(as_agent cat "$exp")" = '{"alice":"alice@example.com"}' ] || fail "no export after the link tests"

# probe UNIT: replace ExecStart with /ci/sandbox-probe.sh and print what it reports.
echo "== the zone list helper reads a named.conf with an inline key; the agent user reads the list, not named.conf (D-45)"
# As stock Plesk writes it: the rndc key inline. 0640 root:root, so only root reads it.
cat > /etc/named.conf <<'EOF'
options { directory "/var/named"; pid-file "/run/named/named.pid"; };
key "rndc-key" { algorithm hmac-sha256; secret "Y2ktdGVzdC1vbmx5LXNlY3JldA=="; };
controls { inet 127.0.0.1 port 953 allow { 127.0.0.1; } keys { "rndc-key"; }; };
zone "ci.example" { type master; file "ci.example.db"; };
EOF
chmod 0640 /etc/named.conf
systemctl start paneldns-agent-zones.service || fail "paneldns-agent-zones could not write the list: $(journalctl -u paneldns-agent-zones.service --no-pager -o cat | tail -n 5)"
wait_log paneldns-agent-zones.service '^export-zones: 1 zones from /etc/named.conf'
zl="$st/zonelist" zf="$st/zonelist/zones.json"
[ "$(stat -c '%a %U %G' "$zl")" = "750 root paneldns-agent" ] || fail "zone list directory: $(stat -c '%a %U %G' "$zl")"
[ "$(stat -c '%a %U %G' "$zf")" = "640 root paneldns-agent" ] || fail "zone list: $(stat -c '%a %U %G' "$zf")"
as_agent grep -q '"ci.example"' "$zf" || fail "the agent user can't read the zone list: $(as_agent cat "$zf" 2>&1)"
! grep -q 'secret\|rndc-key\|Y2ktdGVzdC1vbmx5\|controls\|953' "$zf" || fail "key material in the zone list: $(cat "$zf")"
! as_agent cat /etc/named.conf >/dev/null 2>&1 || fail "the agent user can read named.conf"
! as_agent sh -c ': >> "$1"' sh "$zf" 2>/dev/null || fail "the agent user can write the zone list"
! as_agent touch "$zl/planted" 2>/dev/null || fail "the agent user can create files in $zl"

echo "== the zone list helper's path unit follows named.conf (D-45)"
# By hand, export-zones writes the watch list and reloads systemd.
paneldns-agent export-zones | tail -n 3
grep -qx 'PathChanged=/etc' /etc/systemd/system/paneldns-agent-zones.path.d/watch.conf || fail "watch list: $(cat /etc/systemd/system/paneldns-agent-zones.path.d/watch.conf)"
systemctl start paneldns-agent-zones.path
[ "$(systemctl is-active paneldns-agent-zones.path)" = active ] || fail "zones path unit not active"
echo 'zone "ci2.example" { type master; file "ci2.example.db"; };' >> /etc/named.conf
i=0
until grep -q '"ci2.example"' "$zf"; do
	i=$((i + 1)); [ "$i" -lt 30 ] || { journalctl -u paneldns-agent-zones.service --no-pager -o cat | tail -n 10; fail "the path unit did not refresh the list"; }
	sleep 1
done
sed -i '/ci2.example/d' /etc/named.conf
i=0
while grep -q '"ci2.example"' "$zf"; do
	i=$((i + 1)); [ "$i" -lt 30 ] || fail "the path unit did not drop a removed zone"
	sleep 1
done
systemctl stop paneldns-agent-zones.path
systemctl start paneldns-agent-zones.timer
[ "$(systemctl is-active paneldns-agent-zones.timer)" = active ] || fail "zones timer not active"
systemctl stop paneldns-agent-zones.timer

echo "== an upgrade of an enrolled server: the list written, named.conf's ACL taken away, the helper enabled (D-45)"
# What an older version left: the agent's read entry on named.conf (D-22) and an enabled agent.
setfacl -m u:paneldns-agent:r /etc/named.conf
as_agent cat /etc/named.conf >/dev/null || fail "test setup: the ACL doesn't give the agent read"
rm -f "$zf"
printf '{"source_id":"1","key_id":"1","url":"https://app.paneldns.example"}\n' > "$st/identity.json"
chown paneldns-agent:paneldns-agent "$st/identity.json"
systemctl enable paneldns-agent.service >/dev/null 2>&1
rpm -U --replacepkgs "$pkg" || fail "reinstall (postinstall) failed"
systemctl disable --now paneldns-agent.service >/dev/null 2>&1 || true
[ -f "$zf" ] || fail "postinstall did not write the zone list"
! getfacl -c /etc/named.conf 2>/dev/null | grep -q '^user:paneldns-agent:' || fail "postinstall left the agent's ACL on named.conf: $(getfacl -c /etc/named.conf)"
! as_agent cat /etc/named.conf >/dev/null 2>&1 || fail "the agent user can still read named.conf after the upgrade"
[ "$(systemctl is-enabled paneldns-agent-zones.path)" = enabled ] || fail "postinstall did not enable the zones path unit"
[ "$(systemctl is-enabled paneldns-agent-zones.timer)" = enabled ] || fail "postinstall did not enable the zones timer"
systemctl disable --now paneldns-agent-zones.path paneldns-agent-zones.timer >/dev/null 2>&1
rm -f "$st/identity.json"
# update-units made named.conf, which holds a key, inaccessible to the agent's unit. Keep
# that drop-in for the probes below and make named.conf readable by everyone, as Plesk
# does: the agent's sandbox must still refuse it. The upgrade's other drop-ins go, so
# the probes see the packaged units.
dd=/etc/systemd/system/paneldns-agent.service.d
grep -qx 'InaccessiblePaths=-/etc/named.conf' "$dd/30-paneldns-named-keys.conf" || fail "no key-file drop-in after the upgrade: $(cat "$dd"/*.conf 2>&1)"
rm -f "$dd/10-paneldns-network.conf" "$dd/20-paneldns-home.conf"
rm -rf /etc/systemd/system/paneldns-agent-acl.path.d /etc/systemd/system/paneldns-agent-acl.service.d
systemctl daemon-reload
chmod 0644 /etc/named.conf

echo "== --check as root runs its agent-user child in the agent's sandbox (systemd-run, second review)"
# Not enrolled, so the report fails (exit 1); what matters is that the child ran at all: a
# sandbox setting systemd-run refuses on this systemd would stop it before the report.
rc=0
paneldns-agent --check >/tmp/check.txt 2>&1 || rc=$?
tail -n 5 /tmp/check.txt
[ "$rc" -le 1 ] || fail "--check as root exited $rc"
grep -q "self-check" /tmp/check.txt || fail "--check as root printed no report: $(head -n 5 /tmp/check.txt)"
grep -qi "sandbox is not available\|unknown assignment\|failed to start transient" /tmp/check.txt && fail "--check as root could not start its sandboxed child: $(head -n 5 /tmp/check.txt)"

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
want 'write zonelist denied' "the agent can write the zone list helper's directory"
want 'read zonelist ok' "the agent can't read the zone list in its own sandbox"
want 'read named.conf denied' "the agent can read named.conf in its own sandbox"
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

echo "== the zone list helper's sandbox (D-45)"
systemctl reset-failed paneldns-agent-zones.service 2>/dev/null || true
probe paneldns-agent-zones.service
want 'user root' "export-zones not running as root"
want 'CapBnd 0000000000000004' "zone list helper's capability bounding set is not CAP_DAC_READ_SEARCH alone"
want 'NoNewPrivs 1' "zone list helper: NoNewPrivileges not applied"
want 'write /etc denied' "zone list helper: /etc writable"
want 'write state denied' "the zone list helper can write the agent's state directory (ReadWritePaths= wider than zonelist/)"
want 'write zonelist ok' "the zone list helper can't write its own directory"
want 'write accounts denied' "the zone list helper can write the accounts helper's directory"
want 'read named.conf ok' "the zone list helper can't read a 0640 named.conf (CAP_DAC_READ_SEARCH)"
want 'unix socket denied' "AF_UNIX allowed: the zone list helper could reach systemd (RestrictAddressFamilies= not applied)"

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
# D-42: measured on cPanel, whmapi1 needs no writable /etc or /usr; the helper keeps
# CAP_CHOWN, CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH for the agent's spool.
want 'CapBnd 0000000000000007' "write-back helper's capability bounding set is not CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH"
want 'NoNewPrivs 1' "write-back helper: NoNewPrivileges not applied"
want 'write /etc denied' "write-back helper: /etc writable (ProtectSystem=strict not applied)"
want 'write /usr denied' "write-back helper: /usr writable"
want 'write state ok' "write-back helper can't write the spool"
want 'write accounts denied' "write-back helper can write the accounts helper's directory"
want 'write zonelist denied' "write-back helper can write the zone list helper's directory"
# whmapi1 talks to cPanel's services on this server: loopback is allowed (a closed
# port refuses at once), everything else is denied (D-36).
want 'tcp 127.0.0.1:9 refused' "loopback not reachable for whmapi1 (IPAddressAllow=localhost not applied)"

rm -f /etc/rndc.key /etc/named.conf /tmp/wb-*.json
rm -rf /usr/local/cpanel /var/cpanel
rpm -e paneldns-agent
echo "OK: services on $(. /etc/os-release && echo "$PRETTY_NAME")"
