#!/bin/bash
# The ExecStart test-service.sh gives a unit: prints, one fact per line, the
# sandbox systemd set up for it. Lines are matched exactly by test-service.sh.
echo probe-begin
echo "user $(id -un)"
grep -E '^(NoNewPrivs|Seccomp|CapBnd):' /proc/self/status | tr -d '\t' | sed 's/:/ /'
for d in /etc /usr; do
	if touch "$d/.ci-probe" 2>/dev/null; then echo "write $d ok"; rm -f "$d/.ci-probe"; else echo "write $d denied"; fi
done
if touch /var/lib/paneldns-agent/.ci-probe 2>/dev/null; then echo "write state ok"; rm -f /var/lib/paneldns-agent/.ci-probe; else echo "write state denied"; fi
# The accounts helper's directory (D-41), when the test has made the export.
acc=/var/lib/paneldns-agent/accounts
if [ -d "$acc" ]; then
	if touch "$acc/.ci-probe" 2>/dev/null; then echo "write accounts ok"; rm -f "$acc/.ci-probe"; else echo "write accounts denied"; fi
	if [ -f "$acc/account-emails.json" ]; then
		if cat "$acc/account-emails.json" >/dev/null 2>&1; then echo "read accounts ok"; else echo "read accounts denied"; fi
	fi
fi
# The zone list helper's directory (D-45), and named.conf, which only that
# helper may read.
zl=/var/lib/paneldns-agent/zonelist
if [ -d "$zl" ]; then
	if touch "$zl/.ci-probe" 2>/dev/null; then echo "write zonelist ok"; rm -f "$zl/.ci-probe"; else echo "write zonelist denied"; fi
	if [ -f "$zl/zones.json" ]; then
		if cat "$zl/zones.json" >/dev/null 2>&1; then echo "read zonelist ok"; else echo "read zonelist denied"; fi
	fi
fi
if [ -e /etc/named.conf ]; then
	if cat /etc/named.conf >/dev/null 2>&1 && [ -s /etc/named.conf ]; then echo "read named.conf ok"; else echo "read named.conf denied"; fi
fi
if ls /home >/dev/null 2>&1; then echo "list /home ok"; else echo "list /home denied"; fi
if [ -e /etc/rndc.key ]; then
	if cat /etc/rndc.key >/dev/null 2>&1 && [ -s /etc/rndc.key ]; then echo "read rndc.key ok"; else echo "read rndc.key denied"; fi
fi
# A filtered connect is dropped (times out) or refused with EPERM; an unfiltered
# one to a closed loopback port is refused at once.
for t in 127.0.0.1:9 169.254.169.254:80; do
	out="$(timeout 3 bash -c "exec 3<>/dev/tcp/${t%:*}/${t#*:}" 2>&1)"; rc=$?
	case "$rc:$out" in
		0:*) echo "tcp $t connected" ;;
		*"Connection refused"*) echo "tcp $t refused" ;;
		*) echo "tcp $t blocked" ;;
	esac
done
out="$(systemctl is-system-running 2>&1)"
case "$out" in
	*"Address family not supported"*) echo "unix socket denied" ;;
	*) echo "unix socket allowed ($out)" ;;
esac
echo probe-end
