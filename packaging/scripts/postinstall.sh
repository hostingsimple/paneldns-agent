#!/bin/sh
# paneldns-agent postinstall (deb postinst, rpm %post).
# Makes sure the state directory, the accounts helper's directory in it and
# the config file have the modes the agent and --check expect, rewrites an
# enrolled server's unit drop-ins (update-units), reloads systemd, and restarts the agent and the ACL watcher
# if they are enabled (an upgrade). It never enables or starts a unit on a
# first install: `paneldns-agent enrol` does that. No network access
# (spec 7.1): update-units runs --offline.
set -e

# deb calls this with "configure" (and others such as "abort-upgrade");
# rpm with the number of installed instances.
case "${1:-}" in
	configure|abort-upgrade|abort-remove|abort-deconfigure|[0-9]*) ;;
	*) exit 0 ;;
esac

install -d -m 0700 -o paneldns-agent -g paneldns-agent /var/lib/paneldns-agent
# The accounts helper's directory (D-41): root writes the export there, the
# agent user only reads it. The agent user owns the directory around it, so
# the binary makes it (D-42): a link left at the name is removed, never
# followed, as `install -d` would.
install -d -m 0750 -o root -g paneldns-agent /var/lib/paneldns-agent/accounts
# 0.1.9 meant the export to go in the state directory itself, where the
# helper could not write it; the agent no longer reads it there. A copy left
# by a run by hand is removed; the helper writes the new one within the hour.
rm -f /var/lib/paneldns-agent/account-emails.json /var/lib/paneldns-agent/account-emails.json.tmp
if [ -f /etc/paneldns-agent.conf ]; then
	chown root:paneldns-agent /etc/paneldns-agent.conf
	chmod 0640 /etc/paneldns-agent.conf
fi

if [ -d /run/systemd/system ]; then
	# An upgrade: rewrite this server's drop-ins before the restart, so the
	# new unit (which may deny more, such as private address ranges or
	# /home) gets the exceptions this server needs. Local files only
	# (--offline: no name lookup; addresses already allowed are kept).
	if [ -f /var/lib/paneldns-agent/identity.json ]; then
		/usr/bin/paneldns-agent update-units --if-enrolled --offline >/dev/null 2>&1 ||
			echo "paneldns-agent: update-units failed; run it by hand as root" >&2
	fi
	systemctl daemon-reload >/dev/null 2>&1 || true
	if systemctl is-enabled --quiet paneldns-agent.service 2>/dev/null; then
		systemctl try-restart paneldns-agent.service >/dev/null 2>&1 || true
	fi
	if systemctl is-enabled --quiet paneldns-agent-acl.path 2>/dev/null; then
		systemctl try-restart paneldns-agent-acl.path >/dev/null 2>&1 || true
	fi
fi
exit 0
