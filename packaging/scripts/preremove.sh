#!/bin/sh
# paneldns-agent preremove (deb prerm, rpm %preun).
# Stops and disables the units (the agent, the root ACL watcher, and the
# zone list, portal edit, account email and owner helpers) when the
# package is removed, not when it is upgraded. No network access: PanelDNS
# is not told; decommission the server in the dashboard (spec 10.12).
set -e

case "${1:-}" in
	remove|purge|0)
		if [ -d /run/systemd/system ]; then
			systemctl disable --now paneldns-agent-acl.path >/dev/null 2>&1 || true
			systemctl stop paneldns-agent-acl.service >/dev/null 2>&1 || true
			# D-36 / D-37: the portal edit and account email helpers, if enabled.
			systemctl disable --now paneldns-agent-writeback.path paneldns-agent-accounts.timer >/dev/null 2>&1 || true
			systemctl stop paneldns-agent-writeback.service paneldns-agent-accounts.service >/dev/null 2>&1 || true
			# D-47: CyberPanel's owner export.
			systemctl disable --now paneldns-agent-owners.timer >/dev/null 2>&1 || true
			systemctl stop paneldns-agent-owners.service >/dev/null 2>&1 || true
			# D-45: the zone list helper.
			systemctl disable --now paneldns-agent-zones.path paneldns-agent-zones.timer >/dev/null 2>&1 || true
			systemctl stop paneldns-agent-zones.service >/dev/null 2>&1 || true
			systemctl disable --now paneldns-agent.service >/dev/null 2>&1 || true
		fi
		;;
esac
exit 0
