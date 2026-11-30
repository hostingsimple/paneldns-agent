#!/bin/sh
# Runs inside a clean distribution container (CI packages job): installs the
# snapshot package with the native tool, checks what it put on disk, checks
# that a reinstall keeps an edited config, and removes it.
#
#   test-package.sh deb|rpm /dist
#   test-package.sh rpm-refused /dist   # RHEL 7: the rpm must refuse to install (D-38)
set -eu

kind="$1"
dist="$2"
arch="$(uname -m)"
fail() { echo "FAIL: $*" >&2; exit 1; }

if [ "$kind" = rpm-refused ]; then
	pkg="$(ls "$dist"/paneldns-agent-*."$arch".rpm | head -n 1)"
	echo "== $(rpm -q systemd): the rpm refuses to install"
	if rpm -i "$pkg" > /tmp/rpm.txt 2>&1; then fail "installed on $(rpm -q systemd)"; fi
	cat /tmp/rpm.txt
	grep -q 'systemd >= 239 is needed by paneldns-agent' /tmp/rpm.txt || fail "refused for another reason"
	! rpm -q paneldns-agent >/dev/null 2>&1 || fail "paneldns-agent is registered as installed"
	[ ! -e /usr/bin/paneldns-agent ] || fail "binary left behind"
	! getent passwd paneldns-agent >/dev/null || fail "user created although the install was refused"
	echo "OK: refused $pkg"
	exit 0
fi

case "$kind" in
	deb)
		pkg="$(ls "$dist"/paneldns-agent_*_amd64.deb | head -n 1)"
		install() { dpkg -i "$pkg"; }
		reinstall() { dpkg -i "$pkg"; }
		remove() { dpkg -r paneldns-agent; }
		contents() { dpkg-deb -c "$pkg"; }
		;;
	rpm)
		pkg="$(ls "$dist"/paneldns-agent-*."$arch".rpm | head -n 1)"
		install() { rpm -i "$pkg"; }
		reinstall() { rpm -U --replacepkgs "$pkg"; }
		remove() { rpm -e paneldns-agent; }
		contents() { rpm -qlp "$pkg"; }
		;;
	*) fail "kind must be deb, rpm or rpm-refused" ;;
esac

# D-32: acl is a dependency, and the rpm needs systemd 239 or later (D-38). Checked in the
# package's metadata first, because most images already have setfacl (up to 0.1.8 the rpm
# lacked acl and only an image without it would have shown that).
echo "== declares its dependencies"
case "$kind" in
	deb)
		deps="$(dpkg-deb -f "$pkg" Depends)"
		echo "$deps" | tr ',' '\n' | sed 's/^ *//' | grep -qx acl || fail "deb Depends lacks acl: $deps"
		;;
	rpm)
		deps="$(rpm -qpR "$pkg")"
		for d in acl shadow-utils 'systemd >= 239'; do
			echo "$deps" | grep -qx "$d" || { echo "$deps"; fail "rpm Requires lacks $d"; }
		done
		;;
esac
# The native tool refuses the package without acl, which is the point; where the image
# lacks it, prove that, then install acl from the distribution as apt/dnf would.
echo "== refused without acl"
if ! command -v setfacl >/dev/null 2>&1; then
	if install > /tmp/install.txt 2>&1; then fail "installed without its acl dependency"; fi
	grep -q acl /tmp/install.txt || { cat /tmp/install.txt; fail "refused, but not for acl"; }
	[ "$kind" = deb ] && dpkg -r paneldns-agent >/dev/null 2>&1 || true
fi
case "$kind" in
	deb) apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends acl >/dev/null ;;
	# systemd: the rpm requires it, and the minimal images may not have it.
	rpm) dnf install -y -q acl systemd >/dev/null ;;
esac
echo "== installing $pkg"
install

getent passwd paneldns-agent >/dev/null || fail "user paneldns-agent missing"
getent group paneldns-agent >/dev/null || fail "group paneldns-agent missing"
[ -x /usr/bin/paneldns-agent ] || fail "binary missing"
/usr/bin/paneldns-agent version
[ -f /usr/lib/systemd/system/paneldns-agent.service ] || fail "unit missing"
for u in paneldns-agent-acl.path paneldns-agent-acl.service; do
	[ -f "/usr/lib/systemd/system/$u" ] || fail "$u missing"
done
[ "$(stat -c '%a %U %G' /etc/paneldns-agent.conf)" = "640 root paneldns-agent" ] \
	|| fail "config mode/owner: $(stat -c '%a %U %G' /etc/paneldns-agent.conf)"
[ "$(stat -c '%a %U %G' /var/lib/paneldns-agent)" = "700 paneldns-agent paneldns-agent" ] \
	|| fail "state dir mode/owner: $(stat -c '%a %U %G' /var/lib/paneldns-agent)"
# D-41: the accounts helper's directory, root writes, the agent user reads.
[ "$(stat -c '%a %U %G' /var/lib/paneldns-agent/accounts)" = "750 root paneldns-agent" ] 	|| fail "accounts dir mode/owner: $(stat -c '%a %U %G' /var/lib/paneldns-agent/accounts)"
# The licence ships in the package. Checked in the package's file list, not on
# disk: Ubuntu's minimal images exclude /usr/share/doc/* via dpkg path-exclude.
contents | grep -q '/usr/share/doc/paneldns-agent/LICENSE$' || fail "LICENSE not in package"
contents | grep -q '/usr/share/doc/paneldns-agent/NOTICE$' || fail "NOTICE not in package"

# --check runs (and fails: nothing is enrolled here).
if /usr/bin/paneldns-agent --check > /tmp/check.txt 2>&1; then
	fail "--check passed on a server that is not enrolled"
fi
# As root the check's agent-user child runs only inside the agent service's sandbox
# (systemd-run). This install test runs in a plain container without systemd, so there
# it must refuse instead of running unsandboxed; test-service.sh covers the real path.
if command -v systemd-run >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	grep -q "not enrolled" /tmp/check.txt || { cat /tmp/check.txt; fail "--check output"; }
else
	grep -q "sandbox is not available" /tmp/check.txt || { cat /tmp/check.txt; fail "--check without systemd must refuse"; }
fi
grep -q "running --check as paneldns-agent" /tmp/check.txt || { cat /tmp/check.txt; fail "--check as root did not re-run as paneldns-agent"; }

echo "== --check as root gives back state files an older root --check left owned by root (t105)"
echo '{"epoch":1,"seq":1}' > /var/lib/paneldns-agent/sequence.json
: > /var/lib/paneldns-agent/.lock
chmod 600 /var/lib/paneldns-agent/sequence.json /var/lib/paneldns-agent/.lock
/usr/bin/paneldns-agent --check > /tmp/check.txt 2>&1 || true
for f in sequence.json .lock; do
	[ "$(stat -c %U /var/lib/paneldns-agent/$f)" = paneldns-agent ] 		|| { cat /tmp/check.txt; fail "$f still owned by $(stat -c %U /var/lib/paneldns-agent/$f)"; }
done
grep -q "gave /var/lib/paneldns-agent/sequence.json back" /tmp/check.txt || { cat /tmp/check.txt; fail "repair not reported"; }
rm -f /var/lib/paneldns-agent/sequence.json /var/lib/paneldns-agent/.lock

echo "== reinstall keeps an edited config, puts accounts/ right and removes a 0.1.9 account export (D-41)"
sed -i 's/^INTERVAL=60 /INTERVAL=120 /' /etc/paneldns-agent.conf
grep -q '^INTERVAL=120 ' /etc/paneldns-agent.conf || fail "test edit not applied"
echo '{}' > /var/lib/paneldns-agent/account-emails.json
chown paneldns-agent:paneldns-agent /var/lib/paneldns-agent/account-emails.json
chmod 0777 /var/lib/paneldns-agent/accounts
reinstall
grep -q '^INTERVAL=120 ' /etc/paneldns-agent.conf || fail "upgrade replaced the edited config"
[ ! -e /var/lib/paneldns-agent/account-emails.json ] || fail "0.1.9 account export left at the old path"
[ "$(stat -c '%a %U %G' /var/lib/paneldns-agent/accounts)" = "750 root paneldns-agent" ] 	|| fail "accounts dir not put right on upgrade: $(stat -c '%a %U %G' /var/lib/paneldns-agent/accounts)"

echo "== a reinstall never follows a link left at accounts/ (D-42)"
# The agent user owns the state directory, so it could leave a link there. dpkg keeps a link
# where the package has a directory; postinstall must not follow it.
st=/var/lib/paneldns-agent
mkdir -p /var/lib/paneldns-ci-victim
chmod 0700 /var/lib/paneldns-ci-victim
mv "$st/accounts" "$st/accounts.x"
ln -s /var/lib/paneldns-ci-victim "$st/accounts"
chown -h paneldns-agent:paneldns-agent "$st/accounts"
reinstall
[ "$(stat -c '%a %U %G' /var/lib/paneldns-ci-victim)" = "700 root root" ] \
	|| fail "the reinstall followed the link at accounts/: its target is now $(stat -c '%a %U %G' /var/lib/paneldns-ci-victim)"
[ -d "$st/accounts" ] && [ ! -L "$st/accounts" ] || fail "accounts/ is not a real directory after the reinstall"
[ "$(stat -c '%a %U %G' "$st/accounts")" = "750 root paneldns-agent" ] || fail "accounts dir after the reinstall: $(stat -c '%a %U %G' "$st/accounts")"
rm -rf "$st/accounts.x" /var/lib/paneldns-ci-victim

echo "== remove deletes the drop-ins enrol wrote (ACL watcher and agent)"
mkdir -p /etc/systemd/system/paneldns-agent-acl.path.d /etc/systemd/system/paneldns-agent-acl.service.d /etc/systemd/system/paneldns-agent.service.d
echo "[Path]" > /etc/systemd/system/paneldns-agent-acl.path.d/watch.conf
echo "[Service]" > /etc/systemd/system/paneldns-agent-acl.service.d/watch.conf
echo "[Service]" > /etc/systemd/system/paneldns-agent.service.d/10-paneldns-network.conf
echo "[Service]" > /etc/systemd/system/paneldns-agent.service.d/20-paneldns-home.conf
remove
[ ! -e /usr/bin/paneldns-agent ] || fail "binary left after removal"
[ ! -e /etc/systemd/system/paneldns-agent-acl.path.d ] || fail "path drop-in left after removal"
[ ! -e /etc/systemd/system/paneldns-agent-acl.service.d ] || fail "service drop-in left after removal"
[ ! -e /etc/systemd/system/paneldns-agent.service.d ] || fail "agent drop-ins left after removal"
echo "OK: $pkg"
