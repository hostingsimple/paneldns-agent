#!/bin/sh
# Runs inside a clean EL8 or EL9 container (CI signed-repo job, D-40), against the trees
# yum-variants.sh built from throw-away keys, served over HTTP on the host.
#
#   test-yum-repo.sh BASE_URL      e.g. http://127.0.0.1:8080
#
# Environment: RSA_SUBKEY (long key ID of the throw-away RSA signing subkey).
#
# Proves, with gpgcheck=1 and repo_gpgcheck=1 from the published paneldns.repo:
#   - the install command works, and dnf alone (importing gpgkey= itself) works;
#   - a tampered or wrongly signed repomd.xml, and an unsigned, wrongly signed or tampered
#     rpm, are refused and leave nothing installed;
# and records the evidence behind the key choices:
#   - rpm --import of the Ed25519 key, and a gpgkey= line that also names it;
#   - a .repo written before D-40 (gpgkey= the Ed25519 key only).
set -eu

base="$1"
: "${RSA_SUBKEY:?}"
el="$(rpm -E %rhel)"
fail() { echo "FAIL (EL$el): $*" >&2; exit 1; }
say() { echo "== EL$el: $*"; }
repofile=/etc/yum.repos.d/paneldns.repo

command -v curl >/dev/null || dnf install -y -q curl >/dev/null

# The published .repo file, with only the host swapped for the test server.
curl -fsS "$base/good/rpm/paneldns.repo" > /tmp/published.repo
grep -qx 'gpgcheck=1' /tmp/published.repo || fail "published .repo lacks gpgcheck=1"
grep -qx 'repo_gpgcheck=1' /tmp/published.repo || fail "published .repo lacks repo_gpgcheck=1"
grep -qx 'gpgkey=https://packages.paneldns.com/gpg-rsa.key' /tmp/published.repo || fail "published .repo gpgkey= line"
# write_repo TREE [GPGKEY-LINE]
write_repo() {
	sed "s|https://packages.paneldns.com|$base/$1|g" /tmp/published.repo > "$repofile"
	if [ $# -gt 1 ]; then sed -i "s|^gpgkey=.*|$2|" "$repofile"; fi
}

# Back to a server that has never seen the repository: no agent, none of the throw-away keys
# in the rpm database, no dnf cache (which holds librepo's keyring for repo_gpgcheck).
reset() {
	rpm -e paneldns-agent >/dev/null 2>&1 || true
	for k in $(rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE} %{SUMMARY}\n' 2>/dev/null | awk '/paneldns\.test|example\.invalid/ { print $1 }'); do
		rpm -e "$k"
	done
	userdel paneldns-agent >/dev/null 2>&1 || true
	groupdel paneldns-agent >/dev/null 2>&1 || true
	rm -f /etc/yum.repos.d/paneldns*.repo
	rm -rf /var/cache/dnf/paneldns*
}
installed() {
	rpm -q paneldns-agent >/dev/null 2>&1
}
nothing_installed() {
	! installed || fail "$1: paneldns-agent is installed"
	! getent passwd paneldns-agent >/dev/null || fail "$1: user paneldns-agent was created"
	[ ! -e /usr/bin/paneldns-agent ] || fail "$1: binary on disk"
}
# refused NAME PATTERN: dnf install must fail with output matching PATTERN (grep -E -i)
refused() {
	if dnf install -y paneldns-agent > /tmp/dnf.txt 2>&1; then
		cat /tmp/dnf.txt
		fail "$1: dnf installed it"
	fi
	grep -Eiq "$2" /tmp/dnf.txt || { cat /tmp/dnf.txt; fail "$1: refused, but not with /$2/"; }
	grep -Ei "$2" /tmp/dnf.txt | head -n 3
	nothing_installed "$1"
	echo "OK: $1 refused"
}
signed_by_rsa() {
	sig="$(rpm -q --qf '%{RSAHEADER:pgpsig}' paneldns-agent)"
	echo "$sig"
	echo "$sig" | grep -qi "^RSA/.*key id $RSA_SUBKEY" || fail "installed package not signed by the RSA subkey $RSA_SUBKEY: $sig"
}

# The distribution's own dependencies first (acl, systemd, shadow-utils), so the later
# runs only fetch from the test repository.
dnf install -y -q acl systemd shadow-utils >/dev/null

say "the install command (rpm --import gpg-rsa.key && curl .repo && dnf install)"
reset
rpm --import "$base/good/gpg-rsa.key"
write_repo good
cat "$repofile"
dnf install -y paneldns-agent
installed || fail "not installed"
signed_by_rsa
/usr/bin/paneldns-agent version

say "dnf alone: the key comes from gpgkey= (gpg-rsa.key) and is imported by dnf"
reset
write_repo good
dnf install -y paneldns-agent > /tmp/dnf.txt 2>&1 || { cat /tmp/dnf.txt; fail "dnf did not install from the published .repo"; }
grep -i 'key' /tmp/dnf.txt | head -n 5
installed || fail "not installed"
signed_by_rsa

say "upgrade path: dnf reinstall from the repository"
dnf reinstall -y -q paneldns-agent >/dev/null || fail "reinstall"

# Refusals: every one with the RSA key trusted, as after the install command.
for t in \
	"tampered-repomd|signature|gpg" \
	"attacker-repomd|signature|gpg" \
	"unsigned-rpm|not signed|signature|gpg" \
	"attacker-rpm|not correct for this package|public key|nokey|gpg check failed" \
	"tampered-rpm|gpg check failed|bad|digest|signature"; do
	tree="${t%%|*}"
	say "$tree is refused"
	reset
	rpm --import "$base/good/gpg-rsa.key"
	write_repo "$tree"
	refused "$tree" "${t#*|}"
done

# ---- Evidence for the key choices (D-40) ---------------------------------------------
say "evidence: rpm --import of the Ed25519 key (gpg.key)"
reset
if rpm --import "$base/good/gpg.key" > /tmp/import.txt 2>&1; then
	[ "$el" -ge 9 ] || fail "EL$el's rpm imported the Ed25519 key"
	echo "EL$el: rpm imports gpg.key"
else
	cat /tmp/import.txt
	[ "$el" = 8 ] || fail "EL$el's rpm can't import the Ed25519 key"
	echo "EL$el: rpm can't import gpg.key, so 'rpm --import gpg.key && ...' stops here"
fi

say "evidence: gpgkey= naming the RSA key and then the Ed25519 key, nothing imported yet"
reset
write_repo good "gpgkey=$base/good/gpg-rsa.key $base/good/gpg.key"
if dnf install -y paneldns-agent > /tmp/dnf.txt 2>&1; then
	[ "$el" -ge 9 ] || { cat /tmp/dnf.txt; fail "EL$el installed with the Ed25519 key in gpgkey="; }
	echo "EL$el: both keys in gpgkey= work"
else
	grep -i 'key' /tmp/dnf.txt | head -n 5
	[ "$el" = 8 ] || { cat /tmp/dnf.txt; fail "EL$el refused with both keys in gpgkey="; }
	grep -qi 'key import failed' /tmp/dnf.txt || { cat /tmp/dnf.txt; fail "EL8 refused, but not on the key import"; }
	nothing_installed "both keys in gpgkey="
	echo "EL8: dnf stops at the Ed25519 key's failed import although the RSA key imported"
fi

say "evidence: a .repo from before D-40 (gpgkey= gpg.key only) against the dual-signed metadata"
reset
write_repo good "gpgkey=$base/good/gpg.key"
dnf makecache --repo paneldns > /tmp/dnf.txt 2>&1 || { cat /tmp/dnf.txt; fail "repo_gpgcheck with only the Ed25519 key in librepo's keyring"; }
echo "EL$el: repo_gpgcheck passes with only the Ed25519 key (its signature on repomd.xml)"
refused "old .repo, RSA key not imported" "key"
rpm --import "$base/good/gpg-rsa.key"
dnf install -y -q paneldns-agent > /tmp/dnf.txt 2>&1 || { cat /tmp/dnf.txt; fail "old .repo after rpm --import gpg-rsa.key"; }
signed_by_rsa
echo "EL$el: an old .repo works again after 'rpm --import gpg-rsa.key'"

reset
echo "OK: EL$el ($(rpm -q rpm dnf librepo gnupg2 | tr '\n' ' '))"
