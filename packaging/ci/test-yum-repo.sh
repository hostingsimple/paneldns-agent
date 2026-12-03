#!/bin/sh
# Runs inside a clean EL8, EL9 or EL10 container (CI signed-repo job, D-40, D-49), against the trees
# yum-variants.sh built from throw-away keys, served over HTTP on the host.
#
#   test-yum-repo.sh BASE_URL      e.g. http://127.0.0.1:8080
#
# Environment: RSA_KEYID (long key ID of the throw-away RSA signing key).
#
# Proves, with gpgcheck=1 and repo_gpgcheck=1 from the published paneldns.repo:
#   - install.sh works (the throw-away fingerprints pinned), writes the published .repo and
#     keeps only the verified key; the manual install command works, and dnf alone (importing
#     the key from the local file gpgkey= names) works;
#   - install.sh refuses a gpg-rsa.key that holds a second key, and one that isn't the pinned
#     key (D-42);
#   - a host that serves its own key and signs everything with it is refused (D-42);
#   - a tampered or wrongly signed repomd.xml, and an unsigned, wrongly signed or tampered
#     rpm, are refused and leave nothing installed;
# and records the evidence behind the key choices:
#   - rpm --import of the Ed25519 key, and a gpgkey= line that also names it;
#   - a .repo written before D-40 (gpgkey= the Ed25519 key only), refused since D-49, and the
#     migration INSTALL.md gives for it;
#   - D-40's two-signature repomd.xml.asc: EL8 and EL9 accept it, EL10 refuses it (D-49);
#   - a .repo whose gpgkey= is a URL, against a host serving its own key (before D-42).
set -eu

base="$1"
: "${RSA_KEYID:?}"
el="$(rpm -E %rhel)"
fail() { echo "FAIL (EL$el): $*" >&2; exit 1; }
say() { echo "== EL$el: $*"; }
repofile=/etc/yum.repos.d/paneldns.repo
keyfile=/etc/pki/rpm-gpg/RPM-GPG-KEY-paneldns

command -v curl >/dev/null || dnf install -y -q curl >/dev/null
command -v gpg >/dev/null || dnf install -y -q gnupg2 >/dev/null

# The published .repo file, with only the host swapped for the test server.
curl -fsS "$base/good/rpm/paneldns.repo" > /tmp/published.repo
grep -qx 'gpgcheck=1' /tmp/published.repo || fail "published .repo lacks gpgcheck=1"
grep -qx 'repo_gpgcheck=1' /tmp/published.repo || fail "published .repo lacks repo_gpgcheck=1"
grep -qx "gpgkey=file://$keyfile" /tmp/published.repo || fail "published .repo gpgkey= line is not the local key file"
# write_repo TREE [GPGKEY-LINE]
write_repo() {
	sed "s|https://packages.paneldns.com|$base/$1|g" /tmp/published.repo > "$repofile"
	if [ $# -gt 1 ]; then sed -i "s|^gpgkey=.*|$2|" "$repofile"; fi
}
# install_key TREE: the key as INSTALL.md's commands put it in place (not imported yet).
install_key() {
	mkdir -p "$(dirname "$keyfile")"
	curl -fsS -o "$keyfile" "$base/$1/gpg-rsa.key"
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
	rm -f /etc/yum.repos.d/paneldns*.repo "$keyfile"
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
	echo "$sig" | grep -qi "^RSA/.*key id $RSA_KEYID" || fail "installed package not signed by the RSA key $RSA_KEYID: $sig"
}

# The distribution's own dependencies first (acl, systemd, shadow-utils), so the later
# runs only fetch from the test repository.
dnf install -y -q acl systemd shadow-utils >/dev/null

curl -fsS -o /tmp/install-test.sh "$base/install-test.sh"

say "install.sh (the throw-away fingerprints pinned)"
reset
INSTALL_TEST_BASE="$base/good" sh /tmp/install-test.sh
installed || fail "install.sh did not install"
signed_by_rsa
# It wrote the published .repo itself, and kept exactly the verified key.
# (Shell comparison: minimal EL9 images have no cmp or diff.)
[ "$(sed "s|https://packages.paneldns.com|$base/good|g" /tmp/published.repo)" = "$(cat /etc/yum.repos.d/paneldns.repo)" ] \
	|| { cat /etc/yum.repos.d/paneldns.repo; fail "install.sh's .repo differs from the published one"; }
[ "$(gpg --batch --with-colons --show-keys "$keyfile" | grep -c '^pub:')" = 1 ] || fail "$keyfile holds more than one key"
gpg --batch --with-colons --show-keys "$keyfile" | grep -qi ":$RSA_KEYID:" || fail "$keyfile is not the RSA key"

for t in "two-keys|holds 2 keys" "attacker-host|has fingerprint"; do
	tree="${t%%|*}"
	say "install.sh refuses $tree"
	reset
	if INSTALL_TEST_BASE="$base/$tree" sh /tmp/install-test.sh > /tmp/install.txt 2>&1; then
		cat /tmp/install.txt
		fail "install.sh accepted $tree"
	fi
	grep -q "${t#*|}" /tmp/install.txt || { cat /tmp/install.txt; fail "install.sh refused $tree, but not with '${t#*|}'"; }
	grep "${t#*|}" /tmp/install.txt
	[ ! -e "$keyfile" ] && [ ! -e "$repofile" ] || fail "install.sh left a key or a .repo after refusing $tree"
	nothing_installed "install.sh on $tree"
done

say "the manual install command (key file, rpm --import, .repo, dnf install)"
reset
install_key good
rpm --import "$keyfile"
write_repo good
cat "$repofile"
dnf install -y paneldns-agent
installed || fail "not installed"
signed_by_rsa
/usr/bin/paneldns-agent version

say "dnf alone: the key comes from the file gpgkey= names, and is imported by dnf"
reset
install_key good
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
	"attacker-rpm|not correct for this package|public key|nokey|gpg check failed|openpgp check" \
	"tampered-rpm|gpg check failed|bad|digest|signature|openpgp" \
	"attacker-host|signature|gpg|key"; do
	tree="${t%%|*}"
	say "$tree is refused"
	reset
	install_key good
	rpm --import "$keyfile"
	write_repo "$tree"
	refused "$tree" "${t#*|}"
done

# ---- Evidence for the key choices (D-40, D-42) -----------------------------------------
say "evidence: a .repo whose gpgkey= is a URL, against a host serving its own key"
reset
install_key good
rpm --import "$keyfile"
write_repo attacker-host "gpgkey=$base/attacker-host/gpg-rsa.key"
if dnf install -y paneldns-agent > /tmp/dnf.txt 2>&1; then
	grep -i 'key' /tmp/dnf.txt | head -n 5
	echo "EL$el: dnf -y imported the key the host served and installed its package; gpgkey= is a local file since D-42"
else
	grep -i 'key\|signature' /tmp/dnf.txt | head -n 5
	echo "EL$el: dnf refused the host's own key even with gpgkey= its URL"
fi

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

say "evidence: D-40's two-signature repomd.xml.asc (RSA and Ed25519 packets)"
reset
install_key good
rpm --import "$keyfile"
write_repo dual-signed
if dnf makecache -y --repo paneldns > /tmp/dnf.txt 2>&1; then
	[ "$el" -lt 10 ] || { cat /tmp/dnf.txt; fail "EL$el accepted a repomd.xml.asc with two signature packets"; }
	echo "EL$el: repo_gpgcheck accepts the two-signature metadata"
else
	grep -Ei 'signature|openpgp|gpg' /tmp/dnf.txt | head -n 3
	[ "$el" -ge 10 ] || { cat /tmp/dnf.txt; fail "EL$el refused the two-signature metadata"; }
	echo "EL$el: repo_gpgcheck refuses two signature packets, so the metadata carries one (D-49)"
fi

say "a .repo from before D-40 (gpgkey= gpg.key only): refused, then the INSTALL.md migration"
reset
write_repo good "gpgkey=$base/good/gpg.key"
if dnf makecache -y --repo paneldns > /tmp/dnf.txt 2>&1; then
	cat /tmp/dnf.txt
	fail "repo_gpgcheck passed with only the Ed25519 key, but the metadata is signed by the RSA key alone"
fi
grep -Ei 'signature|openpgp|gpg' /tmp/dnf.txt | head -n 3
echo "EL$el: an old .repo no longer verifies the metadata"
# INSTALL.md: the RSA key in place and imported, and the current paneldns.repo.
install_key good
rpm --import "$keyfile"
write_repo good
dnf install -y -q paneldns-agent > /tmp/dnf.txt 2>&1 || { cat /tmp/dnf.txt; fail "old server after the INSTALL.md migration"; }
signed_by_rsa
echo "EL$el: an old .repo server works again after the migration"

reset
echo "OK: EL$el ($(rpm -q rpm dnf librepo gnupg2 | tr '\n' ' '))"
