#!/bin/sh
# Adds the PanelDNS package repository and installs paneldns-agent.
#
# Read this script before you run it; it does what docs/INSTALL.md lists,
# plus one check: it refuses the signing key unless its fingerprint is the
# one printed below and in the PanelDNS dashboard (Debian and Ubuntu: the
# Ed25519 key, gpg.key; RHEL family: the RSA key, gpg-rsa.key, which EL8's
# rpm can read, docs/DECISIONS.md D-40). Don't pipe it into a
# shell from the network: download it, read it, then run it as root.
#
#   sh install.sh                     # add the repository and install
#   sh install.sh --url URL --code - <<< 'CODE'
#                                     # ... then enrol this server, reading the
#                                     # code from standard input (a code on the
#                                     # command line is visible to every user of
#                                     # the server in the process list)
set -eu

FINGERPRINT=AAE3B3B1258CAAB0ED1AE1C3697D46A632CB9283
# The RSA key's fingerprint; a placeholder until the key is published.
RPM_RSA_FINGERPRINT=727B68E4EF8626940BD8FEE1802A663003677AAB
BASE=https://packages.paneldns.com
# Where the RHEL family keeps the verified RSA key; the .repo names it by path (D-42).
RPM_KEY_FILE=/etc/pki/rpm-gpg/RPM-GPG-KEY-paneldns

url="" code=""
while [ $# -gt 0 ]; do
	case "$1" in
		--url) url="$2"; shift 2 ;;
		--code) code="$2"; shift 2 ;;
		*) echo "usage: $0 [--url URL --code CODE]" >&2; exit 2 ;;
	esac
done

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
if [ "$code" = - ]; then
	IFS= read -r code || true
	[ -n "$code" ] || { echo "--code -: no code on standard input" >&2; exit 2; }
elif [ -n "$code" ]; then
	echo "warning: a code on the command line is visible to other users in the process list; use --code - <<< 'CODE'" >&2
fi
command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }
command -v gpg >/dev/null || { echo "gpg is required (apt install gnupg / dnf install gnupg2)" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'GNUPGHOME="$tmp/gnupg" gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
# fetch_key FILE FINGERPRINT: downloads $BASE/FILE and writes $tmp/FILE.asc, holding the key
# with FINGERPRINT and nothing else. The download must hold exactly one key, with that
# fingerprint; the key is then exported again from a keyring of its own, so nothing else in
# the file is ever trusted with it.
fetch_key() {
	curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$1" "$BASE/$1"
	cols="$(gpg --batch --with-colons --show-keys "$tmp/$1")"
	n="$(printf '%s\n' "$cols" | grep -c '^pub:' || true)"
	if [ "$n" != 1 ]; then
		echo "signing key $1 holds $n keys, expected exactly one: refusing" >&2
		exit 1
	fi
	got="$(printf '%s\n' "$cols" | awk -F: '$1 == "fpr" { print $10; exit }')"
	if [ "$got" != "$2" ]; then
		echo "signing key $1 has fingerprint '$got', expected $2: refusing" >&2
		exit 1
	fi
	mkdir -p -m 0700 "$tmp/gnupg"
	GNUPGHOME="$tmp/gnupg" gpg --batch --quiet --import "$tmp/$1"
	GNUPGHOME="$tmp/gnupg" gpg --batch --armor --export "$2" > "$tmp/$1.asc"
	echo "signing key $1 ($2) verified"
}

# write_repo FILE: the YUM repository, written here rather than downloaded, so gpgcheck,
# baseurl and gpgkey are this script's. gpgkey names the verified key by path: dnf imports
# the keys gpgkey= names on its own (dnf -y and dnf-automatic accept them), so a URL there
# would let whoever serves it add a key later. Kept identical to packaging/repo/paneldns.repo.
write_repo() {
	cat > "$1" <<EOF
# gpgkey names the RSA key only, by path: EL8's rpm can't import the Ed25519 key (gpg.key),
# and dnf stops the install when any key it imports from gpgkey fails (docs/DECISIONS.md D-40).
# A key URL would let the server it names add keys to this one (D-42). Put the key there first:
#   curl -fsSLo $RPM_KEY_FILE $BASE/gpg-rsa.key
# and check its fingerprint (docs/INSTALL.md).
[paneldns]
name=PanelDNS agent
baseurl=$BASE/rpm/\$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file://$RPM_KEY_FILE
metadata_expire=1d
EOF
}

if command -v apt-get >/dev/null; then
	fetch_key gpg.key "$FINGERPRINT"
	gpg --batch --yes --dearmor -o /usr/share/keyrings/paneldns.gpg "$tmp/gpg.key.asc"
	chmod 0644 /usr/share/keyrings/paneldns.gpg
	echo "deb [signed-by=/usr/share/keyrings/paneldns.gpg] $BASE/apt stable main" > /etc/apt/sources.list.d/paneldns.list
	apt-get update
	apt-get install -y paneldns-agent
elif command -v dnf >/dev/null || command -v yum >/dev/null; then
	pm=dnf
	command -v dnf >/dev/null || pm=yum
	case "$RPM_RSA_FINGERPRINT" in
		SET-*) echo "the RSA signing key's fingerprint is not set in this script yet (D-40): refusing" >&2; exit 1 ;;
	esac
	fetch_key gpg-rsa.key "$RPM_RSA_FINGERPRINT"
	install -d -m 0755 "$(dirname "$RPM_KEY_FILE")"
	install -m 0644 "$tmp/gpg-rsa.key.asc" "$RPM_KEY_FILE"
	rpm --import "$RPM_KEY_FILE"
	write_repo /etc/yum.repos.d/paneldns.repo
	"$pm" install -y paneldns-agent
else
	echo "neither apt-get nor dnf/yum found; use the tarball from the GitHub release" >&2
	exit 1
fi

if [ -n "$url" ] && [ -n "$code" ]; then
	PANELDNS_ENROL_CODE="$code" paneldns-agent enrol --url "$url" </dev/null
else
	echo "installed; now run: paneldns-agent enrol --url <PanelDNS URL> --code - <<< '<code>'"
fi
