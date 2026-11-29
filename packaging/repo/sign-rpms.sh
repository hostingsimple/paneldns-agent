#!/bin/sh
# Signs .rpm files with the RSA key and checks them against packaging/gpg-rsa.key (D-40).
# An rpm carries one OpenPGP signature, and EL8's rpm 4.14 verifies RSA but not EdDSA
# (D-38), so the rpms are signed with the RSA key only; EL9's rpm 4.16 verifies RSA too.
#
#   sign-rpms.sh FILE.rpm...
#
# Environment: AGENT (checkout of paneldns-agent), RPM_RSA_FINGERPRINT, GNUPGHOME (keyring
# from import-keys.sh, passphrase cached in gpg-agent).
set -eu

: "${AGENT:?}" "${RPM_RSA_FINGERPRINT:?}" "${GNUPGHOME:?}"
[ $# -gt 0 ] || { echo "usage: $0 FILE.rpm..." >&2; exit 2; }

rpmsign --define "_gpg_name $RPM_RSA_FINGERPRINT" --define "_gpg_path $GNUPGHOME" \
	--define "_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback" \
	--addsign "$@"

db="$(mktemp -d)"
out="$(mktemp)"
trap 'rm -rf "$db" "$out"' EXIT
rpmkeys --dbpath "$db" --import "$AGENT/packaging/gpg-rsa.key"
rpmkeys --dbpath "$db" --checksig "$@" | tee "$out"
if grep -v 'digests signatures OK' "$out"; then
	echo "an rpm does not verify against packaging/gpg-rsa.key" >&2
	exit 1
fi
# The signature is an RSA one ("RSA/SHA256, <date>, Key ID <id>"), not EdDSA.
for f in "$@"; do
	sig="$(rpm -qp --qf '%{RSAHEADER:pgpsig}' "$f" 2>/dev/null)"
	case "$sig" in
		RSA/*) echo "$f: $sig" ;;
		*) echo "$f: header signature is '$sig', expected RSA" >&2; exit 1 ;;
	esac
done
