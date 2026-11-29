#!/bin/sh
# Refuses to go on unless the public keys in packaging/ are the pinned release keys
# (decision 36, D-28, D-40). Run by the release workflow before any key is imported, and by
# CI against throw-away keys.
#
#   gpg.key      Ed25519, SIGNING_FINGERPRINT: .deb packages, APT metadata, SHA256SUMS,
#                and a second signature on the YUM metadata
#   gpg-rsa.key  RSA (EL8's rpm 4.14 reads no Ed25519), RPM_RSA_FINGERPRINT: .rpm packages
#                and the YUM metadata
#
# Environment: AGENT (checkout of paneldns-agent), SIGNING_FINGERPRINT, RPM_RSA_FINGERPRINT.
set -eu

: "${AGENT:?}" "${SIGNING_FINGERPRINT:?}" "${RPM_RSA_FINGERPRINT:?}"

# check FILE FINGERPRINT VARIABLE ALGORITHM
# ALGORITHM is the OpenPGP public-key algorithm every key in the file must use (gpg's
# --with-colons field 4): 22 EdDSA, 1 RSA.
check() {
	key="$AGENT/packaging/$1"
	if ! grep -q -- '-----BEGIN PGP PUBLIC KEY BLOCK-----' "$key"; then
		echo "packaging/$1 is still a placeholder; add the public key first" >&2
		return 1
	fi
	if grep -q -- 'PRIVATE KEY' "$key"; then
		echo "private key material in packaging/$1" >&2
		return 1
	fi
	case "$2" in
		*[!0-9A-F]* | "")
			echo "$3 is not a fingerprint (40 upper-case hex digits); set it to packaging/$1's fingerprint" >&2
			return 1
			;;
	esac
	[ "${#2}" -eq 40 ] || { echo "$3 is not a fingerprint (40 upper-case hex digits)" >&2; return 1; }
	cols="$(gpg --batch --with-colons --show-keys "$key")"
	n="$(printf '%s\n' "$cols" | grep -c '^pub:' || true)"
	[ "$n" = 1 ] || { echo "packaging/$1 holds $n keys; it must hold exactly one" >&2; return 1; }
	fpr="$(printf '%s\n' "$cols" | awk -F: '$1 == "fpr" { print $10; exit }')"
	[ "$fpr" = "$2" ] || { echo "packaging/$1 fingerprint $fpr != $3 $2" >&2; return 1; }
	# Every key and subkey: rpm 4.14 refuses a whole certificate with one packet it can't
	# parse (D-38: an RSA subkey on the Ed25519 primary doesn't help).
	bad="$(printf '%s\n' "$cols" | awk -F: -v a="$4" '($1 == "pub" || $1 == "sub") && $4 != a { print $1 " algorithm " $4 }')"
	[ -z "$bad" ] || { echo "packaging/$1: $bad, expected algorithm $4 throughout" >&2; return 1; }
	if [ "$4" = 1 ]; then
		short="$(printf '%s\n' "$cols" | awk -F: '($1 == "pub" || $1 == "sub") && $3 < 3072 { print $1 " " $3 " bits" }')"
		[ -z "$short" ] || { echo "packaging/$1: $short; use RSA 3072 bits or more" >&2; return 1; }
	fi
	# Signatures made close to a key's expiry stop verifying soon after (D-40: extend or
	# rotate in time). Field 7 is the expiry, in seconds since the epoch.
	soon="$(printf '%s\n' "$cols" | awk -F: -v limit="$(($(date +%s) + 30 * 86400))" \
		'($1 == "pub" || $1 == "sub") && $7 != "" && $7 < limit { print $1 " " $5 }')"
	[ -z "$soon" ] || { echo "packaging/$1: $soon expires within 30 days or has expired; extend or rotate it first" >&2; return 1; }
	until="$(printf '%s\n' "$cols" | awk -F: '$1 == "pub" { print $7 }')"
	[ -z "$until" ] && until=never || until="$(date -u -d "@$until" +%Y-%m-%d)"
	echo "packaging/$1 is $2 (primary expires $until)"
}

check gpg.key "$SIGNING_FINGERPRINT" SIGNING_FINGERPRINT 22
check gpg-rsa.key "$RPM_RSA_FINGERPRINT" RPM_RSA_FINGERPRINT 1
[ "$SIGNING_FINGERPRINT" != "$RPM_RSA_FINGERPRINT" ] || { echo "the two keys must differ" >&2; exit 1; }
