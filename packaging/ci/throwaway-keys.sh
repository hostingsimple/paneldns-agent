#!/bin/sh
# Generates THROW-AWAY signing keys for CI (signed-repo job), shaped like the release keys
# and exported the way the release secrets are (D-40):
#   ed   Ed25519 certify-only primary plus a signing subkey, secret subkeys only exported
#        (the primary is a "sec#" stub), like gpg.key and PACKAGES_SIGNING_KEY;
#   rsa  RSA 4096 sign+certify primary with no subkey, secret key exported, like
#        gpg-rsa.key and PACKAGES_RPM_RSA_KEY;
#   attacker  RSA 3072 sign+certify, a key no client trusts.
#
#   throwaway-keys.sh OUT
#
# Writes, for each NAME:
#   OUT/NAME.pub  public key          OUT/NAME.sec    secret key, armored
#   OUT/NAME.fpr  primary fingerprint OUT/NAME.pass   passphrase
#   OUT/NAME.keyid  the signing key's long key ID (what rpm -qi shows)
# These keys exist only for the job; nothing they sign is published.
set -eu

out="$1"
umask 077
mkdir -p "$out"
GNUPGHOME="$out/generate"
export GNUPGHOME
mkdir "$GNUPGHOME"

gen() { # NAME ALGO SHAPE USER-ID; SHAPE subkey (certify-only primary) or primary (signs)
	od -An -tx1 -N24 /dev/urandom | tr -d ' \n' > "$out/$1.pass"
	g="gpg --batch --quiet --pinentry-mode loopback --passphrase-file $out/$1.pass"
	if [ "$3" = subkey ]; then usage=cert; else usage=sign,cert; fi
	$g --quick-generate-key "$4" "$2" "$usage" 3y
	fpr="$(gpg --batch --with-colons --list-keys "$4" | awk -F: '$1 == "fpr" { print $10; exit }')"
	if [ "$3" = subkey ]; then
		$g --quick-add-key "$fpr" "$2" sign 1y
		$g --armor --export-secret-subkeys "$fpr" > "$out/$1.sec"
	else
		$g --armor --export-secret-keys "$fpr" > "$out/$1.sec"
	fi
	gpg --batch --armor --export "$fpr" > "$out/$1.pub"
	echo "$fpr" > "$out/$1.fpr"
	gpg --batch --with-colons --list-keys "$fpr" \
		| awk -F: '($1 == "pub" || $1 == "sub") && $12 ~ /s/ { id = $5 } END { print id }' > "$out/$1.keyid"
	echo "throw-away $1 key: $fpr (signs with $(cat "$out/$1.keyid"))"
}

gen ed ed25519 subkey "PanelDNS CI Ed25519 <ci-ed25519@paneldns.test>"
gen rsa rsa4096 primary "PanelDNS CI RSA <ci-rsa@paneldns.test>"
gen attacker rsa3072 primary "Attacker <attacker@example.invalid>"
gpgconf --kill all
rm -rf "$GNUPGHOME"
