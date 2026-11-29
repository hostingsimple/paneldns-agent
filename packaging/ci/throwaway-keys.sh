#!/bin/sh
# Generates THROW-AWAY signing keys for CI (signed-repo job), shaped like the release keys:
# a certify-only primary and a signing subkey, with a passphrase, exported the way the
# release secrets are (secret subkeys only, so the primary is a "sec#" stub; D-40).
#
#   throwaway-keys.sh OUT
#
# Writes, for NAME in ed (Ed25519, like gpg.key), rsa (RSA 4096, like gpg-rsa.key) and
# attacker (RSA 3072, a key no client trusts):
#   OUT/NAME.pub  public key          OUT/NAME.sec   secret subkeys, armored
#   OUT/NAME.fpr  primary fingerprint OUT/NAME.pass  passphrase
#   OUT/NAME.sub  signing subkey's long key ID (what rpm -qi shows)
# These keys exist only for the job; nothing they sign is published.
set -eu

out="$1"
umask 077
mkdir -p "$out"
GNUPGHOME="$out/generate"
export GNUPGHOME
mkdir "$GNUPGHOME"

gen() { # NAME PRIMARY-ALGO SUBKEY-ALGO USER-ID
	od -An -tx1 -N24 /dev/urandom | tr -d ' \n' > "$out/$1.pass"
	g="gpg --batch --quiet --pinentry-mode loopback --passphrase-file $out/$1.pass"
	$g --quick-generate-key "$4" "$2" cert 1y
	fpr="$(gpg --batch --with-colons --list-keys "$4" | awk -F: '$1 == "fpr" { print $10; exit }')"
	$g --quick-add-key "$fpr" "$3" sign 1y
	gpg --batch --armor --export "$fpr" > "$out/$1.pub"
	$g --armor --export-secret-subkeys "$fpr" > "$out/$1.sec"
	echo "$fpr" > "$out/$1.fpr"
	gpg --batch --with-colons --list-keys "$fpr" | awk -F: '$1 == "sub" && $12 ~ /s/ { print $5; exit }' > "$out/$1.sub"
	echo "throw-away $1 key: $fpr (signing subkey $(cat "$out/$1.sub"))"
}

gen ed ed25519 ed25519 "PanelDNS CI Ed25519 <ci-ed25519@paneldns.test>"
gen rsa rsa4096 rsa4096 "PanelDNS CI RSA <ci-rsa@paneldns.test>"
gen attacker rsa3072 rsa3072 "Attacker <attacker@example.invalid>"
gpgconf --kill all
rm -rf "$GNUPGHOME"
