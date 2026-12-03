#!/bin/sh
# Imports the two release signing keys into a new, throw-away keyring and hands their
# passphrases to gpg-agent (decision 36, D-28, D-40). Run by the release workflow's
# sign-and-publish job, and by CI with throw-away keys.
#
# Environment (the four secrets are read from the environment only, never from arguments):
#   GNUPGHOME                    keyring directory to create; must not exist yet
#   SIGNING_FINGERPRINT          primary of the Ed25519 key (gpg.key)
#   RPM_RSA_FINGERPRINT          primary of the RSA key (gpg-rsa.key)
#   PACKAGES_SIGNING_KEY         Ed25519 signing subkey, armored, primary stripped
#   PACKAGES_SIGNING_PASSPHRASE
#   PACKAGES_RPM_RSA_KEY         RSA secret key, armored: the sign+certify primary (the key
#                                in use has no subkey), or a signing subkey with the
#                                primary stripped
#   PACKAGES_RPM_RSA_PASSPHRASE
#
# The Ed25519 primary must stay offline: only "sec#" is accepted, as before D-40. The RSA
# key may sign with its primary (D-40). The passphrases go to gpg-agent through
# gpg-preset-passphrase on standard input, keyed by each signing key's keygrip, so no
# passphrase file exists (D-40; since D-49 the YUM metadata carries the RSA signature only).
# Every later gpg and rpmsign call runs with --pinentry-mode loopback and no passphrase: a
# key whose passphrase isn't cached fails instead of prompting. gpg-agent's max-cache-ttl
# (2 hours by default) bounds how long the cached passphrases last.
set -eu

: "${GNUPGHOME:?}" "${SIGNING_FINGERPRINT:?}" "${RPM_RSA_FINGERPRINT:?}"
export GNUPGHOME
umask 077
mkdir "$GNUPGHOME"
# Must be in place before the agent starts (GnuPG manual, gpg-preset-passphrase).
echo allow-preset-passphrase > "$GNUPGHOME/gpg-agent.conf"
preset="$(gpgconf --list-dirs libexecdir)/gpg-preset-passphrase"
[ -x "$preset" ] || { echo "gpg-preset-passphrase not found at $preset" >&2; exit 1; }

# import NAME FINGERPRINT KEY PASSPHRASE PRIMARY
# PRIMARY: "offline" (only a sec# stub accepted, signing by subkey) or "may-sign".
import() {
	[ -n "$3" ] || { echo "the $1 secret is empty or not set" >&2; exit 1; }
	[ -n "$4" ] || { echo "the $1 passphrase secret is empty or not set" >&2; exit 1; }
	printf '%s\n' "$3" | gpg --batch --quiet --import
	if ! gpg --batch --with-colons --with-keygrip --list-secret-keys "$2" > "$GNUPGHOME/sec.txt" 2>/dev/null; then
		echo "the $1 secret holds no secret key for $2" >&2
		exit 1
	fi
	if [ "$5" = offline ]; then
		awk -F: '$1 == "sec" && $15 != "#" { bad = 1 } END { exit bad }' "$GNUPGHOME/sec.txt" \
			|| { echo "the $1 secret holds its primary secret key; the primary must stay offline" >&2; exit 1; }
		kinds=ssb
	else
		kinds="sec ssb"
	fi
	# Keygrips of the secret keys present (not "#" stubs) that can sign (lower-case s:
	# the key's own capability, field 12).
	grips="$(awk -F: -v kinds=" $kinds " '
		$1 == "sec" || $1 == "ssb" { want = (index(kinds, " " $1 " ") && $12 ~ /s/ && $15 != "#") }
		$1 == "grp" && want { print $10; want = 0 }' "$GNUPGHOME/sec.txt")"
	[ -n "$grips" ] || { echo "the $1 secret holds no usable signing key of $2" >&2; exit 1; }
	for g in $grips; do
		printf '%s' "$4" | "$preset" --preset "$g"
	done
	# The cached passphrase unlocks the signing key, and nothing prompts.
	if ! echo probe | gpg --batch --pinentry-mode loopback --local-user "$2" --detach-sign --output /dev/null 2>/dev/null; then
		echo "the $1 passphrase does not unlock its signing key" >&2
		exit 1
	fi
	rm -f "$GNUPGHOME/sec.txt"
	echo "imported the $1 signing key of $2 (primary: $5)"
}

gpg-connect-agent /bye >/dev/null 2>&1
import PACKAGES_SIGNING_KEY "$SIGNING_FINGERPRINT" "${PACKAGES_SIGNING_KEY:-}" "${PACKAGES_SIGNING_PASSPHRASE:-}" offline
import PACKAGES_RPM_RSA_KEY "$RPM_RSA_FINGERPRINT" "${PACKAGES_RPM_RSA_KEY:-}" "${PACKAGES_RPM_RSA_PASSPHRASE:-}" may-sign
