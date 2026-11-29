#!/bin/sh
# Rebuilds the YUM metadata of one repository directory and signs repomd.xml with both
# release keys, RSA first (D-40):
#
#   - RSA: the key paneldns.repo's gpgkey= names, so dnf with repo_gpgcheck=1 verifies the
#     metadata on EL8 and EL9;
#   - Ed25519: the key the .repo files written before D-40 name (gpgkey=.../gpg.key), so
#     those servers keep verifying the metadata.
#
# One armored detached signature holds both signature packets. librepo accepts the metadata
# when at least one of them verifies against the repository's keyring; one made by a key
# that isn't in it is skipped (D-40).
#
#   yum-metadata.sh DIR...
#
# Environment: SIGN_FPR (Ed25519 primary), RPM_FPR (RSA primary), GNUPGHOME (passphrases
# cached by import-keys.sh).
set -eu

: "${SIGN_FPR:?}" "${RPM_FPR:?}" "${GNUPGHOME:?}"

for d in "$@"; do
	rm -rf "$d/repodata"
	createrepo_c --quiet --general-compress-type=gz "$d"
	gpg --batch --yes --pinentry-mode loopback --digest-algo SHA512 \
		--local-user "$RPM_FPR" --local-user "$SIGN_FPR" \
		--armor --detach-sign --output "$d/repodata/repomd.xml.asc" "$d/repodata/repomd.xml"
done
