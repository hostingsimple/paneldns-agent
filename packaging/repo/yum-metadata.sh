#!/bin/sh
# Rebuilds the YUM metadata of one repository directory and signs repomd.xml with the RSA
# release key only (D-49, replacing D-40's two signatures):
#
#   - RSA is the key paneldns.repo's gpgkey= names, so dnf with repo_gpgcheck=1 verifies the
#     metadata on EL8, EL9 and EL10;
#   - one signature packet, because EL10's librepo verifies with rpm's Sequoia OpenPGP code,
#     which refuses a detached signature holding two ("Expected a bare OpenPGP signature, but
#     it's followed by a Signature Packet"). EL8 and EL9 accepted D-40's two.
#
# A .repo written before D-40 (gpgkey= the Ed25519 key, gpg.key) no longer verifies this
# metadata: such a server fetches the current paneldns.repo and the RSA key (INSTALL.md).
#
#   yum-metadata.sh DIR...
#
# Environment: RPM_FPR (RSA primary), GNUPGHOME (passphrase cached by import-keys.sh).
set -eu

: "${RPM_FPR:?}" "${GNUPGHOME:?}"

for d in "$@"; do
	rm -rf "$d/repodata"
	createrepo_c --quiet --general-compress-type=gz "$d"
	gpg --batch --yes --pinentry-mode loopback --digest-algo SHA512 \
		--local-user "$RPM_FPR" \
		--armor --detach-sign --output "$d/repodata/repomd.xml.asc" "$d/repodata/repomd.xml"
done
