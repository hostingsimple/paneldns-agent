#!/bin/sh
# Builds the signed APT and YUM repository tree of hostingsimple/paneldns-packages
# (spec 7.12) in a checkout of that repository. Run only by the release
# workflow's sign-and-publish job, after the signing key is imported.
#
# Environment:
#   MODE        release (add the packages in $DIST) or resign (metadata only)
#   DIST        directory with the signed .deb and .rpm files (release mode)
#   REPO        checkout of paneldns-packages to update
#   AGENT       checkout of paneldns-agent (for gpg.key, gpg-rsa.key and paneldns.repo)
#   SIGN_FPR    primary of the Ed25519 key (gpg picks the subkey): APT and YUM metadata
#   RPM_FPR     primary of the RSA key: YUM metadata (D-40); the rpms are signed before this
#   GNUPGHOME   the throw-away keyring of import-keys.sh, passphrases cached in gpg-agent
#   KEEP        versions kept per architecture and format (default 5)
#   VALID_DAYS  APT Valid-Until, in days (default 30; spec 7.10, owner decision 2026-11-21)
set -eu

: "${MODE:?}" "${REPO:?}" "${AGENT:?}" "${SIGN_FPR:?}" "${RPM_FPR:?}" "${GNUPGHOME:?}"
KEEP="${KEEP:-5}"
VALID_DAYS="${VALID_DAYS:-30}"

# APT stays on the Ed25519 key alone (D-40).
gpgsign() {
	gpg --batch --yes --pinentry-mode loopback --local-user "$SIGN_FPR" --digest-algo SHA512 "$@"
}

cd "$REPO"
pool=apt/pool/main/p/paneldns-agent
mkdir -p "$pool" apt/dists/stable/main/binary-amd64 apt/dists/stable/main/binary-arm64 \
	rpm/x86_64 rpm/aarch64

if [ "$MODE" = release ]; then
	: "${DIST:?}"
	found=0
	for f in "$DIST"/*.deb; do [ -e "$f" ] && cp "$f" "$pool/" && found=1; done
	for f in "$DIST"/*.x86_64.rpm; do [ -e "$f" ] && cp "$f" rpm/x86_64/ && found=1; done
	for f in "$DIST"/*.aarch64.rpm; do [ -e "$f" ] && cp "$f" rpm/aarch64/ && found=1; done
	[ "$found" = 1 ] || { echo "no packages in $DIST" >&2; exit 1; }
elif [ "$MODE" != resign ]; then
	echo "MODE must be release or resign" >&2
	exit 1
fi

# Pruning (spec 7.12): keep the newest $KEEP versions per architecture and
# format. Git history keeps the removed files.
prune() {
	# shellcheck disable=SC2086
	ls -1 $1 2>/dev/null | sort -V | head -n "-$KEEP" | while read -r old; do
		echo "pruning $old"
		rm -f -- "$old"
	done
}
prune "$pool/*_amd64.deb"
prune "$pool/*_arm64.deb"
prune "rpm/x86_64/*.rpm"
prune "rpm/aarch64/*.rpm"

# The stable repository (the "main" branch that Pages serves) never carries a
# pre-release: their versions contain "~" (0.1.0~p5.1). The P5 dry run's
# packages reached main's history before releases split by branch.
if [ "${PACKAGES_BRANCH:-}" = main ]; then
	for old in "$pool"/*~*.deb rpm/x86_64/*~*.rpm rpm/aarch64/*~*.rpm; do
		[ -e "$old" ] || continue
		echo "removing pre-release $old from stable"
		rm -f -- "$old"
	done
fi

# ---- APT ---------------------------------------------------------------
(
	cd apt
	for arch in amd64 arm64; do
		out="dists/stable/main/binary-$arch"
		apt-ftparchive --arch "$arch" packages pool > "$out/Packages"
		gzip -9 -n -c "$out/Packages" > "$out/Packages.gz"
	done
	rm -f dists/stable/Release dists/stable/Release.gpg dists/stable/InRelease
	apt-ftparchive \
		-o APT::FTPArchive::Release::Origin=PanelDNS \
		-o APT::FTPArchive::Release::Label=PanelDNS \
		-o APT::FTPArchive::Release::Suite=stable \
		-o APT::FTPArchive::Release::Codename=stable \
		-o APT::FTPArchive::Release::Architectures="amd64 arm64" \
		-o APT::FTPArchive::Release::Components=main \
		-o "APT::FTPArchive::Release::Description=PanelDNS agent packages" \
		release dists/stable > Release.tmp
	until="$(LC_ALL=C date -u -d "+${VALID_DAYS} days" '+%a, %d %b %Y %H:%M:%S UTC')"
	# Valid-Until goes right after Date; apt refuses the metadata after it.
	awk -v u="Valid-Until: $until" '{ print } /^Date:/ { print u }' Release.tmp > dists/stable/Release
	rm -f Release.tmp
	grep -q '^Valid-Until:' dists/stable/Release
	gpgsign --clearsign --output dists/stable/InRelease dists/stable/Release
	gpgsign --armor --detach-sign --output dists/stable/Release.gpg dists/stable/Release
)

# ---- YUM ---------------------------------------------------------------
# Clients expire the metadata after a day (metadata_expire=1d in
# paneldns.repo) and check repomd.xml.asc (repo_gpgcheck=1). repomd.xml.asc carries an RSA
# and an Ed25519 signature (D-40); resign mode rebuilds and re-signs it the same way.
sh "$AGENT/packaging/repo/yum-metadata.sh" rpm/x86_64 rpm/aarch64

# ---- Static files --------------------------------------------------------
cp "$AGENT/packaging/gpg.key" gpg.key
cp "$AGENT/packaging/gpg-rsa.key" gpg-rsa.key
cp "$AGENT/packaging/repo/paneldns.repo" rpm/paneldns.repo
printf 'packages.paneldns.com\n' > CNAME
cat > README.md <<'EOF'
# PanelDNS agent packages

Signed APT and YUM repository for `paneldns-agent`, served at
https://packages.paneldns.com. This repository is written only by the
release workflow of https://github.com/hostingsimple/paneldns-agent;
do not edit it by hand. Install instructions:
https://github.com/hostingsimple/paneldns-agent/blob/main/docs/INSTALL.md
EOF

# Self-check: the APT metadata verifies against gpg.key, and repomd.xml.asc holds a good
# signature from each published key, each checked in a keyring that holds only that key
# (VALIDSIG's last field is the primary's fingerprint).
check="$(mktemp -d)"
mkdir "$check/ed" "$check/rsa"
gpg --homedir "$check/ed" --batch --quiet --import gpg.key
gpg --homedir "$check/rsa" --batch --quiet --import gpg-rsa.key
gpg --homedir "$check/ed" --batch --verify apt/dists/stable/InRelease
gpg --homedir "$check/ed" --batch --verify apt/dists/stable/Release.gpg apt/dists/stable/Release
for d in rpm/x86_64 rpm/aarch64; do
	for k in "ed $SIGN_FPR" "rsa $RPM_FPR"; do
		set -- $k
		gpg --homedir "$check/$1" --batch --status-fd 1 --verify \
			"$d/repodata/repomd.xml.asc" "$d/repodata/repomd.xml" > "$check/status" 2>/dev/null || true
		grep -q "^\[GNUPG:\] VALIDSIG .* $2\$" "$check/status" \
			|| { echo "$d/repodata/repomd.xml.asc has no good signature by $2" >&2; exit 1; }
	done
	echo "$d/repodata/repomd.xml.asc: signed by $RPM_FPR and $SIGN_FPR"
done
rm -rf "$check"
echo "repository tree updated (mode $MODE, Valid-Until in $VALID_DAYS days)"
