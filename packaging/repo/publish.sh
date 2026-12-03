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
#   SIGN_FPR    primary of the Ed25519 key (gpg picks the subkey): APT metadata
#   RPM_FPR     primary of the RSA key: YUM metadata, alone (D-49); the rpms are signed before this
#   GNUPGHOME   the throw-away keyring of import-keys.sh, passphrases cached in gpg-agent
#   KEEP        versions kept per architecture and format (default 5)
#   VALID_DAYS  APT Valid-Until, in days (default 30; spec 7.10, owner decision 2026-11-21)
#   WITHDRAWN   list of withdrawn versions (default $AGENT/packaging/repo/withdrawn, D-43)
set -eu

: "${MODE:?}" "${REPO:?}" "${AGENT:?}" "${SIGN_FPR:?}" "${RPM_FPR:?}" "${GNUPGHOME:?}"
KEEP="${KEEP:-5}"
VALID_DAYS="${VALID_DAYS:-30}"
WITHDRAWN="${WITHDRAWN:-$AGENT/packaging/repo/withdrawn}"

# withdrawn_versions: the versions in $WITHDRAWN, one per line (D-43). An entry that isn't a
# plain version stops the run rather than matching more than it says.
withdrawn_versions() {
	sed -e 's/#.*//' -e 's/[[:space:]]//g' "$WITHDRAWN" | while read -r v; do
		[ -n "$v" ] || continue
		case "$v" in
			*[!0-9A-Za-z.~+]* | [!0-9]*)
				echo "$WITHDRAWN: '$v' is not a version" >&2
				exit 1
				;;
		esac
		echo "$v"
	done
}
# Read once up front, so a bad list fails before anything changes.
withdrawn="$(withdrawn_versions)"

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
	# A withdrawn version is never published again.
	for v in $withdrawn; do
		for f in "$DIST"/paneldns-agent_"$v"_*.deb "$DIST"/paneldns-agent-"$v"-*.rpm; do
			[ -e "$f" ] || continue
			echo "$f is version $v, which is withdrawn ($WITHDRAWN): refusing" >&2
			exit 1
		done
	done
	found=0
	for f in "$DIST"/*.deb; do [ -e "$f" ] && cp "$f" "$pool/" && found=1; done
	for f in "$DIST"/*.x86_64.rpm; do [ -e "$f" ] && cp "$f" rpm/x86_64/ && found=1; done
	for f in "$DIST"/*.aarch64.rpm; do [ -e "$f" ] && cp "$f" rpm/aarch64/ && found=1; done
	[ "$found" = 1 ] || { echo "no packages in $DIST" >&2; exit 1; }
elif [ "$MODE" != resign ]; then
	echo "MODE must be release or resign" >&2
	exit 1
fi

# Withdrawn versions (D-43) are removed in both modes, before pruning, so they don't count
# towards $KEEP. Git history keeps the removed files.
for v in $withdrawn; do
	for old in "$pool"/paneldns-agent_"$v"_*.deb rpm/x86_64/paneldns-agent-"$v"-*.rpm rpm/aarch64/paneldns-agent-"$v"-*.rpm; do
		[ -e "$old" ] || continue
		echo "removing withdrawn $old"
		rm -f -- "$old"
	done
done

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
# paneldns.repo) and check repomd.xml.asc (repo_gpgcheck=1). repomd.xml.asc carries one
# signature, by the RSA key (D-49); resign mode rebuilds and re-signs it the same way.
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

# Self-check: the APT metadata verifies against gpg.key, and repomd.xml.asc holds exactly one
# signature packet, a good one by the RSA key, checked in a keyring that holds only that key
# (VALIDSIG's last field is the primary's fingerprint). EL10 refuses a second packet (D-49).
check="$(mktemp -d)"
mkdir "$check/ed" "$check/rsa"
gpg --homedir "$check/ed" --batch --quiet --import gpg.key
gpg --homedir "$check/rsa" --batch --quiet --import gpg-rsa.key
gpg --homedir "$check/ed" --batch --verify apt/dists/stable/InRelease
gpg --homedir "$check/ed" --batch --verify apt/dists/stable/Release.gpg apt/dists/stable/Release
for d in rpm/x86_64 rpm/aarch64; do
	n="$(gpg --homedir "$check/rsa" --batch --list-packets "$d/repodata/repomd.xml.asc" 2>/dev/null | grep -c '^:signature packet:' || true)"
	[ "$n" = 1 ] || { echo "$d/repodata/repomd.xml.asc holds $n signature packets, not 1 (EL10 refuses more; D-49)" >&2; exit 1; }
	gpg --homedir "$check/rsa" --batch --status-fd 1 --verify \
		"$d/repodata/repomd.xml.asc" "$d/repodata/repomd.xml" > "$check/status" 2>/dev/null || true
	grep -q "^\[GNUPG:\] VALIDSIG .* $RPM_FPR\$" "$check/status" \
		|| { echo "$d/repodata/repomd.xml.asc has no good signature by $RPM_FPR" >&2; exit 1; }
	echo "$d/repodata/repomd.xml.asc: signed by $RPM_FPR only"
done
rm -rf "$check"
# Self-check: no withdrawn version is left in the tree or in the metadata just signed.
for v in $withdrawn; do
	if ls "$pool" rpm/x86_64 rpm/aarch64 | grep -q -e "^paneldns-agent_${v}_" -e "^paneldns-agent-${v}-"; then
		echo "withdrawn version $v is still in the repository tree" >&2
		exit 1
	fi
	if grep -q -x "Version: $v" apt/dists/stable/main/binary-*/Packages; then
		echo "withdrawn version $v is still in the APT metadata" >&2
		exit 1
	fi
done
echo "repository tree updated (mode $MODE, Valid-Until in $VALID_DAYS days; withdrawn: $(echo $withdrawn))"
