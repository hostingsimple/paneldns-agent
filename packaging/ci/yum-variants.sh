#!/bin/sh
# Builds the trees the signed-repo CI job serves over HTTP (D-40), from a repository tree
# that publish.sh built with throw-away keys:
#
#   good/             the tree publish.sh wrote, unchanged
#   tampered-repomd/  repomd.xml edited after it was signed
#   attacker-repomd/  repomd.xml.asc made by a key no client trusts
#   unsigned-rpm/     the rpms' signatures removed, metadata rebuilt and signed properly
#   attacker-rpm/     the rpms signed by a key no client trusts, metadata signed properly
#   tampered-rpm/     one byte of the signed rpm header changed, metadata signed properly
#
#   yum-variants.sh REPO WWW ATTACKER_FPR
#
# Environment as for packaging/repo/yum-metadata.sh (SIGN_FPR, RPM_FPR, GNUPGHOME, with the
# attacker key's passphrase cached as well) plus AGENT.
set -eu

repo="$1" www="$2" attacker="$3"
: "${AGENT:?}"
mkdir -p "$www"
cp -a "$repo" "$www/good"
variant() { rm -rf "${www:?}/$1"; cp -a "$www/good" "$www/$1"; }
rpms() { ls "$www/$1"/rpm/x86_64/*.rpm "$www/$1"/rpm/aarch64/*.rpm; }
resign_metadata() { sh "$AGENT/packaging/repo/yum-metadata.sh" "$www/$1/rpm/x86_64" "$www/$1/rpm/aarch64"; }

variant tampered-repomd
for d in "$www/tampered-repomd"/rpm/x86_64 "$www/tampered-repomd"/rpm/aarch64; do
	# Signed bytes changed, the signature kept.
	sed -i 's|<revision>|<revision>9|' "$d/repodata/repomd.xml"
	! cmp -s "$d/repodata/repomd.xml" "$www/good/rpm/${d##*/}/repodata/repomd.xml" || { echo "repomd.xml not changed" >&2; exit 1; }
done

variant attacker-repomd
for d in "$www/attacker-repomd"/rpm/x86_64 "$www/attacker-repomd"/rpm/aarch64; do
	gpg --batch --yes --pinentry-mode loopback --local-user "$attacker" \
		--armor --detach-sign --output "$d/repodata/repomd.xml.asc" "$d/repodata/repomd.xml"
done

variant unsigned-rpm
# shellcheck disable=SC2046
rpmsign --delsign $(rpms unsigned-rpm) >/dev/null
resign_metadata unsigned-rpm

variant attacker-rpm
# shellcheck disable=SC2046
rpmsign --delsign $(rpms attacker-rpm) >/dev/null
# shellcheck disable=SC2046
rpmsign --define "_gpg_name $attacker" --define "_gpg_path $GNUPGHOME" \
	--define "_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback" \
	--addsign $(rpms attacker-rpm) >/dev/null
resign_metadata attacker-rpm

variant tampered-rpm
for f in $(rpms tampered-rpm); do
	# The vendor tag lives in the signed header (the payload is compressed): same length,
	# so only the header signature and digests can notice.
	perl -0777 -pi -e 's/HostingSimple/HostingSimplf/' "$f"
	! cmp -s "$f" "$www/good/rpm/${f#"$www"/tampered-rpm/rpm/}" || { echo "$f not changed" >&2; exit 1; }
done
resign_metadata tampered-rpm

echo "trees under $www:"
ls "$www"
