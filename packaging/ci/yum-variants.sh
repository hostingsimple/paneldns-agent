#!/bin/sh
# Builds the trees the signed-repo CI job serves over HTTP (D-40), from a repository tree
# that publish.sh built with throw-away keys:
#
#   good/             the tree publish.sh wrote, unchanged
#   tampered-repomd/  repomd.xml edited after it was signed
#   attacker-repomd/  repomd.xml.asc made by a key no client trusts
#   dual-signed/      repomd.xml.asc with an RSA and an Ed25519 signature packet, as D-40
#                     published it: EL8 and EL9 accept it, EL10 refuses it (D-49)
#   unsigned-rpm/     the rpms' signatures removed, metadata rebuilt and signed properly
#   attacker-rpm/     the rpms signed by a key no client trusts, metadata signed properly
#   tampered-rpm/     one byte of the signed rpm header changed, metadata signed properly
#   attacker-host/    a host that serves its own key as gpg-rsa.key and signs the rpms and
#                     the metadata with it (D-42: what a .repo whose gpgkey= is a URL trusts)
#   two-keys/         gpg-rsa.key holding the real key and a second one (install.sh refuses)
#   install-test.sh   packaging/install.sh with the throw-away fingerprints pinned and its
#                     base URL taken from INSTALL_TEST_BASE (HTTP, for the test server)
#
#   yum-variants.sh REPO WWW ATTACKER_FPR
#
# Environment as for packaging/repo/yum-metadata.sh (RPM_FPR, GNUPGHOME, with the
# attacker key's passphrase cached as well) plus AGENT, and SIGN_FPR (the Ed25519 key, for
# dual-signed/).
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

variant dual-signed
for d in "$www/dual-signed"/rpm/x86_64 "$www/dual-signed"/rpm/aarch64; do
	gpg --batch --yes --pinentry-mode loopback --digest-algo SHA512 \
		--local-user "$RPM_FPR" --local-user "$SIGN_FPR" \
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

variant attacker-host
# shellcheck disable=SC2046
rpmsign --delsign $(rpms attacker-host) >/dev/null
# shellcheck disable=SC2046
rpmsign --define "_gpg_name $attacker" --define "_gpg_path $GNUPGHOME"  --define "_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback"  --addsign $(rpms attacker-host) >/dev/null
for d in "$www/attacker-host"/rpm/x86_64 "$www/attacker-host"/rpm/aarch64; do
	rm -rf "$d/repodata"
	createrepo_c --quiet --general-compress-type=gz "$d"
	gpg --batch --yes --pinentry-mode loopback --local-user "$attacker"  --armor --detach-sign --output "$d/repodata/repomd.xml.asc" "$d/repodata/repomd.xml"
done
gpg --batch --armor --export "$attacker" > "$www/attacker-host/gpg-rsa.key"

variant two-keys
gpg --batch --armor --export "$attacker" >> "$www/two-keys/gpg-rsa.key"

sed -e "s|^FINGERPRINT=.*|FINGERPRINT=$SIGN_FPR|" -e "s|^RPM_RSA_FINGERPRINT=.*|RPM_RSA_FINGERPRINT=$RPM_FPR|"  -e 's|^BASE=.*|BASE="$INSTALL_TEST_BASE"|' -e "s|--proto '=https' --tlsv1.2 ||"  "$AGENT/packaging/install.sh" > "$www/install-test.sh"
grep -qx "RPM_RSA_FINGERPRINT=$RPM_FPR" "$www/install-test.sh" && grep -qx 'BASE="$INSTALL_TEST_BASE"' "$www/install-test.sh"  && ! grep -q -- "--proto" "$www/install-test.sh" || { echo "install-test.sh: an edit did not apply" >&2; exit 1; }

echo "trees under $www:"
ls "$www"
