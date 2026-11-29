#!/bin/sh
# Withdrawn versions (D-43), in the CI signed-repo job with throw-away keys: builds real
# packages of 0.1.8, 0.1.9, 0.1.10 and 0.1.11, publishes the first three as earlier releases
# did (no withdrawn list), then 0.1.11 with the release's list, and proves that:
#   - 0.1.9 and 0.1.10 are gone from the APT pool and both YUM repositories, and from their
#     metadata, which verifies;
#   - resign mode keeps them out, and publishing a withdrawn version again is refused;
#   - dnf (AlmaLinux 9) and apt (Debian) see only 0.1.8 and 0.1.11 and install 0.1.11.
#
#   withdrawn-repo.sh WORK
#
# Environment: AGENT (checkout with the throw-away public keys), SIGN_FPR, RPM_FPR,
# RPM_RSA_FINGERPRINT, GNUPGHOME (import-keys.sh's keyring), GORELEASER (the pinned binary),
# ALMA_IMAGE, DEBIAN_IMAGE, ED_PUB (the throw-away Ed25519 public key).
set -eu

work="$1"
: "${AGENT:?}" "${SIGN_FPR:?}" "${RPM_FPR:?}" "${GNUPGHOME:?}" "${GORELEASER:?}" "${ALMA_IMAGE:?}" "${DEBIAN_IMAGE:?}" "${ED_PUB:?}"
here="$(cd "$(dirname "$0")" && pwd)"
top="$(cd "$here/../.." && pwd)"
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir -p "$work"

# ---- packages of four versions, built as the release builds them --------------------------
src="$work/src"
rm -rf "$src"
git clone --quiet "$top" "$src"
for v in 0.1.8 0.1.9 0.1.10 0.1.11; do
	echo "== building $v"
	git -C "$src" tag -f "v$v" >/dev/null
	(cd "$src" && GORELEASER_CURRENT_TAG="v$v" "$GORELEASER" release --clean --skip=publish,validate >/dev/null)
	rm -rf "$work/dist-$v"
	mkdir "$work/dist-$v"
	cp "$src"/dist/*.deb "$src"/dist/*.rpm "$work/dist-$v/"
	sh "$AGENT/packaging/repo/sign-rpms.sh" "$work/dist-$v"/*.rpm >/dev/null
	ls "$work/dist-$v"
done

# ---- publish: three earlier releases, then 0.1.11 with the withdrawn list -------------------
repo="$work/packages"
rm -rf "$repo"
mkdir "$repo"
export REPO="$repo"
for v in 0.1.8 0.1.9 0.1.10; do
	MODE=release DIST="$work/dist-$v" WITHDRAWN=/dev/null sh "$AGENT/packaging/repo/publish.sh" >/dev/null
done
files() { (cd "$repo" && ls apt/pool/main/p/paneldns-agent rpm/x86_64 rpm/aarch64 | grep -E '^paneldns-agent[-_]' | sort); }
echo "== before 0.1.11:"
files
for v in 0.1.9 0.1.10; do
	files | grep -q -e "_${v}_" -e "-${v}-" || fail "$v was not published in the set-up"
done

grep -qx '0.1.9' "$AGENT/packaging/repo/withdrawn" && grep -qx '0.1.10' "$AGENT/packaging/repo/withdrawn" \
	|| fail "the release's withdrawn list lacks 0.1.9 or 0.1.10"
MODE=release DIST="$work/dist-0.1.11" sh "$AGENT/packaging/repo/publish.sh" | tee "$work/publish.txt"
echo "== after 0.1.11:"
files | tee "$work/files.txt"

# check_tree: no 0.1.9 or 0.1.10 anywhere; 0.1.8 and 0.1.11 in every format and arch.
check_tree() {
	for v in 0.1.9 0.1.10; do
		! grep -q -e "_${v}_" -e "-${v}-" "$work/files.txt" || fail "$1: $v still in the tree"
		! grep -qx "Version: $v" "$repo"/apt/dists/stable/main/binary-*/Packages || fail "$1: $v in the APT metadata"
		for d in x86_64 aarch64; do
			! zcat "$repo"/rpm/$d/repodata/*-primary.xml.gz | grep -q "ver=\"$v\"" || fail "$1: $v in the $d YUM metadata"
		done
	done
	for v in 0.1.8 0.1.11; do
		for a in amd64 arm64; do grep -q "^paneldns-agent_${v}_${a}.deb$" "$work/files.txt" || fail "$1: no $v $a deb"; done
		for a in x86_64 aarch64; do grep -q "^paneldns-agent-${v}-.*\.${a}\.rpm$" "$work/files.txt" || fail "$1: no $v $a rpm"; done
	done
	# The metadata verifies against the published keys (as publish.sh's own self-check).
	k="$(mktemp -d)"
	gpg --homedir "$k" --batch --quiet --import "$repo/gpg.key" "$repo/gpg-rsa.key"
	gpg --homedir "$k" --batch --verify "$repo/apt/dists/stable/InRelease" 2>/dev/null || fail "$1: InRelease"
	for d in x86_64 aarch64; do
		gpg --homedir "$k" --batch --verify "$repo/rpm/$d/repodata/repomd.xml.asc" "$repo/rpm/$d/repodata/repomd.xml" 2>/dev/null \
			|| fail "$1: $d repomd.xml.asc"
	done
	rm -rf "$k"
	echo "OK ($1): 0.1.9 and 0.1.10 withdrawn, 0.1.8 and 0.1.11 published, metadata signed"
}
check_tree release

echo "== resign mode keeps them out"
MODE=resign sh "$AGENT/packaging/repo/publish.sh" >/dev/null
files > "$work/files.txt"
check_tree resign

echo "== publishing a withdrawn version again is refused"
if MODE=release DIST="$work/dist-0.1.10" sh "$AGENT/packaging/repo/publish.sh" > "$work/refused.txt" 2>&1; then
	fail "publish.sh published 0.1.10 again"
fi
grep -q 'withdrawn' "$work/refused.txt" || { cat "$work/refused.txt"; fail "refused, but not as withdrawn"; }
files > "$work/files.txt"
check_tree refused

# ---- installs from the published tree, over HTTP -------------------------------------------
python3 -m http.server 8081 --bind 127.0.0.1 --directory "$repo" > "$work/http.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
for i in 1 2 3 4 5 6 7 8 9 10; do
	curl -fsS -o /dev/null http://127.0.0.1:8081/gpg-rsa.key && break
	sleep 1
done
cp "$ED_PUB" "$work/ed.asc"

echo "== dnf on AlmaLinux 9"
docker run --rm --network host -v "$work:/w:ro" "$ALMA_IMAGE" sh -eu -c '
	install -m 0644 /w/packages/gpg-rsa.key /etc/pki/rpm-gpg/RPM-GPG-KEY-paneldns
	rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-paneldns
	sed "s|https://packages.paneldns.com|http://127.0.0.1:8081|g" /w/packages/rpm/paneldns.repo > /etc/yum.repos.d/paneldns.repo
	dnf -y -q list --showduplicates paneldns-agent | tee /tmp/list.txt
	! grep -E "0\.1\.(9|10)-" /tmp/list.txt || { echo "FAIL: dnf lists a withdrawn version"; exit 1; }
	grep -q "0\.1\.8-" /tmp/list.txt && grep -q "0\.1\.11-" /tmp/list.txt || { echo "FAIL: dnf lacks 0.1.8 or 0.1.11"; exit 1; }
	dnf install -y -q paneldns-agent >/dev/null
	[ "$(paneldns-agent version)" = 0.1.11 ] || { echo "FAIL: dnf installed $(paneldns-agent version)"; exit 1; }
	echo "OK: dnf installed 0.1.11"
'

echo "== apt on Debian"
docker run --rm --network host -v "$work:/w:ro" "$DEBIAN_IMAGE" sh -eu -c '
	install -m 0644 /w/ed.asc /usr/share/keyrings/paneldns.asc
	echo "deb [signed-by=/usr/share/keyrings/paneldns.asc] http://127.0.0.1:8081/apt stable main" > /etc/apt/sources.list.d/paneldns.list
	apt-get update -qq
	apt-cache madison paneldns-agent | tee /tmp/list.txt
	! grep -E "\| *0\.1\.(9|10) *\|" /tmp/list.txt || { echo "FAIL: apt lists a withdrawn version"; exit 1; }
	grep -Eq "\| *0\.1\.8 *\|" /tmp/list.txt && grep -Eq "\| *0\.1\.11 *\|" /tmp/list.txt || { echo "FAIL: apt lacks 0.1.8 or 0.1.11"; exit 1; }
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq paneldns-agent >/dev/null
	[ "$(paneldns-agent version)" = 0.1.11 ] || { echo "FAIL: apt installed $(paneldns-agent version)"; exit 1; }
	echo "OK: apt installed 0.1.11"
'
echo "OK: withdrawn versions"
