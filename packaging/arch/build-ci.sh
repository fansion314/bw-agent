#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C.UTF-8
umask 022

repo=$1
commit=$2
version=$3
pkgrel=$4
out=$5
[[ $commit =~ ^[0-9a-f]{40}$ && $(git -c safe.directory="$repo" -C "$repo" rev-parse HEAD) == "$commit" ]]
manifest_version=$(awk -F '"' '/^version = / {print $2; exit}' "$repo/Cargo.toml")
version=${version:-$manifest_version}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $pkgrel =~ ^[1-9][0-9]*$ ]]
test "$version" = "$manifest_version"

work=$(mktemp -d /tmp/bw-agent-arch.XXXXXX)
trap 'rm -rf "$work"' EXIT
source_recipe=$work/aur/bw-agent
binary_recipe=$work/aur/bw-agent-bin
bin_test=$work/bin-test
mkdir -p "$source_recipe" "$binary_recipe" "$bin_test" "$out"
chown -R builder:builder "$work"

builder() {
  local directory=$1
  shift
  runuser -u builder -- env RUSTC_WRAPPER=sccache CARGO_INCREMENTAL=0 \
    PACKAGER='Fansionia Packages <packages@fansionia.world>' \
    bash -ec 'cd "$1"; shift; exec "$@"' bash "$directory" "$@"
}

verify_install() {
  local name=$1
  local package=$2
  bsdtar -xOf "$package" .PKGINFO | grep -Fx "pkgname = $name"
  bsdtar -xOf "$package" .PKGINFO | grep -Fx "pkgver = $version-$pkgrel"
  bsdtar -xOf "$package" .PKGINFO | grep -Fx 'arch = x86_64'
  bsdtar -xOf "$package" .PKGINFO | grep -Fx 'packager = Fansionia Packages <packages@fansionia.world>'
  pacman -U --noconfirm "$package"
  test "$(pacman -Q "$name")" = "$name $version-$pkgrel"
  cmp "$repo/packaging/world.fansionia.bw-agent.policy" \
    /usr/share/polkit-1/actions/world.fansionia.bw-agent.policy
  test "$(builder "$work" /usr/bin/bw-agent --version)" = "bw-agent $version"
  builder "$work" /usr/bin/bw-agent --help >/dev/null
}

sed -e "s/@PKGVER@/$version/g" -e "s/@PKGREL@/$pkgrel/g" -e "s/@COMMIT@/$commit/g" \
  "$repo/packaging/arch/PKGBUILD" > "$source_recipe/PKGBUILD"
builder "$source_recipe" makepkg --cleanbuild --check --noconfirm
test "$(builder "$source_recipe" git -C src/bw-agent rev-parse HEAD)" = "$commit"
builder "$source_recipe" makepkg --printsrcinfo > "$source_recipe/.SRCINFO"
package_name="bw-agent-$version-$pkgrel-x86_64.pkg.tar.zst"
package=$source_recipe/$package_name
verify_install bw-agent "$package"
cp "$package" "$out/"

digest=$(sha256sum "$package" | cut -d' ' -f1)
sed -e "s/@PKGVER@/$version/g" -e "s/@PKGREL@/$pkgrel/g" -e "s/@PACKAGE_SHA@/$digest/g" \
  "$repo/packaging/arch/PKGBUILD-bin" > "$binary_recipe/PKGBUILD"
builder "$binary_recipe" makepkg --printsrcinfo > "$binary_recipe/.SRCINFO"

# makepkg checks the staged release bytes against the unmodified URL recipe's checksum.
cp "$binary_recipe/PKGBUILD" "$package" "$bin_test/"
builder "$bin_test" makepkg --cleanbuild --noconfirm
pacman -R --noconfirm bw-agent
verify_install bw-agent-bin "$bin_test/bw-agent-bin-$version-$pkgrel-x86_64.pkg.tar.zst"

tar -czf "$out/bw-agent-$version-$pkgrel-aur.tar.gz" -C "$work" \
  aur/bw-agent/{PKGBUILD,.SRCINFO} aur/bw-agent-bin/{PKGBUILD,.SRCINFO}
python3 "$repo/scripts/release.py" verify-aur "v$version" "$out" "$commit"
