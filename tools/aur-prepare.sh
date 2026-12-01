#!/usr/bin/env bash
# The AUR package of a release, made ready in a new folder: PKGBUILD with the
# release's checksum, .SRCINFO and the install file. Nothing is pushed and
# no account is used; the last lines say how the owner publishes it.
#
#   tools/aur-prepare.sh vX.Y.Z DEST     (the release's files are read from dist/)
set -euo pipefail
cd "$(dirname "$0")/.."
tag="${1:?usage: tools/aur-prepare.sh vX.Y.Z DEST}"
dest="${2:?usage: tools/aur-prepare.sh vX.Y.Z DEST}"
version="${tag#v}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "aur-prepare: $tag is not a version tag" >&2; exit 1; }
[ -e "$dest" ] && { echo "aur-prepare: $dest exists already" >&2; exit 1; }
package="dist/wolf-ce-$version-1-x86_64.pkg.tar.zst"
[ -f "$package" ] && [ -f "$package.sha256" ] || { echo "aur-prepare: $package and its .sha256 are not in dist/" >&2; exit 1; }
sum=$(cut -c1-64 "$package.sha256")
[[ "$sum" =~ ^[0-9a-f]{64}$ ]] || { echo "aur-prepare: $package.sha256 holds no checksum" >&2; exit 1; }
[ "$(sha256sum "$package" | cut -c1-64)" = "$sum" ] || { echo "aur-prepare: $package is not the file its checksum names" >&2; exit 1; }
grep -q "^pkgver=$version\$" packaging/aur/PKGBUILD || { echo "aur-prepare: packaging/aur/PKGBUILD is not at $version" >&2; exit 1; }
mkdir -p "$dest"
# The header's "how to publish" lines are for this repository; the AUR copy starts at pkgname.
{ echo "# Maintainer: wolfyrion <https://github.com/wolfyrion>"; sed -n '/^pkgname=/,$p' packaging/aur/PKGBUILD; } |
    sed "s/^sha256sums=.*/sha256sums=('$sum')/" > "$dest/PKGBUILD"
install=$(sed -n 's/^install=//p' packaging/aur/PKGBUILD)
if [ -n "$install" ]; then
    for from in "packaging/aur/$install" "packaging/arch/$install"; do
        [ -f "$from" ] && { cp "$from" "$dest/$install"; break; }
    done
    [ -f "$dest/$install" ] || { echo "aur-prepare: $install is not in packaging/aur or packaging/arch" >&2; exit 1; }
fi
if command -v makepkg >/dev/null; then
    (cd "$dest" && makepkg --printsrcinfo > .SRCINFO)
else
    echo "aur-prepare: makepkg is not here; run 'makepkg --printsrcinfo > .SRCINFO' in $dest on Arch" >&2
fi
echo "aur-prepare: wolf-ce-bin $version is in $dest:"
ls -A "$dest" | sed 's/^/  /'
echo "To publish it (the owner's step, with the owner's AUR account and SSH key):"
echo "  git clone ssh://aur@aur.archlinux.org/wolf-ce-bin.git && cp -a $dest/. wolf-ce-bin/ && cd wolf-ce-bin"
echo "  git add PKGBUILD .SRCINFO ${install:-} && git commit -m 'wolf-ce-bin $version' && git push"
