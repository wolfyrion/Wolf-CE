#!/usr/bin/env bash
# The AUR packages of a release, made ready in a new folder:
#   DEST/wolf-ce-bin  the release's own Arch package, as built and tested there
#   DEST/wolf-ce      built from the release's tag by the user's makepkg
# each with its PKGBUILD (the release's checksums filled in), .SRCINFO, the
# install note and the pacman hooks that keep the ptrace capability across
# updates. Nothing is pushed and no account is used, unless --push is given:
# then the owner's AUR account (their SSH key) gets both. Only the owner runs
# --push.
#
#   tools/aur-prepare.sh vX.Y.Z DEST [--push]   (the release's files are read from dist/)
set -euo pipefail
cd "$(dirname "$0")/.."
usage="usage: tools/aur-prepare.sh vX.Y.Z DEST [--push]"
tag="${1:?$usage}"
dest="${2:?$usage}"
push="${3:-}"
[ -z "$push" ] || [ "$push" = --push ] || { echo "$usage" >&2; exit 1; }
version="${tag#v}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "aur-prepare: $tag is not a version tag" >&2; exit 1; }
[ -e "$dest" ] && { echo "aur-prepare: $dest exists already" >&2; exit 1; }
package="dist/wolf-ce-$version-1-x86_64.pkg.tar.zst"
[ -f "$package" ] && [ -f "$package.sha256" ] || { echo "aur-prepare: $package and its .sha256 are not in dist/" >&2; exit 1; }
sum=$(cut -c1-64 "$package.sha256")
[[ "$sum" =~ ^[0-9a-f]{64}$ ]] || { echo "aur-prepare: $package.sha256 holds no checksum" >&2; exit 1; }
[ "$(sha256sum "$package" | cut -c1-64)" = "$sum" ] || { echo "aur-prepare: $package is not the file its checksum names" >&2; exit 1; }
extras=(wolf-ce.install wolf-ce-ptrace wolf-ce-ptrace-save.hook wolf-ce-ptrace-restore.hook)
sumOf() { sha256sum "packaging/arch/$1" | cut -c1-64; }
hooks="'$(sumOf wolf-ce-ptrace)' '$(sumOf wolf-ce-ptrace-save.hook)' '$(sumOf wolf-ce-ptrace-restore.hook)'"
# The publisher's keys, for the signature check of wolf-ce-bin; the
# package's checksum file must carry a signature by one of them.
keys=$(grep -v '^[[:space:]]*#' packaging/release-key.pub | tr ', \t\r' '\n\n\n\n' | grep -E '^[0-9a-fA-F]{64}$' | sed "s/.*/'&'/" | paste -sd' ')
[ -n "$keys" ] || { echo "aur-prepare: packaging/release-key.pub lists no key" >&2; exit 1; }
[ -f "$package.sha256.sig" ] || { echo "aur-prepare: $package.sha256.sig is not in dist/" >&2; exit 1; }
for name in wolf-ce-bin wolf-ce; do
    recipe="packaging/aur/$name/PKGBUILD"
    grep -q "^pkgver=$version\$" "$recipe" || { echo "aur-prepare: $recipe is not at $version" >&2; exit 1; }
    mkdir -p "$dest/$name"
    # a git tag is checked by git; the release's checksum file and its
    # signature are checked by the signature (prepare in the PKGBUILD).
    first=$([ "$name" = wolf-ce-bin ] && echo "'$sum' 'SKIP' 'SKIP'" || echo "'SKIP'")
    # sha256sums spans two lines in the recipe: the package's (or the git
    # source's), then the three files beside the PKGBUILD.
    awk -v first="$first" -v hooks="$hooks" -v keys="$keys" '
        /^sha256sums=\(/ { print "sha256sums=(" first; getline; print "            " hooks ")"; next }
        /^_releasekeys=\(\)$/ { print "_releasekeys=(" keys ")"; next }
        { print }' "$recipe" > "$dest/$name/PKGBUILD"
    for f in "${extras[@]}"; do cp -p "packaging/arch/$f" "$dest/$name/"; done
    if command -v makepkg >/dev/null; then
        (cd "$dest/$name" && makepkg --printsrcinfo > .SRCINFO)
    else
        echo "aur-prepare: makepkg is not here; run 'makepkg --printsrcinfo > .SRCINFO' in $dest/$name on Arch" >&2
    fi
done
echo "aur-prepare: wolf-ce-bin and wolf-ce $version are in $dest:"
(cd "$dest" && find . -type f | sort | sed 's/^\.\//  /')
if [ "$push" != --push ]; then
    echo "To publish them (the owner's step, with the owner's AUR account and SSH key):"
    echo "  tools/aur-prepare.sh $tag NEW-FOLDER --push"
    exit 0
fi
for name in wolf-ce-bin wolf-ce; do
    work="$dest/aur-$name"
    git clone -q "ssh://aur@aur.archlinux.org/$name.git" "$work"
    cp -p "$dest/$name/PKGBUILD" "$dest/$name/.SRCINFO" "$work/"
    for f in "${extras[@]}"; do cp -p "$dest/$name/$f" "$work/"; done
    (cd "$work" && git add PKGBUILD .SRCINFO "${extras[@]}" &&
        git -c user.email=7496388+wolfyrion@users.noreply.github.com commit -q -m "$name $version" && git push -q origin HEAD:master)
    echo "aur-prepare: $name $version pushed (https://aur.archlinux.org/packages/$name)"
done
