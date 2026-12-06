#!/usr/bin/env bash
# Tries the AUR packages of a release in a fresh Arch Linux container
# (podman): wolf-ce-bin installed, updated without and with the ptrace
# capability (kept only when it was there), removed, and refused when the
# release's checksum file is not signed by the publisher; with --source also
# wolf-ce built from the release's tag (the repository's own copy of it).
# Nothing is published. The release's package is read from dist/.
#
#   tools/check-aur.sh vX.Y.Z [--source]
set -euo pipefail
cd "$(dirname "$0")/.."
tag="${1:?usage: tools/check-aur.sh vX.Y.Z [--source]}"
version="${tag#v}"
work=$(mktemp -d "${TMPDIR:-/tmp}/check-aur.XXXXXX")
trap 'rm -rf "$work"' EXIT
tools/aur-prepare.sh "$tag" "$work/aur" > /dev/null
mkdir "$work/test"
cp "dist/wolf-ce-$version-1-x86_64.pkg.tar.zst"{,.sha256,.sha256.sig} test/aur/container.sh "$work/test/"
nice -n 19 podman run --rm -e VERSION="$version" -e SOURCE="$([ "${2:-}" = --source ] && echo 1 || echo 0)" \
    -v "$work/aur:/aur:ro" -v "$work/test:/test:ro" -v "$PWD:/src:ro" \
    docker.io/library/archlinux:base-devel /test/container.sh
