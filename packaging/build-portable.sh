#!/bin/bash
# Build a portable x86-64 AppImage inside an Ubuntu 24.04 container.
#
# The host may have libraries built for a newer CPU level (CachyOS x86-64-v3
# repos use AVX2) and a very new glibc. An AppImage bundles the libraries it
# was built with, so it is built here against Ubuntu 24.04, whose packages
# target baseline x86-64: it runs on any 64-bit Intel or AMD CPU, on
# distributions with glibc 2.39 or newer. GCC 13 there is the oldest that
# has std::format. The release builds its AppImage on Ubuntu 22.04 instead
# (the appimage-base job of release.yml), so it runs from glibc 2.35.
#
# Usage: packaging/build-portable.sh            (needs podman or docker)
# Output in dist/:
#   WolfCE-<version>-x86_64.AppImage             single-file app
#   WolfCE-<version>-x86_64/                     portable folder (run ./wolf-ce)
#   WolfCE-<version>-x86_64-portable.tar.gz      the folder, packed
#   SHA256SUMS
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENGINE="${CONTAINER_ENGINE:-$(command -v podman || command -v docker || true)}"
[ -n "$ENGINE" ] || { echo "podman or docker is required" >&2; exit 1; }
JOBS="${CECORE_BUILD_JOBS:-$(nproc)}"
mkdir -p "$ROOT/dist"
# Rootless podman maps container root to the calling user already; rootful
# docker needs the outputs handed back to the caller.
CHOWN_TO=""
case "$(basename "$ENGINE")" in docker*) CHOWN_TO="$(id -u):$(id -g)";; esac

"$ENGINE" run --rm \
    -v "$ROOT:/src:ro,z" \
    -v "$ROOT/dist:/out:z" \
    -e CECORE_BUILD_JOBS="$JOBS" \
    -e CHOWN_TO="$CHOWN_TO" \
    docker.io/library/ubuntu:24.04 bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=3 update -qq
apt-get -o Acquire::Retries=3 install -y -qq --no-install-recommends \
    build-essential gcc-multilib g++-multilib cmake ninja-build git ca-certificates wget file \
    qt6-base-dev qt6-tools-dev qt6-l10n-tools qmake6 libqt6opengl6-dev qt6-wayland \
    libcapstone-dev zlib1g-dev libdw-dev libasound2-dev libsoundtouch-dev \
    libssl-dev libgl-dev libvulkan-dev libx11-dev libxext-dev python3 \
    libfuse2t64 squashfs-tools desktop-file-utils > /dev/null

# Copy the source without the host build tree, then build there.
mkdir -p /work
tar -C /src --exclude=./build --exclude=./dist --exclude=./build-* --exclude=./CheatEngineLinux771 --exclude=./PINCE-master --exclude=./PINCE-master.zip -cf - . | tar -C /work -xf -
cd /work
bash packaging/build-appimage.sh

src=$(ls build/WolfCE-*-x86_64.AppImage)
version=$(basename "$src" | sed -E "s/WolfCE-(.*)-x86_64.AppImage/\1/")
name="WolfCE-$version-x86_64"
cd /out
rm -rf "$name" "$name.AppImage" "$name-portable.tar.gz" SHA256SUMS
cp "/work/$src" "$name.AppImage"
# The portable folder: the same files the AppImage packs, run through AppRun.
bash /work/packaging/make-portable.sh "$name.AppImage" /out > /dev/null
tar -xzf "$name-portable.tar.gz"
sha256sum "$name.AppImage" "$name-portable.tar.gz" > SHA256SUMS
[ -n "$CHOWN_TO" ] && chown -R "$CHOWN_TO" "$name" "$name.AppImage" "$name-portable.tar.gz" SHA256SUMS
echo "Portable outputs in dist/: $name.AppImage, $name/, $name-portable.tar.gz"
'
