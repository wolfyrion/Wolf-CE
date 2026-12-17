#!/bin/bash
# The AppImage's build system: Ubuntu 22.04, the oldest Ubuntu LTS still in
# standard support (glibc 2.35), so the AppImage runs there and on anything
# newer. Its gcc 11 and Qt 6.2 are too old for Wolf CE: gcc 13 comes from the
# toolchain PPA and Qt from Qt's own binaries (built on an older system still).
# Run as root in a fresh ubuntu:22.04 container (the release's appimage-base
# job). QT_VERSION picks the Qt; it is installed in /opt/qt.
set -euo pipefail
QT_VERSION="${QT_VERSION:-6.8.3}"
export DEBIAN_FRONTEND=noninteractive
apt_get() { apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 "$@"; }
apt_get update -qq
apt_get install -y -qq --no-install-recommends software-properties-common gpg-agent ca-certificates > /dev/null
add-apt-repository -y ppa:ubuntu-toolchain-r/test > /dev/null
apt_get update -qq
apt_get install -y -qq --no-install-recommends \
    gcc-13 g++-13 gcc-13-multilib g++-13-multilib gcc-multilib g++-multilib \
    cmake ninja-build make git file wget curl xz-utils zstd binutils python3 python3-pip pkg-config \
    zlib1g-dev libdw-dev libelf-dev libasound2-dev libsoundtouch-dev libssl-dev libvulkan-dev \
    libgl1-mesa-dev libegl1-mesa-dev libxkbcommon-dev libxkbcommon-x11-0 libfontconfig1 libfreetype6 libdbus-1-3 \
    libxcb1 libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 \
    libxcb-shape0 libxcb-xinerama0 libxcb-xkb1 libxcb-sync1 libxcb-xfixes0 libx11-xcb1 \
    libwayland-client0 libwayland-cursor0 libwayland-egl1 \
    openjdk-17-jdk-headless libfuse2 desktop-file-utils xvfb xauth x11-utils > /dev/null
pip3 install -q 'aqtinstall==3.2.1'
aqt install-qt -O /opt/qt linux desktop "$QT_VERSION" linux_gcc_64 > /dev/null
test -x "/opt/qt/$QT_VERSION/gcc_64/bin/qmake"
test -f "/opt/qt/$QT_VERSION/gcc_64/plugins/platforms/libqwayland-generic.so"
echo "gcc $(gcc-13 -dumpfullversion), Qt $QT_VERSION in /opt/qt/$QT_VERSION/gcc_64"
