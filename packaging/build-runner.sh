#!/bin/sh
# Build the trainer runner (runner/) on its own, with the compiler of the
# system this runs on. The release builds it on an older distribution, so
# program trainers run wherever its glibc or a newer one is (Ubuntu 22.04,
# Debian 12, SteamOS), and puts that one runner in both the .deb and the
# AppImage. It needs only libc at run time.
# Usage: packaging/build-runner.sh OUTPUT
set -eu
out="${1:?usage: build-runner.sh OUTPUT}"
cd "$(dirname "$0")/.."
${CXX:-g++} -std=c++20 -O2 -Wall -Wextra -I. \
    runner/wolfce_trainer_runner.cpp core/trainer_data.cpp core/json.cpp \
    -ldl -static-libstdc++ -static-libgcc -s -o "$out"
echo "Built $out (glibc needed: $(objdump -T "$out" | grep -o 'GLIBC_[0-9.]*' | sort -V | tail -1))"
