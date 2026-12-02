#!/usr/bin/env bash
# Wolf CE's cheat keys on desktops other than GNOME, in throwaway containers:
#   tools/check-desktops.sh [build dir] [x11 sway kde hyprland]
# Installs the build into a temporary folder and runs test/desktops/<name>.sh
# in a fresh Arch Linux container for each desktop (podman, about two
# minutes each, mostly package downloads). Each script presses the overlay's
# key from outside Wolf CE and reads the result from its settings file.
#
# Checked this way: plain X11 (key grabs), Sway (no shortcuts service: keys
# bound in Sway's config to "wolfce --press"), and KDE Plasma and Hyprland
# through their shortcuts portals. KWin and Hyprland need a graphics card:
# the container gets the host's first render node with a Mesa driver (Intel,
# AMD; NVIDIA's own driver has none in the container) and its card node, used
# only for drawing off screen. Without one those two are skipped.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
build="${1:-$root/build}"
[[ -x "$build/wolfce" ]] || { echo "check-desktops: no wolfce in $build (build first)" >&2; exit 2; }
shift || true
desktops=("$@"); [[ ${#desktops[@]} -gt 0 ]] || desktops=(x11 sway kde hyprland)
command -v podman >/dev/null || { echo "check-desktops: podman is needed" >&2; exit 2; }
prefix="$(mktemp -d "${TMPDIR:-/tmp}/wolfce-desktops.XXXXXX")"
trap 'rm -rf "$prefix"' EXIT
cmake --install "$build" --prefix "$prefix" >/dev/null
chmod 755 "$prefix"   # Hyprland's test runs Wolf CE as a user of the container
# A render node with a Mesa driver, and the card node of the same device.
gpu=()
for node in /dev/dri/renderD*; do
    [[ -e $node ]] || continue
    dev="/sys/class/drm/$(basename "$node")/device"
    driver="$(basename "$(readlink -f "$dev/driver")")"
    [[ $driver == nvidia ]] && continue
    gpu=(--device "$node")
    for card in "$dev"/drm/card*; do [[ -e $card ]] && gpu+=(--device "/dev/dri/$(basename "$card")"); done
    break
done
failed=0
for desktop in "${desktops[@]}"; do
    script="$root/test/desktops/$desktop.sh"
    [[ -f "$script" ]] || { echo "check-desktops: no script for $desktop" >&2; failed=1; continue; }
    echo "== $desktop"
    devices=()
    if [[ $desktop == kde || $desktop == hyprland ]]; then
        [[ ${#gpu[@]} -gt 0 ]] || { echo "check-desktops: $desktop skipped (no render node with a Mesa driver)"; continue; }
        devices=("${gpu[@]}")
    fi
    if ! podman run --rm --cap-add=SYS_PTRACE "${devices[@]}" -v "$prefix:/inst:ro" -v "$root/test/desktops:/desk:ro" \
            docker.io/library/archlinux:latest sh "/desk/$desktop.sh"; then
        failed=1
    fi
done
[[ $failed == 0 ]] && echo "check-desktops: all passed" || echo "check-desktops: FAILED"
exit $failed
