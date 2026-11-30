#!/usr/bin/env bash
# Wolf CE's cheat keys on desktops other than GNOME, in throwaway containers:
#   tools/check-desktops.sh [build dir] [x11 sway]
# Installs the build into a temporary folder and runs test/desktops/<name>.sh
# in a fresh Arch Linux container for each desktop (podman, about two
# minutes each, mostly package downloads). Each script presses the overlay's
# key from outside Wolf CE and reads the result from its settings file.
#
# Checked this way: plain X11 (key grabs) and Sway (no shortcuts service:
# keys bound in Sway's config to "wolfce --press"). KDE Plasma and Hyprland
# use the same shortcuts portal as GNOME; their compositors do not start in
# a container without a graphics card, so they are not covered here.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
build="${1:-$root/build}"
[[ -x "$build/wolfce" ]] || { echo "check-desktops: no wolfce in $build (build first)" >&2; exit 2; }
shift || true
desktops=("$@"); [[ ${#desktops[@]} -gt 0 ]] || desktops=(x11 sway)
command -v podman >/dev/null || { echo "check-desktops: podman is needed" >&2; exit 2; }
prefix="$(mktemp -d "${TMPDIR:-/tmp}/wolfce-desktops.XXXXXX")"
trap 'rm -rf "$prefix"' EXIT
cmake --install "$build" --prefix "$prefix" >/dev/null
failed=0
for desktop in "${desktops[@]}"; do
    script="$root/test/desktops/$desktop.sh"
    [[ -f "$script" ]] || { echo "check-desktops: no script for $desktop" >&2; failed=1; continue; }
    echo "== $desktop"
    if ! podman run --rm --cap-add=SYS_PTRACE -v "$prefix:/inst:ro" -v "$root/test/desktops:/desk:ro" \
            docker.io/library/archlinux:latest sh "/desk/$desktop.sh"; then
        failed=1
    fi
done
[[ $failed == 0 ]] && echo "check-desktops: all passed" || echo "check-desktops: FAILED"
exit $failed
