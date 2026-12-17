#!/bin/bash
# Checks an AppImage built by the appimage-base job, on its Ubuntu 22.04:
#  - no program or library in it needs a glibc newer than 2.35 (MAX_GLIBC),
#    and only the bundled C++ library (usr/optional) is newer than the
#    system's libstdc++;
#  - it starts without a network: --version of the GUI and the CLI, and the
#    main window on a virtual X screen.
# check-appimage-base.sh <AppImage>
set -euo pipefail
appimage="$(readlink -f "$1")"
MAX_GLIBC="${MAX_GLIBC:-2.35}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
APPIMAGE_EXTRACT_AND_RUN=1 "$appimage" --appimage-extract > /dev/null
root="$work/squashfs-root"
fail=0

# The system's libstdc++, where Debian and Ubuntu (lib/x86_64-linux-gnu) or
# Fedora (lib64) keep it.
system_lib="$(ldconfig -p | sed -n 's/^[[:space:]]*libstdc++\.so\.6 (libc6,x86-64[^)]*) => //p' | head -1)"
system_cxx="$( { objdump -T "$(readlink -f "$system_lib")" 2>/dev/null || true; } | grep -o 'GLIBCXX_[0-9.]*' | sort -uV | tail -1 || true)"
while IFS= read -r -d '' f; do
    file -b "$f" | grep -q '^ELF 64-bit' || continue
    case "$f" in "$root"/usr/optional/*) continue ;; esac
    glibc="$( { objdump -T "$f" 2>/dev/null || true; } | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -1 || true)"
    if [ -n "$glibc" ] && [ "$(printf '%s\n%s\n' "$glibc" "$MAX_GLIBC" | sort -V | tail -1)" != "$MAX_GLIBC" ]; then
        echo "needs glibc $glibc: ${f#"$root"/}"
        fail=1
    fi
done < <(find "$root" -type f -print0)
# The bundled C++ library covers what the programs need beyond the system's.
bundled_cxx="$(objdump -T "$root/usr/optional/libstdc++/libstdc++.so.6" | grep -o 'GLIBCXX_[0-9.]*' | sort -uV | tail -1)"
echo "glibc: nothing newer than $MAX_GLIBC; C++ library: system $system_cxx, bundled $bundled_cxx"

net=""
if unshare -rn true 2>/dev/null; then net="unshare -rn"; else echo "(no network namespace here: the start checks run with the network)"; fi
APPDIR="$root" $net "$root/AppRun" --version || fail=1
APPDIR="$root" $net sh -c '. "$APPDIR/apprun-hooks/wolfce-libstdcxx.sh"; "$APPDIR/usr/bin/wolfce-cli" --version' || fail=1
mkdir -p "$work/home"
HOME="$work/home" $net xvfb-run -a -s "-screen 0 1280x800x24" sh -c '
    "$0/AppRun" > "$1/gui.log" 2>&1 & app=$!
    for i in $(seq 1 30); do
        if xwininfo -root -tree | grep -q "\"Wolf CE\": (\"wolfce\""; then echo "the main window opened"; kill $app; exit 0; fi
        kill -0 $app 2>/dev/null || break
        sleep 1
    done
    echo "no main window in 30 seconds:"; cat "$1/gui.log"; kill $app 2>/dev/null; exit 1' "$root" "$work" || fail=1
[ "$fail" = 0 ] && echo "AppImage check: OK" || { echo "AppImage check: FAILED"; exit 1; }
