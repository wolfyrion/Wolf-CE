#!/usr/bin/env bash
# Console emulators on this PC, in a throwaway Podman container (nothing is
# installed on this system): RetroArch with its cores, plus the standalone
# emulators, and Wolf CE built here. Runs test/console_ram_gate.py there.
#
#   tools/check-emulators.sh [BUILD] [CORE...]   (default build/; evidence in BUILD/emulators)
set -euo pipefail
cd "$(dirname "$0")/.."
build=$(realpath "${1:-build}")
shift $(( $# > 0 ? 1 : 0 ))
only=(); [ $# -gt 0 ] && only=(--only "$@")
work="$build/emulators"
rm -rf "$work" && mkdir -p "$work/roms"
nice -n 19 podman build -q -t wolfce-emulators -f test/emulators/Containerfile test/emulators >/dev/null
cmake --install "$build" --prefix "$work/wolfce" >/dev/null
cp "$build/gui_guest_scan_smoke" "$work/wolfce/bin/"   # the Find Console RAM window, offscreen
# A build against the system's Keystone (no bundled copy) takes it along: the container has none.
for lib in $(ldd "$work/wolfce/bin/wolfce-cli" | awk '/libkeystone/ && $3 ~ /^\// {print $3}'); do
    [ -e "$work/wolfce/lib/$(basename "$lib")" ] || cp -L "$lib" "$work/wolfce/lib/"
done
python3 test/emulator_roms.py "$work/roms"
nice -n 19 podman run --rm --init --shm-size=4g --cap-add SYS_PTRACE -v "$PWD/test:/test:ro" -v "$work:/work" wolfce-emulators \
    python3 /test/console_ram_gate.py /work/wolfce/bin/wolfce-cli /work/roms --report /work/console-ram.json "${only[@]}"
