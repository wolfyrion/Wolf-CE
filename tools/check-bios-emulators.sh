#!/usr/bin/env bash
# The emulators of consoles that need a BIOS or firmware (DuckStation, PCSX2,
# RPCS3, Dolphin, Cemu, xemu, Azahar, Eden), in a throwaway Podman
# container: their official Linux builds are downloaded into BUILD and
# unpacked there (nothing is installed on this system), and started without
# any BIOS, firmware, keys or games. Runs test/bios_emulator_gate.py.
#
#   tools/check-bios-emulators.sh [BUILD] [emulator...]   (default build/; evidence in BUILD/bios-emulators)
set -euo pipefail
cd "$(dirname "$0")/.."
build=$(realpath "${1:-build}")
shift || true
work="$build/bios-emulators"
mkdir -p "$work/dl" "$work/programs"
nice -n 19 podman build -q -t wolfce-bios-emulators -f test/emulators/bios/Containerfile test/emulators/bios >/dev/null
fetch() {   # url file
    [ -s "$work/dl/$2" ] || curl -sSL --fail -o "$work/dl/$2" "$1"
}
latest() {   # owner/repo asset-pattern
    gh api "repos/$1/releases/latest" --jq ".assets[] | select(.name|test(\"$2\")) | .browser_download_url" | head -1
}
fetch "https://github.com/stenzek/duckstation/releases/download/latest/DuckStation-x64.AppImage" duckstation.AppImage
fetch "$(latest PCSX2/pcsx2 'linux-appimage-x64-Qt.AppImage$')" pcsx2.AppImage
fetch "$(latest RPCS3/rpcs3-binaries-linux 'linux64.AppImage$')" rpcs3.AppImage
fetch "$(latest cemu-project/Cemu 'x86_64.AppImage$')" cemu.AppImage
fetch "$(latest xemu-project/xemu '^xemu-[0-9.]+-x86_64.AppImage$')" xemu.AppImage
fetch "$(latest azahar-emu/azahar '^azahar.AppImage$')" azahar.AppImage
eden=$(curl -sS --max-time 30 "https://git.eden-emu.dev/api/v1/repos/eden-emu/eden/releases?limit=1" |
       python3 -I -c "import sys,json;print([a['browser_download_url'] for a in json.load(sys.stdin)[0]['assets'] if a['name'].endswith('amd64-gcc-standard.AppImage')][0])")
fetch "$eden" eden.AppImage
# Unpacked inside the container: an AppImage unpacks itself, which runs its code.
nice -n 19 podman run --rm -v "$work:/emu" wolfce-bios-emulators bash -c '
    cd /emu
    for a in duckstation pcsx2 rpcs3 cemu xemu azahar eden; do
        [ -e "x-$a" ] && continue
        rm -rf squashfs-root AppDir
        cp "dl/$a.AppImage" /tmp/app && chmod +x /tmp/app && /tmp/app --appimage-extract >/dev/null 2>&1 || true
        if [ -L squashfs-root ]; then t=$(readlink squashfs-root); rm squashfs-root; mv "$t" "x-$a"; else mv squashfs-root "x-$a"; fi
    done'
cmake --install "$build" --prefix "$work/wolfce" >/dev/null
python3 test/bios_emulator_programs.py "$work/programs"
nice -n 19 podman run --rm --init --shm-size=2g --cap-add SYS_PTRACE -v "$PWD/test:/test:ro" -v "$work:/work" wolfce-bios-emulators \
    python3 /test/bios_emulator_gate.py /work/wolfce/bin/wolfce-cli /work /work/programs --report /work/bios-emulators.json ${*:+--only "$@"}
