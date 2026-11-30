#!/usr/bin/env bash
# Games on free and open-source engines, made for the test here, run in a
# throwaway Podman container with the engines' official downloads (nothing
# is installed on this system): Ren'Py from renpy.org (test/renpy_game_gate.py)
# and Arch Linux's engine packages (test/engines/Containerfile,
# test/engine_games_gate.py: Pygame, MonoGame from NuGet, FNA from its
# GitHub release, LÖVE, and Defold from its GitHub release's bob.jar), and
# Godot 4 and 3 from their GitHub releases (test/godot_gate.py).
#
#   tools/check-engines.sh [BUILD]     (default build/; downloads in BUILD/engines)
set -euo pipefail
cd "$(dirname "$0")/.."
build=$(realpath "${1:-build}")
work="$build/engines"
mkdir -p "$work/dl"
nice -n 19 podman build -q -t wolfce-bios-emulators -f test/emulators/bios/Containerfile test/emulators/bios >/dev/null
nice -n 19 podman build -q -t wolfce-engines -f test/engines/Containerfile test/engines >/dev/null
# Ren'Py 8 (Python 3) and Ren'Py 7 (Python 2), the last release of each.
renpys="8.6.1 7.8.7"
for renpy in $renpys; do
    [ -s "$work/dl/renpy-$renpy-sdk.tar.bz2" ] || curl -sSL --fail -o "$work/dl/renpy-$renpy-sdk.tar.bz2" "https://www.renpy.org/dl/$renpy/renpy-$renpy-sdk.tar.bz2"
    [ -d "$work/renpy-$renpy-sdk" ] || tar -C "$work" -xjf "$work/dl/renpy-$renpy-sdk.tar.bz2"
done
fna=26.11
[ -s "$work/dl/FNA-${fna/./}.zip" ] || curl -sSL --fail -o "$work/dl/FNA-${fna/./}.zip" "https://github.com/FNA-XNA/FNA/releases/download/$fna/FNA-${fna/./}.zip"
defold=1.14.1
[ -s "$work/dl/bob-$defold.jar" ] || curl -sSL --fail -o "$work/dl/bob-$defold.jar" "https://github.com/defold/defold/releases/download/$defold/bob.jar"
godot4=4.7.2 godot3=3.6.3
for zip in "$godot4-stable/Godot_v$godot4-stable_linux.x86_64.zip" "$godot3-stable/Godot_v$godot3-stable_linux_headless.64.zip"; do
    [ -s "$work/dl/${zip#*/}" ] || curl -sSL --fail -o "$work/dl/${zip#*/}" "https://github.com/godotengine/godot/releases/download/$zip"
done
zip="$godot4-stable/Godot_v$godot4-stable_mono_linux_x86_64.zip"
[ -s "$work/dl/${zip#*/}" ] || curl -sSL --fail -o "$work/dl/${zip#*/}" "https://github.com/godotengine/godot/releases/download/$zip"
mkdir -p "$work/godot"
unzip -oq "$work/dl/${zip#*/}" -d "$work/godot"
unzip -oq "$work/dl/Godot_v$godot4-stable_linux.x86_64.zip" -d "$work/godot"
unzip -oq "$work/dl/Godot_v$godot3-stable_linux_headless.64.zip" -d "$work/godot"
cmake --install "$build" --prefix "$work/wolfce" >/dev/null
cp "$build/gui_engines_smoke" "$work/wolfce/bin/"
nice -n 19 podman run --rm --init --cap-add SYS_PTRACE -v "$PWD/test:/test:ro" -v "$work:/work" wolfce-bios-emulators \
    python3 /test/renpy_game_gate.py /work/wolfce $(printf '/work/renpy-%s-sdk ' $renpys) --report /work/renpy.json
nice -n 19 podman run --rm --init --cap-add SYS_PTRACE -v "$PWD/test:/test:ro" -v "$work:/work" \
    -e WOLFCE_GODOT_MONO="/work/godot/Godot_v$godot4-stable_mono_linux_x86_64/Godot_v$godot4-stable_mono_linux.x86_64" \
    wolfce-engines python3 /test/engine_games_gate.py /work/wolfce --report /work/engine-games.json
cp "$build/gui_godot_smoke" "$work/wolfce/bin/"
nice -n 19 podman run --rm --init --cap-add SYS_PTRACE -v "$PWD/test:/test:ro" -v "$work:/work" \
    -e LD_LIBRARY_PATH=/work/wolfce/lib:/work/wolfce/lib64 \
    -e WOLFCE_GODOT="/work/godot/Godot_v$godot4-stable_linux.x86_64" \
    -e WOLFCE_GODOT3="/work/godot/Godot_v$godot3-stable_linux_headless.64" \
    wolfce-engines python3 /test/godot_gate.py /work/wolfce/bin
