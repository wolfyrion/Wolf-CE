#!/usr/bin/env bash
# Run by tools/check-gui-asan.sh --game: Wolf CE built with ASan, on a
# private headless screen (gamescope + rootful Xwayland :8), starting a real
# game through --launch and opening its windows by name with Ctrl+K.
# Nothing appears on the desktop, and it works while the screen is locked.
# The game and Wolf CE get a throwaway settings folder, so the player's own
# settings and saves are not touched.
#   test/gui_asan/game.sh NAME -- game command...
# WAIT (seconds, default 75) is how long the game gets to load; ATTACH_NAME
# (a pgrep -f pattern) attaches to that process instead of the launched one.
set -u
name=$1; shift; [ "$1" = "--" ] && shift
W="$(cd "$(dirname "$0")/../.." && pwd)"
B=$W/build-asan-gui
XD=$W/test/gui_asan/xd.py
out=$B/asan-logs/game-$name; rm -rf "$out"; mkdir -p "$out"
export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
gamescope --backend headless -W 1920 -H 1080 -- Xwayland :8 -geometry 1920x1080 -noreset > "$out/gamescope.log" 2>&1 &
gs=$!
for i in $(seq 30); do xdpyinfo -display :8 >/dev/null 2>&1 && break; sleep 1; done
xdpyinfo -display :8 >/dev/null 2>&1 || { echo "no display :8"; kill $gs; exit 1; }
export XD_DISPLAY=:8
cfg=$(mktemp -d "$B/asan-home.XXXXXX")
( cd "$B" && env -u WAYLAND_DISPLAY DISPLAY=:8 QT_QPA_PLATFORM=xcb XDG_CONFIG_HOME="$cfg/config" XDG_CACHE_HOME="$cfg/cache" \
    TMPDIR="$cfg" ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:log_path="$out/asan" UBSAN_OPTIONS=print_stacktrace=1:log_path="$out/ubsan" \
    setsid ./wolfce --launch "$@" > "$out/wolfce.log" 2>&1 & )
sleep 5
wpid=$(pgrep -f "$B/wolfce --launch|^./wolfce --launch" | head -1)
echo "wolfce pid ${wpid:-none}"
# Wait for the game to load and Wolf CE to attach (it waits for 64 MiB).
sleep ${WAIT:-75}
# --launch starts Wolf CE hidden: a second start shows its window, which
# then gets the focus (there is no window manager on this screen).
( cd "$B" && env -u WAYLAND_DISPLAY DISPLAY=:8 QT_QPA_PLATFORM=xcb XDG_CONFIG_HOME="$cfg/config" XDG_CACHE_HOME="$cfg/cache" \
    TMPDIR="$cfg" ASAN_OPTIONS=detect_leaks=0 ./wolfce ${ATTACH_NAME:+--pid $(pgrep -f "$ATTACH_NAME" | head -1)} > "$out/second.log" 2>&1 )
sleep 4
python3 $XD "wins" > "$out/windows.txt" 2>&1
python3 $XD "place Wolf CE 0 0 1600 1000 ; raise Wolf CE ; sleep 1 ; shot $out/attached.png 0.5" 2>/dev/null
opened=0
for w in "Memory Viewer" "Memory Allocations" "Structure Spider" "Speedhack" "Lua Engine" "Lua Studio" \
         "Auto Assemble" "Overlay" "Group Scan Generator" "Dissect data/structures" "Pointer scan" \
         "Find static addresses" "Remember Bases for Repair" "Make Update-Proof Copy" "Check Table Compatibility" \
         "Appearance Finder" "Mono dissector" "C++ classes" "Game Profiles" "Unreal Engine browser" \
         "Godot browser" "Java classes" "RE Engine classes" "ELF Inspector" "PE Info" "Modding Guide" \
         "Settings" "Keyboard Shortcuts" "Code Filter" "Structure Compare"; do
    kill -0 "$wpid" 2>/dev/null || { echo "WOLFCE ENDED before: $w"; break; }
    python3 $XD "raise Wolf CE ; sleep 0.5 ; key ctrl+k ; sleep 0.6 ; type $w ; sleep 0.6 ; key Return ; sleep 6" 2>/dev/null
    safe=$(echo "$w" | tr ' /+' '___')
    python3 $XD "shot $out/$safe.png 0.5" 2>/dev/null
    # Close what opened (Escape for dialogs; other windows stay open).
    python3 $XD "key Escape ; sleep 1" 2>/dev/null
    opened=$((opened + 1))
done
alive=no; kill -0 "$wpid" 2>/dev/null && alive=yes
echo "opened $opened windows, wolfce alive: $alive"
reports=$(cat "$out"/asan.* "$out"/ubsan.* 2>/dev/null | grep -cE "ERROR: AddressSanitizer|runtime error:")
echo "sanitizer reports: $reports"
kill "$wpid" 2>/dev/null; sleep 3
pkill -P "$wpid" 2>/dev/null
kill $gs 2>/dev/null; sleep 2; kill -9 $gs 2>/dev/null
rm -rf "$cfg"
