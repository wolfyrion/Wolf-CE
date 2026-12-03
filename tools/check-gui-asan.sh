#!/usr/bin/env bash
# Wolf CE's GUI under AddressSanitizer and UBSan, to catch use-after-free
# and similar bugs (2.2.11's game chip and 2.2.12's Appearance Finder
# crashes were both memory used after it was freed):
#   tools/check-gui-asan.sh [--game NAME -- command...]
# 1. builds build-asan-gui (-DCECORE_SANITIZE=ON) with the GUI smoke tests
#    and Wolf CE itself, at low priority;
# 2. runs every gui_*_smoke offscreen, one after another;
# 3. runs the screenshot walk (every window, menu and dialog, about 310)
#    with its temporary files in the build folder and a 4 GiB guard;
# 4. with --game, starts that game through Wolf CE on a private headless
#    screen and opens about 30 windows by name (test/gui_asan/game.sh).
# It fails on any sanitizer report. A smoke test's own check may fail only
# under ASan (a search of the test program's own memory, which the
# sanitizer's reserved memory hides, or a deadline): those are listed, not
# failed on. Logs: build-asan-gui/asan-logs/. About an hour, mostly the build.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
B="$root/build-asan-gui"
game=()
if [[ "${1:-}" == "--game" ]]; then shift; game=("$@"); fi
cmake -S "$root" -B "$B" -DCMAKE_BUILD_TYPE=Debug -DCECORE_SANITIZE=ON > /dev/null || exit 2
mapfile -t smokes < <(grep -oE "add_executable\(gui_[a-z_]+_smoke" "$root/CMakeLists.txt" | sed 's/add_executable(//' | sort -u)
echo "== building ${#smokes[@]} smoke tests and wolfce with ASan"
nice -n 19 cmake --build "$B" -j"$(nproc)" --target "${smokes[@]}" wolfce > "$B/build-asan.log" 2>&1 ||
    { tail -20 "$B/build-asan.log"; exit 2; }
logs="$B/asan-logs"; mkdir -p "$logs"
export ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1
export QT_QPA_PLATFORM=offscreen WOLFCE_SMOKE_DEADLINE_SCALE=10
reports=0
count() { grep -cE "ERROR: AddressSanitizer|runtime error:" "$@" 2>/dev/null | awk -F: '{s+=$NF} END {print s+0}'; }
# Runs one test with its temporary files in the build folder, stopped
# when they pass 4 GiB: under ASan a search of the test's own memory meets
# the sanitizer's reserved terabytes, and Qt's temporary folder is in RAM.
guarded() {   # seconds log command...
    local seconds=$1 log=$2; shift 2
    rm -rf "$B/asan-tmp"; mkdir -p "$B/asan-tmp"
    ( cd "$B" && TMPDIR="$B/asan-tmp" exec timeout "$seconds" "$@" > "$log" 2>&1 ) &
    local pid=$!
    while kill -0 $pid 2>/dev/null; do
        if (( $(du -sm "$B/asan-tmp" | cut -f1) > 4096 )); then
            echo "  GUARD: $1 wrote over 4 GiB of temporary files; stopped"
            pkill -9 -P $pid; kill -9 $pid; guard=$((guard + 1)); break
        fi
        sleep 5
    done
    wait $pid; local rc=$?
    rm -rf "$B/asan-tmp"
    return $rc
}
guard=0
echo "== smoke tests"
for t in "${smokes[@]}"; do
    [[ -x "$B/$t" ]] || continue
    guarded 600 "$logs/$t.log" "./$t"; rc=$?   # 124: out of time (slower under ASan)
    n=$(count "$logs/$t.log"); reports=$((reports + n))
    printf '  %-28s exit %-3s sanitizer reports %s\n' "$t" "$rc" "$n"
done
echo "== screenshot walk"
rm -rf "$B/asan-shots"; mkdir -p "$B/asan-shots"
guarded 3600 "$logs/screenshots.log" ./gui_lifecycle_smoke --screenshots asan-shots; rc=$?
n=$(count "$logs/screenshots.log"); reports=$((reports + n))
echo "  exit $rc, $(ls "$B/asan-shots" | wc -l) pictures, sanitizer reports $n"
if (( ${#game[@]} )); then
    echo "== game: ${game[*]}"
    bash "$root/test/gui_asan/game.sh" "${game[@]}" | sed 's/^/  /'
    n=$(count "$logs"/game-*/asan.* "$logs"/game-*/ubsan.*); reports=$((reports + n))
fi
if (( reports || guard )); then echo "check-gui-asan: FAILED ($reports sanitizer reports, $guard stopped by the guard; logs in $logs)"; exit 1; fi
echo "check-gui-asan: no sanitizer report"
