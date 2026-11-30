#!/usr/bin/env bash
# The weekly unattended check (docs/LOCAL_CI.md): a fresh copy of origin/main
# goes through every CI job, the fuzzers and the console emulator gate, at the
# lowest CPU and disk priority, and the result is kept with its logs.
#
#   tools/weekly-ci.sh run            run it now
#   tools/weekly-ci.sh install        a systemd user timer: Sundays 04:00, or at
#                                     the next start when the PC was off then
#   tools/weekly-ci.sh uninstall      remove the timer
#   tools/weekly-ci.sh last           the last run's summary
#
# Settings (environment): WOLFCE_WEEKLY_FUZZ_SECONDS (per harness, default 300),
# WOLFCE_CI_JOBS (jobs at once, default 2), WOLFCE_WEEKLY_HOME (default
# ~/.cache/wolfce-ci/weekly; the last four runs are kept).
set -uo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
home="${WOLFCE_WEEKLY_HOME:-${XDG_CACHE_HOME:-$HOME/.cache}/wolfce-ci/weekly}"
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"

install_timer() {
    mkdir -p "$unit_dir"
    cat > "$unit_dir/wolfce-weekly-ci.service" <<EOF
[Unit]
Description=Wolf CE weekly CI, fuzzing and emulator checks

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
CPUWeight=10
ExecStart=$repo/tools/weekly-ci.sh run
EOF
    cat > "$unit_dir/wolfce-weekly-ci.timer" <<EOF
[Unit]
Description=Wolf CE weekly CI

[Timer]
OnCalendar=Sun 04:00
Persistent=true
RandomizedDelaySec=15min

[Install]
WantedBy=timers.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now wolfce-weekly-ci.timer
    systemctl --user list-timers wolfce-weekly-ci.timer --no-pager
}

uninstall_timer() {
    systemctl --user disable --now wolfce-weekly-ci.timer 2>/dev/null
    rm -f "$unit_dir/wolfce-weekly-ci.service" "$unit_dir/wolfce-weekly-ci.timer"
    systemctl --user daemon-reload
}

run() {
    local stamp out src status=0
    stamp=$(date +%Y-%m-%d_%H%M)
    out="$home/$stamp"
    src="$home/src"
    mkdir -p "$out"
    exec > >(tee "$out/run.log") 2>&1
    echo "Wolf CE weekly check, $stamp"
    # A fresh copy of what is on GitHub, never the working tree in use.
    local url
    url=$(git -C "$repo" remote get-url origin)
    rm -rf "$src"
    if ! git clone -q --depth 1 --branch main "$url" "$src"; then
        echo "RESULT clone FAILED"; status=1
    else
        echo "revision $(git -C "$src" rev-parse --short HEAD)"
        step() {
            local name=$1; shift
            echo "== $name"
            if "$@" > "$out/$name.log" 2>&1; then echo "RESULT $name passed"
            else echo "RESULT $name FAILED (see $out/$name.log)"; status=1; fi
        }
        export WOLFCE_CI_JOBS="${WOLFCE_CI_JOBS:-2}"
        # Its own act caches: a cache from the working tree's runs holds CMake
        # build folders made for that path, which CMake refuses here.
        export WOLFCE_CI_HOME="$home/ci"
        step ci-full bash -c "echo n | '$src/tools/ci-local.sh' full"
        step fuzz-build bash -c "cmake -S '$src' -B '$src/build-fuzz' -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
            -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCECORE_FUZZ=ON && \
            cmake --build '$src/build-fuzz' -j$(( $(nproc) / 2 )) --target fuzzers"
        step fuzz "$src/tools/fuzz.sh" "$src/build-fuzz" "${WOLFCE_WEEKLY_FUZZ_SECONDS:-300}"
        # New crash inputs are kept with the run.
        find "$src/build-fuzz" -maxdepth 1 -name 'crash-*' -o -maxdepth 1 -name 'oom-*' -o -maxdepth 1 -name 'timeout-*' |
            xargs -r cp -t "$out/" 2>/dev/null
        step emulators-build bash -c "cmake -S '$src' -B '$src/build' -G Ninja -DCMAKE_BUILD_TYPE=Release && \
            cmake --build '$src/build' -j$(( $(nproc) / 2 ))"
        step emulators "$src/tools/check-emulators.sh" "$src/build"
        cp "$src/build/emulators/console-ram.json" "$out/" 2>/dev/null
    fi
    grep '^RESULT' "$out/run.log" > "$out/summary.txt"
    [ $status = 0 ] && echo "ALL PASSED" >> "$out/summary.txt" || echo "SOME FAILED" >> "$out/summary.txt"
    tail -1 "$out/summary.txt"
    command -v notify-send >/dev/null && notify-send "Wolf CE weekly check" "$(tail -1 "$out/summary.txt") ($stamp)" 2>/dev/null
    rm -rf "$src"
    # Keep the last four runs.
    ls -1d "$home"/20* 2>/dev/null | head -n -4 | xargs -r rm -rf
    return $status
}

case "${1:-}" in
    run) run ;;
    install) install_timer ;;
    uninstall) uninstall_timer ;;
    last) d=$(ls -1d "$home"/20* 2>/dev/null | tail -1); [ -n "$d" ] && cat "$d/summary.txt" || echo "no run yet" ;;
    *) sed -n '2,15p' "$0"; exit 2 ;;
esac
