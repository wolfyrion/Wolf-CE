#!/usr/bin/env bash
# Run the libFuzzer harnesses (fuzz/README.md).
# Usage: tools/fuzz.sh BUILD_DIR [SECONDS] [HARNESS...]   (no harness: every fuzz_* in BUILD_DIR)
set -euo pipefail
build="${1:?usage: tools/fuzz.sh BUILD_DIR [SECONDS] [HARNESS...]}"
seconds="${2:-60}"
shift $(( $# > 1 ? 2 : 1 ))
cd "$(dirname "$0")/.."
harnesses=("$@")
# By default every harness the build made (CECORE_FUZZERS in CMakeLists.txt),
# so a new one is never left out.
if [ ${#harnesses[@]} -eq 0 ]; then
    for binary in "$build"/fuzz_*; do
        [ -x "$binary" ] && [ -f "$binary" ] && harnesses+=("${binary##*/fuzz_}")
    done
    [ ${#harnesses[@]} -gt 0 ] || { echo "no fuzz_* harnesses in $build: build the fuzzers target"; exit 2; }
fi
failed=0
for name in "${harnesses[@]}"; do
    binary="$build/fuzz_$name"
    [ -x "$binary" ] || { echo "missing $binary: build the fuzzers target"; exit 2; }
    corpus="$build/corpus/$name"
    mkdir -p "$corpus"
    cp -n fuzz/corpus/"$name"/* "$corpus"/ 2>/dev/null || true
    case "$name" in
        wce|json) [ -f "$corpus/sample.wce" ] || "$build/wolfce-cli" table-convert fuzz/corpus/cheat_table/table.CT "$corpus/sample.wce" > /dev/null 2>&1 || true ;;
    esac
    echo "== fuzz_$name for ${seconds}s"
    # -rss_limit_mb: a reader may use memory, but not without bound.
    # A harness that has finished ("Done N runs") but does not exit is ended
    # after three more minutes, so one stuck exit does not hold up the rest
    # (fuzz_ceserver_thread sat in its exit for half an hour on a desktop
    # with ptrace_scope 1). Its runs still count; it is reported.
    log="$(mktemp)"
    status=0
    (cd "$build" && timeout --signal=KILL "$((seconds + 180))" "./fuzz_$name" -max_total_time="$seconds" \
            -rss_limit_mb=2048 -timeout=10 -print_final_stats=1 "corpus/$name") 2>&1 | tee "$log" || status=$?
    if [ "$status" = 137 ] && grep -aq "^Done [0-9]* runs" "$log"; then
        echo "fuzz_$name finished its runs but did not exit; ended"
    elif [ "$status" != 0 ]; then
        echo "fuzz_$name FAILED"
        failed=1
    fi
    rm -f "$log"
done
exit $failed
