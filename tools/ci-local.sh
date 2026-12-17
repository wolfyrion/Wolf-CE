#!/usr/bin/env bash
# Wolf CE's CI on this PC: the GitHub workflows in .github/workflows run here,
# with act, in throwaway rootless Podman containers. Nothing is installed on
# this system and no job can see your own processes, games or Wine prefixes.
#
#   tools/ci-local.sh doctor          what is installed and what is missing
#   tools/ci-local.sh quick           build and unit tests on this system (minutes)
#   tools/ci-local.sh full            every CI job in containers (build.yml)
#   tools/ci-local.sh job <name>...   only some jobs (see: tools/ci-local.sh list)
#   tools/ci-local.sh list            the jobs act can run
#   tools/ci-local.sh release <tag>   test and build a release, then upload it with gh
#                                     (--reuse: publish the last run's files; --yes: no question)
#   tools/ci-local.sh install-hook    run "quick" before every git push
#
# Settings (environment): WOLFCE_CI_JOBS (jobs at once, default from CPUs and
# memory), WOLFCE_CI_HOME (logs, caches; default ~/.cache/wolfce-ci),
# WOLFCE_CI_ACT_ARGS (more act options, split on spaces), WOLFCE_CI_ENGINE=docker
# (Docker instead of Podman).
# More: docs/LOCAL_CI.md
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
home="${WOLFCE_CI_HOME:-${XDG_CACHE_HOME:-$HOME/.cache}/wolfce-ci}"
image="ghcr.io/catthehacker/ubuntu:act-24.04"
mkdir -p "$home/logs"

say()  { printf '\033[1m%s\033[0m\n' "$*"; }
warn() { printf '\033[33m%s\033[0m\n' "$*" >&2; }
die()  { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }
have() { command -v "$1" > /dev/null 2>&1; }

cpus() { nproc; }
mem_gb() { awk '/^MemTotal:/ { print int($2 / 1048576) }' /proc/meminfo; }

# Jobs at once: each one builds with every CPU, so a few are enough; a
# Qt build wants about 6 GB at full width.
default_jobs() {
    local by_cpu=$(( $(cpus) / 8 )) by_mem=$(( $(mem_gb) / 12 )) n
    n=$(( by_cpu < by_mem ? by_cpu : by_mem ))
    (( n < 1 )) && n=1
    (( n > 6 )) && n=6
    echo "$n"
}

doctor() {
    local bad=0
    say "Wolf CE local CI: checking this system"
    printf '  CPUs %s, memory %s GB, jobs at once %s\n' "$(cpus)" "$(mem_gb)" "${WOLFCE_CI_JOBS:-$(default_jobs)}"
    if have podman; then echo "  podman: $(podman --version)"
    elif have docker; then echo "  podman: missing; Docker will be used instead ($(docker --version))"
    else echo "  podman: MISSING  (sudo pacman -S podman)"; bad=1; fi
    if have act; then echo "  act: $(act --version)"; else echo "  act: MISSING  (sudo pacman -S act)"; bad=1; fi
    if have gh; then
        if gh auth status > /dev/null 2>&1; then echo "  gh: signed in (needed for release only)"
        else echo "  gh: not signed in; release needs it (gh auth login)"; fi
    else echo "  gh: missing; release needs it (sudo pacman -S github-cli)"; fi
    if [[ -r /dev/kvm && -w /dev/kvm ]]; then echo "  /dev/kvm: usable (the ISA, ARM and x32 guests run at full speed)"
    else echo "  /dev/kvm: not usable by you; the guest jobs fall back to slow emulation (sudo usermod -aG kvm $(id -un))"; fi
    if [[ -r /proc/sys/kernel/yama/ptrace_scope ]]; then echo "  Yama ptrace_scope: $(cat /proc/sys/kernel/yama/ptrace_scope) (0 or 1 is fine; tests attach only to their own children)"; fi
    if have podman; then
        local sub; sub="$(grep -c "^$(id -un):" /etc/subuid 2>/dev/null || true)"
        if [[ "$sub" == 0 ]]; then echo "  /etc/subuid: no range for $(id -un); rootless Podman needs one (see docs/LOCAL_CI.md)"; bad=1
        else echo "  rootless Podman: subordinate IDs set"; fi
    fi
    local free; free="$(df -Pk "$home" | awk 'NR == 2 { print int($4 / 1048576) }')"
    echo "  free disk for images and caches: ${free} GB (about 30 GB used after a full run)"
    (( free < 30 )) && warn "  less than 30 GB free in $home"
    return $bad
}

# Our own Podman API service for act, under nice and ionice: every container
# it starts inherits that, so a game or a build of yours keeps the CPU.
sock=""
service_pid=""
start_podman() {
    have act || die "act is missing: sudo pacman -S act (or: tools/ci-local.sh doctor)"
    # Docker instead, when asked or when it is all there is (no nice for its
    # containers: its daemon starts them, not us).
    if [[ "${WOLFCE_CI_ENGINE:-}" == docker ]] || { ! have podman && have docker && docker info > /dev/null 2>&1; }; then
        have docker || die "WOLFCE_CI_ENGINE=docker, but docker is missing"
        warn "Using Docker; containers run at normal priority"
        local i
        for i in "$image" ubuntu:22.04 fedora:44; do
            docker image inspect "$i" > /dev/null 2>&1 || docker pull -q "$i" > /dev/null
        done
        return 0
    fi
    have podman || die "podman is missing: sudo pacman -S podman (or: tools/ci-local.sh doctor)"
    local dir="${XDG_RUNTIME_DIR:-/tmp/wolfce-ci-$(id -u)}"
    mkdir -p "$dir"
    one_run_at_a_time "$dir/wolfce-ci.lock"
    sock="$dir/wolfce-ci-podman.sock"
    rm -f "$sock"
    nice -n 15 ionice -c 3 podman system service --time=0 "unix://$sock" > "$home/logs/podman-service.log" 2>&1 9>&- &
    service_pid=$!
    for _ in $(seq 50); do [[ -S "$sock" ]] && break; sleep 0.2; done
    [[ -S "$sock" ]] || die "podman's API service did not start; see $home/logs/podman-service.log"
    trap stop_podman EXIT
    export DOCKER_HOST="unix://$sock"
    # The job image, and the images of jobs with a container of their own
    # (fully named, so no short-name prompt).
    local i
    for i in "$image" docker.io/library/ubuntu:22.04 docker.io/library/fedora:44; do
        podman image exists "$i" && continue
        say "First run: downloading $i (once)"
        podman pull -q "$i" > /dev/null
    done
}
# One run with containers at a time for this user. Two runs share the
# service socket above and act's container names (act-build-fuzz, ...): a
# second run replaced the first one's containers, and the first one, ending,
# took the service away from the second (a manual run and the weekly timer
# did that to each other on 2026-11-29). The second run waits its turn. The
# lock is held on file descriptor 9 until this script exits.
one_run_at_a_time() {
    have flock || return 0
    exec 9> "$1"
    flock -n 9 && return 0
    say "Another tools/ci-local.sh run is using the containers: waiting for it to finish..."
    flock -w 21600 9 || die "the other run did not finish in six hours; if none is running, remove $1"
}

stop_podman() { [[ -n "$service_pid" ]] && kill "$service_pid" 2> /dev/null; rm -f "$sock"; }

# Rootless Podman cannot lower a process's OOM score, and act asks for 0
# while a desktop session runs everything at 100 or 200 ("crun: write to
# /proc/self/oom_score_adj: Permission denied"). Keep the session's own.
container_options() { echo "--privileged --oom-score-adj $(cat /proc/self/oom_score_adj)"; }

free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }

# act, as CI on GitHub would run: same workflows, same Ubuntu, each job in a
# new container. Privileged means privileged inside your user's own rootless
# Podman: the jobs get ptrace, KVM and nested Podman, still as you, in their
# own PID namespace.
run_act() {
    local log="$1"; shift
    local artifacts="$home/artifacts/$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$artifacts"
    echo "$artifacts" > "$home/last-artifacts"
    (cd "$repo" && act "$@" \
        -P ubuntu-24.04="$image" -P ubuntu-24.04-arm="$image" \
        --container-options "$(container_options)" --var "WOLFCE_CONTAINER_OPTIONS=$(container_options)" \
        --container-daemon-socket - --container-options-policy allow \
        --concurrent-jobs "${WOLFCE_CI_JOBS:-$(default_jobs)}" \
        --artifact-server-path "$artifacts" \
        --artifact-server-port "$(free_port)" \
        --cache-server-path "$home/actcache" \
        --pull=false ${WOLFCE_CI_ACT_ARGS:-}) 2>&1 | tee "$log"
    return "${PIPESTATUS[0]}"
}

# One line per job from act's log: passed, failed or skipped, and the first
# failed step of each failed job.
summary() {
    local log="$1" status="$2"
    echo
    say "Summary"
    python3 - "$log" <<'EOF'
import re, sys
jobs, failed_step = {}, {}
for line in open(sys.argv[1], errors="replace"):
    line = re.sub(r"\x1b\[[0-9;]*m", "", line)
    m = re.match(r"\[([^\]]+)\]\s+🏁\s+Job (succeeded|failed)", line)
    if m: jobs[m.group(1).strip()] = m.group(2)
    m = re.match(r"\[([^\]]+)\]\s+❌\s+Failure - (?:Main |Post )?(.*?)(?: \[[0-9.]+\w*\])?$", line.rstrip())
    if m: failed_step.setdefault(m.group(1).strip(), m.group(2))
for job, result in sorted(jobs.items()):
    mark = "PASSED" if result == "succeeded" else "FAILED"
    extra = f"   (step: {failed_step[job]})" if job in failed_step and result == "failed" else ""
    print(f"  {mark:6}  {job}{extra}")
if not jobs: print("  no job finished; see the log")
EOF
    echo
    echo "Log: $log"
    if [[ "$status" == 0 ]]; then say "Result: PASSED"; else printf '\033[31;1mResult: FAILED\033[0m\n'; fi
}

quick() {
    local build="$repo/build-ci" log="$home/logs/$(date +%Y%m%d-%H%M%S)-quick.log" status=0
    say "Quick check: build and unit tests on this system (build-ci/)"
    {
        local gen=(); have ninja && gen=(-G Ninja)
        cmake -S "$repo" -B "$build" "${gen[@]}" -DCMAKE_BUILD_TYPE=Release -DCECORE_WARNINGS_AS_ERRORS=ON > /dev/null
        # Everything: the tests load libraries built beside them (speedhack, fixtures).
        nice -n 10 cmake --build "$build" -j"$(cpus)"
        local t
        for t in cecore_test cecore_deep_test cecore_compatibility_test table_persistence_integration; do
            echo "== $t"
            (cd "$build" && QT_QPA_PLATFORM=offscreen "./$t") > "$build/$t.log" 2>&1 || { tail -40 "$build/$t.log"; echo "$t FAILED"; exit 1; }
            if grep -q "FAILED" "$build/$t.log"; then grep "FAILED" "$build/$t.log" | head -20; echo "$t FAILED"; exit 1; fi
            echo "$t passed"
        done
    } 2>&1 | tee "$log" || status=$?
    echo "Log: $log"
    [[ "$status" == 0 ]] && say "Result: PASSED" || die "Result: FAILED"
}

full() {
    start_podman
    local log="$home/logs/$(date +%Y%m%d-%H%M%S)-full.log" status=0
    say "Full CI: every job of build.yml in containers, ${WOLFCE_CI_JOBS:-$(default_jobs)} at once"
    run_act "$log" workflow_dispatch -W .github/workflows/build.yml || status=$?
    summary "$log" "$status"
    return "$status"
}

jobs_only() {
    (( $# )) || die "usage: tools/ci-local.sh job <name>... (tools/ci-local.sh list shows the names)"
    start_podman
    local log="$home/logs/$(date +%Y%m%d-%H%M%S)-jobs.log" status=0 args=() j
    for j in "$@"; do args+=(-j "$j"); done
    # A job of release.yml needs its tag (the version job checks it):
    # RELEASE_TAG=v1.2.3 tools/ci-local.sh job appimage-base
    [ -n "${RELEASE_TAG:-}" ] && args+=(--input "tag=$RELEASE_TAG")
    # One entry of a matrix job: ACT_MATRIX=isa:armhf tools/ci-local.sh job isa-guest
    [ -n "${ACT_MATRIX:-}" ] && args+=(--matrix "$ACT_MATRIX")
    run_act "$log" workflow_dispatch -W .github/workflows/ "${args[@]}" || status=$?
    summary "$log" "$status"
    return "$status"
}

list_jobs() { have act || die "act is missing: sudo pacman -S act"; (cd "$repo" && act workflow_dispatch -l -W .github/workflows/); }

release() {
    local tag="${1:-}" yes="" reuse=0 arg
    shift || true
    for arg in "$@"; do
        case "$arg" in
            --yes) yes=--yes ;;
            --reuse) reuse=1 ;;
            *) die "usage: tools/ci-local.sh release vX.Y.Z [--reuse] [--yes]" ;;
        esac
    done
    [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "usage: tools/ci-local.sh release vX.Y.Z [--reuse] [--yes]"
    have gh || die "gh is missing: sudo pacman -S github-cli, then gh auth login"
    gh auth status > /dev/null 2>&1 || die "gh is not signed in: gh auth login"
    cd "$repo"
    [[ -z "$(git status --porcelain --untracked-files=no)" ]] || die "uncommitted changes; a release is built from a commit"
    local version; version="$(sed -n 's/^project(cecore VERSION \([0-9.]*\).*/\1/p' CMakeLists.txt)"
    [[ "v$version" == "$tag" ]] || die "CMakeLists.txt says $version, not ${tag#v}"
    git fetch -q origin main
    local head; head="$(git rev-parse HEAD)"
    git merge-base --is-ancestor "$head" origin/main || die "HEAD ($head) is not pushed to origin/main yet: git push first"

    local out="$home/release-$tag"
    if [[ "$reuse" == 1 ]]; then
        # The files of the last run of this release, published from the
        # commit they were built from (recorded beside them, or else the
        # commit act ran in that run's log).
        [[ -f "$out/release-notes.md" ]] || die "no files from an earlier release run in $out"
        if [[ -f "$out/.commit" ]]; then
            head="$(cat "$out/.commit")"
        else
            local last; last="$(ls -t "$home"/logs/*-release-"$tag".log 2> /dev/null | head -1)"
            [[ -n "$last" ]] || die "cannot tell which commit the files in $out are from; run without --reuse"
            # act names the commit it ran (GITHUB_SHA) in its log.
            head="$(grep -ao '[0-9a-f]\{40\}' "$last" | sort | uniq -c | sort -rn |
                    while read -r _ sha; do git cat-file -e "$sha^{commit}" 2> /dev/null && { echo "$sha"; break; }; done)"
            [[ -n "$head" ]] || die "cannot tell which commit the files in $out are from; run without --reuse"
        fi
        git merge-base --is-ancestor "$head" origin/main || die "the files are from $head, which is not on origin/main"
        say "Reusing the files built from $(git log --oneline -1 "$head")"
    else
    start_podman
    local log="$home/logs/$(date +%Y%m%d-%H%M%S)-release-$tag.log" status=0
    say "Release $tag from $(git log --oneline -1): every compatibility job, then the packages"
    run_act "$log" workflow_dispatch -W .github/workflows/release.yml --input "tag=$tag" || status=$?
    summary "$log" "$status"
    [[ "$status" == 0 ]] || die "Not released: a job failed"

    # The files the release job handed over (an artifact, zipped).
    local artifacts
    artifacts="$(cat "$home/last-artifacts")"
    rm -rf "$out" && mkdir -p "$out"
    echo "$head" > "$out/.commit"
    python3 - "$artifacts" "$out" <<'EOF'
import pathlib, sys, zipfile
root, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
found = [p for p in root.rglob("*") if p.is_file() and "release-files" in p.as_posix()]
for p in found:
    if zipfile.is_zipfile(p): zipfile.ZipFile(p).extractall(out)
    else: (out / p.name).write_bytes(p.read_bytes())
if not any(out.iterdir()): sys.exit("no release files in " + str(root))
EOF
    fi
    # The packages against their checksums. The trainer runner's checksum is
    # published on its own: the runner itself is inside both packages.
    (cd "$out" && for f in WolfCE-*-x86_64.AppImage.sha256 wolfce_*_amd64.deb.sha256 \
                         WolfCE-*-x86_64-portable.tar.gz.sha256 wolf-ce-*-x86_64.pkg.tar.zst.sha256; do sha256sum -c "$f"; done) ||
        die "a checksum does not match"
    # Signed releases: with packaging/release-key.pub in the tree the
    # packages take only signed updates, so each checksum gets the
    # publisher's signature here, on this PC, where the key is.
    local pub="$repo/packaging/release-key.pub" signatures=()
    if [[ -f "$pub" ]]; then
        local key="${WOLFCE_RELEASE_KEY_FILE:-$HOME/.config/WolfCE/release.key}" cli="$repo/build/cescan" public
        [[ -x "$cli" ]] || cli="$(command -v wolfce-cli)" || die "no wolfce-cli to sign with (build the project first)"
        [[ -f "$key" ]] || die "packaging/release-key.pub is set, but the signing key $key is missing (WOLFCE_RELEASE_KEY_FILE names another place)"
        # The signing key must be one of the keys listed there (several while keys change).
        public="$("$cli" release-key "$key")" || die "$key is not a Wolf CE signing key"
        grep -v '^[[:space:]]*#' "$pub" | tr ', \t\r' '\n\n\n\n' | grep -qixF -- "$public" ||
            die "$key is not one of the keys of packaging/release-key.pub"
        (cd "$out" && "$cli" release-sign "$key" WolfCE-*-x86_64.AppImage.sha256 wolfce_*_amd64.deb.sha256 \
                          WolfCE-*-x86_64-portable.tar.gz.sha256 wolf-ce-*-x86_64.pkg.tar.zst.sha256 &&
                      "$cli" release-verify "$public" WolfCE-*-x86_64.AppImage.sha256 wolfce_*_amd64.deb.sha256 \
                          WolfCE-*-x86_64-portable.tar.gz.sha256 wolf-ce-*-x86_64.pkg.tar.zst.sha256) ||
            die "the release could not be signed"
        signatures=("$out"/WolfCE-*-x86_64.AppImage.sha256.sig "$out"/wolfce_*_amd64.deb.sha256.sig \
                    "$out"/WolfCE-*-x86_64-portable.tar.gz.sha256.sig "$out"/wolf-ce-*-x86_64.pkg.tar.zst.sha256.sig)
    fi
    echo
    say "Ready to publish $tag on GitHub (commit $head):"
    (cd "$out" && ls -la --block-size=K WolfCE-* wolfce* | awk '{ print "  " $5 "  " $9 }')
    if [[ "$yes" != "--yes" ]]; then
        read -r -p "Upload to github.com/wolfyrion/Wolf-CE and publish? [y/N] " answer
        [[ "$answer" == [yY]* ]] || { echo "Not uploaded. The files are in $out"; return 0; }
    fi
    local files=("$out"/WolfCE-*-x86_64.AppImage "$out"/WolfCE-*-x86_64.AppImage.sha256 \
                 "$out"/wolfce_*_amd64.deb "$out"/wolfce_*_amd64.deb.sha256 \
                 "$out"/WolfCE-*-x86_64-portable.tar.gz "$out"/WolfCE-*-x86_64-portable.tar.gz.sha256 \
                 "$out"/wolf-ce-*-x86_64.pkg.tar.zst "$out"/wolf-ce-*-x86_64.pkg.tar.zst.sha256 \
                 "$out"/wolfce-trainer-runner-*.sha256)
    files+=("${signatures[@]}")
    if gh release view "$tag" > /dev/null 2>&1; then
        gh release upload "$tag" "${files[@]}" --clobber
        gh release edit "$tag" --notes-file "$out/release-notes.md" --draft=false
    else
        gh release create "$tag" "${files[@]}" --target "$head" --title "Wolf CE $tag" --notes-file "$out/release-notes.md"
    fi
    say "Published: $(gh release view "$tag" --json url -q .url)"
}

install_hook() {
    local hook; hook="$(git -C "$repo" rev-parse --git-path hooks)/pre-push"
    cat > "$hook" <<'EOF'
#!/bin/sh
# Wolf CE: build and unit tests before every push (tools/ci-local.sh quick).
# Skip once with: git push --no-verify
exec "$(git rev-parse --show-toplevel)/tools/ci-local.sh" quick
EOF
    chmod +x "$hook"
    say "Installed $hook: every git push runs tools/ci-local.sh quick first (skip once: git push --no-verify)"
}

case "${1:-}" in
    doctor) doctor ;;
    quick) quick ;;
    full) full ;;
    job) shift; jobs_only "$@" ;;
    list) list_jobs ;;
    release) shift; release "$@" ;;
    install-hook) install_hook ;;
    *) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 1 ;;
esac
