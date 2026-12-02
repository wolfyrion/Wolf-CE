#!/usr/bin/env bash
# Wolf CE built from source on other distributions, in throwaway containers:
#   tools/check-distros.sh [fedora debian ubuntu alpine arch]
# Packs HEAD's tracked files (git archive: commit first), and for each
# distribution runs test/distros/build.sh in a fresh container (podman):
# the packages of docs/INSTALL.md, a Release build and cecore_test. About
# ten minutes each, mostly the build; logs in build/distro-logs/.
# On Alpine (musl) the suite must run to its end; the speedhack and one
# pointer-scan check are known failures there (docs/INSTALL.md).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
command -v podman >/dev/null || { echo "check-distros: podman is needed" >&2; exit 2; }
declare -A image=(
    [fedora]=registry.fedoraproject.org/fedora:44
    [debian]=docker.io/library/debian:13
    [ubuntu]=docker.io/library/ubuntu:24.04
    [alpine]=docker.io/library/alpine:3.22
    [arch]=docker.io/library/archlinux:latest
)
distros=("$@"); [[ ${#distros[@]} -gt 0 ]] || distros=(fedora debian ubuntu alpine)
work="$(mktemp -d "${TMPDIR:-/tmp}/wolfce-distros.XXXXXX")"
trap 'rm -rf "$work"' EXIT
logs="$root/build/distro-logs"; mkdir -p "$logs"
git -C "$root" archive --format=tar HEAD > "$work/src.tar"
cp "$root/test/distros/build.sh" "$work/"
jobs=$(( $(nproc) / 2 )); (( jobs >= 2 )) || jobs=2
failed=0
for d in "${distros[@]}"; do
    [[ -n "${image[$d]:-}" ]] || { echo "check-distros: unknown distribution $d (${!image[*]})" >&2; failed=1; continue; }
    echo "== $d (${image[$d]})"
    # The tests attach to their own children: ptrace needs SYS_PTRACE.
    if ! podman run --rm --cap-add=SYS_PTRACE -e JOBS="$jobs" -v "$work:/in:ro" -v "$logs:/out" "${image[$d]}" \
            sh -c 'command -v bash >/dev/null || apk add -q bash >/dev/null 2>&1; sh /in/build.sh' 2>&1 | grep -vE "^(Trying|Getting|Copying|Writing|Storing)" ; then
        failed=1
    fi
done
[[ $failed == 0 ]] && echo "check-distros: all passed" || echo "check-distros: FAILED (logs in $logs)"
exit $failed
