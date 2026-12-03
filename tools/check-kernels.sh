#!/usr/bin/env bash
# The regression suite on other Linux kernels, booted in emulated machines
# inside a container (never on the host):
#   tools/check-kernels.sh [build dir] [5.15 6.1 6.6 current]
# Kernels: Ubuntu 22.04's 5.15, Debian 12's 6.1, Alpine's 6.6 and today's
# Arch kernel ("current", the baseline). Each is fetched once into
# build/kernel-vm/kernels/ in a container of its distribution. The boot
# image holds busybox, cecore_test with the build's fixtures and the
# libraries they load (test/kernels/pack.py); the guest runs the suite and
# powers off (test/kernels/init.sh). A check that fails on an older kernel
# and passes on "current" depends on the kernel; checks that need tools the
# guest lacks (a compiler, Python, Wine) fail or skip on every kernel alike.
# Uses /dev/kvm when the host has it; logs in build/kernel-vm/logs/.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
build="$(realpath "${1:-$root/build}")"; shift || true
kernels=("$@"); [[ ${#kernels[@]} -gt 0 ]] || kernels=(current 5.15 6.1 6.6)
[[ -x "$build/cecore_test" ]] || { echo "check-kernels: no cecore_test in $build" >&2; exit 2; }
vm="$root/build/kernel-vm"; k="$vm/kernels"; logs="$vm/logs"; mkdir -p "$k" "$logs"
fetch() {
    case "$1" in
        5.15) podman run --rm -v "$k:/out" docker.io/library/ubuntu:22.04 sh -c 'apt-get update -qq >/dev/null
              v=$(apt-cache search --names-only "^linux-image-unsigned-5.15.0-[0-9]+-generic$" | sort -V | tail -1 | cut -d" " -f1)
              cd /tmp && apt-get download -qq "$v" >/dev/null 2>&1 && dpkg-deb --fsys-tarfile ./*.deb | tar -x ./boot && cp boot/vmlinuz-* /out/vmlinuz-5.15' ;;
        6.1)  podman run --rm -v "$k:/out" docker.io/library/debian:12 sh -c 'apt-get update -qq >/dev/null
              v=$(apt-cache search --names-only "^linux-image-6.1.0-[0-9]+-amd64-unsigned$" | sort -V | tail -1 | cut -d" " -f1)
              cd /tmp && apt-get download -qq "$v" >/dev/null 2>&1 && dpkg-deb --fsys-tarfile ./*.deb | tar -x ./boot && cp boot/vmlinuz-* /out/vmlinuz-6.1' ;;
        6.6)  podman run --rm -v "$k:/out" docker.io/library/alpine:3.20 sh -c 'apk update -q >/dev/null 2>&1
              cd /tmp && apk fetch -q linux-lts >/dev/null 2>&1 && tar -xzf linux-lts-*.apk boot 2>/dev/null; cp boot/vmlinuz-lts /out/vmlinuz-6.6' ;;
        current) podman run --rm -v "$k:/out" docker.io/library/archlinux:latest sh -c 'pacman -Sy --noconfirm --needed linux >/dev/null 2>&1 && cp /usr/lib/modules/*/vmlinuz /out/vmlinuz-current' ;;
        *) echo "check-kernels: unknown kernel $1 (5.15 6.1 6.6 current)" >&2; return 1 ;;
    esac
}
[[ -f "$k/busybox" ]] || podman run --rm -v "$k:/out" docker.io/library/archlinux:latest sh -c \
    'pacman -Sy --noconfirm --needed busybox >/dev/null 2>&1 && cp "$(command -v busybox)" /out/busybox'
file "$k/busybox" | grep -q "statically linked" || { echo "check-kernels: busybox is not static" >&2; exit 2; }
python3 "$root/test/kernels/pack.py" "$build" "$k/busybox" "$root/test/kernels/init.sh" "$vm/initramfs.gz"
kvm=(); accel=tcg; cpu=max; [[ -c /dev/kvm && -w /dev/kvm ]] && { kvm=(--device /dev/kvm); accel=kvm; cpu=host; }
failed=0
for kernel in "${kernels[@]}"; do
    [[ -f "$k/vmlinuz-$kernel" ]] || fetch "$kernel" || { failed=1; continue; }
    chmod 644 "$k/vmlinuz-$kernel"
    log="$logs/$kernel.log"
    echo "== $kernel ($accel)"
    podman run --rm "${kvm[@]}" -v "$vm:/vm:ro" docker.io/library/archlinux:latest sh -c "
        pacman -Sy --noconfirm --needed qemu-system-x86 >/dev/null 2>&1 || exit 3
        timeout 3000 qemu-system-x86_64 -machine q35,accel=$accel -cpu $cpu -m 4096 -smp 4 \
            -nographic -no-reboot -nic none -monitor none -serial stdio \
            -kernel /vm/kernels/vmlinuz-$kernel -initrd /vm/initramfs.gz \
            -append 'console=ttyS0 rdinit=/init panic=1 quiet'" > "$log" 2>&1 || true
    tr -d '\r' < "$log" > "$log.tmp" && mv "$log.tmp" "$log"
    grep -oE "KERNEL_UNDER_TEST.*|KERNEL_SUITE_EXIT.*" "$log" || { echo "  the guest did not run the suite (see $log)"; failed=1; }
    echo "  $(grep -c ': OK' "$log") checks OK, $(grep -c 'FAILED' "$log") FAILED"
done
# What fails on an older kernel and not on the current one.
if [[ -f "$logs/current.log" ]]; then
    grep 'FAILED' "$logs/current.log" | sed 's/(.*//' | sort -u > "$logs/current.failed"
    for kernel in "${kernels[@]}"; do
        [[ $kernel == current || ! -f "$logs/$kernel.log" ]] && continue
        grep 'FAILED' "$logs/$kernel.log" | sed 's/(.*//' | sort -u > "$logs/$kernel.failed"
        extra="$(comm -13 "$logs/current.failed" "$logs/$kernel.failed")"
        if [[ -n "$extra" ]]; then echo "== only on $kernel:"; echo "$extra"; failed=1; else echo "== $kernel: nothing fails that passes on the current kernel"; fi
    done
fi
[[ $failed == 0 ]] && echo "check-kernels: all passed" || echo "check-kernels: FAILED (logs in $logs)"
exit $failed
