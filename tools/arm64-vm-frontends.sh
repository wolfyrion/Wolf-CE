#!/usr/bin/env bash
# GitHub's arm64-frontends job (.github/workflows/arm64-compatibility.yml) on
# this PC, for when no ARM64 hardware runner is at hand: an Ubuntu 24.04 ARM64
# virtual machine under QEMU (software emulation, in a throwaway Podman
# container, so nothing is installed on this system) builds Wolf CE natively
# and runs the same GUI, CLI and Lua gates. Slower than real hardware.
# WOLFCE_VM_ARCH=riscv64 or armhf builds and checks on those machines instead
# (the frontend gate with the GUI only; the other gates are ARM64's).
#
#   tools/arm64-vm-frontends.sh            run it (evidence in $WOLFCE_ARM64_VM_HOME/out)
#
# Settings (environment): WOLFCE_VM_ARCH (arm64, riscv64 or armhf),
# WOLFCE_ARM64_VM_CPUS (default 12), WOLFCE_ARM64_VM_MEM (default 16G, 3G on
# armhf), WOLFCE_ARM64_VM_HOME (default ~/.cache/wolfce-ci/<arch>-vm, on disk:
# the VM image is several GB), WOLFCE_ARM64_VM_TIMEOUT (seconds, 14400).
set -euo pipefail

arch=${WOLFCE_VM_ARCH:-arm64}
case "$arch" in arm64|riscv64|armhf) ;; *) echo "WOLFCE_VM_ARCH is arm64, riscv64 or armhf" >&2; exit 2 ;; esac
image_name=ubuntu-24.04-server-cloudimg-$arch.img
image_url=https://cloud-images.ubuntu.com/releases/noble/release/$image_name
sums_url=https://cloud-images.ubuntu.com/releases/noble/release/SHA256SUMS

if [ "${1:-}" != "--inside" ]; then
    repo=$(cd "$(dirname "$0")/.." && pwd)
    work=${WOLFCE_ARM64_VM_HOME:-$HOME/.cache/wolfce-ci/$arch-vm}
    [ "$arch" = armhf ] && : "${WOLFCE_ARM64_VM_MEM:=3G}"   # 32-bit: no more than the guest can address
    mkdir -p "$work/out"
    rm -rf "${work:?}/out/"*
    revision=$(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown)
    exec nice -n 19 podman run --rm --network host \
        -v "$repo:/src:ro" -v "$work:/work" \
        -e WOLFCE_ARM64_VM_CPUS="${WOLFCE_ARM64_VM_CPUS:-12}" -e WOLFCE_ARM64_VM_MEM="${WOLFCE_ARM64_VM_MEM:-16G}" \
        -e WOLFCE_ARM64_VM_TIMEOUT="${WOLFCE_ARM64_VM_TIMEOUT:-14400}" -e SOURCE_REVISION="$revision" \
        -e WOLFCE_VM_ARCH="$arch" \
        docker.io/library/ubuntu:24.04 bash /src/tools/arm64-vm-frontends.sh --inside
fi

# ── Inside the container ──
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=3 update >/dev/null
case "$arch" in
    arm64) qemu_packages="qemu-system-arm qemu-efi-aarch64" ;;
    riscv64) qemu_packages="qemu-system-misc opensbi u-boot-qemu" ;;
    armhf) qemu_packages="qemu-system-arm u-boot-qemu" ;;
esac
apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
    $qemu_packages qemu-utils cloud-image-utils curl ca-certificates >/dev/null

cd /work
if [ ! -f base.img ] || ! grep -q "$(sha256sum base.img | cut -d' ' -f1)" base.sha256 2>/dev/null; then
    curl --fail --location --retry 3 --output SHA256SUMS "$sums_url"
    curl --fail --location --retry 3 --output base.img.tmp "$image_url"
    expected=$(grep " \\*\\?$image_name\$" SHA256SUMS | cut -d' ' -f1)
    actual=$(sha256sum base.img.tmp | cut -d' ' -f1)
    [ -n "$expected" ] && [ "$expected" = "$actual" ] || { echo "cloud image checksum mismatch" >&2; exit 1; }
    mv base.img.tmp base.img
    echo "$actual" > base.sha256
fi
rm -f disk.qcow2
qemu-img create -q -f qcow2 -b /work/base.img -F qcow2 disk.qcow2 60G

cpus=$WOLFCE_ARM64_VM_CPUS
arm64_targets=""
[ "$arch" = arm64 ] && arm64_targets="gui_register_smoke code_write_integration memory_image_integration native_call_image_integration native_call_exec_integration"
cat > user-data <<EOF
#cloud-config
package_update: true
packages: [build-essential, cmake, ninja-build, qt6-base-dev, qt6-base-dev-tools, libcapstone-dev, libdw-dev,
           zlib1g-dev, python3, fonts-dejavu-core, git]
write_files:
  - path: /root/run.sh
    permissions: '0755'
    content: |
      #!/bin/bash
      set -x
      mkdir -p /mnt/src /mnt/out
      mount -t 9p -o trans=virtio,version=9p2000.L,ro src /mnt/src
      mount -t 9p -o trans=virtio,version=9p2000.L out /mnt/out
      exec > /mnt/out/run.log 2>&1
      mkdir -p /root/wc
      tar -C /mnt/src --exclude=./build --exclude='./build-*' --exclude=./dist --exclude=./.git -cf - . | tar -C /root/wc -xf -
      cd /root/wc
      export GITHUB_SHA=$SOURCE_REVISION
      # The GUI takes about a minute to start under emulation (30 s on hardware).
      export CECORE_GUI_APPLICATION_TIMEOUT_MS=240000
      status=0
      # 32-bit ARM: 3G of memory is all the guest can address and the largest
      # GUI sources take over 1G each to compile, so three at a time, with swap.
      jobs=$cpus
      if [ $arch = armhf ]; then
        jobs=3
        { fallocate -l 4G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile; } || true
      fi
      cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release || status=1
      [ \$status = 0 ] && { nice cmake --build build -j\$jobs --target gui_lifecycle_smoke wolfce cescan $arm64_targets || status=1; }
      if [ \$status = 0 ] && [ $arch = arm64 ]; then
        python3 test/gui_runtime_gate.py build --report build/compatibility-evidence/arm64-frontends.json || status=1
        python3 test/gui_runtime_gate.py build --leader-exit --report build/compatibility-evidence/arm64-frontends-leader-exit.json || status=1
        python3 test/code_write_gate.py build --output build/compatibility-evidence/code-write.log --report build/compatibility-evidence/code-write.json || status=1
        python3 test/memory_image_gate.py build --output build/compatibility-evidence/memory-image.log --report build/compatibility-evidence/memory-image.json || status=1
        python3 test/native_call_image_gate.py build --output build/compatibility-evidence/native-call-image.log --report build/compatibility-evidence/native-call-image.json || status=1
        python3 test/native_call_exec_gate.py build --output build/compatibility-evidence/native-call-exec.log --report build/compatibility-evidence/native-call-exec.json || status=1
      fi
      if [ \$status = 0 ]; then
        gcc -O1 -pthread -o build/dynamic_fixture_glibc test/static_fixture.c
        python3 test/frontend_target_gate.py build build/dynamic_fixture_glibc --ceserver --gui \
          --report build/compatibility-evidence/$arch-frontends-targets.json || status=1
      fi
      cp -r build/compatibility-evidence /mnt/out/ 2>/dev/null
      uname -a > /mnt/out/uname.txt
      echo \$status > /mnt/out/status
      sync
      poweroff
runcmd:
  - [bash, /root/run.sh]
EOF
printf 'instance-id: wolfce-%s-%s\nlocal-hostname: wolfce-%s\n' "$arch" "$(date +%s)" "$arch" > meta-data
cloud-localds seed.img user-data meta-data

echo "Booting the $arch VM ($cpus CPUs, $WOLFCE_ARM64_VM_MEM); the build and gates log to out/run.log"
case "$arch" in
    arm64) machine=(qemu-system-aarch64 -M virt -cpu max -bios /usr/share/qemu-efi-aarch64/QEMU_EFI.fd) ;;
    riscv64) machine=(qemu-system-riscv64 -M virt -cpu rv64 -bios /usr/lib/riscv64-linux-gnu/opensbi/generic/fw_jump.bin
                      -kernel /usr/lib/u-boot/qemu-riscv64_smode/uboot.elf) ;;
    armhf) machine=(qemu-system-arm -M virt,highmem=off -cpu cortex-a15 -bios /usr/lib/u-boot/qemu_arm/u-boot.bin) ;;
esac
timeout "$WOLFCE_ARM64_VM_TIMEOUT" "${machine[@]}" -smp "$cpus" -m "$WOLFCE_ARM64_VM_MEM" \
    -accel tcg,thread=multi,tb-size=1024 \
    -drive if=virtio,file=disk.qcow2 -drive if=virtio,format=raw,file=seed.img \
    -virtfs local,path=/src,mount_tag=src,security_model=none,readonly=on \
    -virtfs local,path=/work/out,mount_tag=out,security_model=none \
    -netdev user,id=n0 -device virtio-net-pci,netdev=n0,romfile= -display none -serial file:/work/out/console.log || true
rm -f disk.qcow2
status=$(cat /work/out/status 2>/dev/null || echo "no result")
echo "$arch VM gates: $status (0 = every gate passed)"
[ "$status" = 0 ]
