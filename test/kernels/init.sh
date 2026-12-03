#!/bin/busybox sh
# PID 1 of the guest booted by tools/check-kernels.sh: mounts what the
# suite needs, runs cecore_test from the build folder it was packed from,
# and powers off. Output goes to the serial console.
/bin/busybox --install -s /bin
export PATH=/bin:/usr/bin HOME=/tmp TMPDIR=/tmp LANG=C
mount -t proc proc /proc
mount -t sysfs sys /sys 2>/dev/null
mkdir -p /dev/shm /dev/pts; mount -t tmpfs shm /dev/shm; mount -t devpts devpts /dev/pts 2>/dev/null
mount -t tmpfs tmp /tmp
# Tests talk to servers they start on 127.0.0.1.
ifconfig lo 127.0.0.1 up 2>/dev/null || ip link set lo up
ln -sf /proc/self/fd /dev/fd 2>/dev/null
echo "KERNEL_UNDER_TEST $(uname -r)"
cd "$(cat /wolfce-build-dir)"
timeout 2400 ./cecore_test
echo "KERNEL_SUITE_EXIT $?"
sync
poweroff -f
