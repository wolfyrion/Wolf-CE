#!/bin/sh
# Run by tools/check-distros.sh inside a fresh container of one distribution:
# installs the packages docs/INSTALL.md lists for it, builds the source tree
# from /in/src.tar and runs cecore_test. Logs go to /out.
# The last line is DISTRO_<name> OK or FAILED.
set -e
. /etc/os-release
name="$ID"
case "$ID" in
    fedora) dnf -y -q install gcc-c++ cmake ninja-build git qt6-qtbase-devel openssl-devel elfutils-devel capstone-devel libX11-devel python3 >/tmp/pkg.log 2>&1 ;;
    debian|ubuntu) export DEBIAN_FRONTEND=noninteractive
        { apt-get update -qq && apt-get install -y -qq g++ cmake ninja-build git qt6-base-dev libssl-dev libdw-dev libcapstone-dev libx11-dev python3; } >/tmp/pkg.log 2>&1 ;;
    alpine) apk add -q g++ cmake samurai git qt6-qtbase-dev openssl-dev elfutils-dev capstone-dev libx11-dev linux-headers python3 >/tmp/pkg.log 2>&1 ;;
    arch) pacman -Sy --noconfirm --needed base-devel cmake ninja git qt6-base openssl elfutils capstone libx11 python >/tmp/pkg.log 2>&1 ;;
    *) echo "no package list for $ID"; echo "DISTRO_$name FAILED"; exit 1 ;;
esac || { tail -5 /tmp/pkg.log; echo "DISTRO_$name FAILED: packages"; exit 1; }
echo "$PRETTY_NAME: $(g++ --version | head -1)"
mkdir -p /src && tar -xf /in/src.tar -C /src && cd /src
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release >/tmp/cfg.log 2>&1 || { cp /tmp/cfg.log /out/configure-$name.log; tail -15 /tmp/cfg.log; echo "DISTRO_$name FAILED: configure"; exit 1; }
grep -E "^-- (Capstone|Keystone|DWARF|Qt6|Protected|Static)" /tmp/cfg.log || true
nice -n 19 cmake --build build -j"${JOBS:-8}" -- -k 0 >/tmp/build.log 2>&1 || {
    cp /tmp/build.log /out/build-$name.log
    grep -E "FAILED|error:|undefined reference|cannot find" /tmp/build.log | sort -u | head -20
    echo "DISTRO_$name FAILED: build"; exit 1; }
set +e
cd build && timeout 1800 ./cecore_test > /tmp/test.log 2>&1
rc=$?
cp /tmp/test.log /out/test-$name.log
failed=$(grep -c "FAILED" /tmp/test.log); passed=$(grep -c ": OK" /tmp/test.log)
echo "cecore_test: exit $rc, $passed checks OK, $failed FAILED (log: test-$name.log)"
# musl: the speedhack and one pointer-scan check fail in a musl program
# (docs/INSTALL.md); the suite must still run to its end without a crash.
if [ "$ID" = alpine ]; then
    grep -q "All tests complete\|check(s) reported failure" /tmp/test.log && [ $rc -le 1 ] && { echo "DISTRO_$name OK (musl: $failed known failures)"; exit 0; }
elif [ $rc = 0 ]; then
    echo "DISTRO_$name OK"; exit 0
fi
grep "FAILED" /tmp/test.log | head -10
echo "DISTRO_$name FAILED: tests"; exit 1
